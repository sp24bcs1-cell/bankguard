"""The demo history and the attacks that the Live demo page starts."""
from datetime import datetime
from types import SimpleNamespace

import numpy as np
import pytest
from sqlalchemy import select

from app import models
from app.database import SessionLocal
from simulator import live_attack, seed_demo


def test_history_is_scored_and_decided(history):
    with SessionLocal() as db:
        alerts = db.scalars(select(models.Alert)).all()
        scored = db.scalars(select(models.Event.risk).where(models.Event.event_type == "login_success")).all()
        assert {a.status for a in alerts} <= {"confirmed", "false_alarm"} and any(a.status == "confirmed" for a in alerts)
        assert all(risk is not None for risk in scored)
        assert all(a.created_at < models.utcnow() for a in alerts)
        # The past must not leave money hanging: there is nobody who could still decide about it.
        assert "frozen" not in db.scalars(select(models.Transfer.status)).all()


def test_the_customers_own_phone_is_really_known(history):
    """"Stealing money" happens on the customer's own phone, so the bank must have seen that phone before."""
    seed_demo.main(fresh=True)  # all 40 customers, the same ones as in the real demo
    with SessionLocal() as db:
        for name, c in live_attack.load_customers().items():
            if c.past_payments >= live_attack.REGULAR:
                used = db.scalars(select(models.Event.device).where(
                    models.Event.username == name, models.Event.event_type == "login_confirmed")
                    .order_by(models.Event.timestamp.desc()).limit(20)).all()
                assert c.devices[0] in used


def test_fresh_start_keeps_the_analysts(history):
    with pytest.raises(SystemExit):
        seed_demo.main(n=20)  # never overwrites by accident
    seed_demo.main(n=20, fresh=True)
    with SessionLocal() as db:
        roles = db.scalars(select(models.User.role)).all()
        assert roles.count("analyst") == 1 and roles.count("customer") == 20


@pytest.mark.parametrize("kind", ["normal", *live_attack.KINDS])
def test_demo_attacks_are_easy_to_follow(history, kind):
    customers = live_attack.load_customers()
    parts = live_attack.prepare_loud(kind, np.random.default_rng(3), customers)
    events = parts[-1][1]
    if kind == "fraudulent_transfer":
        victim = customers[events[0].username]
        orders = [e for e in events if e.event_type == "transfer_requested"]
        assert events[0].ip == victim.home_ip and all(e.payee not in victim.payees for e in orders)
    elif kind == "session_hijacking":  # the customer signs in at home, then the thief only pays
        (home,), victim = parts[0][1], customers[events[0].username]
        assert home.event_type == "login_success" and (home.ip, home.device) == (victim.home_ip, victim.devices[0])
        assert not any(e.event_type.startswith("login") for e in events)
        assert all(e.ip != home.ip and e.device not in victim.devices for e in events)
    elif kind != "normal":
        assert len(events) >= (2 if kind == "impossible_travel" else 15)


def test_old_demo_customers_give_a_clear_error():
    old = {"cust0001": SimpleNamespace(username="cust0001", past_payments=0)}
    with pytest.raises(LookupError):
        live_attack.prepare_loud("normal", np.random.default_rng(1), old)


def test_a_thief_without_the_code_cannot_pay(monkeypatch):
    """The page must not claim that a payment was tried after a login that never succeeded."""
    monkeypatch.setattr(live_attack, "call", lambda *a, **k: (202, {"otp_required": True}))
    monkeypatch.setattr(live_attack.time, "sleep", lambda s: None)
    e = {k: live_attack.attacks.Ev(datetime(2026, 1, 1), k, "alice", "1.2.3.4", "phone", "BR", 100, "bob")
         for k in ("login_success", "transfer_requested")}
    steps = list(live_attack.play(e.values(), {"alice": SimpleNamespace(password="secret")}))
    assert [s.code for s in steps] == [202, 0]


def test_a_copied_login_uses_the_customers_token(monkeypatch):
    used = []

    def bank(path, body, e, token=None):
        used.append(token)
        return (200, {"access_token": "copied"}) if path == "/login" else (201, {"status": "frozen"})
    monkeypatch.setattr(live_attack, "call", bank)
    monkeypatch.setattr(live_attack.time, "sleep", lambda s: None)
    login, pay = (live_attack.attacks.Ev(datetime(2026, 1, 1), k, "alice", "1.2.3.4", "phone", "BR", 100, "bob")
                  for k in ("login_success", "transfer_requested"))
    customers, tokens = {"alice": SimpleNamespace(password="secret")}, {}
    list(live_attack.play([login], customers, tokens=tokens))
    assert [s.answer for s in live_attack.play([pay], customers, tokens=tokens)] == ["frozen"] and used == [None, "copied"]


def test_the_demo_skips_customers_and_addresses_that_are_shut_out(history):
    customers = live_attack.load_customers()
    regulars = [u for u, c in customers.items() if c.past_payments >= live_attack.REGULAR]
    paused, blocked = set(regulars[1:]), set(live_attack.attacks.ATTACKER_SERVERS)
    for seed in range(5):
        parts = live_attack.prepare_loud("impossible_travel", np.random.default_rng(seed), customers, paused, blocked)
        assert {e.username for _, events in parts for e in events} == {regulars[0]}
        assert not {e.ip for _, events in parts for e in events} & blocked
