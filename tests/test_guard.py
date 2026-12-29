"""What happens when a critical case waits and nobody answers (app/guard.py)."""
from datetime import timedelta

import pytest
from sqlalchemy import select, text

from app import guard, models, otp
from app.database import SessionLocal, engine, prepare_tables
from .conftest import PASSWORD

THIEF = {"x-client-ip": "203.0.113.10", "x-device": "windows-bad", "x-country": "RU"}


@pytest.fixture
def messages(monkeypatch):
    sent = []
    monkeypatch.setattr(otp, "send_message", lambda to, text: sent.append((to, text)))
    return sent


@pytest.fixture
def theft(client, bank, force_risk):
    """A thief with Alice's password asks for a payment. Returns the thief's login."""
    r = client.post("/login", json={"username": "alice", "password": PASSWORD}, headers=THIEF)
    thief = {"Authorization": "Bearer " + r.json()["access_token"], **THIEF}
    force_risk(95)
    assert pay(client, thief).json()["status"] == "frozen"
    return thief


def pay(client, who, amount=100_000):
    return client.post("/transfers", json={"payee": "bob", "amount_paisa": amount}, headers=who)


def sweep():
    with SessionLocal() as db:
        return guard.sweep(db)


def set_duty(client, bank, closed=False, wait=5):
    return client.put("/guard", json={"closed": closed, "wait_minutes": wait}, headers=bank["carol"])


def user(name):
    with SessionLocal() as db:
        return db.scalar(select(models.User).where(models.User.username == name))


def test_waits_for_the_analyst_who_is_on_duty(client, bank, theft, messages):
    assert client.get("/guard", headers=bank["carol"]).json()["on_duty"] == ["carol"]
    assert sweep() == [] and user("alice").paused_by is None
    with SessionLocal() as db:  # six minutes later, still no answer
        db.scalar(select(models.Alert)).created_at -= timedelta(minutes=6)
        db.commit()
    assert sweep() == [1] and user("alice").paused_by == 1
    assert sweep() == []  # once is enough


@pytest.mark.parametrize("how", ["closed", "nobody"])
def test_does_not_wait_when_nobody_is_there(client, bank, theft, messages, how):
    if how == "closed":
        set_duty(client, bank, closed=True)
    else:
        with SessionLocal() as db:
            db.scalar(select(models.User).where(models.User.username == "carol")).last_seen -= timedelta(minutes=16)
            db.commit()
    assert sweep() == [1]
    assert client.get("/me", headers=theft).status_code == 401                 # the thief's login is over
    assert client.post("/login", json={"username": "alice", "password": PASSWORD}, headers=THIEF).status_code == 403
    assert {to for to, _ in messages} == {"alice", "the bank's duty phone"}
    # The money is still only on hold: releasing or rejecting it stays with a person.
    with SessionLocal() as db:
        assert db.scalar(select(models.Transfer.status)) == "frozen"
        assert db.scalar(select(models.Alert.status)) == "open"


def test_the_customer_can_log_in_but_not_pay(client, bank, theft, codes, messages, force_risk):
    set_duty(client, bank, closed=True)
    sweep()
    force_risk(0)
    first = client.post("/login", json={"username": "alice", "password": PASSWORD})
    assert first.status_code == 202  # a paused account always needs a code
    r = client.post("/login/otp", json={"challenge_id": first.json()["challenge_id"], "code": codes["alice"]})
    alice = {"Authorization": "Bearer " + r.json()["access_token"]}
    assert client.get("/me", headers=alice).status_code == 200
    assert pay(client, alice).status_code == 423
    assert client.post("/accounts/alice/resume", headers=alice).status_code == 403
    assert client.post("/accounts/alice/resume", headers=bank["carol"]).json()["paused"] == []
    assert pay(client, alice).json()["status"] == "completed"


def test_a_false_alarm_gives_everything_back(client, bank, theft, messages, force_risk):
    set_duty(client, bank, closed=True)
    sweep()
    done = client.post("/alerts/1/decision", json={"decision": "false_alarm"}, headers=bank["carol"]).json()
    assert [t["status"] for t in done["transfers"]] == ["completed"]
    state = client.get("/guard", headers=bank["carol"]).json()
    assert state["paused"] == [] and state["blocked"] == []


def test_a_confirmed_attack_also_shuts_the_attacker_out(client, bank, theft, messages):
    client.post("/alerts/1/decision", json={"decision": "confirm_attack"}, headers=bank["carol"])
    state = client.get("/guard", headers=bank["carol"]).json()
    assert [p["username"] for p in state["paused"]] == ["alice"] and state["blocked"][0]["ip"] == THIEF["x-client-ip"]
    assert client.get("/alerts", headers=bank["carol"]).json()[0]["shut_by"] == "carol"
    assert client.post(f"/blocked/{state['blocked'][0]['id']}/remove", headers=bank["carol"]).json()["blocked"] == []


def test_wrong_passwords_never_lock_the_customer_out(client, bank, force_risk, messages):
    force_risk(95)
    client.post("/login", json={"username": "alice", "password": "a wrong password"}, headers=THIEF)
    set_duty(client, bank, closed=True)
    assert sweep() == [1]
    assert user("alice").paused_by is None and client.get("/me", headers=bank["alice"]).status_code == 200
    with SessionLocal() as db:
        assert guard.is_blocked(db, THIEF["x-client-ip"])


@pytest.mark.parametrize("days_before, blocked", [(1, True), (3, False)])
def test_the_customers_own_address_is_not_blocked(client, bank, force_risk, messages, days_before, blocked):
    """Malware on the customer's phone: the address is their home, and the family still needs it. One earlier
    login is not enough to call it home, because that could have been the thief as well."""
    with SessionLocal() as db:
        db.query(models.Event).update({"session_id": "earlier"})
        for day in range(1, days_before + 1):
            db.add(models.Event(event_type="login_confirmed", username="alice", ip="testclient", session_id=f"day{day}",
                                timestamp=models.utcnow() - timedelta(days=day)))
        db.commit()
    from app.monitor import monitor
    monitor.engine.sessions.clear()
    force_risk(95)
    pay(client, bank["alice"])
    set_duty(client, bank, closed=True)
    assert sweep() == [1]
    state = client.get("/guard", headers=bank["carol"]).json()
    assert [p["username"] for p in state["paused"]] == ["alice"] and bool(state["blocked"]) == blocked


@pytest.mark.parametrize("risk", [75, 89.9])
def test_less_certain_cases_always_wait_for_a_person(client, bank, force_risk, risk):
    force_risk(risk)
    assert pay(client, bank["alice"]).json()["status"] == "frozen"
    set_duty(client, bank, closed=True)
    assert sweep() == [] and user("alice").paused_by is None


def test_a_payment_that_waits_for_a_code_is_held_too(client, bank, force_risk, codes, messages):
    force_risk(50)
    waiting = pay(client, bank["alice"]).json()
    force_risk(95)
    pay(client, bank["alice"])
    set_duty(client, bank, closed=True)
    sweep()
    with SessionLocal() as db:
        assert set(db.scalars(select(models.Transfer.status))) == {"frozen"}
    assert waiting["status"] == "otp_required"


def test_signing_out_ends_the_login_and_the_duty(client, bank):
    assert client.post("/logout", headers=bank["carol"]).status_code == 200
    assert client.get("/alerts", headers=bank["carol"]).status_code == 401
    with SessionLocal() as db:
        assert guard.on_duty(db) == [] and guard.patience(db) == timedelta(0)


def test_only_analysts_change_the_protection(client, bank):
    for method, path in (("GET", "/guard"), ("PUT", "/guard"), ("POST", "/accounts/bob/resume"), ("POST", "/blocked/1/remove"),
                         ("GET", "/alerts/1/origin"), ("GET", "/alerts/1/evidence")):
        body = {"closed": True, "wait_minutes": 5} if method == "PUT" else None
        assert client.request(method, path).status_code in (401, 403)
        assert client.request(method, path, headers=bank["alice"], json=body).status_code == 403
    assert client.put("/guard", json={"closed": False, "wait_minutes": 0}, headers=bank["carol"]).status_code == 422


def test_an_older_database_gets_the_new_columns(client):
    with engine.begin() as c:
        c.execute(text("ALTER TABLE alerts DROP COLUMN shut_steps"))
        c.execute(text("ALTER TABLE users DROP COLUMN paused_by"))
    prepare_tables()
    with engine.begin() as c:
        assert c.execute(text("SELECT shut_steps FROM alerts")).all() == []
        assert c.execute(text("SELECT paused_by FROM users")).all() == []
