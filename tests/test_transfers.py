from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import select

from app import models
from app.database import SessionLocal


def balance(client, who):
    return client.get("/me", headers=who).json()["balance_paisa"]


def send(client, who, payee="bob", amount=100_000):
    return client.post("/transfers", json={"payee": payee, "amount_paisa": amount}, headers=who)


def test_normal_transfer_moves_the_money(client, bank):
    before = balance(client, bank["alice"]), balance(client, bank["bob"])
    assert send(client, bank["alice"]).json()["status"] == "completed"
    assert (balance(client, bank["alice"]), balance(client, bank["bob"])) == (before[0] - 100_000, before[1] + 100_000)


@pytest.mark.parametrize("payee,amount,code", [
    ("bob", -5, 422), ("bob", 0, 422), ("bob", 10**12, 422), ("bob", 1.5, 422),
    ("alice", 100, 400), ("nobody", 100, 404), ("carol", 100, 404), ("bob", 99_000_000, 400)])
def test_bad_transfers_are_refused(client, bank, payee, amount, code):
    assert send(client, bank["alice"], payee, amount).status_code == code


def test_money_cannot_be_spent_twice(client, bank):
    everything = balance(client, bank["alice"])
    with ThreadPoolExecutor(6) as pool:
        codes = [r.status_code for r in pool.map(lambda _: send(client, bank["alice"], amount=everything), range(6))]
    assert codes.count(200) == 1 and balance(client, bank["alice"]) == 0


def test_medium_risk_needs_the_owners_code(client, bank, codes, force_risk):
    force_risk(50)
    before = balance(client, bank["alice"])
    r = send(client, bank["alice"]).json()
    assert r["status"] == "otp_required" and balance(client, bank["alice"]) == before
    answer = {"challenge_id": r["challenge_id"], "code": codes["alice"]}
    assert client.post("/login/otp", json=answer).status_code == 401  # a transfer code is not a login code
    assert client.post("/transfers/otp", json=answer, headers=bank["alice"]).json()["status"] == "completed"
    assert client.post("/transfers/otp", json=answer, headers=bank["alice"]).status_code == 401
    assert balance(client, bank["alice"]) == before - 100_000


def test_someone_elses_code_is_useless(client, bank, codes, force_risk):
    force_risk(50)
    r = send(client, bank["alice"]).json()
    answer = {"challenge_id": r["challenge_id"], "code": codes["alice"]}
    assert client.post("/transfers/otp", json=answer, headers=bank["bob"]).status_code == 401


@pytest.mark.parametrize("decision,status,moved", [
    ("false_alarm", "completed", 200_000), ("confirm_attack", "rejected", 0)])
def test_high_risk_is_frozen_until_the_analyst_decides(client, bank, force_risk, decision, status, moved):
    before = balance(client, bank["alice"])
    force_risk(90)
    assert [send(client, bank["alice"]).json()["status"] for _ in range(2)] == ["frozen"] * 2
    assert balance(client, bank["alice"]) == before
    alerts = client.get("/alerts", headers=bank["carol"]).json()
    assert len(alerts) == 1  # one attack session, one alert
    url = f"/alerts/{alerts[0]['id']}/decision"
    done = client.post(url, json={"decision": decision}, headers=bank["carol"]).json()
    assert [t["status"] for t in done["transfers"]] == [status] * 2
    with SessionLocal() as db:
        assert db.scalar(select(models.User.balance_paisa).where(models.User.username == "alice")) == before - moved
    assert client.post(url, json={"decision": decision}, headers=bank["carol"]).status_code == 409


def test_overview_numbers(client, bank, force_risk):
    send(client, bank["alice"])
    force_risk(90)
    send(client, bank["alice"], amount=200_000)
    stats = client.get("/stats", headers=bank["carol"]).json()
    assert (stats["open"], stats["held_paisa"], stats["stopped_paisa"], stats["confirmed"]) == (1, 200_000, 0, 0)
    assert (stats["served"], stats["extra_check"]) == (5, 1)  # 3 logins and 2 payments, one of them held
    assert sum(h["total"] for h in stats["hours"]) == 5 and sum(h["suspicious"] for h in stats["hours"]) == 1
    assert client.get("/stats", headers=bank["alice"]).status_code == 403
    alert = client.get("/alerts", headers=bank["carol"]).json()[0]["id"]
    client.post(f"/alerts/{alert}/decision", json={"decision": "confirm_attack"}, headers=bank["carol"])
    stats = client.get("/stats", headers=bank["carol"]).json()
    assert (stats["open"], stats["held_paisa"], stats["stopped_paisa"], stats["confirmed"]) == (0, 0, 200_000, 1)


def test_only_analysts_see_alerts(client, bank):
    for method, path in (("GET", "/alerts"), ("POST", "/alerts/1/report"), ("POST", "/alerts/1/decision")):
        assert client.request(method, path).status_code in (401, 403)
        body = {"decision": "false_alarm"} if path.endswith("decision") else None
        assert client.request(method, path, json=body, headers=bank["alice"]).status_code == 403


def test_blocked_activity_is_not_learned_as_normal(client, bank, force_risk):
    force_risk(90)
    send(client, bank["alice"])
    with SessionLocal() as db:
        kinds = {e.event_type for e in db.query(models.Event).filter_by(username="alice")}
    assert "transfer_requested" in kinds and "transfer_completed" not in kinds
