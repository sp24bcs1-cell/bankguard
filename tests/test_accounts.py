from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from pydantic import ValidationError

from app import config, models, otp, security
from app.database import SessionLocal
from app.schemas import StaffIn
from .conftest import PASSWORD


def register(client, username="alice", password=PASSWORD):
    return client.post("/register", json={"username": username, "password": password})


def login(client, username="alice", password=PASSWORD, **headers):
    return client.post("/login", json={"username": username, "password": password}, headers=headers)


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_register_login_and_me(client):
    assert register(client).status_code == 201
    token = login(client).json()["access_token"]
    assert client.get("/me", headers=bearer(token)).json()["username"] == "alice"


def test_usernames_ignore_case(client):
    register(client)
    assert register(client, "ALICE").status_code == 409
    assert login(client, "Alice").status_code == 200


def test_same_name_at_the_same_moment(client):
    with ThreadPoolExecutor(8) as pool:
        codes = sorted(r.status_code for r in pool.map(lambda _: register(client), range(8)))
    assert codes == [201] + [409] * 7


def test_password_is_stored_as_a_hash(client):
    register(client)
    with SessionLocal() as db:
        stored = db.query(models.User).one().password_hash
    assert PASSWORD not in stored and stored.startswith("$2b$")


@pytest.mark.parametrize("password", ["short", "é" * 40, "1234567890101112", "passwordpassword", "alice-alice-alice"])
def test_bad_passwords_are_refused_and_never_repeated(client, password):
    r = register(client, password=password)
    assert r.status_code == 422 and password not in r.text


def test_wrong_name_and_wrong_password_look_the_same(client):
    register(client)
    a, b = login(client, password="wrong"), login(client, "nobody", "wrong")
    assert (a.status_code, a.json()) == (b.status_code, b.json()) == (401, {"detail": "Invalid username or password"})


@pytest.mark.parametrize("attack", ["alice' OR '1'='1", "alice'--", "'; DROP TABLE users;--"])
def test_sql_injection_does_nothing(client, attack):
    register(client)
    assert login(client, attack, attack).status_code == 401
    assert login(client).status_code == 200  # the table is still there


def test_forged_tokens_are_refused(client):
    register(client)
    good = login(client).json()["access_token"]
    now = datetime.now(timezone.utc)
    right = {"sub": "alice", "exp": now + timedelta(minutes=5), "start": int(now.timestamp())}
    assert client.get("/me", headers=bearer(jwt.encode(right, config.SECRET_KEY, algorithm="HS256"))).status_code == 200
    forged = [
        good[:-4] + "AAAA",
        jwt.encode(right, None, algorithm="none"),
        jwt.encode(right, "another-key-" + "y" * 40, algorithm="HS256"),
        jwt.encode(right | {"exp": now - timedelta(hours=1)}, config.SECRET_KEY, algorithm="HS256"),
        jwt.encode({k: v for k, v in right.items() if k != "exp"}, config.SECRET_KEY, algorithm="HS256"),  # never expires
    ]
    assert [client.get("/me", headers=bearer(t)).status_code for t in forged] == [401] * 5


def test_working_keeps_you_signed_in_but_not_forever(client):
    register(client)
    now = int(datetime.now(timezone.utc).timestamp())

    def extend(started_hours_ago):
        token = security.create_token("alice", now - started_hours_ago * 3600)
        return client.post("/session/extend", headers=bearer(token))
    new = extend(7).json()["access_token"]
    assert security.read_token(new)["start"] == now - 7 * 3600  # the clock of the whole session keeps running
    assert extend(9).status_code == 401
    assert client.post("/session/extend", headers=bearer("nonsense")).status_code == 401


def test_guessing_is_slowed_down(client):
    register(client)
    codes = [login(client, password="wrong").status_code for _ in range(12)]
    assert codes == [401] * 10 + [429] * 2
    # The real customer, at another address, is not locked out by the attacker.
    assert login(client, **{"x-client-ip": "10.9.9.9"}).status_code != 429


def test_fake_client_headers_only_work_in_simulation_mode(client, monkeypatch):
    monkeypatch.setattr(config, "SIMULATION_MODE", False)
    login(client, "ghost", "wrong", **{"x-client-ip": "1.2.3.4", "x-country": "US"})
    with SessionLocal() as db:
        event = db.query(models.Event).one()
    assert event.ip != "1.2.3.4" and event.country == ""


def test_codes_are_only_shown_in_simulation_mode(monkeypatch, capsys):
    otp.send_code("alice", "123456")
    assert "123456" in capsys.readouterr().out
    monkeypatch.setattr(config, "SIMULATION_MODE", False)
    otp.send_code("alice", "123456")
    shown = capsys.readouterr().out
    assert "123456" not in shown and "SIMULATION_MODE" in shown


def test_risky_login_needs_a_code(client, codes, force_risk):
    register(client)
    force_risk(50)
    r = login(client)
    assert r.status_code == 202 and "access_token" not in r.json()
    challenge = r.json()["challenge_id"]
    wrong = "000000" if codes["alice"] != "000000" else "111111"
    assert client.post("/login/otp", json={"challenge_id": challenge, "code": wrong}).status_code == 401
    answer = {"challenge_id": challenge, "code": codes["alice"]}
    assert client.post("/login/otp", json=answer).status_code == 200
    assert client.post("/login/otp", json=answer).status_code == 401  # one use only


def test_code_dies_after_three_wrong_tries(client, codes, force_risk):
    register(client)
    force_risk(50)
    challenge = login(client).json()["challenge_id"]
    wrong = "000000" if codes["alice"] != "000000" else "111111"
    for _ in range(3):
        client.post("/login/otp", json={"challenge_id": challenge, "code": wrong})
    assert client.post("/login/otp", json={"challenge_id": challenge, "code": codes["alice"]}).status_code == 401


def test_staff_password_needs_letters_and_numbers():
    StaffIn(username="carol", password="maple-orbit-tulip-94")
    with pytest.raises(ValidationError):
        StaffIn(username="carol", password="maple-orbit-tulip-desk")


def test_staff_account_locks_for_30_minutes(client, bank, codes, monkeypatch):
    def attempt(i, password="wrong"):  # a new address every time, so the rate limit is not what stops it
        return login(client, "carol", password, **{"x-client-ip": f"10.5.0.{i}"}).status_code

    assert [attempt(i) for i in range(10)] == [401] * 10
    assert attempt(11, PASSWORD) == 429  # even the right password has to wait
    assert login(client, "alice").status_code == 200  # nobody else is affected
    now = models.utcnow()
    monkeypatch.setattr(models, "utcnow", lambda: now + timedelta(minutes=31))
    assert attempt(12, PASSWORD) == 202


def test_rate_limiter_window():
    r = security.RateLimiter(limit=2, seconds=60)
    assert [r.retry_after("a") > 0 for _ in range(3)] == [False, False, True]
    assert r.retry_after("b") == 0
