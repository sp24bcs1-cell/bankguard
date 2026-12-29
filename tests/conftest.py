import os
import tempfile

# Must be set before the app is imported. Tests never touch your real .env, database or model.
os.environ["SECRET_KEY"] = "test-key-" + "x" * 40
os.environ["DATABASE_URL"] = f"sqlite:///{tempfile.mkdtemp()}/test.db"
os.environ["SIMULATION_MODE"] = "1"
os.environ["GROQ_API_KEY"] = ""
os.environ["GUARD"] = "0"  # no background thread, the tests call guard.sweep() themselves

import bcrypt  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import main, models, monitor, otp, security  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from simulator import live_attack, seed_demo  # noqa: E402

PASSWORD = "correct-horse-battery-7"


@pytest.fixture
def client(monkeypatch):
    """A fresh bank for every test, on rules only, with fast password hashes."""
    real_gensalt = bcrypt.gensalt
    monkeypatch.setattr(bcrypt, "gensalt", lambda: real_gensalt(rounds=4))
    monkeypatch.setattr(monitor.ml, "load", lambda: None)
    for limiter in (security.login_per_account, security.login_per_ip, security.register_per_ip,
                    security.transfer_per_user):
        limiter.hits.clear()
    Base.metadata.drop_all(engine)
    with TestClient(main.app) as c:
        yield c


@pytest.fixture
def codes(monkeypatch):
    """Catches the one-time codes instead of printing them."""
    sent = {}
    monkeypatch.setattr(otp, "send_code", lambda username, code: sent.__setitem__(username, code))
    return sent


@pytest.fixture
def force_risk(monkeypatch):
    """force_risk(85) makes the API see that score, so API tests do not depend on your rules."""
    return lambda value: monkeypatch.setattr(monitor, "risk_score", lambda rules, ml: value)


def staff_login(client, codes, name="carol"):
    """Staff always need the password AND a one-time code."""
    first = client.post("/login", json={"username": name, "password": PASSWORD})
    assert first.status_code == 202 and "access_token" not in first.json()
    return client.post("/login/otp", json={"challenge_id": first.json()["challenge_id"], "code": codes[name]})


@pytest.fixture
def bank(client, codes, force_risk):
    """Alice, Bob and an analyst, all logged in. Returns {name: auth header}."""
    force_risk(0)
    for name in ("alice", "bob", "carol"):
        assert client.post("/register", json={"username": name, "password": PASSWORD}).status_code == 201
    with SessionLocal() as db:
        db.query(models.User).filter_by(username="carol").update({"role": "analyst"})
        db.commit()
    replies = {n: client.post("/login", json={"username": n, "password": PASSWORD}) for n in ("alice", "bob")}
    replies["carol"] = staff_login(client, codes)
    return {n: {"Authorization": "Bearer " + r.json()["access_token"]} for n, r in replies.items()}


@pytest.fixture
def history(client, tmp_path, monkeypatch):
    """A small demo bank, with one analyst who was there before."""
    monkeypatch.setattr(monitor, "risk_score", lambda rules, ml: 90 if rules else 5)
    monkeypatch.setattr(seed_demo, "CREDENTIALS", tmp_path / "demo.json")
    monkeypatch.setattr(live_attack, "CREDENTIALS", tmp_path / "demo.json")
    with SessionLocal() as db:
        db.add(models.User(username="carol", role="analyst", password_hash="x"))
        db.commit()
    seed_demo.main(n=20)
