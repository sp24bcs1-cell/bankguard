"""Where an attack came from, and the evidence file (app/origin.py, app/evidence.py)."""
import csv
import hashlib
import io
import zipfile

import pytest

from app import config, evidence
from detection.networks import look_up
from .conftest import PASSWORD

THIEF = {"x-client-ip": "203.0.113.10", "x-device": "windows-bad", "x-country": "RU", "x-client-port": "50123"}


@pytest.fixture
def case(client, bank, force_risk):
    client.post("/login", json={"username": "=cmd|' /C calc'!A0", "password": "x"}, headers=THIEF)
    r = client.post("/login", json={"username": "alice", "password": PASSWORD}, headers=THIEF)
    force_risk(95)
    client.post("/transfers", json={"payee": "bob", "amount_paisa": 5_000_000},
                headers={"Authorization": "Bearer " + r.json()["access_token"], **THIEF})
    return bank["carol"]


def test_the_two_trails(client, case):
    o = client.get("/alerts/1/origin", headers=case).json()
    assert (o["address"], o["network"]["country"], o["ports"]) == ("203.0.113.10", "RU", [50123])
    assert o["network"]["made_up"] and "Example" in o["network"]["owner"]  # never a real company for a made-up address
    assert o["accounts"] == ["alice"] and o["unknown_names"] == 1 and o["tries"] == 2 and not o["own_address"]
    assert o["receivers"][0]["username"] == "bob" and o["receivers"][0]["asked_paisa"] == 5_000_000
    assert o["receivers"][0]["got_paisa"] == 0


def test_the_evidence_file(client, case):
    r = client.get("/alerts/1/evidence", headers=case)
    assert r.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        assert z.namelist() == ["report.pdf", "events.csv"] and z.read("report.pdf").startswith(b"%PDF")
        rows = list(csv.DictReader(io.StringIO(z.read("events.csv").decode())))
    assert [row["what"] for row in rows] == ["login_failed", "login_success", "login_confirmed", "transfer_requested"]
    assert rows[0]["username"].startswith("'=")  # Excel must not run what an attacker typed
    assert all(row["time_utc"].endswith("Z") and row["port"] == "50123" for row in rows)


def test_the_fingerprint_belongs_to_the_events(client, case, monkeypatch):
    seen = {}
    monkeypatch.setattr(evidence, "write_pdf", lambda *a: seen.update(fingerprint=a[4]) or b"%PDF")
    content = client.get("/alerts/1/evidence", headers=case).content
    with zipfile.ZipFile(io.BytesIO(content)) as z:
        assert hashlib.sha256(z.read("events.csv")).hexdigest() == seen["fingerprint"]


def test_offline_owner_list():
    google = look_up("8.8.8.8")
    assert google.asn == 15169 and google.country == "US"
    for text in ("203.0.113.10", "10.0.0.1", "127.0.0.1", "nonsense", "::1", "1.2.3.4' OR 1=1"):
        assert look_up(text).owner == "" and look_up(text).note


def test_client_headers_are_ignored_outside_the_demo(client, case, monkeypatch):
    monkeypatch.setattr(config, "SIMULATION_MODE", False)
    assert client.get("/alerts/1/origin", headers=case).json()["network"]["made_up"] is False
