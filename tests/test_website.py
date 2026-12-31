"""The bank's website and the attacker's desk beside it."""
import pytest
from sqlalchemy import select

from app import config, models
from app.database import SessionLocal
from simulator import desk, live_attack


def headers(kit, place=None, device=None):
    p = kit["places"][kit["place"] if place is None else place]
    d = kit["devices"][kit["device"] if device is None else device]
    return {"x-client-ip": p["ip"], "x-country": p["country"], "x-device": d["device"]}


def test_the_page_only_runs_its_own_scripts(client):
    page = client.get("/")
    assert page.status_code == 200 and "Demo Bank" in page.text
    assert "default-src 'self'" in page.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    assert "onclick" not in page.text and "<script>" not in page.text and "style=" not in page.text
    for file in ("site.js", "desk.js", "site.css", "mark.svg", "geist.woff2"):
        assert client.get(f"/site/{file}").status_code == 200
    assert "innerHTML" not in client.get("/site/site.js").text + client.get("/site/desk.js").text


def test_no_desk_outside_the_demo(history, client, monkeypatch):
    """It hands out passwords, so a real bank must not have it."""
    assert client.get("/desk/normal").status_code == 200
    monkeypatch.setattr(config, "SIMULATION_MODE", False)
    assert client.get("/desk").status_code == client.get("/desk/normal").status_code == 404
    assert client.get("/").status_code == 200  # the bank itself still works


def test_customers_see_only_their_own_payments(bank, client, force_risk):
    client.post("/transfers", json={"payee": "bob", "amount_paisa": 5000}, headers=bank["alice"])
    force_risk(90)
    client.post("/transfers", json={"payee": "bob", "amount_paisa": 7000}, headers=bank["alice"])
    mine = client.get("/transfers", headers=bank["alice"]).json()
    assert [(t["amount_paisa"], t["status"]) for t in mine] == [(7000, "frozen"), (5000, "completed")]
    assert all("risk" not in t and "session_id" not in t for t in mine)  # a thief could learn from it
    assert client.get("/transfers", headers=bank["bob"]).json() == []
    assert client.get("/transfers").status_code in (401, 403)


@pytest.mark.parametrize("kind", desk.SCENES)
def test_every_scene_hands_out_what_it_promises(history, client, kind):
    customers = live_attack.load_customers()
    kit = client.get(f"/desk/{kind}").json()
    right = [x for x in kit["logins"] if x["username"] in customers and customers[x["username"]].password == x["password"]]
    assert len(right) == (0 if kind in ("brute_force", "session_hijacking") else 1)
    assert bool(kit["flood"]) == (kind == "flood")
    if kind == "credential_stuffing":
        assert kit["logins"][-1] == right[0] and len({x["username"] for x in kit["logins"]}) == len(kit["logins"]) == 12
    if kind in ("normal", "fraudulent_transfer"):
        victim, payment = customers[kit["victim"]], kit["payment"]
        assert headers(kit)["x-client-ip"] == victim.home_ip and headers(kit)["x-device"] == victim.devices[0]
        assert (payment["payee"] in victim.payees) == (kind == "normal") and payment["payee"] in customers
        assert payment["amount"] * 100 <= 100_000_000
    elif kind != "flood":
        home = customers[kit["victim"] or kit["logins"][-1]["username"]]
        assert headers(kit)["x-client-ip"].startswith("203.0.113.") and headers(kit)["x-country"] != home.country


def test_a_stolen_login_is_put_on_hold(history, client):
    kit = client.get("/desk/session_hijacking").json()
    assert kit["logins"] == []  # this thief never sees the password
    login = client.post("/login", json=kit["home_login"], headers=headers(kit, 0, 0))
    thief = headers(kit) | {"Authorization": f"Bearer {login.json()['access_token']}"}
    pay = {"payee": kit["payment"]["payee"], "amount_paisa": kit["payment"]["amount"] * 100}
    assert client.post("/transfers", json=pay, headers=thief).json()["status"] == "frozen"
    with SessionLocal() as db:
        case = db.scalar(select(models.Alert).where(models.Alert.status == "open"))
        assert "session_hijacking" in case.rules and case.username == kit["victim"]
        assert case.ip == headers(kit)["x-client-ip"]


def test_todays_victims_get_a_rest(history, client):
    first = client.get("/desk/brute_force").json()
    with SessionLocal() as db:
        db.add(models.Alert(session_id="s", username=first["victim"], ip="203.0.113.1", country="BR", device="x", risk=90,
                            rules=[], features={}, status="open"))
        db.commit()
    assert first["victim"] not in {client.get("/desk/brute_force").json()["victim"] for _ in range(25)}


def test_a_missing_history_gives_a_clear_message(client, tmp_path, monkeypatch):
    monkeypatch.setattr(live_attack, "CREDENTIALS", tmp_path / "nothing.json")
    answer = client.get("/desk/normal")
    assert answer.status_code == 503 and "Reset demo" in answer.json()["detail"]
    assert client.get("/desk/unknown").status_code == 404


def test_attack_by_hand_opens_a_case(history, client):
    kit = client.get("/desk/brute_force").json()
    codes = [client.post("/login", json=login, headers=headers(kit)).status_code for login in kit["logins"]]
    assert codes == [401] * 10 + [429] * 2
    with SessionLocal() as db:
        case = db.scalar(select(models.Alert).where(models.Alert.status == "open"))
        assert case.username == kit["victim"] and case.ip == headers(kit)["x-client-ip"]
