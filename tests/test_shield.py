"""Input cleaning, limits on every request, and floods."""
import asyncio
import contextlib
import socket
import threading
import time

import pytest
import uvicorn

from app import clean, config, models, security, serve, shield
from app.database import SessionLocal

from .conftest import PASSWORD

HOME = "39.40.1.7"
door = shield.shield


def bearer(token):
    return {"Authorization": "Bearer " + token}


def signed_in(client, name="alice", ip=HOME):
    client.post("/register", json={"username": name, "password": PASSWORD}, headers={"x-client-ip": ip})
    r = client.post("/login", json={"username": name, "password": PASSWORD}, headers={"x-client-ip": ip})
    return bearer(r.json()["access_token"]) | {"x-client-ip": ip}


def ask(client, ip, times=1, path="/", **headers):
    """The answers to a number of requests from one address."""
    return [client.get(path, headers={"x-client-ip": ip} | headers).status_code for _ in range(times)]


def rows(table):
    with SessionLocal() as db:
        return db.query(table).all()


# --- input ---------------------------------------------------------------------------------
@pytest.mark.parametrize("typed, stored", [
    ("Alice ", "alice"),
    ("\uff21lice", "alice"),                            # wide letter A
    ("al\u200bice", "al?ice"),                          # invisible letter
    ("bob\n[SMS to bob] Your BankGuard code is 111111", "bob?[sms to bob] your bankguard code is 111111"),
    ("\x1b[2Jbob", "?[2jbob"),                          # wipes a terminal
    ("a" * 400, "a" * 50)])
def test_names_are_harmless_before_they_reach_the_log(typed, stored):
    assert clean.username(typed) == stored


def test_a_login_try_cannot_write_a_second_line_into_the_log(client):
    r = client.post("/login", json={"username": "eve\nadmin logged in", "password": "x"}, headers={"x-device": "a\x1bb"})
    assert r.status_code == 401
    event = rows(models.Event)[-1]
    assert event.username == "eve?admin logged in" and "\x1b" not in event.device


def test_an_address_must_be_an_address(client):
    client.post("/login", json={"username": "eve", "password": "x"}, headers={"x-client-ip": "<script>alert(1)</script>"})
    assert "script" not in rows(models.Event)[-1].ip
    assert clean.address("::ffff:39.40.1.7") == HOME and clean.address("999.1.1.1") == ""


def test_unknown_fields_and_wrong_types_are_refused(client):
    new = {"username": "mallory", "password": PASSWORD}
    assert client.post("/register", json=new | {"role": "analyst"}).status_code == 422
    assert client.post("/register", json=new | {"balance_paisa": 10**9}).status_code == 422
    assert client.post("/register", json=new | {"username": "mal\u200blory"}).status_code == 422
    me = signed_in(client)
    for amount in ("100", 1.5, True, -5, 10**30):
        assert client.post("/transfers", json={"payee": "bob_1", "amount_paisa": amount}, headers=me).status_code == 422, amount
    assert client.post("/transfers", json={"payee": "bob'; DROP TABLE users;--", "amount_paisa": 100}, headers=me
                       ).status_code == 422
    assert not [u for u in rows(models.User) if u.username == "mallory"]


def test_a_huge_request_is_refused_unread(client):
    assert client.post("/login", content=b"x" * (shield.BODY + 1)).status_code == 413
    pieces = (b"x" * 1024 for _ in range(100))  # without saying how long it is
    assert client.post("/login", content=pieces).status_code == 413
    assert client.post("/login", json={"username": "a", "password": "b"}).status_code == 401


# --- limits --------------------------------------------------------------------------------
def test_one_visitor_cannot_send_more_than_a_person_could(client):
    answers = ask(client, "198.51.100.9", shield.ONE_VISITOR + 5)
    assert answers == [200] * shield.ONE_VISITOR + [429] * 5
    r = client.get("/", headers={"x-client-ip": "198.51.100.9"})
    assert 0 < int(r.headers["retry-after"]) <= shield.WINDOW
    assert ask(client, "198.51.100.10") == [200]  # somebody else is not affected


def test_who_does_not_stop_gets_a_break(client):
    ask(client, "198.51.100.9", shield.ONE_VISITOR + shield.IGNORED)
    r = client.get("/", headers={"x-client-ip": "198.51.100.9"})
    assert r.status_code == 429 and int(r.headers["retry-after"]) > shield.BREAK - 10
    door.breaks = {who: 0 for who in door.breaks}  # five minutes later
    door.visitors.hits.clear()
    assert ask(client, "198.51.100.9") == [200]


def test_an_ipv6_home_is_one_visitor(client):
    ask(client, "2001:db8:1:2::1", shield.ONE_VISITOR)
    assert ask(client, "2001:db8:1:2:ffff::9") == [429]
    assert ask(client, "2001:db8:1:3::1") == [200]


def test_guessing_the_code_is_limited(client):
    guess = {"challenge_id": "x" * 22, "code": "000000"}
    answers = [client.post("/login/otp", json=guess).status_code for _ in range(20)]
    assert answers[0] != 429 and answers[-1] == 429
    assert answers.count(429) == 20 - security.code_try_per_ip.limit


# --- floods --------------------------------------------------------------------------------
def flood(client, computers=150):
    door.strangers.limit = 30  # a small bank, so that the test is quick
    return [ask(client, f"198.51.{i // 250}.{i % 250}")[0] for i in range(computers)]


def test_in_a_flood_customers_come_first(client):
    me = signed_in(client)
    door.known = {"39.40.1.8"}  # the home of a customer who is not signed in yet
    answers = flood(client)     # every computer sends a single request, so no limit for one visitor can help
    assert answers == [200] * (30 - 2) + [503] * 122  # alice needed two requests before she was a customer
    assert ask(client, "198.51.100.200") == [503]
    assert client.get("/me", headers=me).status_code == 200
    assert client.post("/login", json={"username": "alice", "password": PASSWORD},
                       headers={"x-client-ip": "39.40.1.8"}).status_code in (200, 202)


def test_a_stolen_login_does_not_open_the_door_for_a_flood(client):
    me = signed_in(client)
    door.accounts.limit = door.strangers.limit = 20
    answers = [client.get("/me", headers=me | {"x-client-ip": f"198.51.{i // 250}.{i % 250}"}).status_code
               for i in range(60)]
    assert answers[:20] == [200] * 20 and answers[-1] == 503


def test_a_made_up_login_does_not_count_as_a_customer(client):
    flood(client)
    assert ask(client, "198.51.100.201", Authorization="Bearer made.up.token") == [503]


def test_customers_are_learned_from_several_days(client):
    with SessionLocal() as db:
        for day in range(3):
            db.add(models.Event(event_type="login_confirmed", username="alice", ip=HOME,
                                timestamp=models.utcnow() - shield.timedelta(days=day)))
            db.add(models.Event(event_type="login_confirmed", username="eve", ip="198.51.100.7"))  # often, but one day
        db.commit()
        door.learn_customers(db)
    assert door.known == {HOME}


def test_a_flood_is_one_line_in_the_database(client, bank):
    flood(client)
    events = len(rows(models.Event))
    now = client.get("/shield", headers=bank["carol"]).json()
    assert now["flood"]["refused"] == now["flood"]["visitors"] >= 120 and not now["last"]
    assert client.get("/stats", headers=bank["carol"]).json()["flood"]["refused"] == now["flood"]["refused"]
    door.flood["last"] -= shield.CALM + 1
    after = client.get("/shield", headers=bank["carol"]).json()
    assert after["flood"] is None and len(after["last"]) == 1 and after["last"][0]["refused"] == now["flood"]["refused"]
    assert len(rows(models.Event)) == events and len(rows(models.Flood)) == 1


def test_only_analysts_see_the_shield(client):
    assert client.get("/shield").status_code == 401
    assert client.get("/shield", headers=signed_in(client)).status_code == 403


def test_a_few_refusals_are_not_a_flood(client):
    ask(client, "198.51.100.9", shield.ONE_VISITOR + 20)
    assert door.flood is None


def test_the_memory_of_the_shield_cannot_be_flooded(client, monkeypatch):
    monkeypatch.setattr(shield, "MOST_KEYS", 50)
    for i in range(3000):
        door.refuse(f"10.{i // 250}.{i % 250}.1", None, "/")
    assert len(door.strikes) <= 50 and len(door.visitors.hits) <= shield.STRANGERS


def test_the_shield_can_be_switched_off_to_compare(client, monkeypatch):
    monkeypatch.setattr(config, "SHIELD", False)
    assert set(ask(client, "198.51.100.9", shield.ONE_VISITOR + 20)) == {200}


# --- slow visitors -------------------------------------------------------------------------
def test_a_body_that_never_ends_is_given_up(monkeypatch):
    monkeypatch.setattr(shield, "BODY_SECONDS", .05)

    async def silent():
        await asyncio.sleep(10)
    assert asyncio.run(shield.read(silent, {b"content-length": b"10"})) == (b"", "slow")


@contextlib.contextmanager
def real_server():
    async def hello(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
        await send({"type": "http.response.body", "body": b"ok"})
    server = uvicorn.Server(uvicorn.Config(hello, host="127.0.0.1", port=0, lifespan="off", log_level="error",
                                           http=serve.PatientForTenSeconds))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(.01)
    try:
        yield server.servers[0].sockets[0].getsockname()
    finally:
        server.should_exit = True
        thread.join(5)


def closed(s: socket.socket) -> bool:
    try:
        return s.recv(100) == b""
    except TimeoutError:
        return False
    except ConnectionError:
        return True


def test_connections_that_say_nothing_are_closed(monkeypatch):
    monkeypatch.setattr(serve, "HEADER_SECONDS", .4)
    with real_server() as address:
        silent, trickling, honest = (socket.create_connection(address, timeout=2) for _ in range(3))
        trickling.sendall(b"GET / HTTP/1.1\r\nHost: bank\r\n")
        for _ in range(8):  # one more letter every tenth of a second must not win more time
            with contextlib.suppress(ConnectionError):
                trickling.sendall(b"X")
            time.sleep(.1)
        assert closed(silent) and closed(trickling)
        honest.close()
        with socket.create_connection(address, timeout=2) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: bank\r\n\r\n")
            assert s.recv(100).startswith(b"HTTP/1.1 200")
        silent.close(), trickling.close()


def test_one_address_cannot_hold_all_connections(monkeypatch):
    monkeypatch.setattr(serve, "ONE_ADDRESS", 5)
    with real_server() as address:
        held = [socket.create_connection(address, timeout=.5) for _ in range(12)]
        time.sleep(.2)
        assert sum(closed(s) for s in held) == 7
        for s in held:
            s.close()
