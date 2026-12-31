"""Runs the real dashboard without a browser. The bank's answers are faked."""
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests
from streamlit.testing.v1 import AppTest

from detection.features import BEHAVIOURAL
from detection.rules import RULES
from simulator.live_attack import KINDS
from web import live_demo, words
from web.alerts import MEASUREMENTS

EVIL = "![x](http://attacker.example/pixel.png)"  # Markdown that would load an image
GUARD = {"closed": False, "wait_minutes": 5, "on_duty": ["carol"], "waits": True, "paused": [], "blocked": []}
STATS = {"flood": None, "guard": GUARD, "acted_alone": 0, "hours": [{"hour": "2026-12-28T10:00", "total": 9, "suspicious": 2}], "served": 200, "extra_check": 3,
         "confirmed": 4, "false_alarms": 1, "open": 1, "stopped_paisa": 6_000_000, "held_paisa": 5_000_000}
FLOOD = {"started_at": "2026-12-28T10:00:00", "refused": 12345, "visitors": 200, "peak": 9000}
SHIELD = {"flood": None, "window": 10, "limits": {"visitor": 100, "break_minutes": 5}, "on_a_break": 0, "known": 38,
          "steps": [{"seconds_ago": s * 10, "answered": 5, "refused": 0} for s in range(59, -1, -1)], "last": []}
FROZEN = {"id": 7, "payee": "bob", "amount_paisa": 5_000_000, "status": "frozen"}


def alert(**changes):
    features = dict.fromkeys(BEHAVIOURAL, 0) | {"login_attempts": 3, "failed_share": 1.0, "accounts_tried": 1}
    return {"id": 1, "created_at": "2026-12-28T10:00:00", "username": "alice", "ip": "203.0.113.5", "country": "PK",
            "risk": 91.0, "ml_score": 0.8, "rules": ["brute_force"], "features": features, "status": "open",
            "decided_by": "", "report": "", "report_source": "", "transfers": [], "device": "phone", "shut_at": None,
            "shut_by": "", "shut_steps": {}} | changes


def origin(**changes):
    return {"address": "203.0.113.5", "device": "phone", "own_address": False, "first_seen": "2026-12-28T09:59:00",
            "last_seen": "2026-12-28T10:00:00", "tries": 3, "accounts": ["alice"], "unknown_names": 0, "ports": [50123],
            "same_address": [4], "same_device": [], "receivers": [],
            "network": {"kind": "Rented server", "owner": "Example Hosting", "asn": 64499, "country": "RU", "note": "",
                        "made_up": True}} | changes


def show(module: str):
    """Run in the test browser: one page, already signed in."""
    import importlib
    importlib.import_module(f"web.{module}").page()


@pytest.fixture
def page(monkeypatch):
    """page("alerts", [alert()]) opens one page as a signed-in analyst. sent holds every request."""
    sent = []

    def start(module, alerts=(), status=200, guard=GUARD, trail=None, flood=None):
        def answer(method, url, **kwargs):
            path = url.split("8000")[1]
            sent.append((method, path, kwargs.get("json")))
            body = {"/alerts": list(alerts), "/stats": STATS | {"guard": guard, "flood": flood}, "/guard": guard,
                    "/shield": SHIELD | {"flood": flood, "last": [flood | {"ended_at": "2026-12-28T10:00:40"}] if flood else []},
                    "/alerts/1/origin": trail or origin(), "/session/extend": {"access_token": "new"}}
            return SimpleNamespace(status_code=status, json=lambda: body.get(path, {}))
        monkeypatch.setattr(requests, "request", answer)
        app = AppTest.from_file("../dashboard.py", default_timeout=30) if module == "dashboard" else \
            AppTest.from_function(show, default_timeout=30, args=(module,))
        app.session_state["token"] = "fake"
        return app.run()
    start.sent = sent
    return start


def markdown_on(app) -> str:
    """All text that Streamlit would turn into links or images."""
    return "\n".join([e.value for kind in ("markdown", "caption", "title", "header", "subheader") for e in app.get(kind)]
                     + [b.label for b in app.button])


def html_on(app) -> str:
    return "\n".join(e.proto.body for e in app.get("html"))


@pytest.mark.parametrize("module", ["overview", "alerts", "origins", "protection", "live_demo", "how_it_works", "results"])
def test_every_page_opens(page, module):
    assert not page(module, [alert()]).exception


@pytest.mark.parametrize("module", ["overview", "alerts"])
@pytest.mark.parametrize("change", [{"username": EVIL}, {"report": EVIL}, {"transfers": [FROZEN | {"payee": EVIL}]},
                                    {"username": "<img src=http://attacker.example/x>"}])
def test_text_from_outside_cannot_add_images(page, module, change):
    app = page(module, [alert(**change)])
    assert not app.exception
    assert "attacker.example" not in markdown_on(app) + html_on(app)
    if module == "alerts" and "transfers" not in change:
        assert any("attacker.example" in t.value for t in app.text)  # still readable for the analyst, as plain text


def test_overview_says_what_to_do(page):
    text = html_on(page("overview", [alert(transfers=[FROZEN])]))
    assert "1 case needs a decision" in text and "Rs 50,000" in text and "98.5%" in text
    assert "Everything is calm" in html_on(page("overview", [alert(status="confirmed")]))


def test_a_case_explains_itself(page):
    app = page("alerts", [alert(transfers=[FROZEN])])
    text = html_on(app) + markdown_on(app)
    assert "Put Rs 50,000 on hold" in text and "Call alice" in text
    assert "Password guessing" in text and "T1110" in text
    assert "Rs 50,000 **will be sent** now" in text


def test_a_stolen_login_asks_the_right_question():
    """This thief never logged in, so the analyst must not ask the customer about a login."""
    features = dict.fromkeys(BEHAVIOURAL, 0) | {"login_moved": 2, "new_country": 1, "transfers": 1}
    case = alert(transfers=[FROZEN], features=features, country="NL", rules=["session_hijacking"])
    question = words.next_steps(case)[1]
    assert "Did you just ask to send Rs 50,000 to bob from the Netherlands?" in question and "log in" not in question
    assert any("copied" in clue for clue in words.clues(case))


@pytest.mark.parametrize("button, choice", [("attack_1", "confirm_attack"), ("false_1", "false_alarm")])
def test_each_button_sends_its_own_decision(page, button, choice):
    app = page("alerts", [alert()])
    app.button(key=button).click().run()
    assert ("POST", "/alerts/1/decision", {"decision": choice}) in page.sent


def test_highest_risk_comes_first(page):
    app = page("alerts", [alert(id=2, risk=71.0), alert(id=1, risk=95.0)])
    assert app.session_state["chosen"] == 1


def test_overview_is_never_calm_during_a_flood(page):
    text = html_on(page("overview", flood=FLOOD))
    assert "refused 12,345 requests from 200 computers" in text and "internet provider" in text
    assert "Everything is calm" not in text
    assert "1 case needs a decision" in html_on(page("overview", [alert()], flood=FLOOD))


def test_protection_shows_floods(page):
    app = page("protection", flood=FLOOD)
    assert any("refused 12,345 requests" in t.value for t in app.text)
    assert "from 200 computers" in html_on(app) and "40 s" in html_on(app)
    assert any("In a flood" in t.value for t in page("protection").text)


def test_a_flood_can_be_started_with_a_button(page, monkeypatch):
    f = live_demo.flood.Flood(200, Counter({503: 950, 401: 50}), waits=[(202, .4), (200, .5), (503, .1), (200, .4)], done=True)
    monkeypatch.setattr(live_demo.flood, "run", lambda: iter([f]))
    app = page("live_demo")
    app.button(key="start_flood").click().run()
    text = html_on(app)
    assert not app.exception and "950" in text and "Let in after 0.4 seconds" in text and "Did not get in" in text
    assert app.subheader[-1].value == "3 of 4 customers got in"


SHUT = {"shut_at": "2026-12-28T10:05:00", "shut_by": "BankGuard",
        "shut_steps": {"paused": ["alice"], "blocked": "203.0.113.5", "own_address": False}}


def test_a_case_says_when_bankguard_acted_alone(page):
    text = html_on(page("alerts", [alert(**SHUT)]))
    assert "nobody answered in time, so BankGuard shut the visitor out by itself" in text
    assert "Ended all logins of alice" in text and "Blocked the visitor" in text and "address for 24 hours" in text
    assert "because carol confirmed the attack" in html_on(page("alerts", [alert(**SHUT | {"shut_by": "carol"})]))


def test_a_case_shows_where_it_came_from(page):
    receiver = {"username": "bob", "asked_paisa": 5_000_000, "got_paisa": 0, "other_cases": [3], "account_opened": None}
    app = page("alerts", [alert()], trail=origin(receivers=[receiver]))
    text = html_on(app) + markdown_on(app)
    assert "Russia" in text and "Example Hosting (rented server)" in text and "case 4" in text
    assert "Rs 50,000 asked for, Rs 0 received. Also a receiver in case 3." in text and "1799" in text
    evil = page("alerts", [alert()], trail=origin(device=EVIL, receivers=[receiver | {"username": EVIL}]))
    assert "attacker.example" not in markdown_on(evil) and "<img" not in html_on(evil)


def test_the_evidence_button_remembers_the_login(monkeypatch):
    """Streamlit fetches the file outside the page, where the login cannot be read any more."""
    import streamlit as st
    from web import bank
    asked = []
    monkeypatch.setattr(st, "session_state", SimpleNamespace(token="fake"))
    monkeypatch.setattr(requests, "get", lambda url, headers, timeout: asked.append(headers) or SimpleNamespace(
        content=b"zip", raise_for_status=lambda: None))
    fetch = bank.download("/alerts/1/evidence")
    monkeypatch.setattr(st, "session_state", None)
    assert fetch() == b"zip" and asked == [{"Authorization": "Bearer fake"}]


def test_protection_page_changes_the_settings_and_can_undo(page):
    guard = GUARD | {"paused": [{"username": "alice", "alert_id": 1}],
                     "blocked": [{"id": 9, "ip": "203.0.113.5", "alert_id": 1, "until": "2026-12-29T10:00:00"}]}
    app = page("protection", guard=guard)
    app.toggle(key="closed").set_value(True).run()
    assert ("PUT", "/guard", {"closed": True, "wait_minutes": 5}) in page.sent
    for path in ("/accounts/alice/resume", "/blocked/9/remove"):
        app.button(key=path).click().run()
        assert ("POST", path, None) in page.sent


@pytest.mark.parametrize("guard, words_on_page", [
    (GUARD, "1 person is watching"), (GUARD | {"on_duty": [], "waits": False}, "Nobody on duty"),
    (GUARD | {"closed": True, "waits": False}, "Bank closed")])
def test_overview_says_who_is_watching(page, guard, words_on_page):
    assert words_on_page in html_on(page("overview", guard=guard))


@pytest.mark.parametrize("address, answer", [("8.8.8.8", "Google"), ("10.0.0.1", "private or reserved"), ("<b>", "not an internet address")])
def test_who_runs_a_network(page, address, answer):
    app = page("origins")
    app.text_input[0].set_value(address)
    app.button[0].click().run()
    assert not app.exception and answer in html_on(app) and "<b>" not in html_on(app).split("card")[-1]


@pytest.mark.parametrize("code, says", [(401, "Logged out by the bank"), (403, "Address is blocked"), (423, "Payments are paused")])
def test_live_demo_explains_refused_payments(code, says):
    order = live_demo.live_attack.attacks.Ev(None, "transfer_requested", "alice", "1.2.3.4", "phone", "PK", 100, "bob")
    assert live_demo.say(live_demo.live_attack.Step(order, code, "some text"))[1] == says


def test_expired_login_goes_back_to_sign_in(page):
    app = page("dashboard", status=401)
    assert "token" not in app.session_state and app.text_input[0].label == "Analyst username"


def test_looking_at_the_page_does_not_keep_you_signed_in(page):
    """Only the menu and buttons extend the login. The automatic refresh must not."""
    page("overview", [alert()])
    assert not [path for _, path, _ in page.sent if path == "/session/extend"]
    page("dashboard", [alert()])
    assert ("POST", "/session/extend", None) in page.sent


def test_every_rule_attack_and_measurement_has_plain_words():
    assert set(words.RULES) == set(RULES)
    assert set(live_demo.SCENES) == {"normal", *KINDS}
    assert set(MEASUREMENTS) == set(BEHAVIOURAL)


def test_dashboard_never_opens_the_database():
    """Everything must go through the bank's API, where the permission checks are."""
    root = Path(__file__).parent.parent
    files = [root / "dashboard.py", *(root / "web").glob("*.py"),
             *(root / "simulator" / f"{name}.py" for name in ("live_attack", "attacks", "customers"))]
    code = "".join(p.read_text(encoding="utf-8") for p in files)
    assert "from app" not in code and "import app" not in code
