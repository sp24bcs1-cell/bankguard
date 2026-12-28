"""Runs the real dashboard without a browser. The bank's answers are faked."""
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
STATS = {"hours": [{"hour": "2026-12-28T10:00", "total": 9, "suspicious": 2}], "served": 200, "extra_check": 3,
         "confirmed": 4, "false_alarms": 1, "open": 1, "stopped_paisa": 6_000_000, "held_paisa": 5_000_000}
FROZEN = {"id": 7, "payee": "bob", "amount_paisa": 5_000_000, "status": "frozen"}


def alert(**changes):
    features = dict.fromkeys(BEHAVIOURAL, 0) | {"login_attempts": 3, "failed_share": 1.0, "accounts_tried": 1}
    return {"id": 1, "created_at": "2026-12-28T10:00:00", "username": "alice", "ip": "203.0.113.5", "country": "PK",
            "risk": 91.0, "ml_score": 0.8, "rules": ["brute_force"], "features": features, "status": "open",
            "decided_by": "", "report": "", "report_source": "", "transfers": []} | changes


def show(module: str):
    """Run in the test browser: one page, already signed in."""
    import importlib
    importlib.import_module(f"web.{module}").page()


@pytest.fixture
def page(monkeypatch):
    """page("alerts", [alert()]) opens one page as a signed-in analyst. sent holds every request."""
    sent = []

    def start(module, alerts=(), status=200):
        def answer(method, url, **kwargs):
            path = url.split("8000")[1]
            sent.append((method, path, kwargs.get("json")))
            body = {"/alerts": list(alerts), "/stats": STATS, "/session/extend": {"access_token": "new"}}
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


@pytest.mark.parametrize("module", ["overview", "alerts", "live_demo", "how_it_works", "results"])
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


@pytest.mark.parametrize("button, choice", [("attack_1", "confirm_attack"), ("false_1", "false_alarm")])
def test_each_button_sends_its_own_decision(page, button, choice):
    app = page("alerts", [alert()])
    app.button(key=button).click().run()
    assert ("POST", "/alerts/1/decision", {"decision": choice}) in page.sent


def test_highest_risk_comes_first(page):
    app = page("alerts", [alert(id=2, risk=71.0), alert(id=1, risk=95.0)])
    assert app.session_state["chosen"] == 1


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
