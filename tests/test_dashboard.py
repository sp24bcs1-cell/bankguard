"""Runs the real dashboard page without a browser. The bank's answers are faked."""
from types import SimpleNamespace

import pytest
import requests
from streamlit.testing.v1 import AppTest

from detection.features import BEHAVIOURAL

EVIL = "![x](http://attacker.example/pixel.png)"  # Markdown that would load an image


def alert(**changes):
    features = dict.fromkeys(BEHAVIOURAL, 0) | {"login_attempts": 3, "failed_share": 1.0, "accounts_tried": 1}
    return {"id": 1, "created_at": "2026-12-28T10:00:00", "username": "alice", "ip": "203.0.113.5", "country": "PK",
            "risk": 91.0, "ml_score": 0.8, "rules": ["brute_force"], "features": features, "status": "open",
            "decided_by": "", "report": "", "report_source": "", "transfers": []} | changes


@pytest.fixture
def page(monkeypatch):
    """page(alerts) opens the dashboard as a signed-in analyst. sent holds every request that was made."""
    sent = []

    def start(alerts, status=200):
        def answer(method, url, **kwargs):
            sent.append((method, url.split("8000")[1], kwargs.get("json")))
            return SimpleNamespace(status_code=status, json=lambda: alerts)
        monkeypatch.setattr(requests, "request", answer)
        app = AppTest.from_file("../dashboard.py", default_timeout=20)
        app.session_state["token"] = "fake"
        return app.run()
    start.sent = sent
    return start


def markdown_on(app):
    """All text that Streamlit would turn into links or images."""
    return "\n".join([e.value for kind in ("markdown", "caption", "title", "header", "subheader") for e in app.get(kind)]
                     + [b.label for b in app.button])


@pytest.mark.parametrize("field", ["username", "report"])
def test_text_from_outside_cannot_add_images(page, field):
    app = page([alert(**{field: EVIL})])
    assert not app.exception
    assert "attacker.example" not in markdown_on(app)
    assert any(EVIL in t.value for t in app.text)  # still readable for the analyst, as plain text


def test_analyst_sees_the_reasons_and_the_money(page):
    app = page([alert(transfers=[{"id": 7, "payee": "bob", "amount_paisa": 5_000_000, "status": "frozen"}])])
    assert "Brute force" in markdown_on(app) and "T1110" in markdown_on(app)
    assert {m.label: m.value for m in app.metric}["Money on hold"] == "Rs 50,000"
    assert "Rs 50,000 **will be sent** now" in markdown_on(app)


@pytest.mark.parametrize("button, choice", [("attack_1", "confirm_attack"), ("false_1", "false_alarm")])
def test_each_button_sends_its_own_decision(page, button, choice):
    app = page([alert()])
    app.button(key=button).click().run()
    assert ("POST", "/alerts/1/decision", {"decision": choice}) in page.sent


def test_highest_risk_comes_first(page):
    app = page([alert(id=2, risk=71.0), alert(id=1, risk=95.0)])
    assert app.session_state["chosen"] == 1


def test_expired_login_goes_back_to_sign_in(page):
    app = page([], status=401)
    assert "token" not in app.session_state and app.text_input[0].label == "Analyst username"
