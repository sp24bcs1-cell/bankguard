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
