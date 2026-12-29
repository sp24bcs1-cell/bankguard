"""Uses the real Groq library with a fake network, so no key or internet is needed."""
import json
from datetime import datetime

import groq
import httpx
import pytest

from app import config, models, report

FEATURES = {"login_attempts": 6, "failed_share": 0.83, "accounts_tried": 1, "new_device": 1, "new_country": 1,
            "amount_ratio": 9.0}


@pytest.fixture
def alert():
    return models.Alert(id=1, created_at=datetime(2026, 1, 1, 12), username="alice", ip="203.0.113.10", country="NG",
                        risk=92.0, ml_score=0.8, rules=["brute_force"], features=FEATURES)


@pytest.fixture
def transfers():
    return [models.Transfer(sender="alice", payee="mallory", amount_paisa=5_000_000, status="frozen")]


@pytest.fixture
def fake_groq(monkeypatch):
    """fake_groq(429, 200) answers the first request with 429 and the second with a report."""
    def start(*statuses, text="USER_1 was attacked from IP_1. Money was sent to USER_2.", wait="0"):
        requests, queue = [], list(statuses)

        def answer(request):
            requests.append(json.loads(request.content))
            status = queue.pop(0)
            if status != 200:
                return httpx.Response(status, json={"error": {"message": "no"}}, headers={"retry-after": wait})
            return httpx.Response(200, json={
                "id": "x", "object": "chat.completion", "created": 0, "model": "m",
                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}]})

        real = groq.Groq
        monkeypatch.setattr(config, "GROQ_API_KEY", "fake")
        monkeypatch.setattr(report.time, "sleep", lambda s: None)
        monkeypatch.setattr(report.groq, "Groq", lambda **kw: real(
            **kw, http_client=httpx.Client(transport=httpx.MockTransport(answer))))
        return requests
    return start


def test_nothing_private_leaves_the_computer(alert, transfers, fake_groq):
    sent = fake_groq(200)
    text, source = report.write_report(alert, transfers)
    outgoing = json.dumps(sent)
    assert not any(secret in outgoing for secret in ("alice", "mallory", "203.0.113.10"))
    assert "USER_1" in outgoing and "IP_1" in outgoing
    assert text == "alice was attacked from 203.0.113.10. Money was sent to mallory." and source.startswith("AI")


@pytest.mark.parametrize("status, expected", [("frozen", "frozen before any money moved"),
                                              ("completed", "completed, the money has moved")])
def test_the_facts_say_whether_money_moved(alert, transfers, status, expected):
    transfers[0].status = status
    assert expected in report.build_facts(alert, transfers, report.Mask())


def test_every_transfer_status_has_a_meaning():
    # The states listed in the comment above Transfer.status in app/models.py.
    assert set(report.STATUS_MEANING) == {"processing", "otp_required", "frozen", "completed", "rejected", "failed"}


def test_retries_when_rate_limited(alert, transfers, fake_groq):
    sent = fake_groq(429, 200)
    assert report.write_report(alert, transfers)[1].startswith("AI") and len(sent) == 2


@pytest.mark.parametrize("statuses,wait,calls", [
    ((429, 429, 429), "0", 3), ((429,), "3600", 1), ((401,), "0", 1), ((404,), "0", 1), ((500, 500, 500), "0", 3)])
def test_falls_back_to_the_template(alert, transfers, fake_groq, statuses, wait, calls):
    sent = fake_groq(*statuses, wait=wait)
    text, source = report.write_report(alert, transfers)
    assert source == "template" and "T1110" in text and "alice" in text and len(sent) == calls


def test_empty_answer_falls_back(alert, transfers, fake_groq):
    fake_groq(200, text="")
    assert report.write_report(alert, transfers)[1] == "template"


def test_no_key_means_template(alert, transfers):
    assert report.write_report(alert, transfers)[1] == "template"


def test_a_username_hidden_inside_the_facts_blocks_the_request(alert, transfers, fake_groq):
    sent = fake_groq(200)
    alert.username = "customer"  # also an ordinary word in the facts, so masking cannot be trusted
    assert report.write_report(alert, transfers)[1] == "template" and sent == []


def test_token_numbers_do_not_collide():
    mask = report.Mask()
    names = [f"person{i}" for i in range(12)]
    text = " ".join(mask.hide("USER", n) for n in names)
    assert mask.reveal(text) == " ".join(names)


def test_the_report_knows_what_was_already_done(alert):
    assert "not shut out yet" in report.build_facts(alert, [], report.Mask())
    alert.shut_at, alert.shut_by = models.utcnow(), "BankGuard"
    alert.shut_steps = {"paused": [alert.username], "blocked": alert.ip}
    facts = report.build_facts(alert, [], mask := report.Mask())
    assert "automatically, because nobody answered in time (all logins ended" in facts and not mask.leaks(facts)
