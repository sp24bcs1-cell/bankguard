"""Incident reports. The AI only writes text for a human analyst. It never sees customer data and
never decides anything: risk score, freezing and releasing all happen without it.
"""
import re
import time

import groq

from detection.risk import band
from detection.rules import RULES
from . import config, guard, models

SYSTEM_PROMPT = """You help a bank's security analyst. Write a short incident report in plain text.
Use only the facts you are given. If something is not in the facts, say it is unknown.
Do not state who the attacker is, and do not claim that anything was confirmed.
Never write that a transfer was made, sent or executed unless its status says the money has moved.
Refer to people and addresses only by their tokens, such as USER_1 or IP_1.
Use exactly these headings: Summary, What happened, Why it was flagged, Suggested next steps.
Stay under 200 words. No markdown."""

MAX_TRIES = 3

# Spelled out for the AI: its first real report said a frozen transfer "was executed".
STATUS_MEANING = {
    "frozen": "frozen before any money moved",
    "otp_required": "waiting for a one-time code, no money has moved",
    "processing": "still being processed",
    "completed": "completed, the money has moved",
    "rejected": "rejected by an analyst, no money has moved",
    "failed": "failed, no money has moved",
}


class Mask:
    """Swaps private values for tokens before the request, and back again in the answer."""

    def __init__(self):
        self.tokens: dict[str, str] = {}

    def hide(self, kind: str, value: str) -> str:
        if not value:
            return "unknown"
        if value not in self.tokens:
            n = 1 + sum(t.startswith(kind) for t in self.tokens.values())
            self.tokens[value] = f"{kind}_{n}"
        return self.tokens[value]

    def leaks(self, text: str) -> bool:
        """Last check before sending: is any private value still in the text?"""
        return any(re.search(rf"(?<!\w){re.escape(v)}(?!\w)", text, re.IGNORECASE) for v in self.tokens)

    def reveal(self, text: str) -> str:
        # Longest token first, so USER_1 does not break USER_12.
        for value, token in sorted(self.tokens.items(), key=lambda x: -len(x[1])):
            text = text.replace(token, value)
        return text


def build_facts(alert: models.Alert, transfers: list[models.Transfer], mask: Mask) -> str:
    f = alert.features
    lines = [
        f"Time (UTC): {alert.created_at:%Y-%m-%d %H:%M}",
        f"Customer account: {mask.hide('USER', alert.username)}",
        f"Source address: {mask.hide('IP', alert.ip)}",
        f"Country: {alert.country or 'unknown'}",
        f"Risk score: {alert.risk:.0f} out of 100 ({band(alert.risk)})",
        "Machine learning score: " + ("not available" if alert.ml_score is None else f"{alert.ml_score:.2f} out of 1"),
        f"Login attempts in this session: {f['login_attempts']}, {f['failed_share']:.0%} failed",
        f"Different accounts tried in this session: {f['accounts_tried']}",
        f"Device new for this account: {'yes' if f['new_device'] else 'no'}",
        f"Country new for this account: {'yes' if f['new_country'] else 'no'}",
    ]
    lines += [f"Rule fired: {r}, MITRE ATT&CK {RULES[r]['attack']}, because {RULES[r]['why']}" for r in alert.rules]
    if not alert.rules:
        lines.append("Rules fired: none, the machine learning score alone raised this alert")
    lines += [f"Transfer requested: Rs {t.amount_paisa / 100:,.2f} to {mask.hide('USER', t.payee)}, "
              f"status: {STATUS_MEANING[t.status]}"
              for t in transfers]
    if transfers:
        lines.append(f"Largest transfer: {f['amount_ratio']:.1f} times this customer's usual amount")
    lines.append("Protection so far: " + protection(alert))
    return "\n".join(lines)


def protection(alert: models.Alert) -> str:
    """What was already done, so that the report does not suggest it again."""
    if not alert.shut_at:
        return "the visitor is not shut out yet, an analyst still has to decide"
    steps = ["all logins ended and payments paused"] * bool(alert.shut_steps.get("paused"))
    steps += ["source address blocked for 24 hours"] * bool(alert.shut_steps.get("blocked"))
    who = "automatically, because nobody answered in time" if alert.shut_by == guard.MYSELF else "after an analyst confirmed the attack"
    return f"visitor shut out {who}" + (f" ({', '.join(steps)})" if steps else "")


def template_report(facts: str) -> str:
    """Used when there is no API key, no connection or no quota left. Always works."""
    return ("Summary\nAutomatic report, written from a template without AI.\n\nWhat happened\n" + facts +
            "\n\nSuggested next steps\n"
            "1. Call the customer on their registered number and ask if this was them.\n"
            "2. Not them: confirm the attack, reset the password and end all sessions.\n"
            "3. It was them: mark a false alarm, which releases any frozen transfer.\n"
            "4. Check whether the same source address touched other accounts.")


def ask_groq(facts: str) -> str | None:
    """Returns None whenever anything goes wrong, so the caller can fall back to the template."""
    # These models think before they write. Low effort keeps the free daily quota for the answer.
    extra = {"reasoning_effort": "low"} if "gpt-oss" in config.GROQ_MODEL else {}
    client = groq.Groq(api_key=config.GROQ_API_KEY, max_retries=0, timeout=20)
    for attempt in range(MAX_TRIES):
        try:
            answer = client.chat.completions.create(
                model=config.GROQ_MODEL,
                messages=[{"role": "system", "content": SYSTEM_PROMPT},
                          {"role": "user", "content": f"Facts:\n{facts}"}],
                temperature=0.2, max_completion_tokens=1500, **extra)
            return (answer.choices[0].message.content or "").strip() or None
        except (groq.RateLimitError, groq.InternalServerError, groq.APIConnectionError) as error:
            # Groq says how long to wait in "retry-after". Waiting over 10 s is not worth it here.
            response = getattr(error, "response", None)
            header = response.headers.get("retry-after", "") if response is not None else ""
            wait = float(header) if header.replace(".", "", 1).isdigit() else 2.0 ** attempt
            if attempt == MAX_TRIES - 1 or wait > 10:
                print(f"[Groq] {type(error).__name__}, using the template instead", flush=True)
                return None
            time.sleep(wait)
        except groq.APIError as error:  # wrong key, retired model, bad request: trying again will not help
            print(f"[Groq] {type(error).__name__}, using the template instead", flush=True)
            return None
    return None


def write_report(alert: models.Alert, transfers: list[models.Transfer]) -> tuple[str, str]:
    mask = Mask()
    facts = build_facts(alert, transfers, mask)
    if config.GROQ_API_KEY and not mask.leaks(facts):
        text = ask_groq(facts)
        if text:
            return mask.reveal(text), f"AI draft ({config.GROQ_MODEL})"
    return mask.reveal(template_report(facts)), "template"
