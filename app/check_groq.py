"""One real report from Groq, with your own key: python -m app.check_groq

Shows exactly what leaves your computer (masked), and what comes back. Uses 1 of your free
requests. Needs GROQ_API_KEY in .env. Get a free key at console.groq.com/keys.
"""
from datetime import datetime, timedelta

from detection.engine import Engine, Ev
from . import config, models, report


def example():
    """A made-up attack, measured by the real detection engine."""
    engine, t = Engine(), datetime(2026, 12, 1, 9)
    for day in range(6):  # six ordinary days, so the engine knows what is usual
        for kind in ("login_success", "login_confirmed", "transfer_requested", "transfer_completed"):
            engine.observe(Ev(t + timedelta(days=day), kind, "ayesha_k", "10.20.30.40", "her-phone", "PK",
                              500_000 + 40_000 * day, "electricity_co"))
    t += timedelta(days=5, hours=2)
    engine.observe(Ev(t, "login_success", "ayesha_k", "203.0.113.77", "unknown-laptop", "BR"))
    seen = engine.observe(Ev(t + timedelta(minutes=1), "transfer_requested", "ayesha_k", "203.0.113.77",
                             "unknown-laptop", "BR", 9_500_000, "mule_account_9"))
    alert = models.Alert(created_at=t, username="ayesha_k", ip="203.0.113.77", country="BR", risk=97.0,
                         ml_score=0.9, rules=seen.rules, features=seen.features)
    return alert, [models.Transfer(sender="ayesha_k", payee="mule_account_9", amount_paisa=9_500_000, status="frozen")]


def main():
    if not config.GROQ_API_KEY:
        raise SystemExit("No GROQ_API_KEY in .env yet. Add a line GROQ_API_KEY=your-key (never share it).")
    alert, transfers = example()
    mask = report.Mask()
    facts = report.build_facts(alert, transfers, mask)
    print("--- SENT TO GROQ (no names or addresses) ---\n" + facts)
    text, source = report.write_report(alert, transfers)
    print(f"\n--- REPORT, source: {source} ---\n{text}")
    if source == "template":
        raise SystemExit("\nGroq did not answer, so this is the template. The reason is printed above.")


if __name__ == "__main__":
    main()
