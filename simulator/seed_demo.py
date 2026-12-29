"""Fills the live database with 40 demo customers and 30 days of history: python -m simulator.seed_demo

Without history nothing is "unusual", so the demo needs customers with habits. The history also holds
15 past attacks. Every event goes through the same detection code as the live bank, so what the
dashboard shows about the past was really detected (or really missed), not written by hand.

To start over, stop the bank and run: python -m simulator.seed_demo --fresh
"""
import json
import secrets
import sys
from collections import Counter
from dataclasses import replace
from datetime import timedelta

import numpy as np
from sqlalchemy import delete, select

from app import models, security
from app.database import SessionLocal, prepare_tables
from app.monitor import Monitor
from detection import ml
from . import attacks
from .customers import CREDENTIALS, make_customers, ordinary_activity

DAYS = 30
ATTACKS = 3  # of each kind
# Chosen because this schedule shows every rule at work, and one of the 15 attacks raises no alert.
# It is for showing the dashboard only. The measured results come from ml/evaluate.py.
SCHEDULE = 13


def past_attacks(rng, customers, start, normal) -> list[list]:
    """15 attacks, spread over the month. None in the last day, so the dashboard starts calm."""
    names = [c.username for c in customers]
    kinds = list(rng.permutation([*attacks.ONE_VICTIM, *attacks.MANY_VICTIMS] * ATTACKS))
    homes = [e for visit in normal for e in visit if e.event_type == "login_confirmed"]
    by_name = {c.username: c for c in customers}
    out = []
    for i, kind in enumerate(kinds):
        t = start + timedelta(days=2 + (DAYS - 4) * i / len(kinds), hours=float(rng.uniform(0, 24)))
        if kind == "session_hijacking":  # only an open login can be copied, so take the next one after t
            home = min((e for e in homes if e.timestamp >= t), key=lambda e: e.timestamp)
            out.append(attacks.session_hijacking(rng, by_name[home.username], home.timestamp, names, home))
        elif kind in attacks.ONE_VICTIM:
            out.append(attacks.ONE_VICTIM[kind](rng, customers[int(rng.integers(len(customers)))], t, names))
        else:
            out.append(attacks.MANY_VICTIMS[kind](rng, list(rng.permutation(customers)), t, names))
    return out


def replay(db, normal: list[list], bad: list[list]):
    """Send the past through the detector and react like the live bank does (see app/main.py)."""
    monitor = Monitor()
    monitor.detector = ml.load()
    stories = [(events, False) for events in normal] + [(events, True) for events in bad]
    timeline = sorted(((e, i) for i, (events, _) in enumerate(stories) for e in events),
                      key=lambda pair: pair[0].timestamp)
    ports = np.random.default_rng(0)
    stopped = set()  # (story, username) that was asked for a code and could not give it
    attack_sessions = set()
    for n, (e, i) in enumerate(timeline):
        if n % 500 == 0:
            print(f"  {n} of {len(timeline)} events", flush=True)
        is_attack = stories[i][1]
        if (i, e.username) in stopped or e.event_type == "transfer_completed":
            continue
        port = int(ports.integers(1024, 65536))
        result = monitor.ingest(db, e, port)
        if result is None:
            continue
        if is_attack:
            attack_sessions.add(result.session_id)
        # Customers read the code from their phone. An attacker does not have that phone.
        if e.event_type == "login_success" and result.band != "low" and is_attack:
            stopped.add((i, e.username))
        if e.event_type == "transfer_requested":
            status = "completed"
            if is_attack and result.band != "low":
                status = "rejected" if result.band == "high" else "otp_required"
            db.add(models.Transfer(created_at=e.timestamp, sender=e.username, payee=e.payee, status=status,
                                   amount_paisa=e.amount_paisa, session_id=result.session_id, risk=result.risk))
            if status == "completed":
                monitor.ingest(db, replace(e, event_type="transfer_completed"), port)
    db.flush()
    # We made the past ourselves, so we know the right answer for every alert.
    for alert in db.scalars(select(models.Alert)):
        alert.status = "confirmed" if alert.session_id in attack_sessions else "false_alarm"
        alert.decided_by = "demo history"


def clear(db):
    """Remove everything except the analysts' logins."""
    for table in (models.OtpChallenge, models.BlockedAddress, models.GuardSettings, models.Transfer, models.Alert,
                  models.Event):
        db.execute(delete(table))
    db.execute(delete(models.User).where(models.User.role != "analyst"))


def main(n: int = 40, seed: int = 5, fresh: bool = False):
    prepare_tables()
    rng = np.random.default_rng(seed)
    start = (models.utcnow() - timedelta(days=DAYS)).replace(hour=0, minute=0, second=0, microsecond=0)
    customers = make_customers(rng, n, DAYS)
    with SessionLocal() as db:
        if fresh:
            clear(db)
        elif db.scalar(select(models.User).where(models.User.username == customers[0].username)):
            raise SystemExit("Demo customers already exist. To start over: python -m simulator.seed_demo --fresh")
        passwords = {c.username: secrets.token_urlsafe(12) for c in customers}
        print(f"Creating {n} customers. Each password hash is slow on purpose, so this takes a moment...")
        db.add_all(models.User(username=u, password_hash=security.hash_password(p),
                               balance_paisa=200_000_000) for u, p in passwords.items())
        until = models.utcnow() - timedelta(hours=1)
        normal = [[e for e in s if e.timestamp < until] for s in ordinary_activity(rng, customers, start, DAYS + 1)]
        print("Playing 30 days of customers and 15 attacks through the detector (about a minute)...")
        replay(db, normal, past_attacks(np.random.default_rng(SCHEDULE), customers, start, normal))
        paid = {c.username: Counter() for c in customers}
        for sender, payee in db.execute(select(models.Transfer.sender, models.Transfer.payee)
                                        .where(models.Transfer.status == "completed")):
            paid[sender][payee] += 1
        db.commit()
    # The phone each customer used last, because some bought a new one during the month.
    logins = [e for visit in normal for e in visit if e.event_type == "login_confirmed"]
    last_device = {e.username: e.device for e in sorted(logins, key=lambda e: e.timestamp)}
    CREDENTIALS.parent.mkdir(exist_ok=True)
    CREDENTIALS.write_text(json.dumps({c.username: {
        "password": passwords[c.username], "country": c.country, "home_ip": c.home_ip,
        "device": last_device.get(c.username, c.devices[0]),
        "usual_amount": c.usual_amount, "past_payments": paid[c.username].total(),
        "payees": [name for name, _ in paid[c.username].most_common()] or c.payees} for c in customers}, indent=1))
    print(f"Done. Passwords of the demo customers are in {CREDENTIALS} (never commit this file).")


if __name__ == "__main__":
    main(fresh="--fresh" in sys.argv)
