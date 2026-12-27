"""Fills the live database with 40 demo customers and 30 days of history: python -m simulator.seed_demo

Without history nothing is "unusual", so the demo needs customers with habits. Run it once, before
starting the API. To start over, stop the API, delete bankguard.db and run it again.
"""
import json
import secrets
from datetime import timedelta
from pathlib import Path

import numpy as np
from sqlalchemy import select

from app import models, security
from app.database import Base, SessionLocal, engine
from .customers import make_customers, ordinary_activity

CREDENTIALS = Path("data/demo_credentials.json")  # git-ignored, demo accounts only
DAYS = 30


def main(n: int = 40, seed: int = 5):
    Base.metadata.create_all(bind=engine)
    rng = np.random.default_rng(seed)
    start = (models.utcnow() - timedelta(days=DAYS)).replace(hour=0, minute=0, second=0, microsecond=0)
    customers = make_customers(rng, n, DAYS)
    with SessionLocal() as db:
        if db.scalar(select(models.User).where(models.User.username == customers[0].username)):
            raise SystemExit("Demo customers already exist. Delete bankguard.db first to start over.")
        passwords = {c.username: secrets.token_urlsafe(12) for c in customers}
        print(f"Creating {n} customers. Each password hash is slow on purpose, so this takes a moment...")
        db.add_all(models.User(username=u, password_hash=security.hash_password(p),
                               balance_paisa=200_000_000) for u, p in passwords.items())
        events = [e for s in ordinary_activity(rng, customers, start, DAYS) for e in s
                  if e.timestamp < models.utcnow() - timedelta(hours=1)]
        db.add_all(models.Event(**e.__dict__) for e in sorted(events, key=lambda e: e.timestamp))
        db.commit()
    CREDENTIALS.parent.mkdir(exist_ok=True)
    CREDENTIALS.write_text(json.dumps({c.username: {
        "password": passwords[c.username], "country": c.country, "device": c.devices[0], "home_ip": c.home_ip,
        "usual_amount": c.usual_amount, "payees": c.payees} for c in customers}, indent=1))
    print(f"Done: {len(events)} past events. Passwords are in {CREDENTIALS} (never commit this file).")


if __name__ == "__main__":
    main()
