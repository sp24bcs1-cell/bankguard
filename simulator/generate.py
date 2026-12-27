"""Builds the labelled dataset: python -m simulator.generate

Timeline (45 days):
  days  1-7    warm-up, only normal customers. Builds each customer's history, not used as data.
  days  8-35   main period: normal customers + the 4 known attacks. Used for training and testing.
  days 36-45   unseen period: normal customers + ONLY the held-out attack. Never trained on.

One row = one client session. A session is labelled 1 when it belongs to an attack campaign.
"""
import argparse
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

from detection.engine import SCORED, Engine
from .attacks import HELD_OUT, MANY_VICTIMS, ONE_VICTIM
from .customers import make_customers, ordinary_activity

START = datetime(2026, 11, 1)
WARM_UP, MAIN, UNSEEN = 7, 28, 10
CAMPAIGNS = {"brute_force": 60, "credential_stuffing": 45, "impossible_travel": 80,
             "fraudulent_transfer": 80}
HELD_OUT_CAMPAIGNS = 4


def simulate(seed: int, n_customers: int = 300):
    """Return [(event, campaign id or '', attack type or '')] in time order."""
    rng = np.random.default_rng(seed)
    days = WARM_UP + MAIN + UNSEEN
    customers = make_customers(rng, n_customers, days)
    names = [c.username for c in customers]
    normal = ordinary_activity(rng, customers, START, days)
    log = [(e, "", "") for session in normal for e in session]

    # Impossible travel only makes sense shortly after the real customer logged in.
    logins = [s[-1] for s in normal if s[-1].event_type != "login_failed"]
    by_name = {c.username: c for c in customers}

    def moment(first_day, n_days):
        return START + timedelta(days=first_day + float(rng.uniform(0, n_days - 0.5)))

    def add(kind, i, events):
        log.extend((e, f"{kind}-{i:03d}", kind) for e in events)

    for kind, count in CAMPAIGNS.items():
        for i in range(count):
            t = moment(WARM_UP, MAIN)
            if kind in MANY_VICTIMS:
                add(kind, i, MANY_VICTIMS[kind](rng, list(rng.permutation(customers)), t, names))
                continue
            victim = customers[rng.integers(n_customers)]
            if kind == "impossible_travel":
                recent = [e for e in logins if START + timedelta(days=WARM_UP) <= e.timestamp
                          < START + timedelta(days=WARM_UP + MAIN - 0.5)]
                anchor = recent[rng.integers(len(recent))]
                victim, t = by_name[anchor.username], anchor.timestamp
            add(kind, i, ONE_VICTIM[kind](rng, victim, t, names))
    for kind, attack in HELD_OUT.items():
        for i in range(HELD_OUT_CAMPAIGNS):
            add(kind, i, attack(rng, list(rng.permutation(customers)),
                                moment(WARM_UP + MAIN, UNSEEN - 1.5), names))
    log.sort(key=lambda x: x[0].timestamp)  # stable: request stays before its confirmation
    return log


def build_sessions(log) -> pd.DataFrame:
    """Replay the log through the same engine as the live API and keep each session's last state."""
    engine, rows = Engine(), {}
    number = {n: i for i, n in enumerate(sorted({e.username for e, _, _ in log}))}
    for e, campaign, kind in log:
        verdict = engine.observe(e)
        if verdict is None:
            continue
        old = rows.get(verdict.session_id, {})
        rows[verdict.session_id] = {
            "session_id": verdict.session_id,
            "start": old.get("start", e.timestamp),
            "label": int(bool(campaign) or old.get("label", 0)),
            "attack_type": kind or old.get("attack_type", "") or "normal",
            # Sessions of one campaign must stay together when the data is split.
            "group": campaign or old.get("group", "") or verdict.session_id,
            **verdict.features,
            "rules": "|".join(sorted(verdict.rules)),
            # For analysis only: does the session touch at least one account that really exists?
            "real_account": int(e.username.startswith("cust") or old.get("real_account", 0)),
            # Identifiers, only for the deliberately leaky baseline:
            "ip_as_number": int.from_bytes(bytes(map(int, e.ip.split(".")))),
            "account_number": number[e.username],
            "device_code": int(e.device.split("-")[1], 16),
            "country_code": sum(ord(ch) * 256 ** i for i, ch in enumerate(e.country)),
        }
    df = pd.DataFrame(rows.values())
    day = (df["start"] - START).dt.total_seconds() / 86400
    df["period"] = np.select([day < WARM_UP, day < WARM_UP + MAIN], ["warm_up", "main"], "unseen")
    return df.sort_values("start").reset_index(drop=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out", type=Path, default=Path("data"))
    a = p.parse_args()
    a.out.mkdir(exist_ok=True)
    log = simulate(a.seed)
    pd.DataFrame([{**e.__dict__, "campaign": c, "attack_type": k or "normal"} for e, c, k in log]
                 ).to_csv(a.out / "events.csv", index=False)
    df = build_sessions(log)
    df.to_csv(a.out / "sessions.csv", index=False)
    print(f"{len(log)} events, {sum(e.event_type in SCORED for e, _, _ in log)} of them scored")
    print(df.groupby(["period", "attack_type"]).size().to_string())


if __name__ == "__main__":
    main()
