"""Plays one attack against your own running bank: python -m simulator.live_attack brute_force

Choices: normal, brute_force, credential_stuffing, impossible_travel, fraudulent_transfer, session_hijacking.
It uses the same attack code as the training data, with the waiting times shortened. The address is
fixed to this computer on purpose: this tool is only for testing your own project.

The Live demo page of the dashboard uses the same functions.
"""
import argparse
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from types import SimpleNamespace

import numpy as np
import requests

from . import attacks
from .customers import CREDENTIALS

API = "http://127.0.0.1:8000"
KINDS = {**attacks.ONE_VICTIM, **attacks.MANY_VICTIMS}
NEEDS_CODE = "password correct, but a one-time code is needed"
TYPING_SECONDS = 15   # an honest customer needs time to fill in a payment, and BankGuard looks at that time
REGULAR = 8           # past payments needed before "unusual for this customer" means anything


@dataclass
class Step:
    """One thing the visitor tried, and the bank's answer."""
    event: attacks.Ev
    code: int       # HTTP status, 0 = never sent, because the login had already failed
    answer: str


def load_customers() -> dict:
    """The demo customers with their passwords and habits, as written by simulator/seed_demo.py."""
    return {u: SimpleNamespace(**{"username": u, "devices": [c["device"]], "past_payments": 0} | c)
            for u, c in json.loads(CREDENTIALS.read_text()).items()}


def call(path, body, e, token=None):
    headers = {"x-client-ip": e.ip, "x-device": e.device, "x-country": e.country,
               "x-client-port": str(np.random.default_rng().integers(1024, 65536))}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = requests.post(API + path, json=body, headers=headers, timeout=30)
    return r.status_code, r.json()


def play(events, customers, honest: bool = False, tokens: dict | None = None):
    """Send the events to the bank one by one and yield a Step for each.

    tokens = the open logins. Give the same dict to two calls, and the second visitor uses the logins of
    the first. That is exactly what a thief does with a copied login.
    """
    tokens = {} if tokens is None else tokens
    for e in events:
        if honest and e.event_type == "transfer_requested":
            time.sleep(TYPING_SECONDS)
        if e.event_type in ("login_failed", "login_success"):
            good = e.event_type == "login_success"
            password = customers[e.username].password if good else "wrong-password-guess"
            code, body = call("/login", {"username": e.username, "password": password}, e)
            tokens[e.username] = body.get("access_token")
            yield Step(e, code, "logged in" if code == 200 else body.get("detail") or NEEDS_CODE)
        elif e.event_type == "transfer_requested":
            if not tokens.get(e.username):
                yield Step(e, 0, "not possible, never got past the login")
                continue
            code, body = call("/transfers", {"payee": e.payee, "amount_paisa": e.amount_paisa}, e, tokens[e.username])
            yield Step(e, code, body.get("status") or str(body.get("detail")))
        else:
            continue
        time.sleep(0.15)


def at_home(customer, kind: str, amount=None, payee="") -> attacks.Ev:
    return attacks.Ev(now(), kind, customer.username, customer.home_ip, customer.devices[0], customer.country,
                      amount, payee)


def now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def prepare(kind: str, rng, customers: dict, victim=None) -> list[tuple[str, list]]:
    """The scenario as (title, events) parts."""
    names = list(customers)
    victim = victim or customers[str(rng.choice(names))]
    parts = []
    if kind in ("normal", "impossible_travel", "session_hijacking"):
        visit = [at_home(victim, "login_success")]
        if kind == "normal":
            visit.append(at_home(victim, "transfer_requested", int(victim.usual_amount) * 100, victim.payees[0]))
        parts.append((f"{victim.username} logs in from home", visit))
    if kind != "normal":
        target = list(rng.permutation(list(customers.values()))) if kind in attacks.MANY_VICTIMS else victim
        parts.append((f"Attack: {kind}", KINDS[kind](rng, target, now(), names)))
    return parts


def is_loud(kind: str, events, customer) -> bool:
    """Is this version easy to follow in a presentation? Attacks also come in quiet versions, which
    are harder to see and to catch. Those are part of the tests, not of the live demo."""
    if kind == "brute_force":
        return 15 <= len(events) <= 40
    if kind == "credential_stuffing":
        return 15 <= len(events) <= 35  # stay below the limit of 40 logins a minute for one address
    if kind == "session_hijacking":
        return events[0].device not in customer.devices
    if kind == "fraudulent_transfer":   # malware on the customer's own phone: nothing about the login looks odd
        orders = [e for e in events if e.event_type == "transfer_requested"]
        return (events[0].ip == customer.home_ip and orders[0].amount_paisa > 1500 * customer.usual_amount
                and sum(e.amount_paisa for e in orders) < 100_000_000
                and all(e.payee not in customer.payees for e in orders))
    return True


def prepare_loud(kind: str, rng, customers: dict, paused=(), blocked=()) -> list[tuple[str, list]]:
    """A version that is easy to follow, with a customer and an address that are not shut out already."""
    regulars = [c for c in customers.values() if c.past_payments >= REGULAR and c.username not in paused]
    if not regulars:
        raise LookupError("The demo history is missing or too old. Make a fresh one first.")
    while True:
        victim = regulars[int(rng.integers(len(regulars)))]
        parts = prepare(kind, rng, customers, victim)
        if is_loud(kind, parts[-1][1], victim) and not {e.ip for _, events in parts for e in events} & set(blocked):
            return parts


def main():
    p = argparse.ArgumentParser()
    p.add_argument("kind", choices=["normal", *KINDS])
    p.add_argument("--victim", help="for example cust0003 (default: random)")
    p.add_argument("--seed", type=int, default=None)
    a = p.parse_args()
    customers = load_customers()
    victim = customers[a.victim] if a.victim else None
    tokens = {}
    for title, events in prepare(a.kind, np.random.default_rng(a.seed), customers, victim):
        print(title)
        for s in play(events, customers, honest=not title.startswith("Attack"), tokens=tokens):
            e = s.event
            if e.event_type.startswith("login"):
                print(f"  login    {e.username:11} from {e.ip:15} {e.country}  ->  {s.code} {s.answer}")
            else:
                print(f"  transfer Rs {e.amount_paisa / 100:>11,.2f} to {e.payee}  ->  {s.code or '---'} {s.answer}")


if __name__ == "__main__":
    main()
