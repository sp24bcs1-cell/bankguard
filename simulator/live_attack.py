"""Plays one attack against your own running API: python -m simulator.live_attack brute_force

Choices: normal, brute_force, credential_stuffing, impossible_travel, fraudulent_transfer.
It uses the same attack code as the training data, with the waiting times shortened. The address is
fixed to this computer on purpose: this tool is only for testing your own project.
"""
import argparse
import json
import time
from types import SimpleNamespace

import numpy as np
import requests

from app.models import utcnow
from . import attacks
from .seed_demo import CREDENTIALS

API = "http://127.0.0.1:8000"
KINDS = {**attacks.ONE_VICTIM, **attacks.MANY_VICTIMS}


def call(path, body, e, token=None):
    headers = {"x-client-ip": e.ip, "x-device": e.device, "x-country": e.country}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = requests.post(API + path, json=body, headers=headers, timeout=30)
    return r.status_code, r.json()


def play(events, customers):
    tokens = {}
    for e in events:
        if e.event_type.startswith("login") and e.event_type != "login_confirmed":
            good = e.event_type == "login_success"
            password = customers[e.username].password if good else "wrong-password-guess"
            code, body = call("/login", {"username": e.username, "password": password}, e)
            tokens[e.username] = body.get("access_token")
            what = "logged in" if code == 200 else body.get("detail") or "password correct, but a one-time code is needed"
            print(f"  login    {e.username:11} from {e.ip:15} {e.country}  ->  {code} {what}")
        elif e.event_type == "transfer_requested":
            if not tokens.get(e.username):
                print(f"  transfer {e.username:11} not possible: the attacker never got past the login")
                continue
            code, body = call("/transfers", {"payee": e.payee, "amount_paisa": e.amount_paisa}, e, tokens[e.username])
            print(f"  transfer Rs {e.amount_paisa / 100:>11,.2f} to {e.payee}  ->  {code} {body.get('status') or body.get('detail')}")
        else:
            continue
        time.sleep(0.15)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("kind", choices=["normal", *KINDS])
    p.add_argument("--victim", help="for example cust0003 (default: random)")
    p.add_argument("--seed", type=int, default=None)
    a = p.parse_args()
    rng = np.random.default_rng(a.seed)
    customers = {u: SimpleNamespace(username=u, devices=[c["device"]], **{k: v for k, v in c.items() if k != "device"})
                 for u, c in json.loads(CREDENTIALS.read_text()).items()}
    names = list(customers)
    victim = customers[a.victim or str(rng.choice(names))]

    def at_home(kind, amount=None, payee=""):
        return attacks.Ev(utcnow(), kind, victim.username, victim.home_ip, victim.devices[0], victim.country, amount, payee)

    if a.kind in ("normal", "impossible_travel"):
        print(f"{victim.username} logs in from home:")
        events = [at_home("login_success")]
        if a.kind == "normal":
            events.append(at_home("transfer_requested", int(victim.usual_amount) * 100, victim.payees[0]))
        play(events, customers)
    if a.kind == "normal":
        return
    print(f"Attack: {a.kind}")
    target = list(rng.permutation(list(customers.values()))) if a.kind in attacks.MANY_VICTIMS else victim
    play(KINDS[a.kind](rng, target, utcnow(), names), customers)


if __name__ == "__main__":
    main()
