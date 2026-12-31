"""The attacker's desk beside the bank's website: everything needed to attack the bank BY HAND.

A real attacker buys stolen passwords and rents servers abroad. Here the desk hands them out: it
picks a demo customer, gives the visitor an address, a device and a country, and lists the stolen
passwords. The attack itself is done by a person, on the same website that the customers use.

It shows passwords of demo customers without a login. So it only exists in simulation mode, which
must stay off anywhere real, and the bank only listens to this computer.
"""
from datetime import timedelta

import numpy as np
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import config, guard, models
from app.database import get_db
from detection.geo import country_name
from . import live_attack
from .attacks import ABROAD
from .customers import random_device, random_ip

GUESSES = ["123456", "password", "123456789", "qwerty123", "pakistan123", "cricket2026", "iloveyou", "admin123",
           "lahore786", "welcome1", "abc12345", "letmein"]
LEAKED = ["sunshine99", "karachi007", "football1", "princess22", "dragon2024", "ali12345", "superman7", "monkey321",
          "summer2025", "islamabad5", "shadow786", "computer1"]
REST = timedelta(hours=12)
MADE_UP_NAMES = 3   # some leaked names never had an account at this bank
STEAL = 20          # times the usual amount: far outside this customer's habits
MOST = 900_000      # rupees. The bank allows 1,000,000 in one payment

SCENES = {
    "normal": {
        "title": "A normal customer", "story": "You are the real customer, at home, with your own phone.",
        "steps": ["Press Sign in. Your own password is filled in.",
                  "Press Fill in the payment. It goes to someone you paid before.",
                  "Wait about 15 seconds, then press Send. An honest person needs time to type."],
        "watch": "Nothing should disturb you. If a code is needed, it is in the black window, which plays your phone."},
    "brute_force": {
        "title": "Password guessing", "story": "You know a customer's name, but not the password. So you guess.",
        "steps": ["Press Sign in. The first guess is filled in.",
                  "The next guess fills in by itself. Press Sign in again, or just press Enter.",
                  "Go on until the list is empty, or until the bank stops answering."],
        "watch": "BankGuard opens a case long before you find the password. After 10 tries in a minute, the bank stops answering."},
    "credential_stuffing": {
        "title": "A leaked password list", "story": "You bought names and passwords that were stolen from another website.",
        "steps": ["Press Sign in. The first stolen login is filled in.",
                  "The next one fills in by itself. Press Sign in again, or just press Enter.",
                  "The last one is right: that customer uses the same password everywhere."],
        "watch": "The last password is right, and you still do not get in."},
    "impossible_travel": {
        "title": "Login from abroad", "story": "You stole the right password. You are far away and use your own computer.",
        "steps": ["The real customer signed in at home a moment ago.",
                  "Now you press Sign in, with the stolen password.",
                  "The bank asks for a code. It went to the customer's phone, and you do not have it."],
        "watch": "The right password alone is not enough. Nobody travels that fast."},
    "fraudulent_transfer": {
        "title": "Stealing money", "story": "Your malware controls the customer's own phone, so the login looks perfectly normal.",
        "steps": ["Press Sign in. You are in the customer's account.",
                  "Press Fill in the payment. It sends a lot of money to your helper.",
                  "Press Send."],
        "watch": "The payment is put on hold before any money moves."},
    "session_hijacking": {
        "title": "A stolen login", "story": "The customer is signed in at home. Your malware copied that open login to your own "
                                            "computer, so you never needed the password.",
        "steps": ["You are in the account already. The bank asked for no password and no code.",
                  "Press Fill in the payment. It sends a lot of money to your helper.",
                  "Press Send."],
        "watch": "BankGuard sees a payment from a computer that never signed in. A login does not jump to another place."},
    "flood": {
        "title": "Flooding the bank (DDoS)", "story": "You control 200 hijacked computers. They all call the bank at once, so that "
                                                      "no customer gets through.",
        "steps": ["Press Start the flood. It stops by itself after 20 seconds.",
                  "While it runs, press Sign in. For that you are a real customer, at home.",
                  "Look at the Overview page of the dashboard."],
        "watch": "The bank refuses the flood and serves its own customers first, so you still get in."},
}
BOTS = 200          # made-up addresses for the flood
FLOOD_SECONDS = 20


def only_in_the_demo():
    if not config.SIMULATION_MODE:
        raise HTTPException(404, "Not Found")


router = APIRouter(prefix="/desk", include_in_schema=False, dependencies=[Depends(only_in_the_demo)])


@router.get("")
def scenes():
    return [{"kind": kind, "title": s["title"]} for kind, s in SCENES.items()]


@router.get("/{kind}")
def set_up(kind: str, avoid: str = "", db: Session = Depends(get_db)):
    """A fresh start for one scene. `avoid` is the last victim, so that the next one is somebody else."""
    if kind not in SCENES:
        raise HTTPException(404, "Unknown scene")
    rng = np.random.default_rng()
    try:
        customers = live_attack.load_customers()
    except FileNotFoundError:
        customers = {}
    # A customer with a fresh case is still suspicious, so today's victims get a rest.
    resting = set(db.scalars(select(models.User.username).where(models.User.paused_by.is_not(None)))) | set(
        db.scalars(select(models.Alert.username).where(models.Alert.created_at > models.utcnow() - REST)))
    usable = [c for c in customers.values() if c.past_payments >= live_attack.REGULAR
              and c.username not in resting and not guard.is_blocked(db, c.home_ip)]
    if not usable:
        raise HTTPException(503, "No demo customer is left, or they are too old. Close BankGuard and double-click "
                                 "\u201cReset demo\u201d in the folder windows.")
    victim = usable[int(rng.integers(len(usable)))]
    if victim.username == avoid and len(usable) > 1:
        victim = next(c for c in usable if c is not victim)

    visited = set(db.scalars(select(models.Event.country).where(models.Event.username == victim.username)))
    abroad = sorted((c for c in rng.permutation(ABROAD) if c != victim.country), key=lambda c: c in visited)
    many = kind == "credential_stuffing"  # no single victim, so there is no "home" to pretend to be at
    places = [] if many else [{"label": f"Customer's home, {country_name(victim.country)}", "country": victim.country,
                               "ip": victim.home_ip}]
    places.append({"label": f"Somewhere else in {country_name(victim.country)}", "country": victim.country,
                   "ip": random_ip(rng, 172)})
    places += [{"label": f"Rented server, {country_name(c)}", "country": str(c), "ip": free_server(rng, db)} for c in abroad]
    devices = [] if many else [{"label": "The customer's own phone", "device": victim.devices[0]}]
    devices.append({"label": "Your own computer, new to the bank", "device": random_device(rng)})
    at_home = kind in ("normal", "fraudulent_transfer", "flood")
    return {**SCENES[kind], "kind": kind, "victim": "" if many else victim.username, "places": places, "devices": devices,
            "place": 0 if at_home else len(places) - len(abroad), "device": 0 if at_home else len(devices) - 1,
            "logins": stolen(kind, rng, customers, victim), "payment": payment(kind, rng, customers, victim),
            "flood": {"bots": BOTS, "seconds": FLOOD_SECONDS} if kind == "flood" else None,
            # The real customer signs in at home, a moment before the thief comes.
            "home_login": {"username": victim.username, "password": victim.password}
                          if kind in ("impossible_travel", "session_hijacking") else None}


def free_server(rng, db: Session) -> str:
    """An address from the range that is reserved for examples, so it never belongs to a real company."""
    while guard.is_blocked(db, ip := f"203.0.113.{rng.integers(1, 255)}"):
        pass
    return ip


def stolen(kind: str, rng, customers: dict, victim) -> list[dict]:
    if kind == "brute_force":
        return [{"username": victim.username, "password": guess} for guess in GUESSES]
    if kind == "session_hijacking":
        return []  # this thief has the open login, not the password
    right = {"username": victim.username, "password": victim.password}
    if kind != "credential_stuffing":
        return [right]
    names = [n for n in rng.permutation(list(customers)) if n != victim.username][:len(LEAKED) - 1 - MADE_UP_NAMES]
    names += [f"leak{rng.integers(0, 10**6):06d}" for _ in range(MADE_UP_NAMES)]
    return [{"username": str(n), "password": p} for n, p in zip(rng.permutation(names), LEAKED)] + [right]


def payment(kind: str, rng, customers: dict, victim) -> dict | None:
    if kind in ("brute_force", "credential_stuffing", "flood"):
        return None
    if kind == "normal":
        return {"payee": victim.payees[0], "amount": int(victim.usual_amount)}
    helpers = [n for n in customers if n != victim.username and n not in victim.payees]
    return {"payee": str(rng.choice(helpers)), "amount": min(int(round(victim.usual_amount * STEAL, -3)) or 1000, MOST)}
