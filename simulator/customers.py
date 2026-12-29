"""The pretend bank's customers and how they behave on ordinary days.

All data is synthetic. Every number here is an ASSUMPTION written down before the models were
evaluated, not a statistic about real customers. Awkward but honest customers are included on
purpose (forgotten passwords, new phones, trips, VPNs, one-off large payments, shared office IPs):
without them, spotting attacks would be too easy and the results would mean nothing.
"""
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np

from detection.engine import Ev

CREDENTIALS = Path("data/demo_credentials.json")  # git-ignored, demo accounts only
HOME_COUNTRIES = ["PK", "AE", "SA", "GB", "US"]
HOME_SHARES = [0.86, 0.05, 0.04, 0.03, 0.02]


@dataclass
class Customer:
    username: str
    country: str
    devices: list
    home_ip: str
    office_ip: str | None
    logins_per_day: float
    active_hour: float
    typo_rate: float
    transfer_rate: float
    usual_amount: float          # rupees
    payees: list
    uses_vpn: bool
    new_phone_day: int | None
    trip: tuple | None           # (first day, last day, country)
    extra: dict = field(default_factory=dict)


def random_ip(rng, first: int) -> str:
    return f"{first}.{rng.integers(0, 256)}.{rng.integers(0, 256)}.{rng.integers(1, 255)}"


def random_device(rng) -> str:
    kind = rng.choice(["android", "iphone", "windows", "mac"], p=[0.62, 0.13, 0.2, 0.05])
    return f"{kind}-{rng.integers(0, 16**6):06x}"


def make_customers(rng, n: int, days: int) -> list[Customer]:
    offices = [random_ip(rng, 10) for _ in range(max(1, n // 25))]
    names = [f"cust{i:04d}" for i in range(n)]
    out = []
    for name in names:
        country = str(rng.choice(HOME_COUNTRIES, p=HOME_SHARES))
        trip = None
        if rng.random() < 0.15:
            start = int(rng.integers(3, max(4, days - 8)))
            abroad = str(rng.choice([c for c in ["AE", "SA", "TR", "GB", "QA", "CN", "PK"] if c != country]))
            trip = (start, start + int(rng.integers(3, 9)), abroad)
        out.append(Customer(
            username=name, country=country,
            devices=[random_device(rng) for _ in range(1 + int(rng.random() < 0.4))],
            home_ip=random_ip(rng, 10),
            office_ip=str(rng.choice(offices)) if rng.random() < 0.3 else None,
            logins_per_day=float(np.clip(rng.lognormal(-0.4, 0.5), 0.15, 3)),
            active_hour=float(rng.normal(14, 3.5)),
            typo_rate=float(rng.beta(2, 28)),
            transfer_rate=float(rng.beta(3, 5)),
            usual_amount=float(rng.lognormal(8.7, 0.7)),
            payees=[str(p) for p in rng.choice([x for x in names if x != name],
                                               size=int(rng.integers(3, 9)), replace=False)],
            uses_vpn=bool(rng.random() < 0.06),
            new_phone_day=int(rng.integers(3, days)) if rng.random() < 0.12 else None,
            trip=trip))
    return out


def ordinary_session(rng, c: Customer, start: datetime, day: int, names: list) -> list[Ev]:
    """One normal visit: log in (sometimes with typos), maybe transfer money."""
    device = c.devices[0] if rng.random() < 0.8 else c.devices[-1]
    if c.new_phone_day is not None and day >= c.new_phone_day:
        device = c.extra.setdefault("new_phone", random_device(rng))
    country = c.country
    r = rng.random()
    if c.trip and c.trip[0] <= day <= c.trip[1]:
        country, ip = c.trip[2], random_ip(rng, 172)
    elif c.uses_vpn and r < 0.25:
        country, ip = str(rng.choice(["US", "GB", "DE", "NL"])), random_ip(rng, 198)
    elif c.office_ip and r < 0.6 and 9 <= start.hour <= 18:
        ip = c.office_ip
    elif r < 0.75:
        ip = c.home_ip
    else:
        ip = random_ip(rng, 172)  # mobile data: a new address nearly every time

    t, events = start, []

    def add(kind, amount=None, payee=""):
        events.append(Ev(t, kind, c.username, ip, device, country, amount, payee))

    if rng.random() < 0.02:  # forgot the password
        fails, gives_up = int(rng.integers(3, 8)), rng.random() < 0.4
    else:
        fails, gives_up = 0, False
        while rng.random() < c.typo_rate and fails < 3:
            fails += 1
    for _ in range(fails):
        add("login_failed")
        t += timedelta(seconds=float(rng.uniform(6, 60)))
    if gives_up:
        return events
    add("login_success")
    add("login_confirmed")
    n = 0
    while rng.random() < c.transfer_rate and n < 3:
        n += 1
        t += timedelta(seconds=float(rng.gamma(2.0, 45.0)) + 8)
        amount = c.usual_amount * float(rng.lognormal(0, 0.6))
        if rng.random() < 0.03:  # rent, school fees, a motorbike
            amount *= float(rng.uniform(4, 20))
        payee = str(rng.choice(c.payees))
        if rng.random() < 0.12:
            payee = str(rng.choice(names))
            if payee == c.username:
                payee = c.payees[0]
        paisa = max(10_000, int(round(amount, -1)) * 100)
        add("transfer_requested", paisa, payee)
        add("transfer_completed", paisa, payee)
    return events


def ordinary_activity(rng, customers, start: datetime, days: int) -> list[list[Ev]]:
    names = [c.username for c in customers]
    sessions = []
    for day in range(days):
        midnight = start + timedelta(days=day)
        for c in customers:
            for _ in range(rng.poisson(c.logins_per_day)):
                hour = float(np.clip(rng.normal(c.active_hour, 3), 0, 23.99))
                if rng.random() < 0.05:
                    hour = float(rng.uniform(0, 24))
                sessions.append(ordinary_session(rng, c, midnight + timedelta(hours=hour), day, names))
    return sessions


def interruptions(rng, sessions: list[list[Ev]]) -> list[list[Ev]]:
    """Honest people also change their address or device between the login and the payment.

    3% leave the Wi-Fi, so the phone gets a new address. 0.3% start on one device and finish on another
    one with the same login. Without them, every such change would be an attack, and catching a stolen
    login would look far too easy. The shares are our own guess, there is no published number.
    """
    out = []
    for events in sessions:
        first = next((i for i, e in enumerate(events) if e.event_type == "transfer_requested"), None)
        r = rng.random()
        if first is None or r >= 0.033:
            out.append(events)
            continue
        change = {"ip": random_ip(rng, 172)} | ({"device": random_device(rng)} if r < 0.003 else {})
        out.append(events[:first] + [replace(e, **change) for e in events[first:]])
    return out
