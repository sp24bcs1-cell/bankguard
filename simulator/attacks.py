"""Attack behaviour. Each function returns the events of ONE attack campaign.

Every attack comes in loud and quiet versions, because a detector that only meets loud attackers
looks better than it is. The three HELD_OUT attacks at the end are never used for training and only
appear in the final test.

Only for this project's own mock API and synthetic data.
"""
from datetime import timedelta

from detection.engine import Ev
from .customers import random_device, random_ip

ABROAD = ["RU", "NG", "BR", "VN", "NL", "US", "CN"]
# Rented servers that the attackers reuse. This is what the leaky baseline can memorise.
ATTACKER_SERVERS = [f"203.0.113.{i}" for i in range(10, 22)]


def _source(rng, home_country):
    """Where the attack comes from: a reused server abroad, or a hijacked home connection."""
    if rng.random() < 0.6:
        return str(rng.choice(ATTACKER_SERVERS)), str(rng.choice(ABROAD))
    country = home_country if rng.random() < 0.6 else str(rng.choice(ABROAD))
    return random_ip(rng, 172), country


def _steal(rng, victim, t, ip, device, country, names, low, high):
    """Move money out in 1 or 2 transfers of low..high times the victim's usual amount."""
    out = []
    for _ in range(int(rng.integers(1, 3))):
        t += timedelta(seconds=float(rng.uniform(5, 120)))
        paisa = int(round(victim.usual_amount * float(rng.uniform(low, high)), -1)) * 100
        mule = str(rng.choice([n for n in names if n != victim.username]))
        for kind in ("transfer_requested", "transfer_completed"):
            out.append(Ev(t, kind, victim.username, ip, device, country, max(paisa, 10_000), mule))
    return out


def brute_force(rng, victim, t, names):
    """Many password guesses against one account (T1110)."""
    ip, country = _source(rng, victim.country)
    device = random_device(rng)
    quiet = rng.random() < 0.4
    tries = int(rng.integers(4, 9)) if quiet else int(rng.integers(10, 60))
    out = []
    for _ in range(tries):
        out.append(Ev(t, "login_failed", victim.username, ip, device, country))
        t += timedelta(seconds=float(rng.uniform(15, 80) if quiet else rng.uniform(0.3, 5)))
    if rng.random() < 0.25:
        out += [Ev(t, k, victim.username, ip, device, country) for k in ("login_success", "login_confirmed")]
        out += _steal(rng, victim, t, ip, device, country, names, 2, 12)
    return out


def credential_stuffing(rng, victims, t, names):
    """A leaked password list tried against many accounts from one IP (T1110.004)."""
    ip, country = _source(rng, "PK")
    device = random_device(rng)
    quiet = rng.random() < 0.4
    out = []
    for v in victims[: int(rng.integers(4, 10)) if quiet else int(rng.integers(15, 80))]:
        # About 4 in 10 leaked usernames have no account at this bank.
        name = v.username if rng.random() < 0.6 else f"leak{rng.integers(0, 10**6):06d}"
        hit = name == v.username and rng.random() < 0.03
        out.append(Ev(t, "login_success" if hit else "login_failed", name, ip, device, country))
        if hit:
            out.append(Ev(t, "login_confirmed", name, ip, device, country))
        t += timedelta(seconds=float(rng.uniform(20, 120) if quiet else rng.uniform(0.5, 8)))
    return out


def impossible_travel(rng, victim, t, names):
    """Stolen password used abroad soon after the real customer logged in (T1078)."""
    ip = str(rng.choice(ATTACKER_SERVERS)) if rng.random() < 0.6 else random_ip(rng, 172)
    country = str(rng.choice([c for c in ABROAD if c != victim.country]))
    device = random_device(rng)
    t += timedelta(minutes=float(rng.uniform(5, 300)))
    out = [Ev(t, k, victim.username, ip, device, country) for k in ("login_success", "login_confirmed")]
    if rng.random() < 0.4:
        out += _steal(rng, victim, t, ip, device, country, names, 0.8, 5)
    return out


def fraudulent_transfer(rng, victim, t, names):
    """Attacker already has the password and goes straight for the money (T1657)."""
    if rng.random() < 0.25:  # malware on the customer's own phone: nothing looks new
        ip, device, country = victim.home_ip, victim.devices[0], victim.country
    else:
        ip, country = _source(rng, victim.country)
        device = random_device(rng)
    quiet = rng.random() < 0.4
    out = [Ev(t, k, victim.username, ip, device, country) for k in ("login_success", "login_confirmed")]
    return out + _steal(rng, victim, t, ip, device, country, names, *((1.2, 4) if quiet else (4, 25)))


def session_hijacking(rng, victim, t, names, home=None):
    """A copied login token, used without ever logging in (T1539). t = when the customer logged in, and
    home = the login itself. The bank sees a payment, and no login before it on that device."""
    ip, country = _source(rng, victim.country)
    quiet = rng.random() < 0.4
    # Careful thieves also copy the name of the customer's device, so only the address is different.
    device = (home.device if home else victim.devices[0]) if quiet else random_device(rng)
    t += timedelta(minutes=float(rng.uniform(0.5, 12)))  # a token of this bank dies after 15 minutes
    return _steal(rng, victim, t, ip, device, country, names, *((1.2, 4) if quiet else (4, 25)))


def low_and_slow_stuffing(rng, victims, t, names):
    """HELD OUT. Stuffing with a new IP and device for every try, many minutes apart."""
    out = []
    for v in victims[: int(rng.integers(40, 90))]:
        country = "PK" if rng.random() < 0.5 else str(rng.choice(ABROAD))
        ip, device = random_ip(rng, 172), random_device(rng)
        name = v.username if rng.random() < 0.6 else f"leak{rng.integers(0, 10**6):06d}"
        hit = name == v.username and rng.random() < 0.03
        out.append(Ev(t, "login_success" if hit else "login_failed", name, ip, device, country))
        if hit:
            out.append(Ev(t, "login_confirmed", name, ip, device, country))
        t += timedelta(minutes=float(rng.uniform(3, 25)))
    return out


def rotating_address_stuffing(rng, victims, t, names):
    """HELD OUT. Fast stuffing through thousands of hijacked home connections: a new address for every try,
    but always the same tool on the attacker's side."""
    device, out = random_device(rng), []
    for v in victims[: int(rng.integers(40, 90))]:
        country = "PK" if rng.random() < 0.5 else str(rng.choice(ABROAD))
        ip = random_ip(rng, 172)
        name = v.username if rng.random() < 0.6 else f"leak{rng.integers(0, 10**6):06d}"
        hit = name == v.username and rng.random() < 0.03
        out.append(Ev(t, "login_success" if hit else "login_failed", name, ip, device, country))
        if hit:
            out.append(Ev(t, "login_confirmed", name, ip, device, country))
        t += timedelta(seconds=float(rng.uniform(0.5, 8)))
    return out


def split_transfers(rng, victim, t, names):
    """HELD OUT. The stolen amount is cut into many ordinary-looking payments to one helper."""
    if rng.random() < 0.25:  # malware on the customer's own phone, as in fraudulent_transfer
        ip, device, country = victim.home_ip, victim.devices[0], victim.country
    else:
        ip, country = _source(rng, victim.country)
        device = random_device(rng)
    out = [Ev(t, k, victim.username, ip, device, country) for k in ("login_success", "login_confirmed")]
    mule = str(rng.choice([n for n in names if n != victim.username]))
    for _ in range(int(rng.integers(5, 11))):
        t += timedelta(seconds=float(rng.uniform(10, 90)))
        paisa = max(int(round(victim.usual_amount * float(rng.uniform(0.6, 1.4)), -1)) * 100, 10_000)
        out += [Ev(t, k, victim.username, ip, device, country, paisa, mule)
                for k in ("transfer_requested", "transfer_completed")]
    return out


ONE_VICTIM = {"brute_force": brute_force, "impossible_travel": impossible_travel,
              "fraudulent_transfer": fraudulent_transfer, "session_hijacking": session_hijacking}
MANY_VICTIMS = {"credential_stuffing": credential_stuffing}
HELD_OUT = {"low_and_slow_stuffing": low_and_slow_stuffing, "rotating_address_stuffing": rotating_address_stuffing,
            "split_transfers": split_transfers}
