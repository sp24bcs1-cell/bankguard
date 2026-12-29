"""Turns a stream of events into behaviour, one client session at a time.

The offline dataset and the live API both call Engine.observe(), so the models are trained on
exactly the same numbers they later see in production. Every number uses only the current and
earlier events, never later ones: looking ahead would leak the answer into the features.

A session is one (IP, device) pair with no gap longer than 30 minutes.
"""
import hashlib
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from math import log
from statistics import median

from .geo import distance_km
from .rules import evaluate_rules

SESSION_GAP = timedelta(minutes=30)
SCORED = {"login_failed", "login_success", "transfer_requested"}
NO_VALUE_SECONDS = 1800.0  # "never happened in this session" = the session gap
LOGIN_LIFE = timedelta(hours=8)  # no login token lives longer than this (SESSION_HOURS in app/security.py)
MIN_HISTORY = 5            # fewer past logins or transfers than this: no opinion on what is usual


def modified_z(amount: float, past: list) -> float:
    """How far outside the customer's usual amounts? (Iglewicz and Hoaglin, NIST e-Handbook)

    Median and MAD instead of average and standard deviation: one old, huge payment would spoil the
    average. Logarithms, because the method expects a roughly symmetric spread and amounts have a
    long tail upwards. Small amounts are never suspicious, so negative values become 0.
    """
    if len(past) < MIN_HISTORY:
        return 0.0
    logs = [log(a) for a in past]
    middle = median(logs)
    mad = max(median(abs(x - middle) for x in logs), 0.1)  # someone who always pays the same: no division by 0
    return max(0.0, 0.6745 * (log(amount) - middle) / mad)


@dataclass
class Ev:
    timestamp: datetime
    event_type: str
    username: str
    ip: str
    device: str = ""
    country: str = ""
    amount_paisa: int | None = None
    payee: str = ""


@dataclass
class Account:
    """What is normal for one customer. Only trusted activity is learned (see _learn)."""
    # 20 and 10 logins back are the default memory of Okta's new-device and new-country checks.
    devices: deque = field(default_factory=lambda: deque(maxlen=20))
    countries: deque = field(default_factory=lambda: deque(maxlen=10))
    login_hours: list = field(default_factory=list)
    last_login: tuple | None = None                      # (time, country)
    logged_in: dict = field(default_factory=dict)        # (device, address) -> time of its last login
    amounts: list = field(default_factory=list)
    payees: set = field(default_factory=set)
    failures: deque = field(default_factory=deque)       # times of failed logins, last 24 h


@dataclass
class Session:
    id: str
    start: datetime
    last: datetime
    attempts: int = 0
    failed: int = 0
    accounts: set = field(default_factory=set)
    attempt_times: list = field(default_factory=list)
    login_time: datetime | None = None
    transfers: int = 0
    # Highest value seen so far in this session:
    peak: dict = field(default_factory=lambda: defaultdict(float))
    login_to_transfer: float = NO_VALUE_SECONDS
    rules: set = field(default_factory=set)


@dataclass
class Verdict:
    session_id: str
    features: dict
    rules: list   # names of all rules that fired in this session


class Engine:
    def __init__(self):
        self.accounts: dict[str, Account] = defaultdict(Account)
        self.ip_failures: dict[str, deque] = defaultdict(deque)  # (time, username), last hour
        self.sessions: dict[tuple, Session] = {}
        self._last_cleanup: datetime | None = None

    # -- public ---------------------------------------------------------------
    def observe(self, e: Ev) -> Verdict | None:
        """Process one event. Returns a verdict for scored events, None for the others."""
        self._cleanup(e.timestamp)
        if e.event_type not in SCORED:
            self._learn(e)
            return None
        s = self._session(e)
        signals = self._measure(s, e)
        s.rules.update(evaluate_rules(e.event_type, signals))
        return Verdict(s.id, self._features(s), sorted(s.rules))

    def session_of(self, e: Ev) -> str:
        """The id of the visit that this event belongs to, or "" if there is none."""
        s = self.sessions.get((e.ip, e.device))
        return s.id if s and e.timestamp - s.last <= SESSION_GAP else ""

    # -- learning what is normal ----------------------------------------------
    def _learn(self, e: Ev):
        """login_confirmed = a token was issued. transfer_completed = the money moved.

        A login or transfer that was blocked or still waits for a code teaches us nothing, so an
        attacker cannot make their own device "known" just by trying.
        """
        if e.event_type == "login_confirmed":
            a = self.accounts[e.username]
            a.devices.append(e.device)
            a.countries.append(e.country)
            a.login_hours = (a.login_hours + [e.timestamp.hour])[-60:]
            a.last_login = (e.timestamp, e.country)
            a.logged_in = {k: t for k, t in a.logged_in.items() if e.timestamp - t <= LOGIN_LIFE}
            a.logged_in[e.device, e.ip] = e.timestamp
        elif e.event_type == "transfer_completed":
            a = self.accounts[e.username]
            a.amounts = (a.amounts + [e.amount_paisa])[-60:]
            a.payees.add(e.payee)

    # -- measuring the current session ----------------------------------------
    def _session(self, e: Ev) -> Session:
        key = (e.ip, e.device)
        s = self.sessions.get(key)
        if s is None or e.timestamp - s.last > SESSION_GAP:
            sid = hashlib.sha256(f"{key}{e.timestamp}".encode()).hexdigest()[:16]
            s = self.sessions[key] = Session(sid, e.timestamp, e.timestamp)
        s.last = e.timestamp
        return s

    def _measure(self, s: Session, e: Ev) -> dict:
        """Update the session and return the raw signals that the rules look at."""
        now, a = e.timestamp, self.accounts[e.username]
        s.accounts.add(e.username)
        # Novelty, judged against history from before this event. No history = no verdict.
        sig = {"account_failures_15m": 0, "ip_failed_accounts_10m": 0, "travel_kmh": 0.0,
               "new_device": bool(a.devices) and e.device not in a.devices,
               "new_country": bool(a.countries) and e.country not in a.countries,
               "amount_ratio": 0.0, "amount_z": 0.0, "new_payee": False, "login_moved": 0}

        def raise_peak(name, value):
            s.peak[name] = max(s.peak[name], float(value))

        raise_peak("new_device", sig["new_device"])
        raise_peak("new_country", sig["new_country"])

        if e.event_type.startswith("login"):
            s.attempts += 1
            s.attempt_times.append(now)
            if len(a.login_hours) >= MIN_HISTORY:
                near = sum(min((h - now.hour) % 24, (now.hour - h) % 24) <= 2 for h in a.login_hours)
                raise_peak("unusual_hour", 1 - near / len(a.login_hours))

        if e.event_type == "login_failed":
            s.failed += 1
            a.failures.append(now)
            by_ip = self.ip_failures[e.ip]
            by_ip.append((now, e.username))
            while by_ip[0][0] < now - timedelta(hours=1):
                by_ip.popleft()
            ten_min, quarter = now - timedelta(minutes=10), now - timedelta(minutes=15)
            sig["account_failures_15m"] = sum(t >= quarter for t in a.failures)
            sig["ip_failed_accounts_10m"] = len({u for t, u in by_ip if t >= ten_min})
            raise_peak("ip_failed_accounts_1h", len({u for _, u in by_ip}))

        while a.failures and a.failures[0] < now - timedelta(hours=24):
            a.failures.popleft()
        raise_peak("account_failures_24h", len(a.failures))

        if e.event_type == "login_success":
            s.login_time = now
            if a.last_login:
                hours = max((now - a.last_login[0]).total_seconds() / 3600, 1 / 60)
                sig["travel_kmh"] = min(distance_km(a.last_login[1], e.country) / hours, 5000.0)
                raise_peak("travel_kmh", sig["travel_kmh"])

        if e.event_type == "transfer_requested":
            s.transfers += 1
            usual = median(a.amounts) if len(a.amounts) >= MIN_HISTORY else e.amount_paisa
            sig["amount_ratio"] = e.amount_paisa / usual
            sig["amount_z"] = modified_z(e.amount_paisa, a.amounts)
            sig["new_payee"] = bool(a.payees) and e.payee not in a.payees
            raise_peak("amount_ratio", sig["amount_ratio"])
            raise_peak("amount_z", sig["amount_z"])
            raise_peak("new_payee", sig["new_payee"])
            # Every payment needs a login. How different is the closest one? 0 = same device and address,
            # 1 = one of them changed, 2 = both. Then somebody else may be using a copy of that login.
            open_logins = [k for k, t in a.logged_in.items() if now - t <= LOGIN_LIFE]
            sig["login_moved"] = min(((d != e.device) + (ip != e.ip) for d, ip in open_logins), default=0)
            raise_peak("login_moved", sig["login_moved"])
            if s.login_time:
                s.login_to_transfer = min(s.login_to_transfer, (now - s.login_time).total_seconds())
        return sig

    @staticmethod
    def _features(s: Session) -> dict:
        gaps = [(b - a).total_seconds() for a, b in zip(s.attempt_times, s.attempt_times[1:])]
        return {
            "login_attempts": s.attempts,
            "failed_share": s.failed / s.attempts if s.attempts else 0.0,
            "accounts_tried": len(s.accounts),
            "median_gap_s": median(gaps) if gaps else NO_VALUE_SECONDS,
            "account_failures_24h": s.peak["account_failures_24h"],
            "ip_failed_accounts_1h": s.peak["ip_failed_accounts_1h"],
            "new_device": s.peak["new_device"],
            "new_country": s.peak["new_country"],
            "travel_kmh": s.peak["travel_kmh"],
            "unusual_hour": s.peak["unusual_hour"],
            "transfers": s.transfers,
            "amount_ratio": s.peak["amount_ratio"],
            "amount_z": s.peak["amount_z"],
            "new_payee": s.peak["new_payee"],
            "login_to_transfer_s": s.login_to_transfer,
            "login_moved": s.peak["login_moved"],
        }

    def _cleanup(self, now: datetime):
        """Forget finished sessions and idle IPs once an hour, so memory does not grow forever."""
        if self._last_cleanup and now - self._last_cleanup < timedelta(hours=1):
            return
        self._last_cleanup = now
        self.sessions = {k: s for k, s in self.sessions.items() if now - s.last <= SESSION_GAP}
        self.ip_failures = defaultdict(deque, {
            ip: d for ip, d in self.ip_failures.items() if d and now - d[-1][0] <= timedelta(hours=1)})
        # Usernames that only ever failed (often made up by an attacker) are dropped after a day.
        self.accounts = defaultdict(Account, {
            u: a for u, a in self.accounts.items()
            if a.devices or (a.failures and now - a.failures[-1] <= timedelta(hours=24))})
