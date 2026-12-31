"""Keeps the bank reachable when somebody sends far too many requests (DoS and DDoS).

This is the first thing that every request meets, before any password check or database work. Refusing must cost
almost nothing, or the refusing itself would bring the bank down. The questions, cheapest first:

    1. Is the request too big, or does it arrive too slowly?     413 / 408
    2. Did this visitor already get a break for flooding?        429
    3. Does this visitor send more than a person could?          429, and a break of 5 minutes if it goes on
    4. Are all strangers together more than the bank can take?   503

Question 4 is the one for a DISTRIBUTED attack. A thousand hijacked computers can each stay below every limit
for one visitor. Then the bank serves its own customers first: whoever is signed in, and addresses from which
a customer logged in on several days. Everybody else shares what is left, and is asked to come back.

What this cannot do: stop a flood that is bigger than the internet line of the bank. That has to happen before
the traffic arrives, at the internet provider or at a service such as a content delivery network.
"""
import asyncio
import json
import os
import time
from collections import Counter, deque
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from threading import Lock

from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.requests import Request

from . import clean, config, guard, models, security
from .monitor import client_info

BODY = 8 * 1024         # bytes. The largest honest request (a login) has less than 300
BODY_SECONDS = 5        # to receive all of it
WINDOW = 10             # seconds, for the limits below
ONE_VISITOR = 100       # requests per window. The bank's website needs about 10 to open and 10 while signed in
ONE_ACCOUNT = 300       # the same login used from many places
STRANGERS = 300         # requests per window from everybody the bank does not know, together
STRANGER_LOGINS = 60    # of these, the ones that check a password. That is slow on purpose, so it costs the most
ONE_STRANGER = 35       # and the part of them that one stranger may use up
STRANGERS_AT_ONCE = 20  # the server works on 40 requests at the same time, and half of it stays free for customers
PASSWORDS_AT_ONCE = max(1, (os.cpu_count() or 2) // 2)  # the same for the processors: strangers wait in line for these
IGNORED = 50            # refusals in a row before a visitor gets a break. No person tries that often
BREAK = 300             # seconds
FLOOD = 100             # refused requests in one window: this is an attack, not one impatient visitor
CALM = 30               # seconds without a full window of refusals before the flood counts as over
STEPS = 60              # the dashboard shows the last 60 windows, which is 10 minutes
MOST_KEYS = 20_000      # visitors to remember. Without a limit the memory itself could be flooded
LEARN_EVERY = 600       # seconds between two looks at which addresses belong to customers

PASSWORD_WORK = {"/login", "/register"}
WHY = {"big": (413, "This request is too large."), "slow": (408, "The request took too long to arrive."),
       "break": (429, "Too many requests. Please try again later."),
       "fast": (429, "Too many requests. Please try again later."),
       "busy": (503, "The bank is very busy. Please try again in a moment.")}


class Shield:
    """The state. It lives in the memory of one process, like the other limits."""

    def __init__(self):
        self.lock = Lock()  # the web server writes, the dashboard's requests read
        self.reset()

    def reset(self):
        self.visitors, self.accounts = security.RateLimiter(ONE_VISITOR, WINDOW), security.RateLimiter(ONE_ACCOUNT, WINDOW)
        self.strangers = security.RateLimiter(STRANGERS, WINDOW)
        self.logins, self.own_logins = (security.RateLimiter(n, WINDOW) for n in (STRANGER_LOGINS, ONE_STRANGER))
        self.known: set[str] = set()         # addresses of customers
        self.learned = float("-inf")
        self.strikes: Counter = Counter()    # refusals of a visitor since the last request that was allowed
        self.breaks: dict[str, float] = {}   # visitor: end of the break
        self.strangers_now = 0
        self.line = asyncio.Semaphore(PASSWORDS_AT_ONCE)
        self.steps: deque = deque(maxlen=STEPS)  # [number of the window, answered, refused]
        self.lately: deque = deque(maxlen=FLOOD)  # who was refused last, to know who started a flood
        self.flood: dict | None = None
        self.finished: list[dict] = []       # floods that still have to be written to the database

    # --- the decision ---------------------------------------------------------------------
    def refuse(self, ip: str, account: str | None, path: str) -> tuple[str, int, bool]:
        """(the reason or "", the seconds to wait, whether the bank does not know this visitor)"""
        now, home = time.monotonic(), clean.visitor(ip)
        who = f"{account}|{home}" if account else home
        if self.breaks.get(who, 0) > now:
            return "break", int(self.breaks[who] - now) + 1, False
        work = path in PASSWORD_WORK
        if wait := self.visitors.wait(who) or (self.own_logins.wait(who) if work else 0):
            self.strike(who, now)
            return "fast", wait, False
        # A stolen login must not open the door for a thousand computers, so the account has a limit, too.
        signed_in = account is not None and not self.accounts.retry_after(account)
        stranger = not signed_in and home not in self.known
        if stranger:
            wait = self.strangers.wait("all") or (self.logins.wait("all") if work else 0)
            if wait or self.strangers_now >= STRANGERS_AT_ONCE:
                self.strike(who, now)
                return "busy", wait or 1, True
            self.strangers.hit("all")
            if work:
                self.logins.hit("all")
                self.own_logins.hit(who)
        # Only visitors who got this far are remembered, so a flood cannot fill the memory.
        self.visitors.hit(who)
        self.strikes.pop(who, None)
        return "", 0, stranger

    def strike(self, who: str, now: float):
        if len(self.strikes) < MOST_KEYS or who in self.strikes:
            self.strikes[who] += 1
        if self.strikes[who] >= IGNORED:
            del self.strikes[who]
            if len(self.breaks) >= MOST_KEYS:
                self.breaks = {k: end for k, end in self.breaks.items() if end > now}
            if len(self.breaks) < MOST_KEYS:
                self.breaks[who] = now + BREAK

    # --- counting -------------------------------------------------------------------------
    def count(self, ip: str, reason: str | None):
        """One request was answered (no reason) or refused."""
        with self.lock:
            step = int(time.time() // WINDOW)
            if not self.steps or self.steps[-1][0] != step:
                self.steps.append([step, 0, 0])
            self.steps[-1][2 if reason else 1] += 1
            if not reason:
                return
            recent = sum(s[2] for s in self.steps if s[0] >= step - 1)
            if self.flood is None and recent >= FLOOD:
                before = list(self.lately)[-(recent - 1):]
                self.flood = {"started_at": models.utcnow(), "refused": len(before), "visitors": Counter(before), "peak": 0}
            self.lately.append(ip)
            if self.flood:
                self.flood["refused"] += 1
                self.flood["peak"] = max(self.flood["peak"], self.steps[-1][2])
                if self.steps[-1][2] >= FLOOD or "last" not in self.flood:
                    self.flood["last"] = time.time()
                if len(self.flood["visitors"]) < MOST_KEYS or ip in self.flood["visitors"]:
                    self.flood["visitors"][ip] += 1

    def tick(self):
        """Is the flood over?"""
        with self.lock:
            if self.flood and time.time() - self.flood["last"] > CALM:
                self.finished.append(self.flood)
                self.flood = None

    # --- the database: only one line per flood, never one per request -----------------------
    def learn_customers(self, db: Session):
        """Addresses from which somebody got into an account on several days of the last month."""
        event, self.learned = models.Event, time.monotonic()
        self.known = {clean.visitor(ip) for ip in db.scalars(
            select(event.ip).where(event.event_type == "login_confirmed",
                                   event.timestamp > models.utcnow() - timedelta(days=30))
            .group_by(event.ip).having(func.count(func.distinct(func.date(event.timestamp))) >= guard.AT_HOME))}

    def upkeep(self, db: Session):
        """Called every few seconds (app/guard.py)."""
        if time.monotonic() - self.learned > LEARN_EVERY:
            self.learn_customers(db)
        self.tick()
        with self.lock:
            done, self.finished = self.finished, []
        for f in done:
            ended = datetime.fromtimestamp(f["last"], timezone.utc).replace(tzinfo=None)
            db.add(models.Flood(started_at=f["started_at"], ended_at=ended,
                                refused=f["refused"], visitors=len(f["visitors"]), peak=f["peak"],
                                busiest=f["visitors"].most_common(1)[0][0]))
        db.commit()

    def overview(self, db: Session) -> dict:
        self.upkeep(db)
        now = time.monotonic()
        with self.lock:
            this, seen = int(time.time() // WINDOW), {s[0]: s[1:] for s in self.steps}
            flood = self.flood and {"started_at": self.flood["started_at"], "refused": self.flood["refused"],
                                    "visitors": len(self.flood["visitors"]), "peak": self.flood["peak"]}
        return {"flood": flood, "window": WINDOW, "limits": {"visitor": ONE_VISITOR, "break_minutes": BREAK // 60},
                "steps": [{"seconds_ago": (this - s) * WINDOW, "answered": seen.get(s, (0, 0))[0],
                           "refused": seen.get(s, (0, 0))[1]} for s in range(this - STEPS + 1, this + 1)],
                "on_a_break": sum(end > now for end in list(self.breaks.values())), "known": len(self.known),
                "last": [{c.name: getattr(f, c.name) for c in models.Flood.__table__.columns} for f in db.scalars(
                    select(models.Flood).order_by(models.Flood.id.desc()).limit(5))]}


shield = Shield()


class Door:
    """Puts the shield in front of the bank. Plain ASGI, because that is the cheapest way to say no."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not config.SHIELD:
            return await self.app(scope, receive, send)
        headers = dict(scope["headers"])
        ip = client_info(Request(scope))[0]
        account = who_is_signed_in(headers)
        reason, wait, stranger = shield.refuse(ip, account, scope["path"])
        if reason:
            return await no(send, ip, reason, wait)
        shield.strangers_now += stranger
        try:
            if headers.get(b"content-length", b"0") != b"0" or b"transfer-encoding" in headers:
                body, problem = await read(receive, headers)
                if problem:
                    return await no(send, ip, problem)
                receive = again(body, receive)
            shield.count(ip, None)
            async with shield.line if stranger and scope["path"] in PASSWORD_WORK else nullcontext():
                await self.app(scope, receive, send)
        finally:
            shield.strangers_now -= stranger


def who_is_signed_in(headers: dict) -> str | None:
    """Only checks the signature, which takes microseconds. The API itself still checks everything."""
    kind, _, token = headers.get(b"authorization", b"").decode("latin-1").partition(" ")
    claims = security.read_token(token) if kind.lower() == "bearer" and token else None
    return claims["sub"] if claims else None


async def read(receive, headers: dict) -> tuple[bytes, str | None]:
    """The whole body, but never more than BODY bytes and never longer than BODY_SECONDS."""
    size = headers.get(b"content-length", b"0")
    if not size.isdigit() or int(size[:12]) > BODY:
        return b"", "big"
    body = b""
    try:
        async with asyncio.timeout(BODY_SECONDS):
            while True:
                message = await receive()
                body += message.get("body", b"")
                if len(body) > BODY:
                    return b"", "big"
                if message["type"] == "http.disconnect" or not message.get("more_body"):
                    return body, None
    except TimeoutError:
        return b"", "slow"


def again(body: bytes, receive):
    """Gives the body to the bank as if it had just arrived."""
    given = False

    async def inner():
        nonlocal given
        if given:
            return await receive()
        given = True
        return {"type": "http.request", "body": body, "more_body": False}
    return inner


async def no(send, ip: str, reason: str, wait: int = 0):
    shield.count(ip, reason)
    status, text = WHY[reason]
    body = json.dumps({"detail": text}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    if wait:
        headers.append((b"retry-after", str(wait).encode()))
    if reason in ("big", "slow"):
        headers.append((b"connection", b"close"))  # do not wait for the rest of it
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
