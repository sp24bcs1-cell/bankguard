import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock

import bcrypt
import jwt

from .config import SECRET_KEY

ALGORITHM = "HS256"
TOKEN_MINUTES = 15   # PCI DSS 8.2.8: staff must log in again after at most 15 idle minutes
SESSION_HOURS = 8    # even someone who never stops working logs in again after one shift


# --- passwords ---------------------------------------------------------------
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode())


# Checked when the username does not exist, so both cases take the same time.
DUMMY_HASH = hash_password(secrets.token_hex(16))


# --- login tokens ------------------------------------------------------------
def create_token(username: str, session_start: float | None = None) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": username, "exp": now + timedelta(minutes=TOKEN_MINUTES),
                       "start": session_start or now.timestamp()}, SECRET_KEY, algorithm=ALGORITHM)


def read_token(token: str) -> dict | None:
    try:
        # Naming the algorithm ourselves stops the "alg: none" trick.
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"require": ["exp", "sub", "start"]})
    except jwt.PyJWTError:
        return None


def extend_token(token: str) -> str | None:
    """A new 15 minutes for someone who is still working. The start of the session never moves."""
    claims = read_token(token)
    if not claims or time.time() - claims["start"] > SESSION_HOURS * 3600:
        return None
    return create_token(claims["sub"], claims["start"])


# --- one-time codes ----------------------------------------------------------
def new_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(challenge_id: str, code: str) -> str:
    # A plain hash of 6 digits is reversed in a second by trying all of them. Mixing in
    # SECRET_KEY means a stolen database alone is not enough.
    return hmac.new(SECRET_KEY.encode(), f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()


# --- rate limiting -----------------------------------------------------------
class RateLimiter:
    """Sliding window: at most `limit` hits per `seconds` for each key. In memory, one process."""

    def __init__(self, limit: int, seconds: int):
        self.limit, self.seconds = limit, seconds
        self.hits: dict[str, deque] = defaultdict(deque)
        self.cleaned = time.monotonic()
        self.lock = Lock()

    def _wait(self, key: str, now: float) -> int:
        window = self.hits.get(key)
        while window and window[0] <= now - self.seconds:
            window.popleft()
        return int(window[0] + self.seconds - now) + 1 if window and len(window) >= self.limit else 0

    def _hit(self, key: str, now: float):
        # Forget idle keys, so an attacker cannot fill the memory. Not at every request, or the
        # cleaning itself would be so much work that it helps the attacker.
        if len(self.hits) > 10_000 and now - self.cleaned > min(self.seconds, 60):
            self.hits = defaultdict(deque, {k: v for k, v in self.hits.items() if v and v[-1] > now - self.seconds})
            self.cleaned = now
        self.hits[key].append(now)

    def wait(self, key: str) -> int:
        """Only looks: 0 means one more is allowed, otherwise the number of seconds to wait."""
        with self.lock:
            return self._wait(key, time.monotonic())

    def hit(self, key: str):
        """Only counts."""
        with self.lock:
            self._hit(key, time.monotonic())

    def retry_after(self, key: str) -> int:
        """Looks and counts in one step. 0 means the request is allowed."""
        now = time.monotonic()
        with self.lock:
            seconds = self._wait(key, now)
            if not seconds:
                self._hit(key, now)
            return seconds


# Keyed by (IP, account), not by account alone: otherwise anyone could lock a customer out.
login_per_account = RateLimiter(limit=10, seconds=60)
login_per_ip = RateLimiter(limit=40, seconds=60)
register_per_ip = RateLimiter(limit=20, seconds=3600)
transfer_per_user = RateLimiter(limit=20, seconds=60)
code_try_per_ip = RateLimiter(limit=15, seconds=60)     # typing one-time codes
code_sent_per_login = RateLimiter(limit=10, seconds=600)  # a real SMS costs money and disturbs the customer
report_per_analyst = RateLimiter(limit=6, seconds=60)   # the free AI service allows 10 requests a minute
evidence_per_analyst = RateLimiter(limit=20, seconds=60)
# On top of these, app/shield.py limits every request, also the ones without a limit of their own.
ALL_LIMITS = (login_per_account, login_per_ip, register_per_ip, transfer_per_user, code_try_per_ip, code_sent_per_login,
              report_per_analyst, evidence_per_analyst)
