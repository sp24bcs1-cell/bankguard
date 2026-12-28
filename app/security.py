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
def create_token(username: str, session_start: int | None = None) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": username, "exp": now + timedelta(minutes=TOKEN_MINUTES),
                       "start": session_start or int(now.timestamp())}, SECRET_KEY, algorithm=ALGORITHM)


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
        self.lock = Lock()

    def retry_after(self, key: str) -> int:
        """0 means the request is allowed; otherwise the number of seconds to wait."""
        now = time.monotonic()
        with self.lock:
            if len(self.hits) > 10_000:  # forget idle keys so an attacker cannot fill the memory
                self.hits = defaultdict(deque, {k: v for k, v in self.hits.items()
                                                if v and v[-1] > now - self.seconds})
            window = self.hits[key]
            while window and window[0] <= now - self.seconds:
                window.popleft()
            if len(window) >= self.limit:
                return int(window[0] + self.seconds - now) + 1
            window.append(now)
            return 0


# Keyed by (IP, account), not by account alone: otherwise anyone could lock a customer out.
login_per_account = RateLimiter(limit=10, seconds=60)
login_per_ip = RateLimiter(limit=40, seconds=60)
register_per_ip = RateLimiter(limit=20, seconds=3600)
transfer_per_user = RateLimiter(limit=20, seconds=60)
