"""One-time codes for step-up authentication."""
from datetime import timedelta
import hmac
import secrets

from sqlalchemy import update
from sqlalchemy.orm import Session

from . import config, models, security

OTP_MINUTES = 5


def send_message(to: str, text: str):
    """There is no SMS provider in this project, so every 'phone' is the server's own window."""
    if config.SIMULATION_MODE:
        print(f"[SMS to {to}] {text}", flush=True)


def send_code(username: str, code: str):
    if config.SIMULATION_MODE:
        send_message(username, f"Your BankGuard code is {code}")
    else:  # never show the code itself here
        print("A one-time code was made but cannot be delivered: SIMULATION_MODE is not 1 in .env", flush=True)


def create(db: Session, username: str, purpose: str, transfer_id: int | None = None) -> str:
    code, challenge_id = security.new_otp(), secrets.token_urlsafe(16)
    db.add(models.OtpChallenge(id=challenge_id, username=username, purpose=purpose, transfer_id=transfer_id,
                               code_hash=security.hash_otp(challenge_id, code),
                               expires_at=models.utcnow() + timedelta(minutes=OTP_MINUTES)))
    db.commit()
    send_code(username, code)
    return challenge_id


def check(db: Session, challenge_id: str, code: str, purpose: str) -> models.OtpChallenge | None:
    """Three tries, five minutes, one use. Returns the challenge when the code is right."""
    c = db.get(models.OtpChallenge, challenge_id)
    if c is None or c.purpose != purpose or c.expires_at < models.utcnow():
        return None
    # Take one try in a single database step, so parallel requests cannot get extra guesses.
    took = db.execute(update(models.OtpChallenge)
                      .where(models.OtpChallenge.id == challenge_id, models.OtpChallenge.attempts_left > 0)
                      .values(attempts_left=models.OtpChallenge.attempts_left - 1))
    db.commit()
    # compare_digest takes the same time whether the first or the last character is wrong.
    if took.rowcount == 0 or not hmac.compare_digest(c.code_hash, security.hash_otp(challenge_id, code)):
        return None
    used = db.execute(update(models.OtpChallenge)
                      .where(models.OtpChallenge.id == challenge_id, models.OtpChallenge.code_hash != "used")
                      .values(code_hash="used", attempts_left=0))
    db.commit()
    return c if used.rowcount == 1 else None
