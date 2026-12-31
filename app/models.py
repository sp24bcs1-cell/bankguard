from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base


def utcnow() -> datetime:
    # SQLite drops the timezone, so we store plain UTC everywhere on purpose.
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(10), default="customer")  # customer or analyst
    # Money is whole paisa in an integer. Floats cannot store most decimals exactly.
    balance_paisa: Mapped[int] = mapped_column(Integer, default=10_000_000)  # Rs 100,000
    paused_by: Mapped[int | None] = mapped_column(Integer, nullable=True)  # the alert that paused this account's payments
    signed_out_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # logins from before this no longer count
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # analysts only: who is on duty?
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Event(Base):
    """Audit log. The detection engine is rebuilt from this table when the API starts."""

    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    event_type: Mapped[str] = mapped_column(String(30))
    username: Mapped[str] = mapped_column(String(50), index=True)
    ip: Mapped[str] = mapped_column(String(45))
    device: Mapped[str] = mapped_column(String(100), default="")
    country: Mapped[str] = mapped_column(String(50), default="")
    amount_paisa: Mapped[int | None] = mapped_column(Integer, nullable=True)
    payee: Mapped[str] = mapped_column(String(50), default="")
    risk: Mapped[float | None] = mapped_column(Float, nullable=True)
    session_id: Mapped[str] = mapped_column(String(16), default="", index=True)  # same as in Alert and Transfer
    # Many customers of a mobile network share one address. The provider can only tell them apart
    # with the port number and the exact second (RFC 6302).
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)


class Transfer(Base):
    __tablename__ = "transfers"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    sender: Mapped[str] = mapped_column(String(50), index=True)
    payee: Mapped[str] = mapped_column(String(50))
    amount_paisa: Mapped[int] = mapped_column(Integer)
    session_id: Mapped[str] = mapped_column(String(16), index=True)  # same as in Alert
    # processing, otp_required, frozen, completed, rejected, failed
    status: Mapped[str] = mapped_column(String(15))
    risk: Mapped[float] = mapped_column(Float)


class OtpChallenge(Base):
    __tablename__ = "otp_challenges"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # random, so it cannot be guessed
    username: Mapped[str] = mapped_column(String(50))
    purpose: Mapped[str] = mapped_column(String(10))  # login or transfer
    transfer_id: Mapped[int | None] = mapped_column(ForeignKey("transfers.id"), nullable=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    attempts_left: Mapped[int] = mapped_column(Integer, default=3)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    session_id: Mapped[str] = mapped_column(String(16), index=True)  # links it to its transfers
    username: Mapped[str] = mapped_column(String(50))
    ip: Mapped[str] = mapped_column(String(45))
    country: Mapped[str] = mapped_column(String(50), default="")
    device: Mapped[str] = mapped_column(String(100), default="")
    risk: Mapped[float] = mapped_column(Float)
    ml_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    rules: Mapped[list] = mapped_column(JSON, default=list)
    features: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(15), default="open")  # open, confirmed, false_alarm
    decided_by: Mapped[str] = mapped_column(String(50), default="")
    report: Mapped[str] = mapped_column(Text, default="")
    report_source: Mapped[str] = mapped_column(String(60), default="")
    shut_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # when the attacker was shut out (app/guard.py)
    shut_by: Mapped[str] = mapped_column(String(50), default="")  # "BankGuard" or the analyst
    shut_steps: Mapped[dict] = mapped_column(JSON, default=dict)


class BlockedAddress(Base):
    """An internet address that may not log in or pay for a while."""

    __tablename__ = "blocked_addresses"
    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(String(45), index=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"))
    until: Mapped[datetime] = mapped_column(DateTime)


class Flood(Base):
    """A time in which somebody sent far too many requests (app/shield.py). One line per flood, not per request."""

    __tablename__ = "floods"
    id: Mapped[int] = mapped_column(primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime)
    ended_at: Mapped[datetime] = mapped_column(DateTime)
    refused: Mapped[int] = mapped_column(Integer)   # requests that got no further than the shield
    visitors: Mapped[int] = mapped_column(Integer)  # addresses they came from
    peak: Mapped[int] = mapped_column(Integer)      # most refusals in 10 seconds
    busiest: Mapped[str] = mapped_column(String(45), default="")  # the address with the most refusals


class GuardSettings(Base):
    """One row: how long BankGuard waits for a person."""

    __tablename__ = "guard_settings"
    id: Mapped[int] = mapped_column(primary_key=True)
    closed: Mapped[bool] = mapped_column(Boolean, default=False)  # the bank is closed: do not wait at all
    wait_minutes: Mapped[int] = mapped_column(Integer, default=5)
