from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text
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
    risk: Mapped[float] = mapped_column(Float)
    ml_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    rules: Mapped[list] = mapped_column(JSON, default=list)
    features: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(15), default="open")  # open, confirmed, false_alarm
    decided_by: Mapped[str] = mapped_column(String(50), default="")
    report: Mapped[str] = mapped_column(Text, default="")
    report_source: Mapped[str] = mapped_column(String(60), default="")
