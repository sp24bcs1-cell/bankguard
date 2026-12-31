"""What BankGuard does when a person is needed but nobody answers.

A risky payment is put on hold in the same second, day and night, so no money leaves while the case
waits. But a thief who is still logged in can keep trying. So if a critical case gets no answer in
time, BankGuard shuts the attacker out by itself. The degrees:

    risk  0-39   let it through
    risk 40-69   ask for a one-time code
    risk 70-89   hold the payment and wait for a person, however long it takes
    risk 90-100  the same, and if nobody answers in time: shut the attacker out

"In time" is a setting (5 minutes). When no analyst is on duty, BankGuard does not wait at all.

Two limits on purpose. Everything it does alone can be undone with one click, because about 1 in 600
honest visits also reaches 90 (see results/night_watch.csv). And it never releases money: that would be
a mistake nobody can undo. The decision is made by the rules and the three models, never by the
language model that writes reports.
"""
from collections import defaultdict
from datetime import timedelta
from threading import Event as Signal, Lock, Thread

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from detection.risk import CRITICAL
from . import models, otp
from .database import SessionLocal

ON_DUTY = timedelta(minutes=15)      # an analyst who did nothing for this long is signed out anyway
BLOCK = timedelta(hours=24)          # addresses change hands, so no block lasts for ever
CHECK_EVERY = 3                      # seconds
AT_HOME = 3                          # days with a login from one address before it counts as the customer's own
MYSELF = "BankGuard"

lock = Lock()  # an analyst's decision and the automatic check must not work on one case at the same moment


# --- is anybody there? --------------------------------------------------------------------
def settings(db: Session) -> models.GuardSettings:
    row = db.get(models.GuardSettings, 1)
    if row is None:
        row = models.GuardSettings(id=1, closed=False, wait_minutes=5)
        db.add(row)
        db.commit()
    return row


def on_duty(db: Session) -> list[str]:
    return list(db.scalars(select(models.User.username).where(
        models.User.role == "analyst", models.User.last_seen > models.utcnow() - ON_DUTY)))


def patience(db: Session) -> timedelta:
    """How long a critical case may wait for a person right now."""
    s = settings(db)
    return timedelta(0) if s.closed or not on_duty(db) else timedelta(minutes=s.wait_minutes)


def sweep(db: Session) -> list[int]:
    """Shut out the attacker in every critical case that waited too long. Returns the case numbers."""
    late = models.utcnow() - patience(db)
    due = db.scalars(select(models.Alert.id).where(
        models.Alert.status == "open", models.Alert.risk >= CRITICAL, models.Alert.shut_at.is_(None),
        models.Alert.created_at <= late)).all()
    return [i for i in due if shut_out(db, i, MYSELF, only_open=True)]


class Watch(Thread):
    """Calls sweep() every few seconds for as long as the bank runs."""

    def __init__(self, *also):
        super().__init__(daemon=True, name="guard")
        self.stopping, self.jobs = Signal(), [sweep, *also]

    def run(self):
        while not self.stopping.wait(CHECK_EVERY):
            try:
                with SessionLocal() as db:
                    for job in self.jobs:
                        job(db)
            except Exception as error:  # one failed round must not leave the bank unguarded
                print(f"[Guard] {type(error).__name__}, trying again", flush=True)


# --- shutting the attacker out ------------------------------------------------------------
def session_events(db: Session, alert: models.Alert) -> list[models.Event]:
    return list(db.scalars(select(models.Event).where(models.Event.session_id == alert.session_id)
                           .order_by(models.Event.timestamp, models.Event.id)))


def entered(db: Session, events: list[models.Event]) -> list[models.User]:
    """Customers whose account the visitor really got into (right password).

    Accounts with only wrong passwords stay open. Otherwise anyone could lock a stranger out of
    their bank by typing nonsense.
    """
    names = {e.username for e in events if e.event_type in ("login_success", "login_confirmed", "transfer_requested")}
    return list(db.scalars(select(models.User).where(models.User.username.in_(names), models.User.role == "customer")))


def used_before(db: Session, events: list[models.Event]) -> bool:
    """Did a customer of this visit log in from this address on several days before? Then it is probably
    their own home, and blocking it would hit the victim. Once is not enough: that could have been the
    thief on an earlier day."""
    first, event = events[0], models.Event
    return db.scalar(select(event.username).where(
        event.ip == first.ip, event.event_type == "login_confirmed", event.timestamp < first.timestamp,
        event.username.in_({e.username for e in events})).group_by(event.username)
        .having(func.count(func.distinct(func.date(event.timestamp))) >= AT_HOME).limit(1)) is not None


def shut_out(db: Session, alert_id: int, by: str, only_open: bool = False) -> bool:
    """Pause the payments of the accounts that were entered, end their logins, and block the address."""
    now, mine = models.utcnow(), [models.Alert.id == alert_id, models.Alert.shut_at.is_(None)]
    with lock:
        if only_open:
            mine.append(models.Alert.status == "open")
        if db.execute(update(models.Alert).where(*mine).values(shut_at=now, shut_by=by)).rowcount == 0:
            db.rollback()
            return False
        alert = db.get(models.Alert, alert_id, populate_existing=True)
        events = session_events(db, alert)
        customers = entered(db, events) if events else []
        for user in customers:
            user.signed_out_at = now
            user.paused_by = user.paused_by or alert.id
        # Payments that still waited for a code: the thief may be holding the customer's phone.
        db.execute(update(models.Transfer).where(models.Transfer.session_id == alert.session_id,
                                                 models.Transfer.status == "otp_required").values(status="frozen"))
        own_home = bool(events) and used_before(db, events)
        if events and not own_home:
            db.add(models.BlockedAddress(ip=alert.ip, alert_id=alert.id, until=now + BLOCK))
        alert.shut_steps = {"paused": sorted(u.username for u in customers),
                            "blocked": "" if own_home or not events else alert.ip, "own_address": own_home}
        for user in customers:
            db.add(models.Event(event_type="payments_paused", username=user.username, ip="", timestamp=now))
        db.commit()
    for user in customers:
        otp.send_message(user.username, "We saw a visit to your account that does not look like you. Your money is "
                                        "safe and payments are paused. Call the number on your bank card.")
    if by == MYSELF:
        otp.send_message("the bank's duty phone", f"Nobody answered case {alert_id}, so BankGuard shut the "
                                                  "visitor out. Please check it when you are back.")
    return True


# --- and undoing it -----------------------------------------------------------------------
def undo(db: Session, alert: models.Alert):
    """It was a false alarm: give everything back."""
    for user in db.scalars(select(models.User).where(models.User.paused_by == alert.id)):
        give_back(db, user)
    for block in db.scalars(select(models.BlockedAddress).where(models.BlockedAddress.alert_id == alert.id)):
        db.delete(block)
    db.commit()


def give_back(db: Session, user: models.User):
    user.paused_by = None
    db.add(models.Event(event_type="payments_resumed", username=user.username, ip="", timestamp=models.utcnow()))
    otp.send_message(user.username, "You can use your account for payments again. Sorry for the trouble.")


# --- used by the API ----------------------------------------------------------------------
def is_blocked(db: Session, ip: str) -> bool:
    return db.scalar(select(models.BlockedAddress.id).where(
        models.BlockedAddress.ip == ip, models.BlockedAddress.until > models.utcnow()).limit(1)) is not None


def overview(db: Session) -> dict:
    s, names = settings(db), on_duty(db)
    blocks = defaultdict(list)
    for b in db.scalars(select(models.BlockedAddress).where(models.BlockedAddress.until > models.utcnow())
                        .order_by(models.BlockedAddress.id.desc())):
        blocks[b.ip].append(b)
    return {"closed": s.closed, "wait_minutes": s.wait_minutes, "on_duty": names,
            "waits": not s.closed and bool(names),
            "paused": [{"username": u.username, "alert_id": u.paused_by} for u in db.scalars(
                select(models.User).where(models.User.paused_by.is_not(None)).order_by(models.User.username))],
            "blocked": [{"id": b[0].id, "ip": ip, "alert_id": b[0].alert_id, "until": b[0].until}
                        for ip, b in blocks.items()]}
