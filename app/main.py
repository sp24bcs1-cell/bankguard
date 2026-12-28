from contextlib import asynccontextmanager
from datetime import datetime, timedelta

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import case, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from detection.engine import SCORED
from detection.risk import MEDIUM
from . import models, otp, report, schemas, security
from .database import Base, SessionLocal, engine, get_db
from .monitor import client_info, monitor


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        monitor.start(db)
    if monitor.detector is None:
        print("No trained model found: running on rules only. Train one with: python -m ml.train")
    yield


app = FastAPI(title="BankGuard Mock Bank", lifespan=lifespan)
bearer = HTTPBearer()


@app.exception_handler(RequestValidationError)
def validation_error(request: Request, exc: RequestValidationError):
    # The default reply repeats the rejected input, which could be a password.
    errors = [{"field": str(e["loc"][-1]), "problem": e["msg"]} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": errors})


def limit(limiter: security.RateLimiter, key: str):
    wait = limiter.retry_after(key)
    if wait:
        raise HTTPException(429, "Too many requests. Please try again later.", headers={"Retry-After": str(wait)})


# --- who is calling? ----------------------------------------------------------------------
def current_user(creds: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(get_db)):
    claims = security.read_token(creds.credentials)
    user = db.scalar(select(models.User).where(models.User.username == claims["sub"])) if claims else None
    if not user:
        raise HTTPException(401, "Invalid or expired token")
    return user


def current_analyst(user: models.User = Depends(current_user)):
    if user.role != "analyst":
        raise HTTPException(403, "Analysts only")
    return user


# --- accounts -----------------------------------------------------------------------------
@app.post("/register", status_code=201)
def register(data: schemas.RegisterIn, request: Request, db: Session = Depends(get_db)):
    limit(security.register_per_ip, client_info(request)[0])
    if db.scalar(select(models.User).where(models.User.username == data.username)):
        raise HTTPException(409, "Username already taken")
    db.add(models.User(username=data.username, password_hash=security.hash_password(data.password)))
    try:
        monitor.record(db, "register", data.username, request)  # commits the user and the event together
    except IntegrityError:  # someone else took the name a moment ago
        db.rollback()
        raise HTTPException(409, "Username already taken")
    return {"message": "Account created"}


def staff_locked(db: Session, username: str) -> bool:
    """PCI DSS 8.3.4 for staff accounts: 10 wrong passwords lock the account for 30 minutes.

    Customers are not locked, or anyone could shut them out by typing wrong passwords. They are
    protected by the rate limits, the brute-force rule and the one-time code instead.
    """
    event = models.Event
    last_login = db.scalar(select(func.max(event.timestamp)).where(
        event.username == username, event.event_type == "login_confirmed")) or datetime.min
    failures = db.scalars(select(event.timestamp).where(
        event.username == username, event.event_type == "login_failed", event.timestamp > last_login)
        .order_by(event.timestamp.desc()).limit(10)).all()
    return len(failures) == 10 and models.utcnow() - failures[0] < timedelta(minutes=30)


@app.post("/login")
def login(data: schemas.LoginIn, request: Request, db: Session = Depends(get_db)):
    ip = client_info(request)[0]
    limit(security.login_per_ip, ip)
    limit(security.login_per_account, f"{ip}|{data.username}")

    user = db.scalar(select(models.User).where(models.User.username == data.username))
    is_staff = user is not None and user.role == "analyst"
    if is_staff and staff_locked(db, user.username):
        raise HTTPException(429, "Too many requests. Please try again later.")
    hashed = user.password_hash if user else security.DUMMY_HASH
    ok = security.verify_password(data.password, hashed) and user is not None
    result = monitor.record(db, "login_success" if ok else "login_failed", data.username, request)
    if not ok:
        raise HTTPException(401, "Invalid username or password")

    # A risky login is never simply blocked: that would let an attacker lock out real customers.
    # The person has to prove who they are with a one-time code instead. Staff always need one (PCI
    # DSS 8.4), because an analyst can release frozen money.
    if is_staff or result.band != "low":
        return JSONResponse(status_code=202, content={
            "otp_required": True, "challenge_id": otp.create(db, user.username, "login")})
    monitor.record(db, "login_confirmed", user.username, request)
    return {"access_token": security.create_token(user.username), "token_type": "bearer"}  # nosec B105 (a token type, not a password)


@app.post("/login/otp")
def login_otp(data: schemas.OtpIn, request: Request, db: Session = Depends(get_db)):
    challenge = otp.check(db, data.challenge_id, data.code, "login")
    if not challenge:
        raise HTTPException(401, "Invalid or expired code")
    monitor.record(db, "login_confirmed", challenge.username, request)
    return {"access_token": security.create_token(challenge.username), "token_type": "bearer"}  # nosec B105 (a token type, not a password)


@app.post("/session/extend")
def extend_session(creds: HTTPAuthorizationCredentials = Depends(bearer), _: models.User = Depends(current_user)):
    token = security.extend_token(creds.credentials)
    if not token:
        raise HTTPException(401, "Please log in again")
    return {"access_token": token}


@app.get("/me")
def me(user: models.User = Depends(current_user)):
    return {"username": user.username, "role": user.role, "balance_paisa": user.balance_paisa}


# --- transfers ----------------------------------------------------------------------------
def execute(db: Session, transfer: models.Transfer) -> bool:
    """Move the money. The balance check and the deduction are one database step, so two
    transfers at the same moment cannot spend the same money twice."""
    paid = db.execute(update(models.User)
                      .where(models.User.username == transfer.sender,
                             models.User.balance_paisa >= transfer.amount_paisa)
                      .values(balance_paisa=models.User.balance_paisa - transfer.amount_paisa))
    if paid.rowcount == 0:
        transfer.status = "failed"
        db.commit()
        return False
    db.execute(update(models.User).where(models.User.username == transfer.payee)
               .values(balance_paisa=models.User.balance_paisa + transfer.amount_paisa))
    transfer.status = "completed"
    db.commit()
    return True


def claim(db: Session, transfer_id: int, old_status: str) -> bool:
    """Take a waiting transfer for processing. Only one request can win, so it is paid once."""
    done = db.execute(update(models.Transfer)
                      .where(models.Transfer.id == transfer_id, models.Transfer.status == old_status)
                      .values(status="processing"))
    db.commit()
    return done.rowcount == 1


@app.post("/transfers")
def create_transfer(data: schemas.TransferIn, request: Request,
                    user: models.User = Depends(current_user), db: Session = Depends(get_db)):
    limit(security.transfer_per_user, user.username)
    if data.payee == user.username:
        raise HTTPException(400, "You cannot pay yourself")
    if not db.scalar(select(models.User).where(models.User.username == data.payee,
                                               models.User.role == "customer")):
        raise HTTPException(404, "Payee not found")
    if user.balance_paisa < data.amount_paisa:
        raise HTTPException(400, "Not enough money")

    result = monitor.record(db, "transfer_requested", user.username, request, data.amount_paisa, data.payee)
    status = {"low": "processing", "medium": "otp_required", "high": "frozen"}[result.band]
    transfer = models.Transfer(sender=user.username, payee=data.payee, amount_paisa=data.amount_paisa,
                               status=status, risk=result.risk, session_id=result.session_id)
    db.add(transfer)
    db.commit()

    if status == "frozen":
        return JSONResponse(status_code=202, content={
            "transfer_id": transfer.id, "status": "frozen", "message": "Held for a security review"})
    if status == "otp_required":
        return JSONResponse(status_code=202, content={
            "transfer_id": transfer.id, "status": "otp_required",
            "challenge_id": otp.create(db, user.username, "transfer", transfer.id)})
    return finish(db, transfer, request)


def finish(db: Session, transfer: models.Transfer, request: Request):
    if not execute(db, transfer):
        raise HTTPException(400, "Not enough money")
    monitor.record(db, "transfer_completed", transfer.sender, request, transfer.amount_paisa, transfer.payee)
    return {"transfer_id": transfer.id, "status": "completed"}


@app.post("/transfers/otp")
def transfer_otp(data: schemas.OtpIn, request: Request,
                 user: models.User = Depends(current_user), db: Session = Depends(get_db)):
    challenge = otp.check(db, data.challenge_id, data.code, "transfer")
    if not challenge or challenge.username != user.username:
        raise HTTPException(401, "Invalid or expired code")
    if not claim(db, challenge.transfer_id, "otp_required"):
        raise HTTPException(409, "This transfer was already handled")
    return finish(db, db.get(models.Transfer, challenge.transfer_id), request)


# --- analyst ------------------------------------------------------------------------------
def session_transfers(db: Session, alert: models.Alert) -> list[models.Transfer]:
    return list(db.scalars(select(models.Transfer).where(models.Transfer.session_id == alert.session_id)))


def as_dict(row) -> dict:
    return {c.name: getattr(row, c.name) for c in row.__table__.columns}


def get_alert(db: Session, alert_id: int) -> models.Alert:
    alert = db.get(models.Alert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    return alert


@app.get("/alerts")
def list_alerts(_: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    alerts = db.scalars(select(models.Alert).order_by(models.Alert.id.desc()).limit(200)).all()
    return [as_dict(a) | {"transfers": [as_dict(t) for t in session_transfers(db, a)]} for a in alerts]


@app.get("/stats")
def stats(_: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    """The numbers on the overview page. Everything covers the last 30 days, except what is still open."""
    since = models.utcnow() - timedelta(days=30)
    event, transfer, alert = models.Event, models.Transfer, models.Alert
    recent = event.timestamp >= since

    def flagged():
        return func.coalesce(func.sum(case((event.risk >= MEDIUM, 1), else_=0)), 0)

    def money(status):
        return func.coalesce(func.sum(case((transfer.status == status, transfer.amount_paisa), else_=0)), 0)

    hour = func.strftime("%Y-%m-%dT%H:00", event.timestamp)
    hours = db.execute(select(hour, func.count(), flagged()).where(recent, event.event_type.in_(SCORED))
                       .group_by(hour).order_by(hour)).all()
    # Right password or a payment order: did it go straight through, or was a code or an analyst needed?
    served, checked = db.execute(select(func.count(), flagged()).where(
        recent, event.event_type.in_(["login_success", "transfer_requested"]))).one()
    decided = dict(db.execute(select(alert.status, func.count()).where(alert.created_at >= since)
                              .group_by(alert.status)).all())
    return {
        "hours": [{"hour": h, "total": total, "suspicious": suspicious} for h, total, suspicious in hours],
        "served": served, "extra_check": checked,
        "confirmed": decided.get("confirmed", 0), "false_alarms": decided.get("false_alarm", 0),
        "open": db.scalar(select(func.count()).where(alert.status == "open")),
        "stopped_paisa": db.scalar(select(money("rejected")).where(transfer.created_at >= since)),
        "held_paisa": db.scalar(select(money("frozen")))}


@app.post("/alerts/{alert_id}/report")
def make_report(alert_id: int, _: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    alert = get_alert(db, alert_id)
    alert.report, alert.report_source = report.write_report(alert, session_transfers(db, alert))
    db.commit()
    return {"report": alert.report, "source": alert.report_source}


@app.post("/alerts/{alert_id}/decision")
def decide(alert_id: int, data: schemas.DecisionIn, request: Request,
           analyst: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    """The human decision. False alarm releases a frozen transfer, a confirmed attack rejects it."""
    alert = get_alert(db, alert_id)
    real = data.decision == "confirm_attack"
    done = db.execute(update(models.Alert).where(models.Alert.id == alert_id, models.Alert.status == "open")
                      .values(status="confirmed" if real else "false_alarm", decided_by=analyst.username))
    db.commit()
    if done.rowcount == 0:
        raise HTTPException(409, "This alert was already decided")
    outcome = []
    for t in session_transfers(db, alert):  # one attack can freeze several transfers
        if not claim(db, t.id, "frozen"):
            continue
        if real:
            t.status = "rejected"
            db.commit()
        elif execute(db, t):
            monitor.record(db, "transfer_completed", t.sender, request, t.amount_paisa, t.payee)
        outcome.append({"transfer_id": t.id, "status": t.status})
    monitor.record(db, f"analyst_{alert.status}", alert.username, request)
    return {"alert_id": alert_id, "status": alert.status, "transfers": outcome}
