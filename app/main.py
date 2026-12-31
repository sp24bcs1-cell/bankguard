from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path as File
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from sqlalchemy import case, delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from detection.engine import SCORED
from detection.risk import MEDIUM
from simulator import desk
from . import clean, config, evidence, guard, models, origin, otp, report, schemas, security
from .database import SessionLocal, get_db, prepare_tables
from .monitor import client_info, monitor
from .shield import Door, shield


@asynccontextmanager
async def lifespan(_: FastAPI):
    prepare_tables()
    with SessionLocal() as db:
        monitor.start(db)
        shield.learn_customers(db)
    if monitor.detector is None:
        print("No trained model found: running on rules only. Train one with: python -m ml.train")
    watch = guard.Watch(shield.upkeep)
    if config.GUARD:
        watch.start()
    yield
    watch.stopping.set()


app = FastAPI(title="BankGuard Mock Bank", lifespan=lifespan)
bearer = HTTPBearer()

# Values in the address of a page are input, too. SQLite cannot store a longer number than this.
Number = Annotated[int, Path(ge=1, le=2**31 - 1)]
Name = Annotated[str, Path(max_length=50, pattern=schemas.SIMPLE_NAME)]


@app.exception_handler(RequestValidationError)
def validation_error(request: Request, exc: RequestValidationError):
    # The default reply repeats the rejected input, which could be a password.
    errors = [{"field": str(e["loc"][-1]), "problem": e["msg"]} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": errors})


# --- the bank's website -------------------------------------------------------------------
SITE = File(__file__).parent.parent / "bank_site"
app.mount("/site", StaticFiles(directory=SITE))
app.include_router(desk.router)  # answers 404 unless SIMULATION_MODE is on


@app.get("/", include_in_schema=False)
def website():
    return FileResponse(SITE / "index.html")


@app.middleware("http")
async def protect_website(request: Request, call_next):
    """The browser may only run this bank's own scripts and may not show the page inside another website."""
    answer = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/site/"):
        answer.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
        answer.headers["Cache-Control"] = "no-cache"  # ask for a newer version every time
    answer.headers["X-Content-Type-Options"] = "nosniff"
    return answer


app.add_middleware(Door)  # added last, so it is the first thing that a request meets


def limit(limiter: security.RateLimiter, key: str):
    wait = limiter.retry_after(key)
    if wait:
        raise HTTPException(429, "Too many requests. Please try again later.", headers={"Retry-After": str(wait)})


def refuse_blocked(db: Session, request: Request, event_type: str, username: str):
    """An address that BankGuard or an analyst blocked gets no further, and the try is written down."""
    if guard.is_blocked(db, client_info(request)[0]):
        monitor.record(db, event_type, username, request)
        raise HTTPException(403, "This connection is blocked. Please call the bank.")


# --- who is calling? ----------------------------------------------------------------------
def current_user(creds: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(get_db)):
    claims = security.read_token(creds.credentials)
    user = db.scalar(select(models.User).where(models.User.username == claims["sub"])) if claims else None
    if not user or (user.signed_out_at and claims["start"] <= user.signed_out_at.replace(tzinfo=timezone.utc).timestamp()):
        raise HTTPException(401, "Invalid or expired token")
    return user


def current_analyst(user: models.User = Depends(current_user)):
    if user.role != "analyst":
        raise HTTPException(403, "Analysts only")
    return user


# --- accounts -----------------------------------------------------------------------------
@app.post("/register", status_code=201)
def register(data: schemas.RegisterIn, request: Request, db: Session = Depends(get_db)):
    limit(security.register_per_ip, clean.visitor(client_info(request)[0]))
    refuse_blocked(db, request, "register_refused", data.username)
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
    ip = clean.visitor(client_info(request)[0])
    limit(security.login_per_ip, ip)
    limit(security.login_per_account, f"{ip}|{data.username}")
    refuse_blocked(db, request, "login_refused", data.username)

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
    if is_staff or result.band != "low" or user.paused_by:
        limit(security.code_sent_per_login, f"{ip}|{user.username}")
        return JSONResponse(status_code=202, content={
            "otp_required": True, "challenge_id": otp.create(db, user.username, "login")})
    monitor.record(db, "login_confirmed", user.username, request)
    return {"access_token": security.create_token(user.username), "token_type": "bearer"}  # nosec B105 (a token type, not a password)


@app.post("/login/otp")
def login_otp(data: schemas.OtpIn, request: Request, db: Session = Depends(get_db)):
    limit(security.code_try_per_ip, clean.visitor(client_info(request)[0]))
    challenge = otp.check(db, data.challenge_id, data.code, "login")
    if not challenge:
        raise HTTPException(401, "Invalid or expired code")
    monitor.record(db, "login_confirmed", challenge.username, request)
    seen(db, db.scalar(select(models.User).where(models.User.username == challenge.username)))
    return {"access_token": security.create_token(challenge.username), "token_type": "bearer"}  # nosec B105 (a token type, not a password)


def seen(db: Session, user: models.User):
    """An analyst just did something, so somebody is on duty (see app/guard.py)."""
    if user.role == "analyst":
        user.last_seen = models.utcnow()
        db.commit()


@app.post("/session/extend")
def extend_session(creds: HTTPAuthorizationCredentials = Depends(bearer), user: models.User = Depends(current_user),
                   db: Session = Depends(get_db)):
    token = security.extend_token(creds.credentials)
    if not token:
        raise HTTPException(401, "Please log in again")
    seen(db, user)
    return {"access_token": token}


@app.post("/logout")
def logout(user: models.User = Depends(current_user), db: Session = Depends(get_db)):
    """End every login of this person. Without this, a copied token would work until it expires."""
    user.signed_out_at, user.last_seen = models.utcnow(), None
    db.commit()
    return {"message": "Signed out"}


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
    refuse_blocked(db, request, "transfer_refused", user.username)
    if user.paused_by:
        monitor.record(db, "transfer_refused", user.username, request, data.amount_paisa, data.payee)
        raise HTTPException(423, "Payments are paused for your safety. Please call the bank.")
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


@app.get("/transfers")
def my_transfers(user: models.User = Depends(current_user), db: Session = Depends(get_db)):
    """The payments of this customer. The risk score stays inside the bank: a thief could learn from it."""
    transfer = models.Transfer
    rows = db.scalars(select(transfer).where(transfer.sender == user.username).order_by(transfer.id.desc()).limit(50))
    return [{"id": t.id, "payee": t.payee, "amount_paisa": t.amount_paisa, "status": t.status,
             "created_at": t.created_at} for t in rows]


def finish(db: Session, transfer: models.Transfer, request: Request):
    if not execute(db, transfer):
        raise HTTPException(400, "Not enough money")
    monitor.record(db, "transfer_completed", transfer.sender, request, transfer.amount_paisa, transfer.payee)
    return {"transfer_id": transfer.id, "status": "completed"}


@app.post("/transfers/otp")
def transfer_otp(data: schemas.OtpIn, request: Request,
                 user: models.User = Depends(current_user), db: Session = Depends(get_db)):
    limit(security.code_try_per_ip, clean.visitor(client_info(request)[0]))
    challenge = otp.check(db, data.challenge_id, data.code, "transfer")
    if not challenge or challenge.username != user.username:
        raise HTTPException(401, "Invalid or expired code")
    if user.paused_by or not claim(db, challenge.transfer_id, "otp_required"):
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
        "acted_alone": db.scalar(select(func.count()).where(alert.shut_by == guard.MYSELF, alert.created_at >= since)),
        "guard": guard.overview(db), "flood": shield.overview(db)["flood"],
        "stopped_paisa": db.scalar(select(money("rejected")).where(transfer.created_at >= since)),
        "held_paisa": db.scalar(select(money("frozen")))}


@app.post("/alerts/{alert_id}/report")
def make_report(alert_id: Number, analyst: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    limit(security.report_per_analyst, analyst.username)
    alert = get_alert(db, alert_id)
    alert.report, alert.report_source = report.write_report(alert, session_transfers(db, alert))
    db.commit()
    return {"report": alert.report, "source": alert.report_source}


@app.post("/alerts/{alert_id}/decision")
def decide(alert_id: Number, data: schemas.DecisionIn, request: Request,
           analyst: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    """The human decision. False alarm releases a frozen transfer and gives the account back. A confirmed
    attack rejects the transfer and shuts the attacker out, if BankGuard has not done that already."""
    seen(db, analyst)
    alert = get_alert(db, alert_id)
    real = data.decision == "confirm_attack"
    done = db.execute(update(models.Alert).where(models.Alert.id == alert_id, models.Alert.status == "open")
                      .values(status="confirmed" if real else "false_alarm", decided_by=analyst.username))
    db.commit()
    if done.rowcount == 0:
        raise HTTPException(409, "This alert was already decided")
    if real:
        guard.shut_out(db, alert_id, analyst.username)
    else:
        with guard.lock:  # wait if BankGuard is acting on this case at this very moment
            guard.undo(db, alert)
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


@app.get("/alerts/{alert_id}/origin")
def where_from(alert_id: Number, _: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    return origin.trace(db, get_alert(db, alert_id))


@app.get("/alerts/{alert_id}/evidence")
def get_evidence(alert_id: Number, request: Request, analyst: models.User = Depends(current_analyst),
                 db: Session = Depends(get_db)):
    """A ZIP for the authorities. It holds names and addresses, so every download is written down."""
    limit(security.evidence_per_analyst, analyst.username)
    alert = get_alert(db, alert_id)
    seen(db, analyst)
    content = evidence.pack(db, alert, session_transfers(db, alert), analyst.username)
    monitor.record(db, "evidence_exported", analyst.username, request)
    return Response(content, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="bankguard-case-{alert_id}.zip"'})


# --- protection against floods ------------------------------------------------------------
@app.get("/shield")
def shield_state(_: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    return shield.overview(db)


# --- protection when nobody is there ------------------------------------------------------
@app.get("/guard")
def guard_state(_: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    return guard.overview(db)


@app.put("/guard")
def change_guard(data: schemas.GuardIn, request: Request, analyst: models.User = Depends(current_analyst),
                 db: Session = Depends(get_db)):
    row = guard.settings(db)
    row.closed, row.wait_minutes = data.closed, data.wait_minutes
    seen(db, analyst)
    monitor.record(db, "guard_closed" if data.closed else "guard_open", analyst.username, request)
    return guard.overview(db)


@app.post("/accounts/{username}/resume")
def resume_account(username: Name, analyst: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    """After the customer proved who they are and chose a new password."""
    user = db.scalar(select(models.User).where(models.User.username == username, models.User.paused_by.is_not(None)))
    if not user:
        raise HTTPException(404, "This account is not paused")
    seen(db, analyst)
    guard.give_back(db, user)
    db.commit()
    return guard.overview(db)


@app.post("/blocked/{block_id}/remove")
def unblock(block_id: Number, analyst: models.User = Depends(current_analyst), db: Session = Depends(get_db)):
    block = db.get(models.BlockedAddress, block_id)
    if not block:
        raise HTTPException(404, "This address is not blocked")
    seen(db, analyst)
    db.execute(delete(models.BlockedAddress).where(models.BlockedAddress.ip == block.ip))
    db.commit()
    return guard.overview(db)
