"""Connects the API to the detection engine: log the event, score it, raise an alert if needed."""
from dataclasses import dataclass
from threading import Lock

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from detection import ml
from detection.engine import Engine, Ev
from detection.geo import COUNTRIES
from detection.risk import band, risk_score
from . import clean, config, models

FIELDS = ("timestamp", "event_type", "username", "ip", "device", "country", "amount_paisa", "payee")


@dataclass
class Assessment:
    risk: float
    band: str
    session_id: str


def client_info(request: Request) -> tuple[str, str, str]:
    ip = request.client.host if request.client else "unknown"
    device = request.headers.get("user-agent", "")
    country = ""
    if config.SIMULATION_MODE:
        # Only for our simulator: headers let it pretend to be other IPs, devices and countries.
        ip = clean.address(request.headers.get("x-client-ip", "")) or ip
        device = request.headers.get("x-device", device)
        country = request.headers.get("x-country", "")
    # SQLite does not enforce String(45), so cut here. Unknown countries become "".
    return ip[:45], clean.line(device, 100), country if country in COUNTRIES else ""


def client_port(request: Request) -> int | None:
    port = request.client.port if request.client else None
    if config.SIMULATION_MODE and request.headers.get("x-client-port", "").isdigit():
        port = min(int(request.headers["x-client-port"]), 65535)
    return port


class Monitor:
    def __init__(self):
        self.engine = Engine()
        self.detector = None
        self.lock = Lock()  # FastAPI runs requests in parallel threads

    def start(self, db: Session):
        """Load the model and rebuild every customer's history from the audit log."""
        self.detector = ml.load()
        self.engine = Engine()
        for row in db.scalars(select(models.Event).order_by(models.Event.timestamp, models.Event.id)):
            self.engine.observe(Ev(**{f: getattr(row, f) for f in FIELDS}))

    def record(self, db: Session, event_type: str, username: str, request: Request,
               amount_paisa: int | None = None, payee: str = "") -> Assessment | None:
        """Write one event to the audit log. Logins and transfers also get a risk score."""
        e = Ev(models.utcnow(), event_type, username, *client_info(request), amount_paisa, payee)
        # One event at a time, so two parallel requests cannot open two alerts for one attack.
        with self.lock:
            result = self.ingest(db, e, client_port(request))
            db.commit()
        return result

    def ingest(self, db: Session, e: Ev, port: int | None = None) -> Assessment | None:
        """Log and score one event. The demo history is written with this too (simulator/seed_demo.py)."""
        event = models.Event(**e.__dict__, port=port)
        db.add(event)
        verdict = self.engine.observe(e)
        event.session_id = verdict.session_id if verdict else self.engine.session_of(e)
        return self._assess(db, event, verdict) if verdict else None

    def _assess(self, db: Session, event: models.Event, verdict) -> Assessment:
        if self.detector:
            event.risk, ml_score = self.detector.risk(verdict.rules, verdict.features)
        else:
            event.risk, ml_score = risk_score(verdict.rules, None), None
        result = Assessment(event.risk, band(event.risk), verdict.session_id)
        if result.band == "high":
            self._alert(db, verdict, event, event.risk, ml_score)
        return result

    @staticmethod
    def _alert(db, verdict, event, risk, ml_score):
        """One open alert per attack session, updated as it grows: 500 guesses, not 500 alerts."""
        alert = db.scalar(select(models.Alert).where(models.Alert.session_id == verdict.session_id,
                                                     models.Alert.status == "open"))
        if alert is None:
            alert = models.Alert(created_at=event.timestamp, session_id=verdict.session_id, risk=0, status="open")
            db.add(alert)
        alert.username, alert.ip, alert.country, alert.device = event.username, event.ip, event.country, event.device
        alert.risk, alert.ml_score = max(alert.risk, risk), ml_score
        alert.rules, alert.features = verdict.rules, verdict.features
        db.flush()


monitor = Monitor()
