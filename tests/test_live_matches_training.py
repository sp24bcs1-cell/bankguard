"""The live API must compute the same features as the training data. If they differ, the model is
asked questions it was never trained on, and nobody notices because nothing crashes."""
from datetime import timedelta

from app import models, monitor
from app.database import SessionLocal
from detection.engine import Engine, Ev


def test_history_survives_a_restart(client, bank):
    client.post("/transfers", json={"payee": "bob", "amount_paisa": 5000}, headers=bank["alice"])
    before = monitor.monitor.engine
    with SessionLocal() as db:
        monitor.monitor.start(db)
        rows = db.query(models.Event).order_by(models.Event.timestamp, models.Event.id).all()
    after = monitor.monitor.engine
    assert after is not before and after.accounts["alice"] == before.accounts["alice"]

    offline = Engine()
    for r in rows:
        offline.observe(Ev(r.timestamp, r.event_type, r.username, r.ip, r.device, r.country, r.amount_paisa, r.payee))
    probe = Ev(rows[-1].timestamp + timedelta(minutes=5), "transfer_requested", "alice", "10.1.1.1", "new", "PK", 90000, "x")
    assert offline.observe(probe) == after.observe(probe)
