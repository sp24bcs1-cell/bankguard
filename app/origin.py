"""Where did an attack come from, and where was the money going?

Two trails, because each one alone is weak. The internet address leads to a network, and only the
company behind that network can say who used it. A careful thief hides behind a rented server, a VPN
or somebody's hijacked computer. The receiving account is often the better lead: it is in the bank's
own books, and somebody had to open it.
"""
from collections import defaultdict

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from detection.networks import Network, look_up
from . import config, guard, models

# The simulator invents its addresses, so real owners must not be shown for them. These network numbers
# are reserved for examples (RFC 5398), and 203.0.113.0/24 is reserved for documentation (RFC 5737).
MADE_UP = {
    "10.": ("Home or office internet", "Example Home Internet", 64496),
    "172.": ("Mobile or home internet", "Example Mobile", 64497),
    "198.": ("VPN service", "Example VPN", 64498),
    "203.0.113.": ("Rented server", "Example Hosting", 64499),
}


def network_of(alert: models.Alert) -> dict:
    if config.SIMULATION_MODE:
        for start, (kind, owner, asn) in MADE_UP.items():
            if alert.ip.startswith(start):
                return {"kind": kind, "owner": owner, "asn": asn, "country": alert.country, "note": "", "made_up": True}
    n: Network = look_up(alert.ip)
    return {"kind": "", "owner": n.owner, "asn": n.asn, "country": n.country or alert.country, "note": n.note,
            "made_up": False}


def trace(db: Session, alert: models.Alert) -> dict:
    events = guard.session_events(db, alert)
    transfers = db.scalars(select(models.Transfer).where(models.Transfer.session_id == alert.session_id)).all()

    def other_cases(column, value):
        if not value:
            return []
        return list(db.scalars(select(models.Alert.id).where(column == value, models.Alert.id != alert.id)
                               .order_by(models.Alert.id.desc()).limit(20)))

    receivers = defaultdict(lambda: {"asked_paisa": 0, "got_paisa": 0})
    for t in transfers:
        receivers[t.payee]["asked_paisa"] += t.amount_paisa
        receivers[t.payee]["got_paisa"] += t.amount_paisa if t.status == "completed" else 0
    for name, r in receivers.items():
        r["username"] = name
        # Has this account been the target in other cases? That is how money mules are found.
        r["other_cases"] = list(db.scalars(
            select(models.Alert.id).join(models.Transfer, models.Transfer.session_id == models.Alert.session_id)
            .where(models.Transfer.payee == name, models.Alert.id != alert.id, models.Alert.status != "false_alarm")
            .distinct().order_by(models.Alert.id.desc())))
        r["account_opened"] = db.scalar(select(models.User.created_at).where(models.User.username == name))
    known = set(db.scalars(select(models.User.username).where(
        func.lower(models.User.username).in_({e.username for e in events}))))
    return {
        "address": alert.ip, "device": alert.device, "network": network_of(alert),
        "own_address": bool(events) and guard.used_before(db, events),
        "first_seen": events[0].timestamp if events else alert.created_at,
        "last_seen": events[-1].timestamp if events else alert.created_at,
        "tries": sum(e.event_type in ("login_failed", "login_success") for e in events),
        "accounts": sorted(known), "unknown_names": len({e.username for e in events} - known),
        "ports": sorted({e.port for e in events if e.port}),
        "same_address": other_cases(models.Alert.ip, alert.ip),
        "same_device": other_cases(models.Alert.device, alert.device),
        "receivers": sorted(receivers.values(), key=lambda r: -r["asked_paisa"])}
