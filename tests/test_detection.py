from datetime import datetime, timedelta

import pytest

from detection.engine import Engine, Ev, modified_z
from detection.features import BEHAVIOURAL, GROUPS, IDENTIFIERS
from detection.geo import distance_km
from detection.risk import band, confidence, risk_score
from detection.rules import RULES, evaluate_rules
from simulator.generate import simulate

T0 = datetime(2026, 1, 1, 12)
QUIET = {"account_failures_15m": 0, "ip_failed_accounts_10m": 0, "travel_kmh": 0, "new_device": False,
         "new_country": False, "amount_z": 0, "new_payee": False, "login_moved": 0}
STRANGER = {"new_device": True, "new_country": True}


def ev(kind, minutes=0.0, user="alice", ip="10.0.0.1", device="phone", country="PK", **kw):
    return Ev(T0 + timedelta(minutes=minutes), kind, user, ip, device, country, **kw)


# The limits come from published sources, see docs/STANDARDS.md. Change them there and here together.
@pytest.mark.parametrize("event,signal,fires", [
    ("login_failed", {"account_failures_15m": 9}, []),
    ("login_failed", {"account_failures_15m": 10}, ["brute_force"]),
    ("login_failed", {"ip_failed_accounts_10m": 9}, []),
    ("login_failed", {"ip_failed_accounts_10m": 10}, ["credential_stuffing"]),
    ("login_success", {"travel_kmh": 800} | STRANGER, []),
    ("login_success", {"travel_kmh": 3000} | STRANGER, ["impossible_travel"]),
    ("login_success", {"travel_kmh": 3000, "new_country": True}, []),  # a VPN on the customer's own phone
    ("transfer_requested", {"login_moved": 1}, []),  # the phone left the Wi-Fi, or its browser was updated
    ("transfer_requested", {"login_moved": 2}, ["session_hijacking"]),
    ("transfer_requested", {"amount_z": 9}, []),
    ("transfer_requested", {"amount_z": 3.5, "new_payee": True}, []),
    ("transfer_requested", {"amount_z": 3.6, "new_payee": True}, ["abnormal_transfer"]),
])
def test_rules(event, signal, fires):
    assert evaluate_rules(event, QUIET | signal) == fires


def test_risk_score_stays_in_range_and_grows_with_evidence():
    assert risk_score([], 0) == 0 and risk_score([], None) == 0
    one = ["credential_stuffing"]
    assert risk_score(one, 0.2) > risk_score(one, 0) > risk_score([], 0.2)
    assert risk_score(list(RULES), 1.0, dict.fromkeys(RULES, 1.0)) == 100
    assert [band(r) for r in (39.9, 40, 69.9, 70)] == ["low", "medium", "medium", "high"]


def test_a_rule_that_is_often_wrong_counts_for_less():
    rule = ["abnormal_transfer"]
    assert risk_score(rule, 0, {"abnormal_transfer": 0.9}) == 90
    assert risk_score(rule, 0, {"abnormal_transfer": 0.3}) == 30  # not enough to bother the customer
    assert confidence(1, 1) < confidence(50, 50) < 1 and confidence(0, 0) == 0.5


def test_unusual_amounts():
    usual = [10_000, 12_000, 9_000, 11_000, 15_000, 8_000]
    assert modified_z(12_000, usual) < 3.5 < modified_z(100_000, usual)
    assert modified_z(10, usual) == 0          # small amounts are not suspicious
    assert modified_z(10**9, usual[:4]) == 0   # too little history to say what is usual
    assert modified_z(20_000, [10_000] * 9) > 3.5  # never varies: no division by zero


def test_no_identifier_is_used_as_a_feature():
    produced = Engine().observe(ev("login_failed")).features
    assert set(produced) == set(BEHAVIOURAL) and not set(BEHAVIOURAL) & set(IDENTIFIERS)


def test_every_feature_is_in_one_group():
    assert sorted(f for group in GROUPS.values() for f in group) == sorted(BEHAVIOURAL)


def test_a_copied_login_is_noticed():
    e = Engine()
    e.observe(ev("login_confirmed"))
    pay = {"amount_paisa": 100, "payee": "bob"}
    for change, moved in (({}, 0), ({"ip": "172.1.1.1"}, 1), ({"device": "laptop"}, 1),
                          ({"ip": "172.1.1.1", "device": "laptop"}, 2)):
        v = e.observe(ev("transfer_requested", 5, **pay, **change))
        assert v.features["login_moved"] == moved and ("session_hijacking" in v.rules) == (moved == 2)
    e.observe(ev("login_confirmed", 6, ip="172.1.1.1", device="laptop"))  # now that computer has a login of its own
    assert e.observe(ev("transfer_requested", 45, ip="172.1.1.1", device="laptop", **pay)).features["login_moved"] == 0


def test_distance():
    assert distance_km("PK", "PK") == 0 and distance_km("PK", "??") == 0
    assert 6100 < distance_km("PK", "GB") < 6300  # middle of one country to middle of the other


def test_new_device_abroad_is_noticed():
    e = Engine()
    e.observe(ev("login_success"))
    e.observe(ev("login_confirmed"))
    v = e.observe(ev("login_success", 60, ip="203.0.113.10", device="laptop", country="NG"))
    assert v.features["new_device"] == v.features["new_country"] == 1 and v.features["travel_kmh"] > 5000 - 1


def test_old_devices_are_forgotten_after_20_logins():
    e = Engine()
    e.observe(ev("login_confirmed", 0, device="old-phone"))
    for i in range(20):
        e.observe(ev("login_confirmed", 60 * (i + 1), device="new-phone"))
    assert e.observe(ev("login_success", 1300, device="old-phone")).features["new_device"] == 1


def test_attacker_cannot_make_a_device_trusted_by_trying():
    e = Engine()
    e.observe(ev("login_confirmed"))
    for minute in (10, 50, 90):  # password correct each time, but the code was never entered
        v = e.observe(ev("login_success", minute, ip="203.0.113.10", device="laptop"))
        assert v.features["new_device"] == 1


def test_features_never_look_into_the_future():
    """Replaying only the first part of the log must give the same numbers as the whole log."""
    log = [e for e, _, _ in simulate(seed=1, n_customers=15)][:1500]
    whole, part = Engine(), Engine()
    all_verdicts = [whole.observe(e) for e in log]
    assert [part.observe(e) for e in log[:700]] == all_verdicts[:700]
