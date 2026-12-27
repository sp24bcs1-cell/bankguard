from datetime import datetime, timedelta

import pytest

from detection.engine import Engine, Ev
from detection.features import BEHAVIOURAL, IDENTIFIERS
from detection.geo import distance_km
from detection.risk import band, risk_score
from detection.rules import evaluate_rules
from simulator.generate import simulate

T0 = datetime(2026, 1, 1, 12)
QUIET = {"account_failures_10m": 0, "ip_failed_accounts_10m": 0, "travel_kmh": 0, "amount_ratio": 0, "new_payee": False}


def ev(kind, minutes=0.0, user="alice", ip="10.0.0.1", device="phone", country="PK", **kw):
    return Ev(T0 + timedelta(minutes=minutes), kind, user, ip, device, country, **kw)


# These describe the baseline rules. When you write your own rules, change these first.
@pytest.mark.parametrize("event,signal,fires", [
    ("login_failed", {"account_failures_10m": 4}, []),
    ("login_failed", {"account_failures_10m": 5}, ["brute_force"]),
    ("login_failed", {"ip_failed_accounts_10m": 5}, ["credential_stuffing"]),
    ("login_success", {"travel_kmh": 850}, []),
    ("login_success", {"travel_kmh": 3000}, ["impossible_travel"]),
    ("transfer_requested", {"amount_ratio": 9}, []),
    ("transfer_requested", {"amount_ratio": 9, "new_payee": True}, ["abnormal_transfer"]),
])
def test_rules(event, signal, fires):
    assert list(evaluate_rules(event, QUIET | signal)) == fires


def test_risk_score_stays_in_range_and_grows_with_evidence():
    assert risk_score({}, 0) == 0 and risk_score({}, None) == 0
    assert risk_score({"a": 0.6}, 0.2) > risk_score({"a": 0.6}, 0) > risk_score({}, 0.2)
    assert risk_score({"a": 0.99, "b": 0.99}, 1.0) <= 100
    assert [band(r) for r in (39.9, 40, 69.9, 70)] == ["low", "medium", "medium", "high"]


def test_no_identifier_is_used_as_a_feature():
    produced = Engine().observe(ev("login_failed")).features
    assert set(produced) == set(BEHAVIOURAL) and not set(BEHAVIOURAL) & set(IDENTIFIERS)


def test_distance():
    assert distance_km("PK", "PK") == 0 and distance_km("PK", "??") == 0
    assert 5900 < distance_km("PK", "GB") < 6200


def test_new_device_abroad_is_noticed():
    e = Engine()
    e.observe(ev("login_success"))
    e.observe(ev("login_confirmed"))
    v = e.observe(ev("login_success", 60, ip="203.0.113.10", device="laptop", country="NG"))
    assert v.features["new_device"] == v.features["new_country"] == 1 and v.features["travel_kmh"] > 5000 - 1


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
