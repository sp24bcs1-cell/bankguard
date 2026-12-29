"""Combines the rules and the models into one risk score from 0 to 100.

1. Each rule gets a strength with the formula of Splunk's published detections:
       strength = impact x confidence / 100
   Confidence is how often the rule was right in the TRAINING data (its precision). So a rule that
   often cries wolf counts for less, and this is measured, not guessed.
2. Random Forest and Gradient Boosting add the average of their two probabilities of an attack, as one
   opinion. The Isolation Forest is treated like a rule with moderate impact, because "unusual" is not
   the same as "attack".
3. All strengths are combined with "noisy OR": 1 - (1 - a)(1 - b)(1 - c)...
   One strong signal is enough, several medium ones add up, and it never passes 100.
   Weak spot: this assumes independent evidence, but rules and models see the same behaviour.
4. The limits 40, 70 and 90 are where CVSS, the common scale for software flaws, starts "medium"
   (4.0), "high" (7.0) and "critical" (9.0).
"""
from .rules import RULES

MEDIUM = 40  # from here on: ask for a one-time code
HIGH = 70    # from here on: freeze the transfer and alert the analyst
CRITICAL = 90  # from here on: if no analyst answers in time, BankGuard shuts the attacker out by itself

ANOMALY_IMPACT = 50         # "moderate" on the NIST SP 800-30 scale
UNKNOWN_CONFIDENCE = 0.5    # a rule without a track record: right half of the time


def confidence(hits: int, fired: int) -> float:
    """Share of alarms that were right. +1 and +2 stop 1 out of 1 from counting as 100% certain."""
    return (hits + 1) / (fired + 2)


def combine(strengths) -> float:
    miss = 1.0
    for s in strengths:
        miss = miss * (1 - s)
    return 1 - miss


def rules_strength(rules, trust: dict | None = None) -> float:
    """rules = names of the rules that fired, trust = confidence per rule from the training data."""
    trust = trust or {}
    return combine(RULES[r]["impact"] / 100 * trust.get(r, UNKNOWN_CONFIDENCE) for r in rules)


def ml_strength(probability, anomaly, anomaly_confidence: float):
    return combine([probability, anomaly * ANOMALY_IMPACT / 100 * anomaly_confidence])


def risk_score(rules, ml: float | None, trust: dict | None = None) -> float:
    """ml is None when no trained model is available: the rules then work alone."""
    return round(100 * combine([rules_strength(rules, trust), ml or 0.0]), 1)


def band(risk: float) -> str:
    return "high" if risk >= HIGH else "medium" if risk >= MEDIUM else "low"
