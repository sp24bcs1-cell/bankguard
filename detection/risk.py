"""Combines the rules and the models into one risk score from 0 to 100.

>>> BASELINE WRITTEN BY CLAUDE. TOMAN: review it, then replace it with your own formula. <<<

"Noisy OR": if the evidence sources were independent and each were wrong with probability (1 - p),
all of them are wrong together with probability (1 - p1)(1 - p2)... The score is 1 minus that.
So one strong signal is enough, two medium signals add up to a strong one, and it never passes 100.
Weak spot: rules and models look at the same behaviour, so they are NOT really independent.
"""

MEDIUM = 40  # from here on: ask for a one-time code
HIGH = 70    # from here on: freeze the transfer and alert the analyst

RF_WEIGHT = 0.8  # Random Forest has seen labelled attacks, so it counts for more
IF_WEIGHT = 0.2  # Isolation Forest only knows "unusual", and unusual is not always an attack


def rules_strength(rules: dict) -> float:
    miss = 1.0
    for strength in rules.values():
        miss *= 1 - strength
    return 1 - miss


def ml_strength(rf_probability, anomaly):
    return RF_WEIGHT * rf_probability + IF_WEIGHT * anomaly


def risk_score(rules: dict, ml: float | None) -> float:
    """ml is None when no trained model is available: the rules then work alone."""
    return round(100 * (1 - (1 - rules_strength(rules)) * (1 - (ml or 0.0))), 1)


def band(risk: float) -> str:
    return "high" if risk >= HIGH else "medium" if risk >= MEDIUM else "low"
