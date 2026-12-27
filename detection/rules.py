"""The four detection rules, mapped to MITRE ATT&CK.

>>> BASELINE WRITTEN BY CLAUDE. TOMAN: review it, then replace it with your own version. <<<

Each rule needs two decisions from you, and you should be able to defend both in the viva:
  1. the threshold: when does it fire?
  2. the strength (0 to 1): how sure are you that it is an attack when it fires?
     About 0.6 alone asks for a one-time code. About 0.7 or more alone freezes the transfer.
"""

RULES = {
    "brute_force": {"attack": "T1110", "strength": 0.6,
                    "why": "5 or more failed logins on one account within 10 minutes"},
    "credential_stuffing": {"attack": "T1110.004", "strength": 0.8,
                            "why": "one IP failed on 5 or more different accounts within 10 minutes"},
    "impossible_travel": {"attack": "T1078", "strength": 0.6,
                          "why": "two logins further apart than a passenger jet could travel"},
    "abnormal_transfer": {"attack": "T1657", "strength": 0.6,
                          "why": "5 or more times the usual amount, to a new payee"},
}


def evaluate_rules(event_type: str, sig: dict) -> dict:
    """Return {rule name: strength} for every rule that fires on this event."""
    fired = []

    # Counted per account, so it still works when the attacker changes IP address.
    if event_type == "login_failed" and sig["account_failures_10m"] >= 5:
        fired.append("brute_force")

    # Counted per IP. Many different accounts from one address is not a forgetful customer.
    if event_type == "login_failed" and sig["ip_failed_accounts_10m"] >= 5:
        fired.append("credential_stuffing")

    # Airliners cruise at roughly 900 km/h. Weak spot: a customer who switches on a VPN.
    if event_type == "login_success" and sig["travel_kmh"] > 900:
        fired.append("impossible_travel")

    # Both conditions are needed: people do sometimes send a lot of money to a known payee.
    if event_type == "transfer_requested" and sig["amount_ratio"] >= 5 and sig["new_payee"]:
        fired.append("abnormal_transfer")

    return {name: RULES[name]["strength"] for name in fired}
