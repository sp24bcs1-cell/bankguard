"""The five detection rules, mapped to MITRE ATT&CK.

Every limit below comes from a published source, listed in docs/STANDARDS.md. None of them was
chosen by looking at our own results.

"impact" is how bad it would be if the alarm is right. The scale is NIST SP 800-30 Rev. 1:
100 = very high, 80 = high, 50 = moderate, 20 = low. WHERE each rule sits on it is our judgement.
"""

FAILURES_PER_ACCOUNT = 10    # Microsoft security baseline 10/15/15; PCI DSS 8.3.4 allows at most 10
ACCOUNTS_PER_IP = 10         # Elastic: credential stuffing = 10 or more users within 600 seconds
TRAVEL_KMH = 805             # Okta's default limit for impossible travel (500 mph)
LOGIN_MOVED = 2              # Elastic and OWASP: another device AND another address than the login itself
AMOUNT_Z = 3.5               # NIST e-Handbook: a modified z-score above 3.5 marks an outlier

RULES = {
    "brute_force": {"attack": "T1110", "impact": 50,
                    "why": "10 or more failed logins on one account within 15 minutes"},
    "credential_stuffing": {"attack": "T1110.004", "impact": 80,
                            "why": "one IP failed on 10 or more different accounts within 10 minutes"},
    "impossible_travel": {"attack": "T1078", "impact": 80,
                          "why": "faster than a plane since the last login, on a new device in a new country"},
    "session_hijacking": {"attack": "T1539", "impact": 80,
                          "why": "a payment from a device and an address that never logged in: a copied login"},
    "abnormal_transfer": {"attack": "T1657", "impact": 100,
                          "why": "far outside this customer's usual amounts, and to a new payee"},
}


def evaluate_rules(event_type: str, sig: dict) -> list[str]:
    """Return the names of all rules that fire on this event."""
    fired = []

    # Counted per account, so it still works when the attacker changes IP address.
    if event_type == "login_failed" and sig["account_failures_15m"] >= FAILURES_PER_ACCOUNT:
        fired.append("brute_force")

    # Counted per IP. Many different accounts from one address is not a forgetful customer.
    if event_type == "login_failed" and sig["ip_failed_accounts_10m"] >= ACCOUNTS_PER_IP:
        fired.append("credential_stuffing")

    # Speed alone also flags customers who switch on a VPN. US bank guidance (FFIEC 2021) calls
    # location and device checks ineffective when used alone, so this rule needs both to be new.
    if (event_type == "login_success" and sig["travel_kmh"] > TRAVEL_KMH
            and sig["new_country"] and sig["new_device"]):
        fired.append("impossible_travel")

    # A login token belongs to the device that logged in. An address alone changes all the time, whenever
    # a phone leaves the Wi-Fi, and a device name can change with an update. So both must be different.
    if event_type == "transfer_requested" and sig["login_moved"] >= LOGIN_MOVED:
        fired.append("session_hijacking")

    # Both conditions are needed: people do sometimes send a lot of money to a known payee.
    if event_type == "transfer_requested" and sig["amount_z"] > AMOUNT_Z and sig["new_payee"]:
        fired.append("abnormal_transfer")

    return fired
