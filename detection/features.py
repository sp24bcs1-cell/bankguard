"""Which measurements the models may use, and which published guidance asks for them.

RTS  = EU rules for payment security (2018/389), Article 18: what a bank must look at
NIST = SP 800-63B-4, rate limiting: IP address, location, timing and browser as risk signals
FFIEC = US bank regulators' guidance on authentication (2021): behaviour, velocity, failed logins
OWASP = Session Management Cheat Sheet: a login that changes its device or address may be stolen

Every one describes BEHAVIOUR (it would still work against a new attacker with a new IP). None of
them IDENTIFIES someone, or the model would just memorise who attacked last time.
"""

LOGIN = [
    "login_attempts",         # FFIEC  tries in this session
    "failed_share",           # FFIEC  share of those tries that failed
    "accounts_tried",         # FFIEC  different accounts touched by this session
    "median_gap_s",           # NIST   typical seconds between tries (scripts are fast and regular)
    "account_failures_24h",   # FFIEC  failures against the account from anywhere in the last day
    "ip_failed_accounts_1h",  # NIST   different accounts this IP failed on in the last hour
    "new_device",             # RTS    device not seen in the last 20 successful logins
    "new_country",            # RTS    country not seen in the last 10 successful logins
    "travel_kmh",             # RTS    speed needed since the previous login
    "unusual_hour",           # RTS    0 = usual time of day for this customer, 1 = never at this time
]

TRANSFER = [
    "transfers",              # FFIEC  transfer requests in this session
    "amount_ratio",           # RTS    largest amount / this customer's median amount
    "amount_z",               # RTS    the same, measured against how much this customer's amounts vary
    "new_payee",              # RTS    payee never paid before
    "login_to_transfer_s",    # NIST   seconds from login to the first transfer
    "login_moved",            # OWASP  0-2: does the payment come from another device or address than the login?
]

BEHAVIOURAL = LOGIN + TRANSFER

# The same features by the question they answer. ml/ablation.py takes away one group at a time.
GROUPS = {
    "who fails to log in": ["login_attempts", "failed_share", "accounts_tried", "account_failures_24h",
                            "ip_failed_accounts_1h"],
    "place and device": ["new_device", "new_country", "travel_kmh", "login_moved"],
    "timing": ["median_gap_s", "unusual_hour", "login_to_transfer_s"],
    "payments": ["transfers", "amount_ratio", "amount_z", "new_payee"],
}

# Never used by the real model. Kept only to show how much leaky features inflate the results.
IDENTIFIERS = ["ip_as_number", "account_number", "device_code", "country_code"]
