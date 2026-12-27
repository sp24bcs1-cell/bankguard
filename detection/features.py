"""Which measurements the models may use.

>>> BASELINE CHOSEN BY CLAUDE. TOMAN: review it and make the final choice yourself. <<<

Ask of every feature: does it describe BEHAVIOUR (it would still work against a new attacker with
a new IP), or does it IDENTIFY someone (the model just memorises who attacked last time)?
"""

BEHAVIOURAL = [
    "login_attempts",         # tries in this session
    "failed_share",           # share of those tries that failed
    "accounts_tried",         # different accounts touched by this session
    "median_gap_s",           # typical seconds between tries (scripts are fast and regular)
    "account_failures_24h",   # failures against the account from anywhere in the last day
    "ip_failed_accounts_1h",  # different accounts this IP failed on in the last hour
    "new_device",             # device never seen for this account
    "new_country",            # country never seen for this account
    "travel_kmh",             # speed needed since the previous login
    "unusual_hour",           # 0 = usual time of day for this customer, 1 = never at this time
    "transfers",              # transfer requests in this session
    "amount_ratio",           # largest amount / this customer's median amount
    "new_payee",              # payee never paid before
    "login_to_transfer_s",    # seconds from login to the first transfer
]

# Never used by the real model. Kept only to show how much leaky features inflate the results.
IDENTIFIERS = ["ip_as_number", "account_number", "device_code", "country_code"]
