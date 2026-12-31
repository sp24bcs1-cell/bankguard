"""Cleans text that strangers send before anything else in the bank uses it.

Two different jobs, and the order matters (OWASP Input Validation Cheat Sheet):

1. Refuse. Where we know what a value must look like, everything else gets the answer 422. That happens in
   app/schemas.py: new usernames, receivers, amounts and codes have one allowed form.
2. Clean. The name in a login try and the name of a device can be anything, and an attacker's strange input is
   evidence that we want to keep. So it is stored, but first it is made harmless for the log.

This does NOT replace the protection at the place where text is used: SQL gets it as a parameter, the web pages
show it as text, and the evidence file marks formulas.
"""
import ipaddress
import unicodedata


def line(text: str, most: int) -> str:
    """One line of visible text.

    A line break in a username could write a fake second line into the log, for example a made-up one-time
    code. Codes for the terminal can hide text, and letters without width make two different names look the same.
    All of these become "?", which no real username contains.
    """
    return "".join("?" if unicodedata.category(c)[0] == "C" or c in "\u2028\u2029" else c for c in text[:most])


def username(text: str) -> str:
    """One way of writing every name. "Alice", "alice" and the wide letters of a Japanese keyboard are the same
    customer, so nobody can split the count of failed logins by changing the letters."""
    return line(unicodedata.normalize("NFKC", text).strip().lower(), 50)


def address(text: str) -> str:
    """An internet address in its normal form, or "" if it is not one."""
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return ""
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def visitor(ip: str) -> str:
    """What one visitor can hold. With IPv6 every home gets 2^64 addresses, so the whole block counts as one."""
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return ip if parsed.version == 4 else str(ipaddress.ip_network((parsed, 64), strict=False))
