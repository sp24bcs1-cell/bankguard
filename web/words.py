"""Turns the numbers of an alert into sentences that need no technical knowledge.

Attackers choose some of the text in an alert, for example the usernames they try. Streamlit turns
Markdown into links and images, so an "image" in a username could make the analyst's browser call the
attacker. That is why names only pass through name(), and all sentences are shown as plain text.
"""
import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import streamlit as st

from detection.geo import country_name

WITH_THE = {"AE", "GB", "US", "NL", "PH", "CZ", "DO", "MV", "BS", "GM"}  # "from the Netherlands"
ALONE = "BankGuard"  # stands where the analyst's name would be, when nobody answered (app/guard.py)

RULES = {  # what each rule is called on the pages
    "brute_force": "Password guessing", "credential_stuffing": "Leaked password list",
    "impossible_travel": "Impossible travel", "session_hijacking": "Stolen login",
    "abnormal_transfer": "Unusual payment"}

ATTACKS = {  # what each attack of the simulator is called on the pages
    "brute_force": "Password guessing", "credential_stuffing": "Leaked password list",
    "impossible_travel": "Login from abroad", "fraudulent_transfer": "Stealing money",
    "session_hijacking": "Stolen login"}

RESULTS = {"open": ("Needs a decision", "red"), "confirmed": ("Attack confirmed", ""),
           "false_alarm": ("False alarm", "")}


def name(text: str) -> str:
    """Real accounts follow this rule (see app/schemas.py). Anything else was typed by an attacker."""
    return text if re.fullmatch(r"[a-z0-9_]{3,50}", text) else "an invalid username"


def rupees(paisa: int) -> str:
    return f"Rs {paisa / 100:,.0f}"


def zone() -> ZoneInfo:
    return ZoneInfo(st.context.timezone or "UTC")  # of the analyst's browser


def local_time(a: dict, field: str = "created_at") -> str:
    t = datetime.fromisoformat(a[field]).replace(tzinfo=timezone.utc).astimezone(zone())  # stored in UTC
    return f"Today {t:%H:%M}" if t.date() == datetime.now(zone()).date() else f"{t:%d %b, %H:%M}"


def place(a: dict) -> str:
    code = a["country"]
    return f"from {'the ' if code in WITH_THE else ''}{country_name(code)}" if code else "from an unknown country"


def came_from(flood: dict) -> str:
    n = flood["visitors"]
    return "from one computer" if n == 1 else f"from {n:,} computers"


def many(a: dict) -> bool:
    return a["features"]["accounts_tried"] > 2


def wrong_passwords(a: dict) -> int:
    return round(a["features"]["failed_share"] * a["features"]["login_attempts"])


def money(a: dict, *status: str) -> int:
    return sum(t["amount_paisa"] for t in a["transfers"] if t["status"] in status)


def headline(a: dict) -> str:
    """What happened, in one sentence."""
    who, wrong = name(a["username"]), wrong_passwords(a)
    if many(a):
        return f"One visitor tried to log in to {a['features']['accounts_tried']:.0f} different accounts"
    if a["transfers"]:
        amount = rupees(sum(t["amount_paisa"] for t in a["transfers"]))
        new = " to someone this customer never paid before" if a["features"]["new_payee"] else ""
        return f"Someone asked to send {amount} from the account of {who}{new}"
    if "impossible_travel" in a["rules"]:
        return f"Someone logged in as {who} {place(a)}, too soon after a login far away"
    if wrong >= 3:
        return f"Someone typed {wrong} wrong passwords for the account of {who}"
    return f"Someone logged in as {who} in an unusual way"


def short(a: dict) -> str:
    """The same in a few words, for lists."""
    who, wrong = name(a["username"]), wrong_passwords(a)
    if many(a):
        return f"{a['features']['accounts_tried']:.0f} accounts tried by one visitor"
    if a["transfers"]:
        return f"Payment of {rupees(sum(t['amount_paisa'] for t in a['transfers']))} from {who}"
    if "impossible_travel" in a["rules"]:
        return f"Login as {who} {place(a)}"
    return f"{wrong} wrong passwords for {who}" if wrong >= 3 else f"Unusual login as {who}"


def clues(a: dict) -> list[str]:
    """The measurements that a person would want to know."""
    f, out = a["features"], []
    if wrong_passwords(a):
        out.append(f"{wrong_passwords(a)} of {f['login_attempts']:.0f} logins had a wrong password.")
    if many(a):  # the other sentences are about one customer
        return out + ["All of them came from one address. An honest customer has one account.", f"The visit came {place(a)}."]
    if f.get("login_moved", 0) == 2:  # cases from before this measurement existed do not have it
        out.append("Nobody ever signed in on this device or from this address. The open login of the customer was "
                   "probably copied.")
    if f["new_device"]:
        out.append("The device was never used by this customer before.")
    if f["new_country"]:
        out.append(f"The visit came {place(a)}, where this customer has not logged in recently.")
    if f["travel_kmh"] > 805 and f["new_country"]:
        speed = f"over {f['travel_kmh']:,.0f}" if f["travel_kmh"] >= 5000 else f"{f['travel_kmh']:,.0f}"  # stops at 5,000
        out.append(f"The customer would have to travel at {speed} km/h to get there since the last login.")
    if f["transfers"] and f["amount_ratio"] >= 1.5:
        out.append(f"The amount is {f['amount_ratio']:.0f} times what this customer usually sends.")
    if f["unusual_hour"] >= 0.9:
        out.append("This customer almost never logs in at this time of day.")
    if f["transfers"] and f["login_to_transfer_s"] < 5:
        out.append("The payment came seconds after the login, faster than a person can type.")
    return out


def actions(a: dict) -> list[str]:
    """What BankGuard did by itself."""
    sentences = {
        "frozen": "Put {} on hold. The money is still in the customer's account.",
        "rejected": "Stopped {}. The money never left the customer's account.",
        "otp_required": "Asked for a one-time code before sending {}. The money has not been sent.",
        "completed": "Sent {}.", "failed": "Could not send {}, because there was not enough money."}
    out = [s.format(rupees(money(a, status))) for status, s in sentences.items() if money(a, status)]
    if not a["transfers"]:
        out.append("No payment was asked for during this visit.")
    out += shut_out(a)
    if a["status"] == "open" and not a.get("shut_at"):
        out.append("If this visitor logs in again, the right password is not enough. A code from the customer's phone "
                   "is needed too.")
    return out


def shut_out(a: dict) -> list[str]:
    """What happened when the visitor was thrown out, by BankGuard alone or after an analyst's decision."""
    if not a.get("shut_at"):
        return []
    when, steps = local_time(a, "shut_at"), a["shut_steps"]
    out = [f"{when}: nobody answered in time, so BankGuard shut the visitor out by itself." if a["shut_by"] == ALONE else
           f"{when}: shut the visitor out, because {name(a['shut_by'])} confirmed the attack."]
    if paused := [name(u) for u in steps.get("paused", [])]:
        out.append(f"Ended all logins of {' and '.join(paused[:3])}, paused the payments, and sent a message to the customer.")
    if steps.get("blocked"):
        out.append("Blocked the visitor's address for 24 hours.")
    elif steps.get("own_address"):
        out.append("Did not block the address, because it is the customer's own connection.")
    return out


def next_steps(a: dict) -> list[str]:
    """What the analyst should do now."""
    if many(a):
        return ["There is no single customer to call. The visitor is trying a list of names and passwords.",
                "The address is already blocked. Check below where it came from." if a.get("shut_at") else
                "Check below where the visitor came from.",
                "Choose \u201cYes, an attack\u201d to close this case." if a.get("shut_at") else
                "Choose \u201cYes, an attack\u201d. BankGuard then blocks the address for 24 hours."]
    where = f" {place(a)}" if a["features"]["new_country"] else ""
    question = "Did you just log in" + where
    if a["transfers"]:
        payees = " and ".join(sorted({name(t["payee"]) for t in a["transfers"]}))
        ask = f"ask to send {rupees(sum(t['amount_paisa'] for t in a['transfers']))} to {payees}"
        # A copied login brings no login of its own, so asking the customer about one would only confuse.
        question = f"{question} and {ask}" if a["features"]["login_attempts"] else f"Did you just {ask}{where}"
    elif wrong_passwords(a):
        question = "Did you just type your password wrong several times"
    return [f"Call {name(a['username'])} on the phone number the bank already has. Never use a number from a message.",
            f"Ask: \u201c{question}?\u201d",
            "If the customer says no, choose \u201cYes, an attack\u201d. If the customer says yes, choose "
            "\u201cNo, false alarm\u201d."]
