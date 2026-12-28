"""Analyst dashboard: streamlit run dashboard.py   (the API must be running too)

It has no database access of its own. Everything goes through the API with the analyst's login,
so the same permission checks apply here as everywhere else.

Attackers choose some of the text on this page, for example the usernames they try. Streamlit turns
Markdown into links and images, so such text is only shown if it looks like a real username, or as
plain text. Otherwise an "image" in a username could make the analyst's browser call the attacker.
"""
import re
from datetime import datetime, timezone
from html import escape
from zoneinfo import ZoneInfo

import requests
import streamlit as st

from detection.risk import HIGH, MEDIUM, band
from detection.rules import RULES

API = "http://127.0.0.1:8000"
REFRESH = "10s"
DECIDED = {"confirmed": ("Confirmed attack", "red"), "false_alarm": ("False alarm", "gray")}
MONEY = {"frozen": "on hold", "completed": "sent", "rejected": "stopped", "failed": "failed",
         "otp_required": "waiting for a code", "processing": "being sent"}

# What the 15 measurements mean, in words an analyst would use.
MEASUREMENTS = {
    "login_attempts": "Login attempts", "failed_share": "Share of failed logins (0 to 1)",
    "accounts_tried": "Different accounts tried", "median_gap_s": "Usual seconds between attempts",
    "account_failures_24h": "Failed logins on this account, last 24 hours",
    "ip_failed_accounts_1h": "Accounts this address failed on, last hour",
    "new_device": "New device (1 = yes)", "new_country": "New country (1 = yes)",
    "travel_kmh": "Travel speed since the last login, km/h",
    "unusual_hour": "Unusual time of day (0 = usual, 1 = never)",
    "transfers": "Transfers requested", "amount_ratio": "Largest amount, compared with usual",
    "amount_z": "Amount outlier score", "new_payee": "New payee (1 = yes)",
    "login_to_transfer_s": "Seconds from login to first transfer",
}

STYLE = f"""<style>
.block-container {{ max-width: 1240px; padding-top: 2rem; }}
h1, h2, h3 {{ padding-top: 0 !important; }}
[data-testid="stMetric"], [class*="st-key-card"] {{ background: #ffffff; }}
.st-key-queue button > div {{ width: 100%; justify-content: flex-start; }}
.risk {{ display: flex; align-items: baseline; justify-content: flex-end; gap: .5rem; }}
.risk b {{ font-size: 2.4rem; line-height: 1; font-variant-numeric: tabular-nums; }}
.scale {{ position: relative; height: 10px; border-radius: 5px; margin: .2rem 0 .3rem; background: linear-gradient(
  to right, #dfe5ee {MEDIUM}%, #f3d9a4 {MEDIUM}% {HIGH}%, #efb8b4 {HIGH}%); }}
.scale i {{ position: absolute; top: -4px; width: 4px; height: 18px; border-radius: 2px; background: #17202e;
  transform: translateX(-2px); }}
.marks {{ position: relative; height: 1.2rem; font-size: .8rem; color: #55627a; }}
.marks span {{ position: absolute; }}
.facts {{ margin: 0; padding: 0 !important; list-style: none; }}
.facts li {{ margin: 0 0 .5rem !important; padding: 0 !important; }}
</style>"""

st.set_page_config(page_title="BankGuard", page_icon=":material/shield:", layout="wide")


# --- talking to the API -------------------------------------------------------------------
def api(method: str, path: str, **kwargs):
    headers = {"Authorization": f"Bearer {st.session_state.token}"} if "token" in st.session_state else {}
    try:
        r = requests.request(method, API + path, headers=headers, timeout=60, **kwargs)
    except requests.ConnectionError:
        st.error("The bank is not running. Start it with: uvicorn app.main:app")
        st.stop()
    if r.status_code == 401 and "token" in st.session_state:
        sign_out("Your login expired after 15 minutes. Please sign in again.")
    return r


def sign_out(message: str = ""):
    for key in ("token", "challenge", "chosen"):
        st.session_state.pop(key, None)
    st.session_state.message = message
    st.rerun()


# --- turning data into safe, readable text ------------------------------------------------
def is_username(text: str) -> bool:
    """The rule for real accounts (see app/schemas.py). Anything else was typed by an attacker."""
    return re.fullmatch(r"[a-z0-9_]{3,50}", text) is not None


def who(a: dict) -> str:
    if a["features"]["accounts_tried"] > 1:
        return f"{a['features']['accounts_tried']:.0f} accounts"
    return a["username"].replace("_", r"\_") if is_username(a["username"]) else "Invalid username"


def what(a: dict) -> str:
    return ", ".join(r.replace("_", " ").capitalize() for r in a["rules"]) or "Unusual behaviour"


def rupees(paisa: int) -> str:
    return f"Rs {paisa / 100:,.0f}"


def local_time(a: dict) -> str:
    zone = ZoneInfo(st.context.timezone or "UTC")  # of the analyst's browser
    t = datetime.fromisoformat(a["created_at"]).replace(tzinfo=timezone.utc).astimezone(zone)  # the bank stores UTC
    return f"today {t:%H:%M}" if t.date() == datetime.now(zone).date() else f"{t:%d %b, %H:%M}"


def on_hold(a: dict) -> int:
    return sum(t["amount_paisa"] for t in a["transfers"] if t["status"] == "frozen")


def stood_out(f: dict) -> list[str]:
    """The measurements worth reading first, as sentences."""
    facts = []
    if f["failed_share"] > 0:
        facts.append(f"{round(f['failed_share'] * f['login_attempts'])} of {f['login_attempts']:.0f} logins failed")
    if f["accounts_tried"] > 1:
        facts.append(f"{f['accounts_tried']:.0f} different accounts tried from one address")
    if f["new_device"]:
        facts.append("Device never used by this customer before")
    if f["new_country"]:
        facts.append("Country not used by this customer recently")
    if f["travel_kmh"] > 0 and f["new_country"]:
        more = "Over " if f["travel_kmh"] >= 5000 else ""  # the engine stops counting at 5,000
        facts.append(f"{more}{f['travel_kmh']:,.0f} km/h needed to get here since the last login")
    if f["transfers"]:
        facts.append(f"Largest transfer is {f['amount_ratio']:.1f} times the usual amount")
    if f["new_payee"]:
        facts.append("Money goes to someone this customer never paid before")
    return facts


# --- signing in ---------------------------------------------------------------------------
def sign_in():
    _, middle, _ = st.columns([1, 1.2, 1])
    with middle:
        st.space("large")
        st.title(":material/shield: BankGuard")
        st.caption("Security desk. For bank analysts only.")
        if message := st.session_state.pop("message", ""):
            st.info(message)
        if "challenge" in st.session_state:
            enter_code()
        else:
            enter_password()


def enter_password():
    with st.form("sign_in"):
        name = st.text_input("Analyst username")
        password = st.text_input("Password", type="password")
        if st.form_submit_button("Sign in", type="primary", width="stretch"):
            r = api("POST", "/login", json={"username": name, "password": password})
            if r.status_code == 202:  # password correct, staff always need a code as well
                st.session_state.challenge = r.json()["challenge_id"]
                st.rerun()
            st.error("Too many attempts. Try again later." if r.status_code == 429 else "Wrong username or password.")


def enter_code():
    with st.form("code"):
        code = st.text_input("One-time code", max_chars=6)
        st.caption("Six digits. In this demo they appear in the bank's window.")
        if st.form_submit_button("Continue", type="primary", width="stretch"):
            r = api("POST", "/login/otp", json={"challenge_id": st.session_state.challenge, "code": code.strip()})
            if r.status_code == 200:
                st.session_state.token = r.json()["access_token"]
                del st.session_state["challenge"]
                st.rerun()
            st.error("Wrong or expired code.")
    if st.button("Start again", type="tertiary"):
        sign_out()


# --- the page -----------------------------------------------------------------------------
def summary(alerts: list[dict]):
    held = {t["id"]: t["amount_paisa"] for a in alerts for t in a["transfers"] if t["status"] == "frozen"}
    numbers = {"Waiting for a decision": sum(a["status"] == "open" for a in alerts),
               "Money on hold": rupees(sum(held.values())),
               "Confirmed attacks": sum(a["status"] == "confirmed" for a in alerts),
               "False alarms": sum(a["status"] == "false_alarm" for a in alerts)}
    for column, (label, value) in zip(st.columns(4), numbers.items()):
        column.metric(label, value, border=True)


def queue(alerts: list[dict]) -> dict | None:
    """The list on the left. Returns the alert to show on the right."""
    shown = st.segmented_control("Show", ["Open", "Decided"], default="Open", required=True,
                                 label_visibility="collapsed")
    if shown == "Open":
        rows = sorted((a for a in alerts if a["status"] == "open"), key=lambda a: (-a["risk"], -a["id"]))
        st.caption("Highest risk first")
    else:
        rows = [a for a in alerts if a["status"] != "open"]
        st.caption("Newest first")
    if not rows:
        st.write("Nothing is waiting for you." if shown == "Open" else "No decisions yet.")
        return None
    ids = [a["id"] for a in rows]
    if st.session_state.get("chosen") not in ids:
        st.session_state.chosen = ids[0]
    with st.container(key="queue", height="content" if len(rows) < 13 else 620, border=False, gap="xsmall"):
        for a in rows:
            if st.button(f"**{a['risk']:.0f}**\u2002{who(a)}\u2002:small[{what(a)}, {local_time(a)}]", key=f"open_{a['id']}",
                         type="primary" if a["id"] == st.session_state.chosen else "secondary", width="stretch"):
                st.session_state.chosen = a["id"]
                st.rerun(scope="fragment")
    return next(a for a in rows if a["id"] == st.session_state.chosen)


def risk_scale(a: dict):
    st.html(f"""<div class="scale"><i style="left: {a['risk']:.0f}%"></i></div>
        <div class="marks"><span>allowed</span><span style="left: {MEDIUM}%">{MEDIUM}: asks for a code</span>
        <span style="left: {HIGH}%">{HIGH}: money frozen</span></div>""")


def reasons(a: dict):
    why, facts = st.columns(2, gap="large")
    with why:
        st.subheader("Why it was flagged")
        for rule in a["rules"]:
            link = f"https://attack.mitre.org/techniques/{RULES[rule]['attack'].replace('.', '/')}/"
            st.write(f"**{rule.replace('_', ' ').capitalize()}** ([{RULES[rule]['attack']}]({link}))  \n"
                     f"{RULES[rule]['why'][0].upper()}{RULES[rule]['why'][1:]}.")
        if a["ml_score"] is not None:
            st.write(f"**Machine learning**  \nHow much it looks like known attacks: {a['ml_score']:.2f} out of 1."
                     + ("" if a["rules"] else " No rule fired."))
    with facts:
        st.subheader("What stood out")
        st.html('<ul class="facts">' + "".join(f"<li>{escape(x)}</li>" for x in stood_out(a["features"])) + "</ul>")
    if a["transfers"]:
        st.dataframe([{"transfer to": t["payee"], "amount": rupees(t["amount_paisa"]), "money": MONEY[t["status"]]}
                      for t in a["transfers"]], hide_index=True)
    with st.expander("Technical details"):
        st.text(f"Last username tried: {a['username']}\nAddress: {a['ip']}\nCountry: {a['country'] or 'unknown'}")
        st.dataframe([{"measurement": MEASUREMENTS[k], "value": round(v, 2)} for k, v in a["features"].items()],
                     hide_index=True)


def decision(a: dict):
    held = on_hold(a)
    st.subheader("Is this an attack?")
    yes, no, _ = st.columns([1, 1, 1])
    with yes.popover("Yes, an attack", type="primary", width="stretch"):
        st.write(f"{rupees(held)} on hold will **not** be sent." if held else "No money is on hold.")
        if st.button("Confirm attack", type="primary", key=f"attack_{a['id']}"):
            decide(a, "confirm_attack")
    with no.popover("No, false alarm", width="stretch"):
        st.write(f"{rupees(held)} **will be sent** now. This cannot be undone." if held else "No money is on hold.")
        if st.button("Confirm false alarm", key=f"false_{a['id']}"):
            decide(a, "false_alarm")


def decide(a: dict, choice: str):
    r = api("POST", f"/alerts/{a['id']}/decision", json={"decision": choice})
    st.toast("Someone already decided this alert." if r.status_code == 409 else "Decision saved.")
    st.rerun(scope="fragment")


def incident_report(a: dict):
    st.subheader("Incident report")
    if a["report"]:
        st.text(a["report"])  # plain text on purpose: AI output must not be able to add links or images
        st.caption(f"Written by: {a['report_source']}. Check it before you use it.")
    if st.button("Write it again" if a["report"] else "Write incident report", key=f"report_{a['id']}"):
        with st.spinner("Writing..."):
            api("POST", f"/alerts/{a['id']}/report")
        st.rerun(scope="fragment")


def details(a: dict):
    with st.container(border=True, key="card_risk"):
        name, risk = st.columns([1, 1], vertical_alignment="center")
        with name.container(gap="xsmall"):
            st.header(who(a))
            st.caption(f"Alert {a['id']}, {local_time(a)}")
        risk.html(f'<div class="risk"><b>{a["risk"]:.0f}</b> out of 100, {band(a["risk"])} risk</div>')
        risk_scale(a)
    with st.container(border=True, key="card_why"):
        reasons(a)
    with st.container(border=True, key="card_decision"):
        if a["status"] == "open":
            decision(a)
        else:
            label, colour = DECIDED[a["status"]]
            st.badge(label, color=colour)
            st.text(f"Decided by {a['decided_by']}")
    with st.container(border=True, key="card_report"):
        incident_report(a)


@st.fragment(run_every=REFRESH)
def desk():
    """Everything below the title. It asks the bank for news every few seconds."""
    r = api("GET", "/alerts")
    if r.status_code == 403:
        sign_out("This account is not an analyst.")
    alerts = r.json()
    summary(alerts)
    left, right = st.columns([1, 1.9], gap="medium")
    with left:
        chosen = queue(alerts)
        st.caption(f"This page updates every {REFRESH.rstrip('s')} seconds.")
    with right:
        if chosen:
            details(chosen)
        elif not alerts:
            st.info("No alerts yet. Try: python -m simulator.live_attack brute_force")


def main():
    st.html(STYLE)
    if "token" not in st.session_state:
        return sign_in()
    title, out = st.columns([6, 1], vertical_alignment="center")
    title.title(":material/shield: BankGuard")
    if out.button("Sign out", width="stretch"):
        sign_out()
    return desk()


main()
