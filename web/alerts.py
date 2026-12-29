"""One case at a time: what happened, what BankGuard did, and what the analyst should do now."""
import streamlit as st

from detection.risk import CRITICAL, HIGH, MEDIUM, band
from detection.rules import RULES
from . import origins, words
from .bank import api, still_working
from .style import badge, bullets, header, numbered

MEASUREMENTS = {
    "login_attempts": "Login attempts", "failed_share": "Share of failed logins (0 to 1)",
    "accounts_tried": "Different accounts tried", "median_gap_s": "Usual seconds between attempts",
    "account_failures_24h": "Failed logins on this account, last 24 hours",
    "ip_failed_accounts_1h": "Accounts this address failed on, last hour",
    "new_device": "New device (1 = yes)", "new_country": "New country (1 = yes)",
    "travel_kmh": "Travel speed since the last login, km/h",
    "unusual_hour": "Unusual time of day (0 = usual, 1 = never)",
    "transfers": "Payments requested", "amount_ratio": "Largest amount, compared with usual",
    "amount_z": "Amount outlier score", "new_payee": "New payee (1 = yes)",
    "login_to_transfer_s": "Seconds from login to first payment",
    "login_moved": "Payment from a device or address that never signed in (0 to 2)",
}

SCALE = f"""<style>
.scale {{ position: relative; height: 8px; border-radius: 4px; margin: .5rem 0 .4rem; background: linear-gradient(
  to right, #e5e5e5 {MEDIUM}%, #fcd34d {MEDIUM}% {HIGH}%, #f87171 {HIGH}% {CRITICAL}%, #b91c1c {CRITICAL}%); }}
.scale i {{ position: absolute; top: -4px; width: 4px; height: 16px; border-radius: 2px; background: #0a0a0a;
  box-shadow: 0 0 0 2px #fff; transform: translateX(-2px); }}
.marks {{ position: relative; height: 1.2rem; font-size: .8rem; color: #737373; }}
.marks span {{ position: absolute; }}
.st-key-queue button {{ text-align: left; }}
.st-key-queue button > div {{ width: 100%; justify-content: flex-start; }}
.st-key-queue button[kind="primary"] {{ background: #f5f5f5; color: #0a0a0a; border-color: #171717; }}
.st-key-queue button p {{ font-size: .88rem; line-height: 1.4; }}
</style>"""


def page():
    header("Alerts", "Cases that BankGuard wants a person to look at.")
    st.html(SCALE)
    desk()


@st.fragment(run_every="10s")
def desk():
    alerts = api("GET", "/alerts").json()
    left, right = st.columns([1, 2.1], gap="medium")
    with left:
        chosen = queue(alerts)
    with right:
        if chosen:
            case(chosen)
        elif not any(a["status"] == "open" for a in alerts):
            with st.container(border=True, key="card_empty"):
                st.html(f'{badge("All clear", "green")}<h3 style="margin:.6rem 0 .2rem">No case is waiting</h3>'
                        '<div class="muted">Start an attack on the Live demo page to see how one looks.</div>')


def queue(alerts: list[dict]) -> dict | None:
    """The list on the left. Returns the case to show on the right."""
    waiting = sorted((a for a in alerts if a["status"] == "open"), key=lambda a: (-a["risk"], -a["id"]))
    decided = [a for a in alerts if a["status"] != "open"]
    labels = {"open": f"Waiting ({len(waiting)})", "decided": f"Decided ({len(decided)})"}
    shown = st.segmented_control("Show", list(labels), default="open", format_func=labels.get, required=True,
                                 label_visibility="collapsed", width="stretch")
    rows = waiting if shown == "open" else decided
    if not rows:
        return None
    ids = [a["id"] for a in rows]
    if st.session_state.get("chosen") not in ids:
        st.session_state.chosen = ids[0]
    st.caption("Highest risk first" if shown == "open" else "Newest first")
    with st.container(key="queue", height="content" if len(rows) < 9 else 640, border=False, gap="xsmall"):
        for a in rows:
            if st.button(f"**{words.short(a).replace('_', chr(92) + '_')}**  \n{words.local_time(a)}, risk {a['risk']:.0f}",
                         key=f"open_{a['id']}", type="primary" if a["id"] == st.session_state.chosen else "secondary",
                         width="stretch"):
                st.session_state.chosen = a["id"]
                still_working()
                st.rerun(scope="fragment")
    return next(a for a in rows if a["id"] == st.session_state.chosen)


def case(a: dict):
    label, colour = words.RESULTS[a["status"]]
    with st.container(border=True, key="card_story"):
        st.html(f"{badge(label, colour)} {badge(words.local_time(a))}")
        st.header(words.headline(a).replace("_", r"\_"), anchor=False)
        saw, did = st.columns(2, gap="large")
        with saw:
            st.subheader("What looked wrong", anchor=False)
            bullets(words.clues(a) or ["The visit as a whole did not look like this customer."])
        with did:
            st.subheader("What BankGuard did", anchor=False)
            bullets(words.actions(a))
        st.html(f"""<div style="margin-top:.4rem"><b>Risk {a['risk']:.0f} out of 100</b>
            <div class="scale"><i style="left: {a['risk']:.0f}%"></i></div>
            <div class="marks"><span>let through</span><span style="left: {MEDIUM}%">ask for a code</span>
            <span style="left: {HIGH}%">on hold</span><span style="right: 0">shut out</span></div></div>""")
    with st.container(border=True, key="card_decision"):
        if a["status"] == "open":
            st.subheader("What to do now", anchor=False)
            numbered(words.next_steps(a))
            decision(a)
        else:
            st.subheader("Decided", anchor=False)
            st.text(f"{label}. Decided by {a['decided_by']}.")
            if a["status"] == "confirmed" and a.get("shut_steps", {}).get("paused"):
                st.caption("When the customer has a new password, open Protection and let them pay again.")
    with st.container(border=True, key="card_origin"):
        origins.of_case(a)
    with st.container(border=True, key="card_report"):
        report(a)
    with st.expander("Technical details"):
        technical(a)


def decision(a: dict):
    held = words.money(a, "frozen")
    yes, no, _ = st.columns([1, 1, .6])
    with yes.popover("Yes, an attack", type="primary", width="stretch"):
        st.write((f"{words.rupees(held)} on hold will **not** be sent. " if held else "No money is on hold. ")
                 + ("The visitor is already shut out." if a.get("shut_at") else
                    "BankGuard also shuts the visitor out: it blocks the address, and pauses the payments of accounts that "
                    "were entered."))
        if st.button("Confirm attack", type="primary", key=f"attack_{a['id']}"):
            decide(a, "confirm_attack")
    with no.popover("No, false alarm", width="stretch"):
        st.write((f"{words.rupees(held)} **will be sent** now. This cannot be undone." if held else "No money is on hold.")
                 + (" The customer can use the account again." if a.get("shut_at") else ""))
        if st.button("Confirm false alarm", key=f"false_{a['id']}"):
            decide(a, "false_alarm")


def decide(a: dict, choice: str):
    still_working()
    r = api("POST", f"/alerts/{a['id']}/decision", json={"decision": choice})
    st.toast("Someone already decided this case." if r.status_code == 409 else "Decision saved.")
    st.rerun(scope="fragment")


def report(a: dict):
    text, button = st.columns([2.4, 1], vertical_alignment="center")
    with text.container(gap="xsmall"):
        st.subheader("Incident report", anchor=False)
        st.caption(f"Written by: {a['report_source']}. Check it before you use it." if a["report"] else
                   "AI writes a first draft. It never sees names or addresses, and it never decides.")
    if button.button("Write it again" if a["report"] else "Write report", key=f"report_{a['id']}", width="stretch"):
        still_working()
        with st.spinner("Writing..."):
            api("POST", f"/alerts/{a['id']}/report")
        st.rerun(scope="fragment")
    if a["report"]:
        st.text(a["report"])  # plain text on purpose: AI output must not be able to add links or images


def technical(a: dict):
    for rule in a["rules"]:
        link = f"https://attack.mitre.org/techniques/{RULES[rule]['attack'].replace('.', '/')}/"
        st.write(f"**{words.RULES[rule]}**, MITRE ATT&CK [{RULES[rule]['attack']}]({link}): {RULES[rule]['why']}.")
    if not a["rules"]:
        st.write("No rule fired. The machine learning models raised this alert.")
    if a["ml_score"] is not None:
        st.write(f"**Machine learning:** {a['ml_score']:.2f} out of 1. **Risk:** {a['risk']:.0f}, {band(a['risk'])}.")
    st.text(f"Last username tried: {a['username']}\nAddress: {a['ip']}\nCountry: {a['country'] or 'unknown'}")
    if a["transfers"]:
        st.dataframe([{"to": t["payee"], "amount": words.rupees(t["amount_paisa"]), "status": t["status"]}
                      for t in a["transfers"]], hide_index=True)
    st.dataframe([{"measurement": MEASUREMENTS[k], "value": round(v, 2)} for k, v in a["features"].items()],
                 hide_index=True)
