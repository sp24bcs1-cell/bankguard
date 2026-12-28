"""Analyst dashboard: streamlit run dashboard.py   (the API must be running too)

It has no database access of its own. Everything goes through the API with the analyst's login,
so the same permission checks apply here as everywhere else.
"""
import requests
import streamlit as st

from detection.rules import RULES

API = "http://127.0.0.1:8000"
STATUS = {"open": "Open", "confirmed": "Confirmed attack", "false_alarm": "False alarm"}

st.set_page_config(page_title="BankGuard", page_icon=":material/shield:", layout="wide")


def api(method: str, path: str, **kwargs):
    headers = {"Authorization": f"Bearer {st.session_state.token}"} if "token" in st.session_state else {}
    try:
        r = requests.request(method, API + path, headers=headers, timeout=60, **kwargs)
    except requests.ConnectionError:
        st.error("The API is not running. Start it with: uvicorn app.main:app")
        st.stop()
    if r.status_code == 401 and "token" in st.session_state:
        del st.session_state["token"]  # expired after 15 minutes: show the sign-in form again
        st.rerun()
    return r


def sign_in():
    st.title("BankGuard")
    if "challenge" in st.session_state:
        return enter_code()
    with st.form("sign_in"):
        name = st.text_input("Analyst username")
        password = st.text_input("Password", type="password")
        if st.form_submit_button("Sign in"):
            r = api("POST", "/login", json={"username": name, "password": password})
            if r.status_code == 202:  # password correct, staff always need a code as well
                st.session_state.challenge = r.json()["challenge_id"]
                st.rerun()
            st.error("Too many attempts. Try again later." if r.status_code == 429 else "Sign-in failed.")


def enter_code():
    with st.form("code"):
        code = st.text_input("One-time code", help="In this demo the code is printed in the bank's window.")
        if st.form_submit_button("Confirm"):
            r = api("POST", "/login/otp", json={"challenge_id": st.session_state.challenge, "code": code.strip()})
            if r.status_code == 200:
                st.session_state.token = r.json()["access_token"]
                del st.session_state["challenge"]
                st.rerun()
            st.error("Wrong or expired code.")
    if st.button("Start again"):
        del st.session_state["challenge"]
        st.rerun()


def alert_details(a: dict):
    # Attackers choose the username they try. st.text shows it as it is, while st.write would turn
    # "![x](http://...)" into an image and make the analyst's browser call the attacker.
    st.subheader(f"Alert {a['id']}")
    st.text(f"Customer: {a['username']}")
    left, right = st.columns(2)
    with left:
        st.metric("Risk score", f"{a['risk']:.0f} / 100")
        st.write(f"**Status:** {STATUS[a['status']]}" + (f", decided by {a['decided_by']}" if a["decided_by"] else ""))
        st.text(f"Source: {a['ip']}, country {a['country'] or 'unknown'}")
        for rule in a["rules"]:
            st.write(f"**{rule.replace('_', ' ').capitalize()}** ({RULES[rule]['attack']}): {RULES[rule]['why']}")
        if not a["rules"]:
            st.write("No rule fired. The machine learning score alone raised this alert.")
        for t in a["transfers"]:
            st.text(f"Transfer: Rs {t['amount_paisa'] / 100:,.2f} to {t['payee']}, {t['status']}")
    with right:
        st.write("**What the models saw**")
        st.dataframe([{"measurement": k, "value": round(v, 2)} for k, v in a["features"].items()],
                     hide_index=True, height=260)

    if st.button("Write incident report"):
        with st.spinner("Writing..."):
            api("POST", f"/alerts/{a['id']}/report")
        st.rerun()
    if a["report"]:
        st.caption(f"Source: {a['report_source']}. Check it before you use it.")
        st.text(a["report"])  # plain text on purpose: AI output must not be able to add links or images

    if a["status"] == "open":
        st.write("**Your decision**")
        attack, false_alarm, _ = st.columns([1, 1, 3])
        for column, label, value in ((attack, "Confirm attack", "confirm_attack"),
                                     (false_alarm, "False alarm", "false_alarm")):
            if column.button(label, width="stretch"):
                api("POST", f"/alerts/{a['id']}/decision", json={"decision": value})
                st.rerun()


def main():
    if "token" not in st.session_state:
        return sign_in()
    r = api("GET", "/alerts")
    if r.status_code == 403:
        del st.session_state["token"]
        st.error("This account is not an analyst.")
        return None
    alerts = r.json()
    head, refresh, out = st.columns([6, 1, 1])
    head.title("BankGuard alerts")
    refresh.button("Refresh", width="stretch")
    if out.button("Sign out", width="stretch"):
        del st.session_state["token"]
        st.rerun()
    if not alerts:
        st.info("No alerts yet. Try: python -m simulator.live_attack brute_force")
        return None

    held = {t["id"]: t["amount_paisa"] for a in alerts for t in a["transfers"] if t["status"] == "frozen"}
    for column, label, value in zip(st.columns(3), ("Open alerts", "Confirmed attacks", "Money on hold"),
                                    (sum(a["status"] == "open" for a in alerts),
                                     sum(a["status"] == "confirmed" for a in alerts),
                                     f"Rs {sum(held.values()) / 100:,.0f}")):
        column.metric(label, value)
    st.dataframe([{"alert": a["id"], "time (UTC)": a["created_at"][:16].replace("T", " "), "customer": a["username"],
                   "risk": round(a["risk"]), "rules": ", ".join(a["rules"]) or "ML only",
                   "status": STATUS[a["status"]]} for a in alerts], hide_index=True)
    chosen = st.selectbox("Open an alert", [a["id"] for a in alerts],
                          format_func=lambda i: next(f"{i}: {a['username']}, risk {a['risk']:.0f}, {STATUS[a['status']]}"
                                                     for a in alerts if a["id"] == i))
    alert_details(next(a for a in alerts if a["id"] == chosen))
    return None


main()
