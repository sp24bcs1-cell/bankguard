"""What BankGuard may do without a person, and how to undo it."""
from pathlib import Path

import pandas as pd
import streamlit as st

from detection.risk import CRITICAL, HIGH, MEDIUM
from . import words
from .bank import api, still_working
from .style import badge, bullets, header

RESULTS = Path(__file__).parent.parent / "results"
WAITS = [1, 2, 5, 10, 15, 30, 60]


def page():
    header("Protection", "What BankGuard does when a person is needed but nobody answers.")
    desk()
    left, right = st.columns([1.5, 1], gap="medium")
    with left.container(border=True, key="card_degrees", height="stretch"):
        st.subheader("The higher the risk, the more BankGuard may do alone", anchor=False)
        st.html(degrees())
        st.caption("BankGuard never releases money by itself, because nobody could undo that.")
    with right.container(border=True, key="card_honest", height="stretch"):
        st.subheader("How often does that go wrong?", anchor=False)
        bullets(mistakes())
        st.caption("Measured with new simulated customers that the models had never seen.")


@st.fragment(run_every="10s")
def desk():
    guard = api("GET", "/guard").json()
    left, right = st.columns(2, gap="medium")
    with left.container(border=True, key="card_duty", height="stretch"):
        duty(guard)
    with right.container(border=True, key="card_shut", height="stretch"):
        shut(guard)


def duty(guard: dict):
    st.html(badge("Waits for a person") if guard["waits"] else badge("Acts alone", "amber"))
    st.subheader("Is somebody there?", anchor=False)
    people = " and ".join(words.name(n) for n in guard["on_duty"])
    st.text(f"On duty: {people}." if people else "Nobody has used this dashboard in the last 15 minutes.")
    changed = st.session_state.get("guard_seen") != (guard["closed"], guard["wait_minutes"])  # on another page
    if changed or "closed" not in st.session_state or "wait" not in st.session_state:
        st.session_state.guard_seen = (guard["closed"], guard["wait_minutes"])
        st.session_state.closed, st.session_state.wait = guard["closed"], guard["wait_minutes"]
    st.toggle("The bank is closed", key="closed", on_change=save,
              help="BankGuard then acts at once in critical cases. It also does that when nobody is on duty.")
    st.select_slider("Minutes to wait for a person", sorted({*WAITS, guard["wait_minutes"]}), key="wait", on_change=save,
                     disabled=guard["closed"])


def save():
    still_working()
    api("PUT", "/guard", json={"closed": st.session_state.closed, "wait_minutes": st.session_state.wait})


def shut(guard: dict):
    st.subheader("Shut out right now", anchor=False)
    if not guard["paused"] and not guard["blocked"]:
        st.html('<div class="muted">No account is paused and no address is blocked.</div>')
        return
    with st.container(height=300 if len(guard["paused"]) + len(guard["blocked"]) > 5 else "content", border=False):
        for a in guard["paused"]:
            row(words.name(a["username"]), f"Payments paused, case {a['alert_id']}", "Let pay again",
                f"/accounts/{a['username']}/resume",
                "Do this after the customer proved who they are and chose a new password.")
        for b in guard["blocked"]:
            row(b["ip"], f"Address blocked, case {b['alert_id']}", "Unblock", f"/blocked/{b['id']}/remove",
                f"The block ends by itself: {words.local_time(b, 'until')}.")


def row(title: str, what: str, button: str, path: str, tip: str):
    text, action = st.columns([1.7, 1], vertical_alignment="center")
    with text.container(gap=None):
        st.text(title)
        st.caption(what)
    if action.button(button, key=path, width="stretch", help=tip):
        still_working()
        api("POST", path)
        st.rerun(scope="fragment")


def degrees() -> str:
    rows = [
        (f"0 to {MEDIUM - 1}", "", "Lets the visitor through.", "Not needed"),
        (f"{MEDIUM} to {HIGH - 1}", "amber", "Asks for a one-time code from the customer's phone.", "Not needed"),
        (f"{HIGH} to {CRITICAL - 1}", "red", "Puts payments on hold at once and waits.", "Decides, however long it takes"),
        (f"{CRITICAL} to 100", "red", "Puts payments on hold at once. If nobody answers in time, it ends the logins, pauses "
                                      "the payments and blocks the address.", "Decides later, and can undo everything")]
    return ('<table class="plain"><tr><th>Risk</th><th>BankGuard alone</th><th>The person</th></tr>' + "".join(
        f'<tr><td class="when">{badge(risk, colour)}</td><td>{alone}</td><td>{person}</td></tr>'
        for risk, colour, alone, person in rows) + "</table>")


@st.cache_data
def mistakes() -> list[str]:
    t = pd.read_csv(RESULTS / "night_watch.csv").set_index("who")
    honest, known, new = t.loc["honest visits"], t.loc["known attacks"], t.loc["new kind of attack"]
    return [f"{100 * known.hold_the_money:.0f}% of known attacks were risky enough to hold the money, and "
            f"{100 * known.shut_out:.0f}% to shut the visitor out.",
            f"It also shut out {honest.visits * honest.shut_out:.0f} of {honest.visits:,.0f} honest visits. That is why "
            "everything can be undone.",
            f"It is weaker against a slow, new kind of attack: {100 * new.shut_out:.0f}% was shut out, and "
            f"{100 * new.ask_for_a_code:.0f}% needed a code."]
