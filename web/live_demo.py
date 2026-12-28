"""Attack your own bank with one click. Uses the attack simulator, which only talks to this computer."""
from collections import Counter
from html import escape

import numpy as np
import streamlit as st

from simulator import live_attack
from .bank import api, still_working
from .style import badge, header
from .words import ATTACKS, headline, name, rupees

SCENES = {  # kind: (title, what the visitor does, what to watch for)
    "normal": ("A normal customer", "Logs in from home and pays someone they know.",
               "Honest customers should notice nothing."),
    "brute_force": (ATTACKS["brute_force"], "Tries many passwords on one account.",
                    "After 10 wrong tries the bank stops listening."),
    "credential_stuffing": (ATTACKS["credential_stuffing"], "Tries stolen names and passwords on many accounts.",
                            "One address and many names: no honest customer does that."),
    "impossible_travel": (ATTACKS["impossible_travel"], "Uses the right password, but from another country.",
                          "The right password alone is not enough."),
    "fraudulent_transfer": (ATTACKS["fraudulent_transfer"], "Controls the customer's phone and sends a large payment.",
                            "The login looks normal. Only the payment gives it away."),
}
ANSWERS = {200: ("Let in", "green"), 202: ("Right password, code needed", "amber"), 401: ("Wrong password", ""),
           429: ("Blocked, too many tries", "red")}
PAYMENTS = {"completed": ("Sent", "green"), "otp_required": ("Code needed first", "amber"),
            "frozen": ("On hold", "red")}


def page():
    header("Live demo", "Pick a visitor and watch what the bank does. Everything happens on this computer.")
    columns = st.columns(len(SCENES))
    clicked = None
    for column, (kind, (title, text, _)) in zip(columns, SCENES.items()):
        with column.container(border=True, key=f"card_{kind}", gap="small"):
            st.html(f'<b>{title}</b><div class="muted" style="font-size:.88rem;margin-top:.3rem;min-height:4.2rem">{text}</div>')
            if st.button("Start", key=f"start_{kind}", width="stretch", type="secondary" if kind == "normal" else "primary"):
                clicked = kind
    if clicked:
        still_working()
        run(clicked)
    if "demo" in st.session_state:
        result(st.session_state.demo)
    elif not clicked:
        st.caption("Every click picks another customer by chance. Attacks also come in quieter versions that are harder "
                   "to catch. The Test results page shows how BankGuard does on those.")


def run(kind: str):
    st.session_state.pop("demo", None)
    try:
        customers = live_attack.load_customers()
        parts = live_attack.prepare_loud(kind, np.random.default_rng(), customers)
    except (FileNotFoundError, LookupError):
        st.error("The demo customers are missing or too old. Close BankGuard and double-click \u201cReset demo\u201d in the "
                 "folder windows.")
        return
    steps, screen = [], st.empty()
    waiting = "The customer is typing the payment. A person needs a few seconds for that." if kind == "normal" else ""
    for title, events in parts:
        for step in live_attack.play(events, customers, honest=not title.startswith("Attack")):
            steps.append(step)
            screen.html(log(kind, steps, running=True, note=waiting if len(steps) == 1 else ""))
    screen.empty()
    addresses = {e.ip for e in parts[-1][1]}
    case = next((a for a in api("GET", "/alerts").json() if a["status"] == "open" and a["ip"] in addresses), None)
    st.session_state.demo = {"kind": kind, "steps": steps, "case": case}


def result(demo: dict):
    left, right = st.columns([1.7, 1], gap="medium")
    left.html(log(demo["kind"], demo["steps"], running=False))
    with right.container(border=True, key="card_result"):
        kind, case, steps = demo["kind"], demo["case"], demo["steps"]
        if case:
            st.html(badge("Case opened", "red"))
            st.subheader("BankGuard noticed", anchor=False)
            st.text(headline(case) + ".")
            if st.button("Open the case", type="primary", width="stretch"):
                st.session_state.chosen = case["id"]
                st.switch_page(st.session_state.pages["alerts"])
        elif kind == "normal":
            smooth = all(s.code in (200, 201) for s in steps)
            st.html(badge("Not disturbed", "green") if smooth else badge("Extra check", "amber"))
            st.subheader("The customer noticed nothing" if smooth else "The customer had to type a code", anchor=False)
            st.text("The visit looked like this customer always looks." if smooth else
                    "Something was a little unusual. That sometimes happens to honest customers too.")
        else:
            st.html(badge("No case", "amber"))
            st.subheader("No case was opened", anchor=False)
            st.text("BankGuard did not think this was risky enough to call a person. No detector catches everything.")
        st.caption(SCENES[kind][2])


def log(kind: str, steps: list, running: bool, note: str = "") -> str:
    """What the visitor tried and what the bank answered, newest first."""
    answers = [say(s) for s in steps]
    counts = Counter((text, colour) for _, text, colour in answers)
    rows = "".join(f'<tr><td class="when">{i}</td><td>{escape(action)}</td><td class="right">{badge(text, colour)}</td></tr>'
                   for i, (action, text, colour) in list(enumerate(answers, 1))[::-1][:8])
    if len(steps) > 8:
        note = f"The last 8 of {len(steps)} tries."
    return (f"""<div class="card"><b>{SCENES[kind][0]}</b> {badge("Running", "amber") if running else badge("Finished")}
        <div style="margin:.7rem 0 .4rem;display:flex;gap:.4rem;flex-wrap:wrap">"""
            + "".join(badge(f"{n} \u00d7 {text}", colour) for (text, colour), n in counts.items()) + f"""</div>
        <table class="plain"><tr><th></th><th>The visitor</th><th class="right">The bank answers</th></tr>{rows}</table>
        <div class="small">{escape(note)}</div></div>""")


def say(step) -> tuple[str, str, str]:
    """(what the visitor did, what the bank answered, colour)"""
    e = step.event
    if e.event_type.startswith("login"):
        return (f"Logs in as {name(e.username)}", *ANSWERS.get(step.code, (f"Answer {step.code}", "")))
    action = f"Sends {rupees(e.amount_paisa)} to {name(e.payee)}"
    if step.code == 0:
        return action, "Never got that far", ""
    return (action, *PAYMENTS.get(step.answer, (f"Answer {step.code}", "")))
