"""Attack your own bank with one click. Uses the attack simulator, which only talks to this computer."""
import time
from collections import Counter
from html import escape

import numpy as np
import streamlit as st

from detection.risk import CRITICAL
from simulator import flood, live_attack
from .bank import API as BANK, api, still_working
from .style import badge, bullets, header
from .words import ALONE, ATTACKS, headline, money, name, rupees, shut_out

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
    "session_hijacking": (ATTACKS["session_hijacking"], "Copies the open login of a customer. No password needed.",
                          "A login does not jump to another computer in another place."),
}
ANSWERS = {200: ("Let in", "green"), 202: ("Right password, code needed", "amber"), 401: ("Wrong password", ""),
           429: ("Blocked, too many tries", "red"), 403: ("Address is blocked", "red")}
PAYMENTS = {"completed": ("Sent", "green"), "otp_required": ("Code needed first", "amber"),
            "frozen": ("On hold", "red")}
REFUSED = {401: ("Logged out by the bank", "red"), 403: ("Address is blocked", "red"), 423: ("Payments are paused", "red")}
PATIENCE = 9  # seconds this page waits for BankGuard to act alone. It checks its cases every 3 seconds.


def page():
    header("Live demo", "Pick a visitor and watch what the bank does. Everything happens on this computer.").link_button(
        "Attack by hand", BANK, icon=":material/open_in_new:", width="stretch",
        help="Opens the bank's website, where you are the attacker yourself.")
    guard = api("GET", "/guard").json()
    st.session_state.night = guard["closed"]
    st.toggle("Night: the bank is closed and nobody answers", key="night", on_change=close_bank, args=(guard,),
              help="BankGuard then does not wait for a person. In a critical case it shuts the visitor out by itself.")
    columns = [column for _ in range(2) for column in st.columns(len(SCENES) // 2)]
    clicked = None
    for column, (kind, (title, text, _)) in zip(columns, SCENES.items()):
        with column.container(border=True, key=f"card_{kind}", gap="small"):
            st.html(f'<b>{title}</b><div class="muted" style="font-size:.88rem;margin-top:.3rem;min-height:2.7rem">{text}</div>')
            if st.button("Start", key=f"start_{kind}", width="stretch", type="secondary" if kind == "normal" else "primary"):
                clicked = kind
    with st.container(border=True, key="card_flood"):
        text, button = st.columns([4, 1.2], vertical_alignment="center")
        text.html('<b>Flooding the bank (DDoS)</b><div class="muted" style="font-size:.88rem;margin-top:.3rem">200 computers call '
                  'the bank at once, so that nobody else gets through. Meanwhile, four real customers try to sign in.</div>')
        if button.button("Start", key="start_flood", width="stretch", type="primary"):
            clicked = "flood"
    area = st.empty()  # one place for the running and the finished demo, so the old one never stays below the new one
    if clicked:
        still_working()
        (run_flood(area) if clicked == "flood" else run(clicked, guard, area))
    if "demo" in st.session_state:
        with area.container():
            (flood_result if st.session_state.demo["kind"] == "flood" else result)(st.session_state.demo)
    elif not clicked:
        st.caption("Every click picks another customer by chance. Attacks also come in quieter versions that are harder "
                   "to catch. The Test results page shows how BankGuard does on those.")


def close_bank(guard: dict):
    still_working()
    st.session_state.pop("demo", None)
    api("PUT", "/guard", json={"closed": st.session_state.night, "wait_minutes": guard["wait_minutes"]})


def run(kind: str, guard: dict, screen):
    st.session_state.pop("demo", None)
    try:
        customers = live_attack.load_customers()
        parts = live_attack.prepare_loud(kind, np.random.default_rng(), customers,
                                         paused=[a["username"] for a in guard["paused"] + api("GET", "/alerts").json()[:50]
                                                 if a.get("status", "open") == "open"],
                                         blocked=[b["ip"] for b in guard["blocked"]])
    except (FileNotFoundError, LookupError):
        st.error("The demo customers are missing or too old. Close BankGuard and double-click \u201cReset demo\u201d in the "
                 "folder windows.")
        return
    steps, tokens = [], {}
    waiting = "The customer is typing the payment. A person needs a few seconds for that." if kind == "normal" else ""
    for title, events in parts:
        for step in live_attack.play(events, customers, honest=not title.startswith("Attack"), tokens=tokens):
            steps.append(step)
            screen.html(log(kind, steps, running=True, note=waiting if len(steps) == 1 else ""))
    case, note = find_case(parts[-1][1]), ""
    if case and guard["closed"] and case["risk"] >= CRITICAL:
        screen.html(log(kind, steps, running=True, note="Nobody is there to answer. BankGuard is deciding by itself."))
        end = time.time() + PATIENCE
        while not case["shut_at"] and time.time() < end:
            time.sleep(1)
            case = find_case(parts[-1][1]) or case
        if case["shut_at"]:  # and what if the visitor simply comes back?
            steps += live_attack.play(parts[-1][1][:1], customers, tokens=tokens)
            note = f"Try {len(steps)}: the visitor came back after BankGuard shut them out."
    st.session_state.demo = {"kind": kind, "steps": steps, "case": case, "night": guard["closed"], "note": note}


def run_flood(screen):
    st.session_state.pop("demo", None)
    try:
        for f in flood.run():
            screen.html(flood_log(f))
    except (FileNotFoundError, ValueError):
        st.error("The demo customers are missing. Close BankGuard and double-click \u201cReset demo\u201d in the folder windows.")
        return
    st.session_state.demo = {"kind": "flood", "flood": f}


def flood_log(f: flood.Flood) -> str:
    rows = [("Requests sent by the 200 computers", f"{f.sent:,}", ""), ("Refused by the shield", f"{f.refused:,}", "green"),
            ("Answered", f"{f.sent - f.refused:,}", "")]
    rows += [(f"Real customer {i} signs in from home", f"Let in after {wait:.1f} seconds" if status in (200, 202)
              else "Did not get in", "green" if status in (200, 202) else "red") for i, (status, wait) in enumerate(f.waits, 1)]
    return (f'<div class="card"><b>Flooding the bank</b> {badge("Finished") if f.done else badge("Running", "amber")}'
            '<table class="plain" style="margin-top:.6rem">' + "".join(
                f'<tr><td>{what}</td><td class="right">{badge(value, colour)}</td></tr>' for what, value, colour in rows)
            + "</table></div>")


def flood_result(demo: dict):
    f = demo["flood"]
    left, right = st.columns([1.7, 1], gap="medium")
    left.html(flood_log(f))
    with right.container(border=True, key="card_result"):
        inside = sum(status in (200, 202) for status, _ in f.waits)
        st.html(badge("Bank stayed open", "green") if inside == len(f.waits) else badge("Some customers had to wait", "amber"))
        st.subheader(f"{inside} of {len(f.waits)} customers got in", anchor=False)
        st.text("The bank refused the flood before it did any work for it, and served the customers it knows first.")
        if st.button("See the flood", type="primary", width="stretch"):
            st.switch_page(st.session_state.pages["protection"])
        st.caption("Real floods can be thousands of times bigger. Then the internet provider has to help.")


def find_case(events: list) -> dict | None:
    addresses = {e.ip for e in events}
    return next((a for a in api("GET", "/alerts").json() if a["status"] == "open" and a["ip"] in addresses), None)


def result(demo: dict):
    left, right = st.columns([1.7, 1], gap="medium")
    left.html(log(demo["kind"], demo["steps"], running=False, note=demo["note"]))
    with right.container(border=True, key="card_result"):
        kind, case, steps = demo["kind"], demo["case"], demo["steps"]
        if case:
            alone = case["shut_at"] and case["shut_by"] == ALONE
            st.html(badge("BankGuard acted alone", "red") if alone else badge("Case opened", "red"))
            st.subheader("The visitor is shut out" if alone else "BankGuard noticed", anchor=False)
            st.text(headline(case) + ".")
            if alone:
                bullets(shut_out(case))
            elif demo["night"]:
                held = f"{rupees(money(case, 'frozen'))} stays on hold" if money(case, "frozen") else "The case waits"
                st.text(f"{held} until a person decides. The risk is {case['risk']:.0f}. BankGuard acts alone from {CRITICAL} on.")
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
        note = f"The last 8 of {len(steps)} tries. {note}"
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
    if step.code in REFUSED:
        return action, *REFUSED[step.code]
    return (action, *PAYMENTS.get(step.answer, (f"Answer {step.code}", "")))
