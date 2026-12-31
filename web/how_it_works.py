"""Explains BankGuard to someone who has never heard of machine learning."""
import streamlit as st

from detection.risk import CRITICAL, HIGH, MEDIUM
from detection.rules import ACCOUNTS_PER_IP, FAILURES_PER_ACCOUNT, RULES, TRAVEL_KMH
from .style import badge, bullets, header
from .words import RULES as RULE_NAMES

FLOW = """<style>
.flow { display: grid; grid-template-columns: 1fr 1.6rem 1fr 1.6rem 1fr 1.6rem 1fr; align-items: stretch; }
.flow .arrow { align-self: center; text-align: center; color: #a3a3a3; font-size: 1.2rem; }
.flow .card b { display: block; margin: .5rem 0 .25rem; }
.flow .dot { display: inline-block; width: 1.6rem; height: 1.6rem; border-radius: 50%; background: #171717; color: #fff;
  text-align: center; line-height: 1.6rem; font-size: .85rem; font-weight: 600; }
.flow .muted { font-size: .9rem; line-height: 1.45; }
.bands { display: grid; grid-template-columns: repeat(4, 1fr); gap: 4px; }
.bands > div { padding: .9rem 1rem; border-radius: 8px; line-height: 1.45; font-size: .92rem; }
.bands b { display: block; font-size: 1rem; }
</style>"""

IN_WORDS = {
    "brute_force": f"{FAILURES_PER_ACCOUNT} or more wrong passwords on one account within 15 minutes.",
    "credential_stuffing": f"One address fails on {ACCOUNTS_PER_IP} or more different accounts within 10 minutes.",
    "impossible_travel": f"A login so far from the last one that the customer would need to travel faster than "
                         f"{TRAVEL_KMH} km/h, on a new device and in a new country.",
    "session_hijacking": "A payment from a device and an address that never signed in. The open login was probably copied.",
    "abnormal_transfer": "An amount far outside what this customer usually sends, to someone they never paid before."}


def step(n: int, title: str, text: str) -> str:
    return f'<div class="card"><span class="dot">{n}</span><b>{title}</b><div class="muted">{text}</div></div>'


def page():
    header("How it works", "From a login to a decision, in four steps.")
    st.html(FLOW + '<div class="flow">' + '<div class="arrow">&rarr;</div>'.join([
        step(1, "Someone visits", "A person logs in or sends money. BankGuard writes down when, from where and with which device."),
        step(2, "Two kinds of checks", "Five fixed rules look for known tricks. Three learning models look for anything unusual."),
        step(3, "One number", "All checks are combined into one risk score from 0 to 100."),
        step(4, "The right reaction", "The higher the risk, the stronger the reaction, day and night. A person takes the final decision."),
    ]) + "</div>")

    with st.container(border=True, key="card_bands"):
        st.subheader("What happens at each risk", anchor=False)
        st.html(f"""<div class="bands">
          <div style="background:#f5f5f5"><b>0 to {MEDIUM - 1}: let through</b>The customer notices nothing.</div>
          <div style="background:#fef3c7"><b>{MEDIUM} to {HIGH - 1}: ask for a code</b>The customer types a code from their
            phone. A thief does not have that phone.</div>
          <div style="background:#fee2e2"><b>{HIGH} to {CRITICAL - 1}: hold and call</b>A payment is put on hold at once, and a
            person at the bank calls the customer.</div>
          <div style="background:#fecaca"><b>{CRITICAL} to 100: shut out</b>The same. If nobody answers in time, BankGuard
            shuts the visitor out by itself.</div></div>""")

    rules, models = st.columns(2, gap="medium")
    with rules.container(border=True, key="card_rules", height="stretch"):
        st.subheader("Five rules for known tricks", anchor=False)
        st.html('<table class="plain">' + "".join(
            f"<tr><td><b>{RULE_NAMES[r]}</b> {badge(RULES[r]['attack'])}<br><span class='muted'>{IN_WORDS[r]}</span></td></tr>"
            for r in RULES) + "</table>")
        st.caption("The small codes come from MITRE ATT&CK, a public list of the tricks that attackers use. The limits come "
                   "from published standards.")
    with models.container(border=True, key="card_models", height="stretch"):
        st.subheader("Three models that learned", anchor=False)
        bullets(["Random Forest and Gradient Boosting have seen thousands of normal visits and hundreds of attacks. They ask: "
                 "does this look like an attack I know? Each learned in its own way, and BankGuard uses their average. They "
                 "learned from our simulated bank and from logins modelled on a real service.",
                 "Isolation Forest was never told what an attack is. It asks: is this visit different from all others?"])
        st.subheader("Who decides what", anchor=False)
        bullets(["The computer may ask for a code, put a payment on hold, or shut a visitor out. All of that can be undone.",
                 "Only a person can release the money or stop it for good.",
                 "The AI writer only drafts the report. It gets no names or addresses and takes no decisions."])
        st.subheader("The door in front", anchor=False)
        bullets(["Before all of this, every request passes a door. It turns away requests that are too big, too slow or too many, "
                 "and it cleans the text that strangers type. So the bank stays open when somebody floods it."])
        st.subheader("What it cannot do", anchor=False)
        bullets(["It does not catch every attack, and it sometimes disturbs honest customers. The Test results page shows how "
                 "often."])
