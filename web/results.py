"""How good is BankGuard? Every number comes from the files in the folder results."""
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from .style import INK, badge, bullets, cards, chart, header, legend, number_card
from .words import ATTACKS

FOLDER = Path(__file__).parent.parent / "results"
SHOWN = ["Rules only", "ML only", "Hybrid"]
NAMES = {"Rules only": "Rules alone", "ML only": "Learning models alone", "Hybrid": "Both together"}
GREY_BAR = "#d4d4d4"


@st.cache_data
def read(file: str) -> pd.DataFrame:
    return pd.read_csv(FOLDER / f"{file}.csv")


def live(trained_on: str = "both") -> pd.DataFrame:
    """Results of one way of training, one row per test. "both" is the model that runs in this demo."""
    df = read("both_worlds")
    return df[df.trained_on == trained_on].set_index("tested_on")


def page():
    header("Test results", "How many attacks does BankGuard catch, and how many honest customers does it disturb?")
    now = live()
    bank, new, real = now.loc["simulated bank"], now.loc["held-out attacks"], now.loc["real logins"]
    cards([
        number_card("Known attacks", f"{100 * bank.recall:.0f}%", "caught, of kinds it learned from",
                    "Measured on our simulated bank", "Simulated"),
        number_card("Honest visits", f"{100 * bank.false_positive_rate:.1f}%", "disturbed by a code or a call",
                    "Measured on our simulated bank", "Simulated"),
        number_card("New attacks", f"{100 * new.recall:.0f}%", "caught, of three kinds it never saw",
                    "Measured on our simulated bank", "Simulated"),
        number_card("Stolen accounts", f"{100 * real.recall:.0f}%",
                    f"found, {100 * real.false_positive_rate:.1f}% of others disturbed",
                    "Logins modelled on a real service", "Harder test")])

    left, right = st.columns([1.25, 1], gap="medium")
    with left.container(border=True, key="card_by_attack", height="stretch"):
        st.subheader("Attacks caught, by kind", anchor=False)
        st.caption("Percent of simulated attacks. The learning models close the gaps that fixed rules leave.")
        legend({NAMES["Rules only"]: GREY_BAR, "BankGuard": INK})
        chart(by_attack(bank), 250)
    with right.container(border=True, key="card_learned", height="stretch"):
        st.subheader("What it learned from realistic logins", anchor=False)
        st.caption("The same detector, before and after it also learned from logins modelled on a real service.")
        st.html(before_and_after())
        bullets(["It finds many more stolen accounts, and pays for that with more checks and a weaker eye for new attacks."])

    left, right = st.columns(2, gap="medium")
    with left.container(border=True, key="card_attackers", height="stretch"):
        st.html(badge("Real data"))
        st.subheader("Against real attackers", anchor=False)
        bullets(against_real_attackers())
    with right.container(border=True, key="card_compare", height="stretch"):
        st.html(badge("Simulated"))
        st.subheader("Is it better together?", anchor=False)
        st.html(together())
        st.caption("The main experiment of the paper, trained on the simulated bank only. Score is F1, from 0 to 1. It is only "
                   "high when many attacks are caught with few false alarms.")

    with st.container(border=True, key="card_real"):
        st.subheader("What these numbers do not say", anchor=False)
        bullets(["The logins of the harder test are artificial, but they follow the patterns of a real service in Norway, with "
                 "86 stolen accounts. They have no payments.", rules_on_real(), cards_line(),
                 "Real life is harder than our simulated bank. BankGuard is a study project, not a finished product."])


def before_and_after() -> str:
    old, new = live("our simulator"), live()
    groups = {"Realistic logins": [("Stolen accounts found", "real logins", "recall", 0),
                                   ("Honest logins disturbed", "real logins", "false_positive_rate", 1)],
              "Our simulated bank": [("Known attacks caught", "simulated bank", "recall", 0),
                                     ("New attacks caught", "held-out attacks", "recall", 0),
                                     ("Honest visits disturbed", "simulated bank", "false_positive_rate", 1)]}
    return '<table class="plain">' + "".join(
        f"<tr><th>{group}</th><th class='right'>Before</th><th class='right'>After</th></tr>" + "".join(
            f"<tr><td>{label}</td><td class='right'>{100 * old.loc[test, what]:.{digits}f}%</td>"
            f"<td class='right'><b>{100 * new.loc[test, what]:.{digits}f}%</b></td></tr>" for label, test, what, digits in rows)
        for group, rows in groups.items()) + "</table>"


def against_real_attackers() -> list[str]:
    r = read("real_attacks").set_index(["trained_on", "detector", "log"]).loc[("both", "BankGuard", "together")]
    return [f"{r.attackers:.0f} strangers attacked two real servers with {r.attacker_tries:,.0f} passwords. We played the public "
            "logs of those servers to BankGuard, which had never seen them.",
            f"It noticed {r.noticed:.0f} attackers. Those few were responsible for {100 * r.share_of_tries_noticed:.0f}% of all "
            "tries.", "Most of the others tried only a handful of passwords and left. The rule for password guessing waits for 10.",
            f"{r.users_disturbed:.0f} of the {r.users:.0f} real users of those servers would have needed a code."]


def together() -> str:
    summary = read("cv_summary").set_index("detector")
    rows = "".join(
        f"<tr><td>{NAMES[d]}</td><td class='right'>{100 * summary.loc[d].recall_mean:.0f}%</td>"
        f"<td class='right'>{100 * summary.loc[d].false_positive_rate_mean:.1f}%</td>"
        f"<td class='right'>{summary.loc[d].f1_attack_mean:.2f}</td></tr>" for d in SHOWN)
    return ('<table class="plain"><tr><th></th><th class="right">Caught</th><th class="right">Disturbed</th>'
            f'<th class="right">Score</th></tr>{rows}</table><div style="margin:.7rem 0 0">{better(summary)}</div>')


def better(summary: pd.DataFrame) -> str:
    rules, ml, both = (summary.loc[d].f1_attack_mean for d in SHOWN)
    first = "Together is clearly better than rules alone" if both > rules else "Together is not better than rules alone"
    return first + (", but not better than the learning models alone. The rules are still useful, because a person can read "
                    "why they fired." if both <= ml else ", and also better than the learning models alone.")


def rules_on_real() -> str:
    best = read("real_logins_rules").sort_values("takeovers_caught").iloc[-1]
    return f"On those logins, the best single rule found only {best.takeovers_caught:.0f} of {best.takeovers:.0f} stolen accounts."


def cards_line() -> str:
    c = read("real_cards")
    c = c[(c.test == "5-fold cross-validation") & (c.detector == "ML part of BankGuard")].iloc[0]
    return (f"The same kind of models, trained on real card payments, found {100 * c.recall:.0f}% of {c.frauds_tested:.0f} frauds. "
            "That shows the method works on real payments, but this demo does not use that data.")


def by_attack(bank: pd.Series) -> alt.LayerChart:
    rules = read("recall_by_attack").set_index("detector").loc["Rules only"]
    df = pd.DataFrame([{"Kind": label, "Detector": who, "Caught": 100 * value} for kind, label in ATTACKS.items()
                       for who, value in ((NAMES["Rules only"], rules[kind]), ("BankGuard", bank[f"caught_{kind}"]))])
    order = [NAMES["Rules only"], "BankGuard"]
    base = alt.Chart(df).encode(
        x=alt.X("Kind:N", title=None, sort=list(ATTACKS.values()), axis=alt.Axis(
            labelAngle=0, labelExpr="split(datum.label, ' ')")),
        xOffset=alt.XOffset("Detector:N", sort=order),
        y=alt.Y("Caught:Q", title=None, scale=alt.Scale(domain=[0, 108]), axis=alt.Axis(values=[0, 50, 100])),
        tooltip=["Kind:N", "Detector:N", alt.Tooltip("Caught:Q", format=".0f", title="Caught (%)")])
    bars = base.mark_bar(cornerRadiusEnd=4, width={"band": .88}).encode(color=alt.Color(
        "Detector:N", legend=None, scale=alt.Scale(domain=order, range=[GREY_BAR, INK])))
    labels = base.mark_text(dy=-7, font="Geist, sans-serif", fontSize=12, color="#525252").encode(
        text=alt.Text("Caught:Q", format=".0f"))
    return bars + labels
