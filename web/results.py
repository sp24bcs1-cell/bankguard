"""How good is BankGuard? Every number comes from the files in the folder results."""
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from .style import INK, badge, bullets, cards, chart, header, legend, number_card
from .words import ATTACKS

FOLDER = Path(__file__).parent.parent / "results"
SHOWN = ["Rules only", "ML only", "Hybrid"]
NAMES = {"Rules only": "Rules alone", "ML only": "Learning models alone", "Hybrid": "BankGuard (both together)"}


@st.cache_data
def read(file: str) -> pd.DataFrame:
    return pd.read_csv(FOLDER / f"{file}.csv")


def page():
    header("Test results", "How many attacks does BankGuard catch, and how many honest customers does it disturb?")
    summary, new = read("cv_summary").set_index("detector"), read("unseen_variant").set_index("detector")
    card, logins = read("real_cards"), read("real_logins")
    card = card[(card.test == "5-fold cross-validation") & (card.detector == "ML part of BankGuard")].iloc[0]
    login = logins[(logins.trained_on == "real logins") & (logins.detector == "ML only")].iloc[0]
    hybrid = summary.loc["Hybrid"]
    cards([
        number_card("Known attacks caught", f"{100 * hybrid.recall_mean:.0f}%", "Attacks like those it learned from",
                    "Measured on our simulated bank", "Simulated"),
        number_card("Honest visits disturbed", f"{100 * hybrid.false_positive_rate_mean:.1f}%", "A code or a call, for no reason",
                    "Measured on our simulated bank", "Simulated"),
        number_card("New attacks caught", f"{100 * new.loc['Hybrid'].recall:.0f}%", "A slow attack it had never seen",
                    "Measured on our simulated bank", "Simulated"),
        number_card("Real card fraud found", f"{100 * card.recall:.0f}%", f"{card.frauds_tested:.0f} frauds, public data",
                    "Learning models only", "Real data")])

    left, right = st.columns([1.25, 1], gap="medium")
    with left.container(border=True, key="card_by_attack", height="stretch"):
        st.subheader("Attacks caught, by kind", anchor=False)
        st.caption("Percent of simulated attacks. The learning models close the gaps that fixed rules leave.")
        legend({NAMES["Rules only"]: "#d4d4d4", NAMES["Hybrid"]: INK})
        chart(by_attack(), 250)
    with right.container(border=True, key="card_compare", height="stretch"):
        st.subheader("Is it better together?", anchor=False)
        rows = "".join(
            f"<tr><td>{NAMES[d]}</td><td class='right'>{100 * summary.loc[d].recall_mean:.0f}%</td>"
            f"<td class='right'>{100 * summary.loc[d].false_positive_rate_mean:.1f}%</td>"
            f"<td class='right'>{summary.loc[d].f1_attack_mean:.2f}</td></tr>" for d in SHOWN)
        st.html('<table class="plain"><tr><th></th><th class="right">Caught</th><th class="right">Disturbed</th>'
                f'<th class="right">Score</th></tr>{rows}</table>')
        st.caption("Score is F1, from 0 to 1. It is only high when many attacks are caught with few false alarms.")
        bullets([better(summary)])

    with st.container(border=True, key="card_real"):
        st.html(badge("Modelled on real logins"))
        st.subheader("A harder test: logins of an online service", anchor=False)
        bullets(["The data is artificial, but it follows the patterns of a real service in Norway, with 86 stolen accounts.",
                 f"The learning models, trained on such logins, found {100 * login.recall:.0f}% of the stolen accounts and "
                 f"disturbed {100 * login.false_positive_rate:.1f}% of honest logins.", rules_on_real(),
                 "This is much weaker than on our own simulated bank, so expect real life to be harder than the numbers above. "
                 "This data also has no payments to look at. BankGuard is a study project, not a finished product."])


def better(summary: pd.DataFrame) -> str:
    rules, ml, both = (summary.loc[d].f1_attack_mean for d in SHOWN)
    first = "Together is clearly better than rules alone" if both > rules else "Together is not better than rules alone"
    return first + (", but not better than the learning models alone. The rules are still useful, because a person can read "
                    "why they fired." if both <= ml else ", and also better than the learning models alone.")


def rules_on_real() -> str:
    best = read("real_logins_rules").sort_values("takeovers_caught").iloc[-1]
    return f"The best single rule found {best.takeovers_caught:.0f} of {best.takeovers:.0f} stolen accounts."


def by_attack() -> alt.LayerChart:
    df = read("recall_by_attack").set_index("detector").loc[["Rules only", "Hybrid"], list(ATTACKS)].stack().reset_index()
    df.columns = ["detector", "kind", "caught"]
    df["Kind"], df["Detector"], df["Caught"] = df.kind.map(ATTACKS), df.detector.map(NAMES), 100 * df.caught
    base = alt.Chart(df).encode(
        x=alt.X("Kind:N", title=None, sort=list(ATTACKS.values()), axis=alt.Axis(labelAngle=0, labelLimit=140)),
        xOffset=alt.XOffset("Detector:N", sort=[NAMES["Rules only"], NAMES["Hybrid"]]),
        y=alt.Y("Caught:Q", title=None, scale=alt.Scale(domain=[0, 108]), axis=alt.Axis(values=[0, 50, 100])),
        tooltip=["Kind:N", "Detector:N", alt.Tooltip("Caught:Q", format=".0f", title="Caught (%)")])
    bars = base.mark_bar(cornerRadiusEnd=4, width={"band": .88}).encode(color=alt.Color(
        "Detector:N", legend=None, scale=alt.Scale(domain=[NAMES["Rules only"], NAMES["Hybrid"]], range=["#d4d4d4", INK])))
    labels = base.mark_text(dy=-7, font="Geist, sans-serif", fontSize=12, color="#525252").encode(
        text=alt.Text("Caught:Q", format=".0f"))
    return bars + labels
