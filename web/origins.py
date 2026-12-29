"""Where attacks come from: the origin card of one case, and the page with the world map."""
import json
from html import escape
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from detection.geo import COUNTRIES, country_name
from detection.networks import look_up
from . import words
from .bank import api, download, still_working
from .style import INK, badge, bullets, cards, chart, header, number_card

RESULTS = Path(__file__).parent.parent / "results"
CREDIT = ("Address list: [IP address data by DB-IP](https://db-ip.com), [RouteViews](https://www.routeviews.org) and the "
          "[NRO](https://www.nro.net) (CC BY 4.0). It works without the internet, so it can be a little out of date.")
WARNING = ("An address shows which network was used, not who sat at the keyboard. Attackers often hide behind rented servers "
           "or hijacked computers in other countries.")


# --- one case -----------------------------------------------------------------------------
def of_case(a: dict):
    """The card on the Alerts page. Two trails: the connection, and the money."""
    o = api("GET", f"/alerts/{a['id']}/origin").json()
    st.subheader("Where it came from", anchor=False)
    connection, money = st.columns(2, gap="large")
    with connection:
        st.html("<b>The connection</b>")
        table(connection_rows(a, o))
    with money:
        st.html("<b>The money</b>")
        if o["receivers"]:
            table([(words.name(r["username"]), receiver(r)) for r in o["receivers"]])
            bullets(["The receiving account is often the better trail: the bank knows who opened it."])
        else:
            st.html('<div class="muted">This visitor did not ask for a payment, so there is no money trail.</div>')
    st.caption(who_can_tell(o))
    if o["network"]["made_up"]:
        st.caption("This visitor comes from the attack simulator, so the network and its owner are examples.")
    st.download_button("Evidence for the authorities", download(f"/alerts/{a['id']}/evidence"), f"bankguard-case-{a['id']}.zip",
                       "application/zip", icon=":material/folder_zip:", key=f"evidence_{a['id']}", on_click="ignore",
                       help="A ZIP with a PDF report and a table of every step, with exact times. It holds real names, so "
                            "every download is written down.")


def table(rows: list[tuple[str, str]]):
    st.html('<table class="plain">' + "".join(f'<tr><td class="when">{escape(k)}</td><td>{escape(v)}</td></tr>' for k, v in rows)
            + "</table>")


def connection_rows(a: dict, o: dict) -> list[tuple[str, str]]:
    n = o["network"]
    rows = [("Country", country_name(n["country"]) if n["country"] else "Unknown")]
    if n["owner"]:
        rows.append(("Network", n["owner"] + (f" ({n['kind'].lower()})" if n["kind"] else "")))
    rows.append(("Address", o["address"]))
    if n["note"]:
        rows.append(("Note", n["note"]))
    rows.append(("Device", o["device"] or "Unknown"))
    first, last = words.local_time(o, "first_seen"), words.local_time(o, "last_seen").split()[-1]
    rows.append(("Seen", (first if first.endswith(last) else f"{first} to {last}")
                 + f", {o['tries']} login {'try' if o['tries'] == 1 else 'tries'}"))
    if o["own_address"]:
        rows.append(("Careful", "The customer often uses this address. The thief may control the customer's own device."))
    if other := sorted({*o["same_address"], *o["same_device"]}, reverse=True):
        rows.append(("Also seen in", "case " + ", ".join(map(str, other[:6])) + (" and more" if len(other) > 6 else "")))
    return rows


def receiver(r: dict) -> str:
    text = f"{words.rupees(r['asked_paisa'])} asked for, {words.rupees(r['got_paisa'])} received."
    if r["other_cases"]:
        text += f" Also a receiver in case {', '.join(map(str, r['other_cases'][:6]))}."
    return text


def who_can_tell(o: dict) -> str:
    owner = o["network"]["owner"]
    return (f"Only {owner} can say who used this connection at that second, and it only tells the authorities. "
            if owner else "") + "In Pakistan, report cybercrime to the NCCIA, helpline 1799."


# --- the page -----------------------------------------------------------------------------
def page():
    header("Attack origins", "Where do attacks come from, and who can help to stop them?")
    views = {"real": "Real attackers", "bank": "This bank (simulated)"}
    view = st.segmented_control("Show", list(views), default="real", format_func=views.get, required=True,
                                label_visibility="collapsed")
    places = real_attackers() if view == "real" else this_bank()
    if places.empty:
        st.info("No attack yet. Start one on the Live demo page.")
    else:
        left, right = st.columns([2.2, 1], gap="medium")
        with left.container(border=True, key="card_map", height="stretch"):
            st.subheader("The networks that attacks came through", anchor=False)
            world(places, "Attackers" if view == "real" else "Cases")
            st.caption(WARNING)
        with right.container(border=True, key="card_places", height="stretch"):
            st.subheader("Most often", anchor=False)
            rows = "".join(f"<tr><td>{escape(name)}</td><td class='right'>{count}</td></tr>"
                           for name, count in zip(places["name"].head(8), places["count"]))
            rest = places["count"].iloc[8:].sum()
            rows += f"<tr><td class='muted'>{len(places) - 8} other countries</td><td class='right'>{rest}</td></tr>" if rest else ""
            st.html(f'<table class="plain">{rows}</table>')
    owner_of_an_address()


def real_attackers() -> pd.DataFrame:
    """Strangers who really attacked two servers on the internet (ml/real_attacks.py)."""
    df = pd.read_csv(RESULTS / "real_attack_origins.csv", keep_default_na=False)  # "NA" is Namibia, not a missing value
    noticed = pd.read_csv(RESULTS / "real_attacks.csv").set_index(["trained_on", "detector", "log"]).loc[
        ("both", "BankGuard", "together")]
    cards([
        number_card("Real attackers", str(df.addresses.sum()), f"{df.tries.sum():,} password tries",
                    "From the public logs of two real servers", "Real data"),
        number_card("Countries", str(len(df)), "Where their networks are registered", "Not proof of who they are", "Real data"),
        number_card("Password tries covered", f"{100 * noticed.share_of_tries_noticed:.0f}%",
                    f"{noticed.noticed:.0f} of {noticed.attackers:.0f} attackers noticed",
                    "The rest stopped after a few tries, or was very slow", "Real data")])
    return located(df.rename(columns={"addresses": "count"}))


def this_bank() -> pd.DataFrame:
    cases = [a["country"] for a in api("GET", "/alerts").json() if a["status"] != "false_alarm" and a["country"]]
    df = pd.Series(cases, dtype="object").value_counts().rename_axis("country").reset_index(name="count")
    return located(df)


def located(df: pd.DataFrame) -> pd.DataFrame:
    df = df[df["country"].isin(COUNTRIES)].copy()
    df["name"] = df["country"].map(country_name)
    df["lat"], df["lon"] = (df["country"].map(lambda c, i=i: COUNTRIES[c][i]) for i in (0, 1))
    return df.sort_values(["count", "name"], ascending=[False, True], ignore_index=True)


@st.cache_data
def land() -> dict:
    """Coast lines only. Made from Natural Earth (public domain) through the package world-atlas."""
    return json.loads(Path(__file__).with_name("land.json").read_text(encoding="utf-8"))


def world(places: pd.DataFrame, what: str):
    ground = alt.Chart(alt.Data(values=[land()])).mark_geoshape(fill="#ededed", stroke="#ffffff", strokeWidth=.5)
    dots = alt.Chart(places).mark_circle(color=INK, opacity=.78, stroke="#ffffff", strokeWidth=1.5).encode(
        longitude="lon:Q", latitude="lat:Q",
        size=alt.Size("count:Q", legend=None, scale=alt.Scale(domain=[0, int(places["count"].max())], range=[45, 1100])),
        order=alt.Order("count:Q", sort="descending"),
        tooltip=[alt.Tooltip("name:N", title="Country"), alt.Tooltip("count:Q", title=what)])
    chart((ground + dots).project("equalEarth"), 330)


def owner_of_an_address():
    with st.container(border=True, key="card_owner"):
        st.subheader("Who runs this network?", anchor=False)
        st.caption("Type any internet address, for example 8.8.8.8. Nothing is sent over the internet.")
        with st.form("owner", border=False):
            box, button = st.columns([3, 1], vertical_alignment="bottom")
            address = box.text_input("Internet address", max_chars=45, label_visibility="collapsed", placeholder="8.8.8.8")
            asked = button.form_submit_button("Look up", type="primary", width="stretch")
        if asked and address.strip():
            still_working()
            n = look_up(address)
            rows = [("Company", n.owner), ("Network number", f"AS{n.asn}" if n.asn else ""),
                    ("Country", country_name(n.country) if n.country else ""), ("Note", n.note)]
            table([(k, v) for k, v in rows if v])
            if n.owner:
                st.text(f"Report abuse to {n.owner}. Only this company can find the customer behind the address.")
        st.caption(CREDIT)
