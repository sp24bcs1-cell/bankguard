"""The first page: is the bank under attack, and what should happen next?"""
from html import escape

import altair as alt
import pandas as pd
import streamlit as st

from .bank import api
from .style import GREY, INK, badge, cards, chart, header, legend, number_card
from .words import RESULTS, came_from, headline, local_time, money, rupees, short, zone

RANGES = {"30 days": 30, "7 days": 7, "24 hours": 1}


def page():
    right = header("Overview", "Is anyone attacking the bank, and what should happen next?")
    if right.button("Run live demo", type="primary", icon=":material/play_circle:", width="stretch"):
        st.switch_page(st.session_state.pages["demo"])
    news()


@st.fragment(run_every="10s")
def news():
    stats, alerts = api("GET", "/stats").json(), api("GET", "/alerts").json()
    if stats["flood"]:
        flood(stats["flood"])
    if not stats["flood"] or any(a["status"] == "open" for a in alerts):  # never "everything is calm" during a flood
        status(stats, alerts)
    watch(stats["guard"])
    numbers(stats)
    activity(stats["hours"])
    latest(alerts)
    st.caption("This page updates by itself every 10 seconds. The bank and its customers are made up for this project.")


def status(stats: dict, alerts: list[dict]):
    waiting = sorted((a for a in alerts if a["status"] == "open"), key=lambda a: -a["risk"])
    with st.container(border=True, key="card_status"):
        text, button = st.columns([4, 1.1], vertical_alignment="center")
        if not waiting:
            text.html(f'{badge("All clear", "green")}<h2 style="margin:.6rem 0 .2rem">Everything is calm</h2>'
                      '<div class="muted">Nothing suspicious is waiting for a decision. You do not need to do anything.</div>')
            return
        first = waiting[0]
        urgent = headline(first) if len(waiting) == 1 else f"The most urgent one: {headline(first)}"
        held = f" {rupees(stats['held_paisa'])} stays on hold until someone decides." if stats["held_paisa"] else ""
        title = "1 case needs a decision" if len(waiting) == 1 else f"{len(waiting)} cases need a decision"
        text.html(f'{badge("Action needed", "red")}<h2 style="margin:.6rem 0 .2rem">{title}</h2>'
                  f"<div>{escape(urgent)}.{escape(held)}</div>"
                  '<div class="muted" style="margin-top:.2rem">What to do: open the case and follow the three steps.</div>')
        if button.button("Open the case", type="primary", width="stretch"):
            st.session_state.chosen = first["id"]
            st.switch_page(st.session_state.pages["alerts"])


def flood(f: dict):
    """Somebody tries to drown the bank in requests. The person needs to know that it is handled, and when it is not."""
    with st.container(border=True, key="card_flood"):
        text, button = st.columns([4, 1.1], vertical_alignment="center")
        text.html(f'{badge("Flood right now", "red")}<h2 style="margin:.6rem 0 .2rem">Somebody is flooding the bank with '
                  f'requests</h2><div>BankGuard has refused {f["refused"]:,} requests {came_from(f)}. Customers are served '
                  'first, so they still get in.</div>'
                  '<div class="muted" style="margin-top:.2rem">What to do: nothing for now. If it goes on for more than 10 '
                  "minutes, call the bank's internet provider. A very big flood has to be stopped before it reaches the "
                  "bank.</div>")
        if button.button("See the flood", type="primary", width="stretch"):
            st.switch_page(st.session_state.pages["protection"])


def watch(guard: dict):
    """Is a person there, and what happens if not?"""
    people = len(guard["on_duty"])
    with st.container(border=True, key="card_watch"):
        text, button = st.columns([4, 1.1], vertical_alignment="center")
        if guard["waits"]:
            label, line = badge("Someone is on duty"), (
                f"{people} {'person is' if people == 1 else 'people are'} watching. If a critical case gets no answer within "
                f"{guard['wait_minutes']} minutes, BankGuard shuts the visitor out by itself.")
        else:
            label = badge("Bank closed" if guard["closed"] else "Nobody on duty", "amber")
            line = "BankGuard does not wait for a person now. It shuts the visitor out of every critical case by itself."
        text.html(f'<div style="display:flex;gap:.8rem;align-items:center">{label}<span>{line}</span></div>')
        if button.button("Protection", width="stretch", icon=":material/shield:"):
            st.switch_page(st.session_state.pages["protection"])


def numbers(s: dict):
    alerts = s["confirmed"] + s["false_alarms"]
    calm = 100 * (1 - s["extra_check"] / s["served"]) if s["served"] else 100
    cards([
        number_card("Waiting for a decision", str(s["open"]),
                    f"{rupees(s['held_paisa'])} on hold" if s["held_paisa"] else "No money on hold",
                    "Money on hold only moves when a person says so", "Now", "red" if s["open"] else "green"),
        number_card("Attacks confirmed", str(s["confirmed"]), f"{rupees(s['stopped_paisa'])} stopped",
                    "Payments that never left the bank", "30 days"),
        number_card("False alarms", str(s["false_alarms"]), f"Out of {alerts} decided cases",
                    "Honest customers who got a call", "30 days"),
        number_card("Customers not disturbed", f"{calm:.1f}%", f"{s['extra_check']} of {s['served']:,} needed a check",
                    "Logins and payments with the right password", "30 days")])


def activity(hours: list[dict]):
    with st.container(border=True, key="card_activity"):
        title, choice = st.columns([2, 1], vertical_alignment="top")
        chosen = choice.segmented_control("Period", list(RANGES), default="30 days", required=True,
                                          label_visibility="collapsed", width="stretch")
        per = "hour" if chosen == "24 hours" else "day"
        with title.container(gap="xsmall"):
            st.subheader("Customer activity", anchor=False)
            st.caption(f"Logins and payments per {per}")
        legend({"Everything": "#d4d4d4", "Suspicious": INK})
        chart(area(table(hours, RANGES[chosen], per), per), 250)


def table(hours: list[dict], days: int, per: str) -> pd.DataFrame:
    """One row per day or hour, in the time zone of the person who is looking. Quiet times count as 0."""
    unit = "h" if per == "hour" else "D"
    df = pd.DataFrame(hours, columns=["hour", "total", "suspicious"])
    df["hour"] = pd.to_datetime(df["hour"], utc=True).dt.tz_convert(zone()).dt.tz_localize(None).dt.floor(unit)
    now = pd.Timestamp.now(zone()).tz_localize(None).floor(unit)
    steps = pd.date_range(end=now, periods=24 if per == "hour" else days, freq=unit)
    return (df.groupby("hour")[["total", "suspicious"]].sum().reindex(steps, fill_value=0)
            .rename_axis("time").reset_index())


def area(df: pd.DataFrame, per: str) -> alt.LayerChart:
    form = "%H:%M" if per == "hour" else "%d %b"
    base = alt.Chart(df).encode(x=alt.X("time:T", title=None, axis=alt.Axis(format=form, grid=False, tickCount=8)))

    def layer(column, line, top):
        fade = alt.Gradient(gradient="linear", x1=1, x2=1, y1=1, y2=0, stops=[
            alt.GradientStop(color="#ffffff", offset=0), alt.GradientStop(color=top, offset=1)])
        return base.mark_area(interpolate="monotone", color=fade, opacity=.9, line={"color": line, "strokeWidth": 1.5}
                              ).encode(y=alt.Y(f"{column}:Q", title=None, axis=alt.Axis(tickCount=4)))

    hover = alt.selection_point(on="pointerover", nearest=True, fields=["time"], empty=False)
    rule = base.mark_rule(color=GREY).encode(
        opacity=alt.condition(hover, alt.value(1), alt.value(0)),
        tooltip=[alt.Tooltip("time:T", title="When", format=form), alt.Tooltip("total:Q", title="Everything"),
                 alt.Tooltip("suspicious:Q", title="Suspicious")]).add_params(hover)
    return layer("total", GREY, "#d4d4d4") + layer("suspicious", INK, "#404040") + rule


def latest(alerts: list[dict]):
    with st.container(border=True, key="card_latest"):
        st.subheader("Latest cases", anchor=False)
        if not alerts:
            st.write("Nothing suspicious yet.")
            return
        rows = ""
        for a in alerts[:6]:
            label, colour = RESULTS[a["status"]]
            at_stake = money(a, "frozen", "rejected")
            rows += (f'<tr><td class="when">{escape(local_time(a))}</td><td>{escape(short(a))}</td>'
                     f'<td class="right">{rupees(at_stake) if at_stake else ""}</td><td class="right">{badge(label, colour)}</td></tr>')
        st.html('<table class="plain"><tr><th>When</th><th>What happened</th><th class="right">Money stopped</th>'
                f'<th class="right">Result</th></tr>{rows}</table>')
