"""The look that every page shares: cards, badges, the page header and the chart colours."""
from html import escape

import streamlit as st

INK, GREY, LINE = "#171717", "#a3a3a3", "#e5e5e5"

CSS = """<style>
.block-container { max-width: 1180px; padding: 1.4rem 2rem 3rem; }
[data-testid="stHeader"] { background: transparent; }
h1 { padding: 0 0 .7rem !important; letter-spacing: -.02em; }
h2, h3 { padding: 0 0 .55rem !important; letter-spacing: -.01em; }
[data-testid="stTextInputRootElement"], [data-testid="stTextInputRootElement"] * { background: #fff !important; }
button[data-variant="segmented_control"][aria-checked="true"] { background: #f5f5f5 !important; border-color: #e5e5e5 !important;
  font-weight: 600; }
[data-testid="stSidebar"] { min-width: 232px; max-width: 232px; }
[data-testid="stSidebarNavLink"] { border-radius: 8px; }

/* Cards: st.container(border=True, key="card_...") and the HTML ones below look the same. */
[class*="st-key-card"], .card { background: #fff; border: 1px solid #e5e5e5; border-radius: 12px;
  box-shadow: 0 1px 2px rgba(0, 0, 0, .05); }
[class*="st-key-card"] { padding: 1.25rem 1.4rem; }
.card { padding: 1.15rem 1.25rem; box-sizing: border-box; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 1rem; }
.card .top { display: flex; justify-content: space-between; align-items: center; gap: .5rem; min-height: 1.5rem;
  color: #737373; font-size: .9rem; }
.card .number { font-size: 1.75rem; font-weight: 600; letter-spacing: -.02em; line-height: 1.2; margin: .45rem 0 .9rem;
  font-variant-numeric: tabular-nums; }
.card .note { font-weight: 500; font-size: .9rem; }
.card .small { color: #737373; font-size: .86rem; margin-top: .15rem; line-height: 1.45; }

.badge { display: inline-block; border: 1px solid #e5e5e5; border-radius: 999px; padding: .1rem .6rem;
  font-size: .78rem; font-weight: 500; white-space: nowrap; background: #fff; color: #0a0a0a; }
.badge.red { background: #fef2f2; border-color: #fecaca; color: #b91c1c; }
.badge.amber { background: #fffbeb; border-color: #fde68a; color: #92400e; }
.badge.green { background: #f0fdf4; border-color: #bbf7d0; color: #166534; }

.st-key-card_story h2 { padding-bottom: 1.1rem !important; line-height: 1.35; }
.st-key-account [data-testid="stText"] { font-size: .9rem; color: #737373; }

.muted { color: #737373; }
.steps { list-style: none; margin: 0; padding: 0 !important; counter-reset: s; }
.steps li { counter-increment: s; position: relative; margin: 0 0 .7rem !important; padding: .1rem 0 0 2.1rem !important;
  line-height: 1.5; }
.steps li::before { content: counter(s); position: absolute; left: 0; top: 0; width: 1.45rem; height: 1.45rem;
  border-radius: 50%; background: #171717; color: #fff; font-size: .8rem; font-weight: 600; text-align: center;
  line-height: 1.45rem; }
.facts { margin: 0; padding: 0 !important; list-style: none; }
.facts li { margin: 0 0 .45rem !important; padding: 0 0 0 1rem !important; position: relative; line-height: 1.5; }
.facts li::before { content: ""; position: absolute; left: 0; top: .62em; width: 5px; height: 5px; border-radius: 50%;
  background: #a3a3a3; }

table.plain { width: 100%; border-collapse: collapse; font-size: .92rem; }
table.plain th { text-align: left; font-weight: 500; color: #737373; padding: .5rem .7rem; border: 0;
  border-bottom: 1px solid #e5e5e5; }
table.plain td { padding: .65rem .7rem; border: 0; border-bottom: 1px solid #f0f0f0; vertical-align: top; }
table.plain tr:last-child td { border-bottom: 0; }
table.plain .right { text-align: right; font-variant-numeric: tabular-nums; }
table.plain .when { white-space: nowrap; color: #737373; }

.legend { display: flex; gap: 1.2rem; font-size: .86rem; color: #525252; }
.legend i { display: inline-block; width: .7rem; height: .7rem; border-radius: 3px; margin-right: .4rem;
  vertical-align: -1px; }
</style>"""


def header(title: str, subtitle: str):
    """Page title on the left. Returns the column on the right, for the page's main button."""
    left, right = st.columns([4, 1.1], vertical_alignment="center")
    with left.container(gap="xxsmall"):
        st.title(title, anchor=False)
        st.caption(subtitle)
    return right


def badge(text: str, colour: str = "") -> str:
    return f'<span class="badge {colour}">{escape(text)}</span>'


def number_card(label: str, number: str, note: str, small: str, tag: str = "", colour: str = "") -> str:
    return (f'<div class="card"><div class="top"><span>{escape(label)}</span>{badge(tag, colour) if tag else ""}</div>'
            f'<div class="number">{escape(number)}</div><div class="note">{escape(note)}</div>'
            f'<div class="small">{escape(small)}</div></div>')


def cards(items: list[str]):
    st.html(f'<div class="cards">{"".join(items)}</div>')


def numbered(items: list[str]):
    st.html('<ol class="steps">' + "".join(f"<li>{escape(x)}</li>" for x in items) + "</ol>")


def bullets(items: list[str]):
    st.html('<ul class="facts">' + "".join(f"<li>{escape(x)}</li>" for x in items) + "</ul>")


def legend(items: dict[str, str]):
    st.html('<div class="legend">' + "".join(f'<span><i style="background:{c}"></i>{escape(name)}</span>'
                                             for name, c in items.items()) + "</div>")


def chart(c, height: int):
    """One look for all charts: quiet grid, no frame, the font of the page."""
    text = {"labelFont": "Geist, sans-serif", "titleFont": "Geist, sans-serif", "labelColor": "#737373",
            "titleColor": "#737373", "labelFontSize": 12, "titleFontSize": 12, "titleFontWeight": "normal"}
    st.altair_chart(c.properties(height=height).configure_view(stroke=None).configure_axis(
        **text, domain=False, ticks=False, gridColor="#f0f0f0", labelPadding=8), width="stretch", theme=None)
