"""The security desk: streamlit run dashboard.py   (the bank must be running too)

This file only handles signing in and the menu. Each page has its own file in the folder web.
"""
import streamlit as st

from web import alerts, bank, how_it_works, live_demo, origins, overview, protection, results, style

st.set_page_config(page_title="BankGuard", page_icon="static/icon.png", layout="wide")


def menu() -> dict[str, list]:
    pages = {
        "overview": st.Page(overview.page, title="Overview", icon=":material/dashboard:", url_path="overview", default=True),
        "alerts": st.Page(alerts.page, title="Alerts", icon=":material/notifications:", url_path="alerts"),
        "origins": st.Page(origins.page, title="Attack origins", icon=":material/public:", url_path="origins"),
        "protection": st.Page(protection.page, title="Protection", icon=":material/shield:", url_path="protection"),
        "demo": st.Page(live_demo.page, title="Live demo", icon=":material/play_circle:", url_path="demo"),
        "how": st.Page(how_it_works.page, title="How it works", icon=":material/account_tree:", url_path="how"),
        "results": st.Page(results.page, title="Test results", icon=":material/bar_chart:", url_path="results")}
    st.session_state.pages = pages  # so that buttons on one page can open another
    return {"Security desk": [pages[p] for p in ("overview", "alerts", "origins", "protection")],
            "Presentation": [pages["demo"], pages["how"], pages["results"]]}


def main():
    st.html(style.CSS)
    if "token" not in st.session_state:
        return bank.sign_in()
    bank.still_working()
    st.logo("static/logo.svg", size="large")
    page = st.navigation(menu())
    with st.sidebar.container(key="account", gap="xsmall"):
        st.text(f"Signed in as {st.session_state.get('name', 'analyst')}")
        if st.button("Sign out", icon=":material/logout:", width="stretch"):
            bank.sign_out()
    return page.run()


main()
