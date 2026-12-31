"""Talks to the bank's API with the analyst's login, and shows the sign-in pages.

The dashboard has no database access of its own, so the same permission checks apply here as
everywhere else.
"""
import time

import requests
import streamlit as st

API = "http://127.0.0.1:8000"
EXTEND_AFTER = 300  # seconds


def api(method: str, path: str, **kwargs):
    headers = {"Authorization": f"Bearer {st.session_state.token}"} if "token" in st.session_state else {}
    try:
        r = requests.request(method, API + path, headers=headers, timeout=60, **kwargs)
    except requests.ConnectionError:
        st.error("The bank is not running. Double-click the BankGuard icon to start it, then reload this page.")
        st.stop()
    if r.status_code == 401 and "token" in st.session_state:
        forget("You were signed out after 15 minutes without activity. Please sign in again.")
    if r.status_code == 403:
        forget("This account is not an analyst, or this computer is blocked.")
    if r.status_code in (429, 503) and "token" in st.session_state:  # the bank limits its analysts, too
        st.warning("The bank is very busy, or you clicked too often. Please wait a minute and try again.")
        st.stop()
    return r


def download(path: str):
    """For download buttons. Streamlit runs the result later, outside the page, where the login in
    st.session_state cannot be read. So it is remembered here."""
    headers = {"Authorization": f"Bearer {st.session_state.token}"}

    def fetch() -> bytes:
        r = requests.get(API + path, headers=headers, timeout=60)
        r.raise_for_status()  # better no file than a file with an error message inside
        return r.content
    return fetch


def still_working():
    """Call this when the analyst does something, never from the automatic refresh. Otherwise an
    empty chair would stay signed in for as long as the page is open."""
    if time.time() - st.session_state.get("extended", 0) > EXTEND_AFTER:
        r = api("POST", "/session/extend")
        if r.status_code == 200:
            st.session_state.token, st.session_state.extended = r.json()["access_token"], time.time()


def sign_out():
    """The button. It also tells the bank, so that the old login stops working and nobody counts as on duty."""
    api("POST", "/logout")
    forget()


def forget(message: str = ""):
    st.session_state.clear()
    st.session_state.message = message
    st.rerun()


def sign_in():
    _, middle, _ = st.columns([1, 1, 1])
    with middle:
        st.space("large")
        st.image("static/logo.svg", width=170)
        with st.container(border=True, key="card_sign_in"):
            if message := st.session_state.pop("message", ""):
                st.info(message)
            if "challenge" in st.session_state:
                enter_code()
            else:
                enter_password()
        st.caption("For bank analysts only. All customers are made up.")


def enter_password():
    st.subheader("Sign in to the security desk", anchor=False)
    with st.form("sign_in", border=False):
        name = st.text_input("Analyst username")
        password = st.text_input("Password", type="password")
        if st.form_submit_button("Sign in", type="primary", width="stretch"):
            r = api("POST", "/login", json={"username": name, "password": password})
            if r.status_code == 202:  # password correct, staff always need a code as well
                st.session_state.challenge = r.json()["challenge_id"]
                st.session_state.name = name.strip().lower()
                st.rerun()
            st.error({429: "Too many attempts. Try again later.", 503: "The bank is very busy. Please try again in a moment."}
                     .get(r.status_code, "Wrong username or password."))


def enter_code():
    st.subheader("Enter your one-time code", anchor=False)
    st.caption("A real bank would send it to your phone. In this demo it appears in the black BankGuard window.")
    with st.form("code", border=False):
        code = st.text_input("Six digits", max_chars=6)
        if st.form_submit_button("Continue", type="primary", width="stretch"):
            r = api("POST", "/login/otp", json={"challenge_id": st.session_state.challenge, "code": code.strip()})
            if r.status_code == 200:
                st.session_state.token, st.session_state.extended = r.json()["access_token"], time.time()
                del st.session_state["challenge"]
                st.rerun()
            st.error("Wrong or expired code.")
    if st.button("Start again", type="tertiary"):
        forget()
