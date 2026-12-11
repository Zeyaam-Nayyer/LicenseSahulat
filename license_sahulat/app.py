"""
app.py — Main Streamlit multipage entry point for License Sahulat.

Initializes shared session state (chat history + per-session rate-limit timestamps),
loads the monochrome theme/CSS once, and routes between the Chat guide and the
password-protected Admin page via st.navigation.
"""

from __future__ import annotations

import secrets
import streamlit as st

import config  # Loads .env once via python-dotenv and exposes centralized settings.
from shield.sanitize import sanitize_input
from ui import inject_theme_and_background

_ = sanitize_input  # Exposed at entry point; pages call sanitize_input before search.

st.set_page_config(
    page_title="License Sahulat — Punjab Driving Licence Guide",
    page_icon=":material/directions_car:",
    layout="centered",
)

# Initialize shared session state in one place.
if "session_id" not in st.session_state:
    st.session_state.session_id = secrets.token_hex(16)
if "messages" not in st.session_state:
    st.session_state.messages = []
if "question_timestamps" not in st.session_state:
    st.session_state.question_timestamps = []
if "input_warning" not in st.session_state:
    st.session_state.input_warning = None
if "admin_authenticated" not in st.session_state:
    st.session_state.admin_authenticated = False
if "admin_failed_attempts" not in st.session_state:
    st.session_state.admin_failed_attempts = 0
if "admin_lockout_until" not in st.session_state:
    st.session_state.admin_lockout_until = 0.0
if "admin_last_active" not in st.session_state:
    st.session_state.admin_last_active = 0.0

try:
    # Load monochrome theme and subtle animated background on every page.
    inject_theme_and_background()

    pages = [
        st.Page(
            "app_pages/chat.py",
            title="License Sahulat",
            icon=":material/directions_car:",
            default=True,
            help="Ask questions about Punjab driving licences in English, Urdu, and Roman Urdu.",
        ),
        st.Page(
            "app_pages/admin.py",
            title="Admin",
            icon=":material/admin_panel_settings:",
            help="Password-protected knowledge base editor to add, edit, or delete passages.",
        ),
    ]

    current_page = st.navigation(pages, position="top")
    current_page.run()
except Exception:
    st.error(
        "Something went wrong while loading License Sahulat. Please refresh and try again.",
        icon=":material/error:",
    )
