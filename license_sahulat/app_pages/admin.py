"""
app_pages/admin.py — Password-protected Knowledge Base Admin page.

Supports authentication via:
1. SQLite (`admin_auth.db`, salted PBKDF2-SHA256 hash) when set locally/in-app, OR
2. `st.secrets["ADMIN_PASSWORD"]` / `ADMIN_PASSWORD` env var (for Streamlit Cloud).

Never hardcodes any password. Strips HTML from all admin inputs and rebuilds
the search index immediately after saving.
"""

from __future__ import annotations

import datetime
from typing import Optional

import pandas as pd
import streamlit as st

import config
from auth_db import has_sqlite_password, set_admin_password
from data import load_kb, save_kb
from safety import strip_html
from shield.auth import (
    check_admin_session_timeout,
    get_lockout_remaining,
    get_secret_admin_password,
    log_admin_action,
    validate_admin_row,
    verify_admin_login,
)
from shield.kb_guard import summarize_kb_audit

LANGUAGE_OPTIONS = ["en", "ur", "roman_ur"]


try:
    st.header("Knowledge base admin", icon=":material/admin_panel_settings:")

    sqlite_configured = has_sqlite_password()
    secret_password, secret_source = get_secret_admin_password()

    if not sqlite_configured and not secret_password:
        st.error(
            "Admin access is not configured yet. Run `python set_admin_password.py` "
            "to set your password in SQLite, or add `ADMIN_PASSWORD` to Streamlit secrets.",
            icon=":material/lock:",
        )
        st.stop()

    # Enforce session timeout before rendering protected tabs.
    check_admin_session_timeout(st.session_state)

    # Login gate with 5-attempt / 5-minute lockout
    if not st.session_state.get("admin_authenticated", False):
        lockout_left = get_lockout_remaining(st.session_state)
        if lockout_left > 0:
            st.error(
                f"Too many failed attempts. Locked out for {lockout_left} seconds.",
                icon=":material/lock_clock:",
            )
            st.stop()

        with st.form("admin_login_form"):
            entered_pw = st.text_input("Admin password", type="password", key="admin_pw_input")
            login_submitted = st.form_submit_button("Sign in", icon=":material/login:")

        if login_submitted:
            ok, msg = verify_admin_login(
                entered_pw,
                st.session_state,
                secret_pw=secret_password,
                secret_source=secret_source,
            )
            if ok:
                st.rerun()
            else:
                st.error(msg, icon=":material/block:")
        st.stop()

    with st.container(horizontal=True, horizontal_alignment="right"):
        if st.button("Sign out", key="admin_logout_btn", icon=":material/logout:"):
            st.session_state.admin_authenticated = False
            st.session_state.admin_last_active = 0.0
            log_admin_action("logout", "admin signed out")
            st.rerun()

    kb_df, kb_error = load_kb()
    if kb_error or kb_df is None:
        st.error(kb_error or "Knowledge base could not be loaded.", icon=":material/error:")
        st.stop()

    audit_counts = summarize_kb_audit(kb_df)
    st.caption(
        f"Active CSV: `{config.KB_CSV_FILENAME}` · Total: {audit_counts['total']} · "
        f"Clean: {audit_counts['clean']} · Warning: {audit_counts['warning']} · "
        f"Quarantined: {audit_counts['quarantined']}"
    )

    add_tab, edit_tab, delete_tab, browse_tab, password_tab = st.tabs(
        ["Add passage", "Edit passage", "Delete passage", "Browse all", "Password (SQLite)"]
    )

    # ------------------------------------------------------------------
    # Tab 1: Add a new KB row
    # ------------------------------------------------------------------
    with add_tab:
        with st.form("admin_add_form", clear_on_submit=True):
            new_id = st.text_input("Passage ID", placeholder="e.g. L155", key="add_id")
            new_title = st.text_input("Title", placeholder="Short topic title", key="add_title")
            new_text = st.text_area("Passage text", height=140, key="add_text")
            new_url = st.text_input(
                "Source URL",
                placeholder="https://dlims.punjab.gov.pk/...",
                key="add_url",
            )
            col_date, col_lang = st.columns(2)
            with col_date:
                new_date = st.text_input(
                    "Last updated (YYYY-MM-DD)",
                    value=datetime.date.today().isoformat(),
                    key="add_date",
                )
            with col_lang:
                new_lang = st.selectbox("Language", LANGUAGE_OPTIONS, key="add_lang")

            add_submitted = st.form_submit_button("Add passage", icon=":material/add:")

        if add_submitted:
            clean_row, row_status, row_flags, err_msg = validate_admin_row(
                {
                    "id": new_id,
                    "title": new_title,
                    "text": new_text,
                    "source_url": new_url,
                    "last_updated": new_date,
                    "language": new_lang,
                }
            )

            if clean_row is None:
                log_admin_action("add_rejected", f"id={strip_html(new_id)} status={row_status} flags={row_flags}")
                st.error(err_msg, icon=":material/error:")
            elif clean_row["id"] in set(kb_df["id"].astype(str)):
                st.error(
                    f"Passage ID `{clean_row['id']}` already exists. Use Edit instead.",
                    icon=":material/error:",
                )
            else:
                new_row = pd.DataFrame([clean_row])
                updated_df = pd.concat([kb_df, new_row], ignore_index=True)
                ok, msg = save_kb(updated_df)
                if ok:
                    log_admin_action("add_passage", f"id={clean_row['id']} audit={row_status}")
                    st.success(msg, icon=":material/check_circle:")
                else:
                    st.error(msg, icon=":material/error:")

    # ------------------------------------------------------------------
    # Tab 2: Edit an existing KB row
    # ------------------------------------------------------------------
    with edit_tab:
        row_options = [f"{r['id']} — {r['title']}" for _, r in kb_df.iterrows()]
        selected_label = st.selectbox("Select passage to edit", row_options, key="edit_select")
        selected_idx = row_options.index(selected_label)
        current_row = kb_df.iloc[selected_idx]

        with st.form("admin_edit_form"):
            edit_id = st.text_input("Passage ID", value=str(current_row["id"]), key="edit_id")
            edit_title = st.text_input("Title", value=str(current_row["title"]), key="edit_title")
            edit_text = st.text_area("Passage text", value=str(current_row["text"]), height=140, key="edit_text")
            edit_url = st.text_input("Source URL", value=str(current_row["source_url"]), key="edit_url")
            col_d, col_l = st.columns(2)
            with col_d:
                edit_date = st.text_input(
                    "Last updated (YYYY-MM-DD)",
                    value=str(current_row["last_updated"]),
                    key="edit_date",
                )
            with col_l:
                curr_lang = str(current_row["language"])
                lang_choices = LANGUAGE_OPTIONS if curr_lang in LANGUAGE_OPTIONS else [curr_lang] + LANGUAGE_OPTIONS
                edit_lang = st.selectbox(
                    "Language",
                    lang_choices,
                    index=lang_choices.index(curr_lang),
                    key="edit_lang",
                )

            edit_submitted = st.form_submit_button("Save changes", icon=":material/save:")

        if edit_submitted:
            clean_row, row_status, row_flags, err_msg = validate_admin_row(
                {
                    "id": edit_id,
                    "title": edit_title,
                    "text": edit_text,
                    "source_url": edit_url,
                    "last_updated": edit_date,
                    "language": edit_lang,
                }
            )

            if clean_row is None:
                log_admin_action("edit_rejected", f"id={strip_html(edit_id)} status={row_status} flags={row_flags}")
                st.error(err_msg, icon=":material/error:")
            else:
                updated_df = kb_df.copy()
                updated_df.loc[selected_idx, "id"] = clean_row["id"]
                updated_df.loc[selected_idx, "title"] = clean_row["title"]
                updated_df.loc[selected_idx, "text"] = clean_row["text"]
                updated_df.loc[selected_idx, "source_url"] = clean_row["source_url"]
                updated_df.loc[selected_idx, "last_updated"] = clean_row["last_updated"]
                updated_df.loc[selected_idx, "language"] = clean_row["language"]

                ok, msg = save_kb(updated_df)
                if ok:
                    log_admin_action("edit_passage", f"id={clean_row['id']} audit={row_status}")
                    st.success(msg, icon=":material/check_circle:")
                else:
                    st.error(msg, icon=":material/error:")

    # ------------------------------------------------------------------
    # Tab 3: Delete an existing KB row
    # ------------------------------------------------------------------
    with delete_tab:
        del_options = [f"{r['id']} — {r['title']}" for _, r in kb_df.iterrows()]
        del_label = st.selectbox("Select passage to delete", del_options, key="del_select")
        del_idx = del_options.index(del_label)
        del_row = kb_df.iloc[del_idx]
        st.caption(f"Preview ({del_row['id']}): {del_row['text'][:180]}")

        confirm_delete = st.checkbox(
            f"Confirm permanent removal of passage {del_row['id']}",
            key="del_confirm",
        )
        if st.button("Delete passage", key="del_btn", icon=":material/delete:", disabled=not confirm_delete):
            if len(kb_df) <= 1:
                st.error("Cannot delete the last remaining passage in the knowledge base.", icon=":material/error:")
            else:
                updated_df = kb_df.drop(index=del_idx).reset_index(drop=True)
                ok, msg = save_kb(updated_df)
                if ok:
                    log_admin_action("delete_passage", f"id={del_row['id']}")
                    st.success(msg, icon=":material/check_circle:")
                    st.rerun()
                else:
                    st.error(msg, icon=":material/error:")

    # ------------------------------------------------------------------
    # Tab 4: Browse all passages
    # ------------------------------------------------------------------
    with browse_tab:
        st.dataframe(
            kb_df,
            width="stretch",
            hide_index=True,
            alt="Knowledge base passages table showing ID, title, text, source URL, last updated date, and language",
        )

    # ------------------------------------------------------------------
    # Tab 5: Update Admin Password in SQLite
    # ------------------------------------------------------------------
    with password_tab:
        st.caption(
            "Saves a salted PBKDF2-SHA256 hash to `admin_auth.db`. "
            "On free cloud hosting, also keep `ADMIN_PASSWORD` in Streamlit Secrets."
        )
        with st.form("admin_pw_update_form", clear_on_submit=True):
            pw_new = st.text_input("New password", type="password", key="pw_new")
            pw_confirm = st.text_input("Confirm new password", type="password", key="pw_confirm")
            pw_submitted = st.form_submit_button("Update SQLite password", icon=":material/key:")

        if pw_submitted:
            if not pw_new or not pw_new.strip():
                st.error("Password cannot be empty.", icon=":material/error:")
            elif pw_new != pw_confirm:
                st.error("Passwords do not match.", icon=":material/error:")
            else:
                ok, msg = set_admin_password(pw_new)
                if ok:
                    log_admin_action("password_updated", "sqlite admin hash updated")
                    st.success(msg, icon=":material/check_circle:")
                else:
                    st.error(msg, icon=":material/error:")
except Exception:
    st.error(
        "An unexpected error occurred in the admin panel. Please refresh the page.",
        icon=":material/error:",
    )
