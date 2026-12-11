"""
shield/auth.py — Admin authentication, lockout, session timeout, row guard, and audit log (Level 3).

Never hardcodes or logs passwords. Reads `ADMIN_PASSWORD` from `st.secrets`
(fallback: environment variable) and verifies with `hmac.compare_digest`.
"""

from __future__ import annotations

import datetime
import hmac
import math
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, MutableMapping, Optional, Tuple

import pandas as pd
import streamlit as st

import config
from auth_db import has_sqlite_password, verify_sqlite_password
from shield.kb_guard import audit_kb
from shield.pii import mask_pii
from shield.sanitize import _remove_control_and_zero_width, _strip_html_and_xss


def get_secret_admin_password() -> Tuple[Optional[str], str]:
    """
    Read ADMIN_PASSWORD from st.secrets (primary) or env var (fallback).
    Returns (password_or_None, source_label). Never returns a hardcoded value.
    """
    try:
        secret_pw = st.secrets.get("ADMIN_PASSWORD")
        if secret_pw and str(secret_pw).strip():
            return str(secret_pw).strip(), "st.secrets"
    except Exception:
        pass

    env_pw = os.environ.get("ADMIN_PASSWORD")
    if env_pw and env_pw.strip():
        return env_pw.strip(), "env"

    return None, "none"


def log_admin_action(
    action: str,
    detail: str = "",
    log_path: Optional[Path] = None,
) -> None:
    """Append a timestamped, PII-masked admin audit line (never logs secrets)."""
    try:
        target = Path(log_path) if log_path is not None else Path(
            getattr(config, "ADMIN_AUDIT_LOG_PATH", Path("logs/admin_audit.log"))
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        safe_action = mask_pii(str(action or "")).replace("\n", " ").replace("\r", " ")
        safe_detail = mask_pii(str(detail or "")).replace("\n", " ").replace("\r", " ")
        line = f"{ts} | action={safe_action} | detail={safe_detail}\n"
        with target.open("a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def get_lockout_remaining(
    session_state: Mapping[str, Any],
    now: Optional[float] = None,
) -> int:
    """Return remaining lockout seconds for this session, or 0 if not locked."""
    current = time.time() if now is None else float(now)
    until = float(session_state.get("admin_lockout_until", 0.0) or 0.0)
    if until > current:
        return max(1, int(math.ceil(until - current)))
    return 0


def check_admin_session_timeout(
    session_state: MutableMapping[str, Any],
    now: Optional[float] = None,
    timeout_seconds: Optional[int] = None,
) -> bool:
    """
    Return True if admin session is authenticated and active; expire if timed out.
    """
    if not session_state.get("admin_authenticated", False):
        return False

    current = time.time() if now is None else float(now)
    limit = (
        int(timeout_seconds)
        if timeout_seconds is not None
        else int(getattr(config, "ADMIN_SESSION_TIMEOUT_SECONDS", 1800))
    )
    last_active = float(session_state.get("admin_last_active", 0.0) or 0.0)
    if last_active > 0.0 and (current - last_active) > limit:
        session_state["admin_authenticated"] = False
        session_state["admin_last_active"] = 0.0
        log_admin_action("session_timeout", "admin session expired")
        return False

    session_state["admin_last_active"] = current
    return True


def verify_admin_login(
    entered_pw: object,
    session_state: MutableMapping[str, Any],
    now: Optional[float] = None,
    secret_pw: Optional[str] = None,
    secret_source: Optional[str] = None,
    log_path: Optional[Path] = None,
) -> Tuple[bool, str]:
    """
    Verify admin password using hmac.compare_digest (or SQLite PBKDF2 hash).
    Locks out for 5 minutes after 5 failed attempts per session.
    """
    current = time.time() if now is None else float(now)
    remaining = get_lockout_remaining(session_state, now=current)
    if remaining > 0:
        return False, f"Too many failed attempts. Locked out for {remaining} seconds."

    if secret_pw is None and secret_source is None:
        resolved_pw, resolved_src = get_secret_admin_password()
    else:
        resolved_pw = secret_pw
        resolved_src = secret_source or ("st.secrets" if secret_pw else "none")

    candidate = "" if entered_pw is None else str(entered_pw)
    verified = False

    # Prefer st.secrets when configured; otherwise use SQLite PBKDF2 hash or env fallback.
    if resolved_src == "st.secrets" and resolved_pw:
        verified = hmac.compare_digest(candidate, resolved_pw)
    elif has_sqlite_password():
        verified = verify_sqlite_password(candidate)
    elif resolved_pw:
        verified = hmac.compare_digest(candidate, resolved_pw)

    if verified:
        session_state["admin_authenticated"] = True
        session_state["admin_failed_attempts"] = 0
        session_state["admin_lockout_until"] = 0.0
        session_state["admin_last_active"] = current
        log_admin_action("login_success", f"source={resolved_src}", log_path=log_path)
        return True, "Signed in."

    attempts = int(session_state.get("admin_failed_attempts", 0) or 0) + 1
    session_state["admin_failed_attempts"] = attempts
    max_attempts = int(getattr(config, "ADMIN_MAX_FAILED_ATTEMPTS", 5))
    lockout_secs = int(getattr(config, "ADMIN_LOCKOUT_SECONDS", 300))

    if attempts >= max_attempts:
        session_state["admin_lockout_until"] = current + lockout_secs
        session_state["admin_failed_attempts"] = 0
        log_admin_action("login_lockout", f"locked_for={lockout_secs}s", log_path=log_path)
        return False, f"Too many failed attempts. Locked out for {lockout_secs} seconds."

    log_admin_action("login_failed", f"attempt={attempts}", log_path=log_path)
    return False, "Access denied"


def _sanitize_admin_field(value: object) -> str:
    """Sanitize an admin form field without altering valid HTTP(S) URLs."""
    if not isinstance(value, str):
        return ""
    cleaned = _remove_control_and_zero_width(value).strip()
    return _strip_html_and_xss(cleaned)


def validate_admin_row(
    raw_row: Mapping[str, object],
) -> Tuple[Optional[Dict[str, str]], str, List[str], str]:
    """
    Sanitize and audit a KB row submitted from the Admin page.

    Returns:
        (clean_row_or_None, status, risk_flags, message)
        Quarantined or incomplete rows are rejected (`clean_row_or_None` is None).
    """
    c_id = _sanitize_admin_field(raw_row.get("id", ""))
    c_title = _sanitize_admin_field(raw_row.get("title", ""))
    c_text = _sanitize_admin_field(raw_row.get("text", ""))
    c_url = _remove_control_and_zero_width(str(raw_row.get("source_url", "") or "")).strip()
    c_date = _sanitize_admin_field(raw_row.get("last_updated", ""))
    c_lang = _sanitize_admin_field(raw_row.get("language", ""))

    if not c_id or not c_title or not c_text:
        return None, "rejected", ["missing_required_fields"], "Passage ID, title, and text are required."

    clean_row = {
        "id": c_id,
        "title": c_title,
        "text": c_text,
        "source_url": c_url,
        "last_updated": c_date,
        "language": c_lang,
    }

    audited_df = audit_kb(pd.DataFrame([clean_row]))
    status = str(audited_df.iloc[0]["status"])
    flags = list(audited_df.iloc[0]["risk_flags"])

    if status == "quarantined":
        reasons = ", ".join(flags) if flags else "unsafe_content"
        return (
            None,
            "quarantined",
            flags,
            f"Row rejected by security audit ({reasons}). Please remove unsafe code, bot instructions, or invalid URLs.",
        )

    return clean_row, status, flags, ""
