"""
auth_db.py — SQLite admin password storage using salted PBKDF2-HMAC-SHA256 hashes.

Never stores plaintext passwords or hardcoded credentials. Used locally with
admin_auth.db (git-ignored) and alongside st.secrets["ADMIN_PASSWORD"] when
deployed to Streamlit Community Cloud.
"""

from __future__ import annotations

from contextlib import closing
import datetime
import hashlib
import hmac
import secrets
import sqlite3
from pathlib import Path
from typing import Optional, Tuple

import config

_PBKDF2_ITERATIONS = 100_000


def init_auth_db(db_path: Optional[Path] = None) -> None:
    """Create the admin_credentials table in SQLite if it does not exist."""
    target = db_path or config.AUTH_DB_PATH
    with closing(sqlite3.connect(target)) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admin_credentials (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )


def hash_password(password: str, salt_hex: Optional[str] = None) -> Tuple[str, str]:
    """Hash a password with a random 16-byte salt using PBKDF2-HMAC-SHA256."""
    salt = salt_hex or secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        _PBKDF2_ITERATIONS,
    )
    return salt, derived.hex()


def set_admin_password(password: str, db_path: Optional[Path] = None) -> Tuple[bool, str]:
    """Save or update the hashed admin password in SQLite."""
    if not password or not str(password).strip():
        return False, "Password cannot be empty."

    target = db_path or config.AUTH_DB_PATH
    try:
        init_auth_db(target)
        salt, pw_hash = hash_password(str(password))
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with closing(sqlite3.connect(target)) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO admin_credentials (id, salt, password_hash, updated_at)
                    VALUES (1, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        salt = excluded.salt,
                        password_hash = excluded.password_hash,
                        updated_at = excluded.updated_at
                    """,
                    (salt, pw_hash, now_iso),
                )
        return True, f"Admin password saved securely in `{target.name}`."
    except Exception:
        return False, "Could not save password to SQLite database."


def has_sqlite_password(db_path: Optional[Path] = None) -> bool:
    """Return True if an admin password row exists in SQLite."""
    target = db_path or config.AUTH_DB_PATH
    if not target.exists():
        return False
    try:
        with closing(sqlite3.connect(target)) as conn:
            row = conn.execute(
                "SELECT 1 FROM admin_credentials WHERE id = 1 LIMIT 1"
            ).fetchone()
        return row is not None
    except Exception:
        return False


def verify_sqlite_password(password: str, db_path: Optional[Path] = None) -> bool:
    """Verify a candidate password against the salted PBKDF2 hash stored in SQLite."""
    target = db_path or config.AUTH_DB_PATH
    if not password or not target.exists():
        return False
    try:
        with closing(sqlite3.connect(target)) as conn:
            row = conn.execute(
                "SELECT salt, password_hash FROM admin_credentials WHERE id = 1 LIMIT 1"
            ).fetchone()
        if not row:
            return False
        salt_hex, stored_hash = row
        _, candidate_hash = hash_password(str(password), salt_hex=str(salt_hex))
        return hmac.compare_digest(candidate_hash, str(stored_hash))
    except Exception:
        return False
