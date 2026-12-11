"""
set_admin_password.py — Interactive CLI helper to set the SQLite admin password.

Usage:
    python set_admin_password.py

Prompts securely in the terminal (without echoing characters) and saves a
salted PBKDF2-SHA256 hash into admin_auth.db (git-ignored).
"""

from __future__ import annotations

import getpass
import sys

from auth_db import set_admin_password


def main() -> int:
    print("License Sahulat — Set Admin Password (SQLite)")
    pw1 = getpass.getpass("Enter new admin password: ")
    if not pw1.strip():
        print("Error: password cannot be empty.")
        return 1

    pw2 = getpass.getpass("Confirm admin password: ")
    if pw1 != pw2:
        print("Error: passwords do not match.")
        return 1

    ok, msg = set_admin_password(pw1)
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
