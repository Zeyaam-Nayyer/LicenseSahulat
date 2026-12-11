"""
scripts/check_secrets.py — Scan repository files for accidental hardcoded secrets.

Fails (exit code 1) if patterns like api_key=, password=, sk-, or gsk_ appear in
tracked/source files. Never reads .env or .streamlit/secrets.toml.

Usage:
    python scripts/check_secrets.py
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".pytest_cache", ".mypy_cache", ".ruff_cache", "logs"}
SKIP_FILENAMES = {".env", ".env.example", "secrets.toml", "admin_auth.db"}
SKIP_SUFFIXES = {".db", ".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".csv", ".sqlite"}

# Placeholder values commonly used in docs/templates that are not real secrets.
SAFE_PLACEHOLDERS = {"change_me", "your_password", "your-strong-password", "placeholder", "example"}

SECRET_RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("api_key assignment", re.compile(r"\bapi_key\s*=\s*['\"]?([^\s'\";#]+)", re.IGNORECASE)),
    ("password assignment", re.compile(r"\bpassword\s*=\s*['\"]?([^\s'\";#]+)", re.IGNORECASE)),
    ("sk- token", re.compile(r"(?:^|[^A-Za-z0-9_])(sk-[A-Za-z0-9]{8,})")),
    ("gsk_ token", re.compile(r"(?:^|[^A-Za-z0-9_])(gsk_[A-Za-z0-9]{8,})")),
    ("hf_/ghp_ token", re.compile(r"(?:^|[^A-Za-z0-9_])((?:hf|ghp)_[A-Za-z0-9]{12,})")),
]


def _should_skip(path: Path, root: Path) -> bool:
    """Return True for secret files, binary assets, caches, or this scanner script."""
    if any(part in SKIP_DIRS for part in path.parts):
        return True
    if path.name in SKIP_FILENAMES or (path.name.startswith(".env.") and path.name != ".env.example"):
        return True
    if path.suffix.lower() in SKIP_SUFFIXES:
        return True
    try:
        rel = path.resolve().relative_to(root.resolve())
        if rel.as_posix() == "scripts/check_secrets.py":
            return True
    except Exception:
        pass
    return False


def get_files_to_scan(root: Path) -> List[Path]:
    """Return tracked files via `git ls-files`, or fall back to safe directory walk."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            files: List[Path] = []
            for line in proc.stdout.splitlines():
                candidate = root / line.strip()
                if candidate.is_file() and not _should_skip(candidate, root):
                    files.append(candidate)
            return sorted(files)
    except Exception:
        pass

    return sorted(p for p in root.rglob("*") if p.is_file() and not _should_skip(p, root))


def scan_file(path: Path) -> List[Tuple[int, str]]:
    """Scan a single text file and return (line_number, rule_name) findings."""
    findings: List[Tuple[int, str]] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings

    for line_no, line in enumerate(content.splitlines(), start=1):
        for rule_name, pattern in SECRET_RULES:
            match = pattern.search(line)
            if not match:
                continue
            captured = match.group(1).strip().strip("\"'").lower()
            if captured in SAFE_PLACEHOLDERS:
                continue
            findings.append((line_no, rule_name))
    return findings


def scan_repository(root: Path) -> List[Tuple[Path, int, str]]:
    """Scan all eligible files under `root` and return (path, line_no, rule_name)."""
    all_findings: List[Tuple[Path, int, str]] = []
    for file_path in get_files_to_scan(root):
        for line_no, rule_name in scan_file(file_path):
            all_findings.append((file_path, line_no, rule_name))
    return all_findings


def main(root: Path | None = None) -> int:
    """CLI entry point: exits 1 when potential secrets are detected, 0 otherwise."""
    target_root = (root or Path(__file__).resolve().parent.parent).resolve()
    findings = scan_repository(target_root)
    if findings:
        print("FAIL: Potential hardcoded secret(s) detected:")
        for file_path, line_no, rule_name in findings:
            try:
                rel = file_path.relative_to(target_root)
            except Exception:
                rel = file_path
            print(f"  - {rel}:{line_no} ({rule_name})")
        return 1

    print("PASS: No hardcoded secrets found in scanned repository files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
