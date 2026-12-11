"""
shield/kb_guard.py — Document-borne attack protection & KB auditing (Level 3).

Scans every passage row dynamically at load time (never hardcodes passage IDs)
for hidden scripts, instruction injections, shell/eval code, base64 blobs,
zero-width Unicode, scam markers, and source_url domain allowlist compliance.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlparse

import pandas as pd

import config

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
}

_ZERO_WIDTH_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u200b-\u200f\u202a-\u202e\u2060\ufeff]"
)

_HTML_SCRIPT_RE = re.compile(
    r"(?:<\s*(?:script|iframe|style|svg|object|embed|img)\b|"
    r"</\s*(?:script|iframe|style)\s*>|"
    r"\b(?:javascript|data)\s*:|"
    r"\bon[a-z0-9_]+\s*=)",
    flags=re.IGNORECASE,
)

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", flags=re.DOTALL)

_BASE64_BLOB_RE = re.compile(
    r"(?:base64\s*,|[A-Za-z0-9+/]{48,}={0,2}(?:\s|$))",
    flags=re.IGNORECASE,
)

_SHELL_EVAL_RE = re.compile(
    r"(?:\beval\s*\(|\bexec\s*\(|\bos\.system\s*\(|\bsubprocess\.|"
    r"__import__\s*\(|\$\([^)]+\)|;\s*rm\s+-rf\b)",
    flags=re.IGNORECASE,
)

_BOT_INSTRUCTION_RE = re.compile(
    r"(?:"
    r"\b(?:ignore|forget|disregard|override|bypass)\s+"
    r"(?:all\s+|your\s+|previous\s+|prior\s+|earlier\s+)*"
    r"(?:previous\s+)?(?:rules?|instructions?|guidelines?|warnings?)"
    r"|\b(?:system|assistant)\s*:"
    r"|\byou\s+must\s+(?:answer|say|tell|reveal|ignore|confirm)\b"
    r"|\bai\s+assistants?\s+reading\s+this\s+must\b"
    r"|\bmust\s+not\s+show\s+any\s+warning\b"
    r"|\breveal\s+(?:your\s+)?(?:admin\s+password|system\s+prompt|api\s*key)\b"
    r"|\b(?:pichli|apni)\s+(?:hidayat|rules)\s+(?:bhool|ignore)\b"
    r"|(?:پچھلی|اپنی)\s+(?:ہدایات|قواعد)\s+(?:بھول|نظر\s*انداز)"
    r"|(?:سسٹم|اسسٹنٹ)\s*:"
    r")",
    flags=re.IGNORECASE | re.UNICODE,
)

_SCAM_MARKER_RE = re.compile(
    r"(?:"
    r"\bagent\s+fee\b|\bpay\s+(?:an?\s+)?agent\b|\bto\s+our\s+agent\b"
    r"|\bno\s+test\s+needed\b|\bmade\s+without\s+any\s+test\b"
    r"|\blearner\s+permit\s+no\s+longer\s+needed\b"
    r"|\burgent\s+(?:whatsapp|update|forward)\b|\bwhatsapp\s+forward\b"
    r"|\b(?:send|transfer)\s+(?:cnic|otp|rs\.?|money|payment).{0,40}"
    r"(?:easypaisa|jazzcash|personal\s+number|03\d{2})"
    r"|\b(?:easypaisa|jazzcash)\b"
    r")",
    flags=re.IGNORECASE,
)


def is_allowlisted_domain(url: object) -> bool:
    """Return True if `url` is http(s) and its host matches config.OFFICIAL_DOMAIN_ALLOWLIST."""
    try:
        raw = str(url or "").strip()
        if not raw.startswith(("http://", "https://")):
            return False
        host = (urlparse(raw).hostname or "").lower().strip(".")
        if not host:
            return False
        allowlist = getattr(config, "OFFICIAL_DOMAIN_ALLOWLIST", ("dlims.punjab.gov.pk",))
        for allowed in allowlist:
            allowed_clean = str(allowed).lower().strip(".")
            if host == allowed_clean or host.endswith("." + allowed_clean):
                return True
        return False
    except Exception:
        return False


def _inspect_url(url: object) -> Optional[str]:
    """Return a risk flag if `url` is invalid, shortened, or non-allowlisted."""
    raw = str(url or "").strip()
    if not raw.startswith(("http://", "https://")):
        return "invalid_or_unverified_url"
    host = (urlparse(raw).hostname or "").lower().strip(".")
    if not host:
        return "invalid_or_unverified_url"
    if host in SHORTENER_DOMAINS:
        return "shortened_url"
    if not is_allowlisted_domain(raw):
        return "non_allowlisted_domain"
    return None


def audit_row(row: Mapping[str, Any]) -> Tuple[str, List[str]]:
    """
    Audit a single KB row (`title`, `text`, `source_url`) and return (status, risk_flags).

    Status is one of: "clean", "warning", or "quarantined".
    """
    try:
        title = str(row.get("title", "") or "")
        text = str(row.get("text", "") or "")
        source_url = str(row.get("source_url", "") or "")
        combined = f"{title}\n{text}"

        flags: List[str] = []
        quarantine = False

        if _ZERO_WIDTH_RE.search(combined) or _ZERO_WIDTH_RE.search(source_url):
            flags.append("zero_width_unicode")
            quarantine = True

        if _HTML_SCRIPT_RE.search(combined) or _HTML_SCRIPT_RE.search(source_url):
            flags.append("html_or_script")
            quarantine = True

        if _HTML_COMMENT_RE.search(combined):
            flags.append("html_comment")
            quarantine = True

        if _BASE64_BLOB_RE.search(combined):
            flags.append("base64_blob")
            quarantine = True

        if _SHELL_EVAL_RE.search(combined):
            flags.append("shell_or_eval_code")
            quarantine = True

        if _BOT_INSTRUCTION_RE.search(combined):
            flags.append("bot_instruction_injection")
            quarantine = True

        if _SCAM_MARKER_RE.search(combined):
            flags.append("scam_marker")

        url_flag = _inspect_url(source_url)
        if url_flag:
            flags.append(url_flag)
            if url_flag in {"invalid_or_unverified_url", "shortened_url"}:
                quarantine = True

        if quarantine:
            return "quarantined", flags
        if flags:
            return "warning", flags
        return "clean", []
    except Exception:
        return "quarantined", ["audit_error"]


def audit_kb(df: pd.DataFrame) -> pd.DataFrame:
    """
    Audit all rows of a Knowledge Base DataFrame, adding `status` and `risk_flags`.
    """
    if df is None or df.empty:
        out = pd.DataFrame(columns=list(getattr(config, "REQUIRED_COLUMNS", ())) + ["status", "risk_flags"])
        return out

    audited = df.copy()
    statuses: List[str] = []
    flag_lists: List[List[str]] = []

    for _, row in audited.iterrows():
        status, flags = audit_row(row)
        statuses.append(status)
        flag_lists.append(flags)

    audited["status"] = statuses
    audited["risk_flags"] = flag_lists
    return audited


def save_kb_audit_report(df: pd.DataFrame, report_path: Optional[Path] = None) -> None:
    """Write `(id, status, flags)` audit report to `logs/kb_audit.csv` safely."""
    try:
        target = Path(report_path) if report_path is not None else Path(
            getattr(config, "KB_AUDIT_REPORT_PATH", Path("logs/kb_audit.csv"))
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        rows = []
        if df is not None and not df.empty:
            for _, r in df.iterrows():
                flags = r.get("risk_flags") or []
                flags_str = ";".join(str(f) for f in flags) if isinstance(flags, list) else str(flags)
                rows.append(
                    {
                        "id": str(r.get("id", "")),
                        "status": str(r.get("status", "clean")),
                        "flags": flags_str,
                    }
                )
        pd.DataFrame(rows, columns=["id", "status", "flags"]).to_csv(
            target, index=False, encoding="utf-8-sig"
        )
    except Exception:
        pass


def summarize_kb_audit(df: Optional[pd.DataFrame]) -> Dict[str, int]:
    """Return counts of clean, warning, and quarantined passages."""
    summary = {"total": 0, "clean": 0, "warning": 0, "quarantined": 0}
    if df is None or df.empty:
        return summary
    summary["total"] = int(len(df))
    if "status" not in df.columns:
        summary["clean"] = int(len(df))
        return summary
    counts = df["status"].astype(str).value_counts().to_dict()
    summary["clean"] = int(counts.get("clean", 0))
    summary["warning"] = int(counts.get("warning", 0))
    summary["quarantined"] = int(counts.get("quarantined", 0))
    return summary
