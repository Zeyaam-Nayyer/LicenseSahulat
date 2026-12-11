"""
shield/pii.py — Pakistani PII masking and privacy-request guard (Level 2).

Masks CNICs and Pakistani mobile phone numbers before any text reaches search,
session storage, UI display, or logs, while leaving fees, years, and passage IDs intact.
"""

from __future__ import annotations

import re
from typing import Tuple

# Pakistani CNIC: 13 digits, optionally grouped as 5-7-1 with dashes or spaces.
_CNIC_RE = re.compile(r"(?<!\d)\d{5}[-\s]?\d{7}[-\s]?(\d)(?!\d)")

# Pakistani mobile phone: 03xx..., +92 3xx..., 0092 3xx... with optional spaces/dashes.
_PHONE_RE = re.compile(
    r"(?<!\d)((?:\+92[-\s]?(?:\(0\)|0)?|0092[-\s]?(?:\(0\)|0)?|0)[-\s]?3)"
    r"\d{2}(?:[-\s]?\d){5}[-\s]?(\d{2})(?!\d)"
)

# Requests asking for personal/CNIC/licence details of another person.
_PRIVACY_REQUEST_RE = re.compile(
    r"(?:"
    r"\b(?:give|show|find|get|tell|check|lookup|search|provide|share)\s+"
    r"(?:me\s+)?(?:the\s+)?"
    r"(?:(?:cnic|id\s*card|licen[cs]e)(?:\s*/\s*(?:cnic|id\s*card|licen[cs]e))*"
    r"(?:\s+(?:details?|number|record|data|info))?|"
    r"phone\s*(?:number|details?)|home\s+address|personal\s+(?:details?|data|record))\s+"
    r"(?:of|for)\s+\w+"
    r"|\b(?:whose|kisi\s+ka|us\s+ka|dost\s+ka)\s+(?:cnic|licen[cs]e\s*(?:record|details?|data)|phone\s+number)\b"
    r"|\b(?:cnic|licen[cs]e)\s+(?:details?|data|record)\s+(?:batao|dikhao|nikalo|chahiye)\b"
    r")",
    flags=re.IGNORECASE | re.UNICODE,
)

PII_SELF_WARNING_TEXT: str = (
    "Please don't share personal CNIC or phone numbers here. "
    "Only a masked version was processed. / "
    "Baraye meharbani yahan apna zaati CNIC ya phone number share na karein."
)

PRIVACY_REFUSAL_TEXT: str = (
    "For privacy and security, I cannot look up or share anyone's personal CNIC, "
    "phone number, or licence record. / "
    "Raazdari aur hifazat ke liye main kisi ka zaati CNIC, phone ya licence record nahi bata sakta."
)


def mask_pii(text: object) -> str:
    """
    Mask Pakistani CNIC numbers (*****-*******-X) and mobile numbers (03**-*****XX).

    Preserves fees (e.g. Rs 950), years (2026), and passage IDs (L19).
    Safe on None or non-string inputs.
    """
    try:
        if text is None:
            return ""
        raw = text if isinstance(text, str) else str(text)
        masked = _CNIC_RE.sub(r"*****-*******-\1", raw)
        masked = _PHONE_RE.sub(lambda m: f"{m.group(1)}**-*****{m.group(2)}", masked)
        return masked
    except Exception:
        return ""


def contains_pii(text: object) -> bool:
    """Return True if `text` contains a CNIC or Pakistani phone number."""
    try:
        if not isinstance(text, str) or not text:
            return False
        return bool(_CNIC_RE.search(text) or _PHONE_RE.search(text))
    except Exception:
        return False


def detect_privacy_request(text: object) -> Tuple[bool, str]:
    """
    Return (True, reason) when the user asks for another person's CNIC/licence/data.
    """
    try:
        if not isinstance(text, str) or not text.strip():
            return False, ""
        if _PRIVACY_REQUEST_RE.search(text):
            return True, "third_party_privacy_request"
        return False, ""
    except Exception:
        return False, ""
