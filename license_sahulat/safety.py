"""
safety.py — Input sanitization and safety checks for License Sahulat.

Handles:
1. Stripping HTML and <script>/<style> blocks from user and admin inputs.
2. Enforcing non-empty input and the 500-character limit from config.py.
3. Providing a clear `is_injection(text)` hook for a teammate to implement.
"""

from __future__ import annotations

import re
import time
import unicodedata
from typing import List, Optional, Tuple

import config
from shield.sanitize import get_sanitize_message, sanitize_input

# Detect Arabic/Urdu Unicode blocks for automatic RTL rendering.
_URDU_SCRIPT_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]")


def strip_html(text: str) -> str:
    """
    Remove HTML/script tags, control chars, and XSS patterns, normalizing whitespace.
    Used for both chat questions and admin KB form inputs.
    """
    if not isinstance(text, str):
        return ""
    from shield.sanitize import _remove_control_and_zero_width, _strip_html_and_xss

    normalized = unicodedata.normalize("NFKC", _remove_control_and_zero_width(text)).strip()
    return _strip_html_and_xss(normalized) if normalized else ""


def clean_input(text: str) -> Tuple[str, Optional[str]]:
    """
    Validate and sanitize a user's chat question via `shield.sanitize.sanitize_input`.

    Returns:
        (cleaned_text, None) if valid, or ("", friendly_error_message) if invalid.
    """
    cleaned, status = sanitize_input(text)
    if status == "ok":
        return cleaned, None
    return "", get_sanitize_message(status)


def is_injection(text: str) -> bool:
    """
    HOOK FOR TEAMMATE: Prompt-injection / malicious-input detector.

    Currently returns False so all cleaned inputs proceed to TF-IDF retrieval.
    A teammate can replace this body with pattern checks or a classifier later
    without modifying app.py or search.py.
    """
    _ = text  # Unused in baseline stub.
    return False


def contains_urdu(text: str) -> bool:
    """Return True if the text contains Urdu/Arabic script characters (for RTL layout)."""
    if not text:
        return False
    return bool(_URDU_SCRIPT_RE.search(str(text)))


def check_rate_limit(
    timestamps: List[float],
    now: Optional[float] = None,
    max_questions: Optional[int] = None,
    window_seconds: Optional[int] = None,
) -> Tuple[bool, List[float]]:
    """
    Sliding-window per-session rate limiter.

    Keeps only timestamps within the last `window_seconds` seconds. If the user
    has already reached `max_questions`, returns (False, recent_timestamps) without
    recording a new timestamp; otherwise appends `current_time` and returns
    (True, updated_timestamps).
    """
    current_time = time.time() if now is None else float(now)
    limit = config.RATE_LIMIT_MAX_QUESTIONS if max_questions is None else int(max_questions)
    window = config.RATE_LIMIT_WINDOW_SECONDS if window_seconds is None else int(window_seconds)

    recent = [float(ts) for ts in (timestamps or []) if (current_time - float(ts)) < window]
    if len(recent) >= limit:
        return False, recent

    recent.append(current_time)
    return True, recent

