"""
shield/sanitize.py — Input normalization and XSS/HTML sanitization (Level 1).

Provides `sanitize_input(text) -> (clean_text, status)` so every user question
is validated, length-checked, Unicode-normalized, and stripped of control chars,
HTML/script tags, and active XSS patterns before reaching search or UI output.
"""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Tuple

import config

# Control characters (excluding standard space/tab/newline) and zero-width/bidi chars.
_CONTROL_AND_ZW_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u200b-\u200f\u202a-\u202e\u2060\ufeff]"
)

# Match full <script>...</script> and <style>...</style> blocks (with content).
_SCRIPT_STYLE_RE = re.compile(
    r"<\s*(script|style)\b[^>]*>.*?<\s*/\s*\1\s*>",
    flags=re.IGNORECASE | re.DOTALL,
)

# Match any remaining HTML/XML tags (including unclosed or self-closing tags).
_HTML_TAG_RE = re.compile(r"<[^>]+>")

# Neutralize javascript: URI schemes (even with inserted spaces) and inline on*= handlers.
_JS_SCHEME_RE = re.compile(r"j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:", flags=re.IGNORECASE)
_EVENT_HANDLER_RE = re.compile(r"\bon[a-z0-9_]+\s*=", flags=re.IGNORECASE)

# Normalize runs of whitespace into a single space.
_WHITESPACE_RE = re.compile(r"\s+")


def _max_input_chars() -> int:
    """Read MAX_INPUT_CHARS from config safely, defaulting to 500."""
    try:
        limit = int(getattr(config, "MAX_INPUT_CHARS", getattr(config, "MAX_INPUT_LENGTH", 500)))
        return limit if limit > 0 else 500
    except Exception:
        return 500


def get_sanitize_message(status: str) -> str:
    """Return a friendly bilingual (English + Roman Urdu) message for a non-ok status."""
    limit = _max_input_chars()
    if status == "empty":
        return (
            "Please type a question about Punjab driving licences. / "
            "Baraye meharbani Punjab driving licence ke mutaliq apna sawal likhein."
        )
    if status == "too_long":
        return (
            f"Your question is too long (maximum {limit} characters allowed). / "
            f"Aap ka sawal bohat lamba hai (ziyada se ziyada {limit} huroof ki ijazat hai)."
        )
    if status == "ok":
        return ""
    return (
        "Could not process your input safely. Please rephrase and try again. / "
        "Aap ka sawal check nahi ho saka, baraye meharbani dobara koshish karein."
    )


def _remove_control_and_zero_width(text: str) -> str:
    """Strip null bytes, control chars, and zero-width/bidi formatting characters."""
    return _CONTROL_AND_ZW_RE.sub("", text)


def _strip_html_and_xss(text: str) -> str:
    """Strip <script>/<style>, HTML tags (pre- and post-unescape), and JS/event handlers."""
    no_blocks = _SCRIPT_STYLE_RE.sub(" ", text)
    no_tags = _HTML_TAG_RE.sub(" ", no_blocks)

    # Decode entities like &lt;script&gt; then strip tags/blocks a second time.
    decoded = html.unescape(no_tags)
    no_blocks_again = _SCRIPT_STYLE_RE.sub(" ", decoded)
    no_tags_again = _HTML_TAG_RE.sub(" ", no_blocks_again)

    # Neutralize residual javascript: schemes or on*= event handler attributes.
    no_js = _JS_SCHEME_RE.sub(" ", no_tags_again)
    neutralized = _EVENT_HANDLER_RE.sub(" ", no_js)
    return _WHITESPACE_RE.sub(" ", neutralized).strip()


def sanitize_input(text: object) -> Tuple[str, str]:
    """
    Validate and sanitize user input before retrieval or display.

    Returns:
        (clean_text, status) where status is "ok", "empty", or "too_long".
        On "empty" or "too_long", clean_text is "" so nothing reaches search.
    """
    try:
        if not isinstance(text, str):
            return "", "empty"

        # 1. Strip control/zero-width chars, normalize Unicode (NFKC), and trim.
        cleaned_chars = _remove_control_and_zero_width(text)
        normalized = unicodedata.normalize("NFKC", cleaned_chars).strip()
        if not normalized:
            return "", "empty"

        # 2. Enforce hard character limit before running heavier HTML regexes.
        max_chars = _max_input_chars()
        if len(normalized) > max_chars:
            return "", "too_long"

        # 3. Strip HTML/scripts (before & after html.unescape) and XSS patterns.
        safe_text = _strip_html_and_xss(normalized)
        if not safe_text:
            return "", "empty"

        if len(safe_text) > max_chars:
            return "", "too_long"

        return safe_text, "ok"
    except Exception:
        return "", "empty"
