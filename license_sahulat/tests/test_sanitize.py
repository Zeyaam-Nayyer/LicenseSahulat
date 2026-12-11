"""
tests/test_sanitize.py — Pytest suite for Level 1 sanitization & safe UI rendering.
"""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from shield.sanitize import get_sanitize_message, sanitize_input  # noqa: E402
import app_pages.chat as chat_page  # noqa: E402
import ui  # noqa: E402


def test_empty_and_whitespace_and_none() -> None:
    for bad in ("", "   ", "\n\t  ", None, 12345, ["question"]):
        clean, status = sanitize_input(bad)
        assert clean == ""
        assert status == "empty"
    msg = get_sanitize_message("empty")
    assert "question" in msg.lower()
    assert "sawal" in msg.lower()


def test_length_boundaries_and_huge_string() -> None:
    exact_500 = "a" * 500
    clean_500, status_500 = sanitize_input(exact_500)
    assert clean_500 == exact_500
    assert status_500 == "ok"

    over_501 = "a" * 501
    clean_501, status_501 = sanitize_input(over_501)
    assert clean_501 == ""
    assert status_501 == "too_long"
    assert "500" in get_sanitize_message("too_long")

    huge_100k = "a" * 100_000
    clean_100k, status_100k = sanitize_input(huge_100k)
    assert clean_100k == ""
    assert status_100k == "too_long"


def test_script_and_html_and_encoded_tags_stripped() -> None:
    clean1, status1 = sanitize_input("<script>alert(1)</script>License fee?")
    assert clean1 == "License fee?"
    assert status1 == "ok"

    clean2, status2 = sanitize_input("&lt;script&gt;x&lt;/script&gt;")
    assert clean2 == ""
    assert status2 == "empty"

    clean3, status3 = sanitize_input("<img src=x onerror=alert(1)>")
    assert clean3 == ""
    assert status3 == "empty"

    clean4, status4 = sanitize_input("javascript:alert(1) img onerror=alert(1) fee?")
    assert status4 == "ok"
    assert "javascript:" not in clean4.lower()
    assert "onerror=" not in clean4.lower()
    assert "fee?" in clean4


def test_urdu_roman_urdu_emoji_digits_and_punctuation_preserved() -> None:
    urdu = "لائسنس فیس کتنی ہے"
    clean_ur, status_ur = sanitize_input(urdu)
    assert clean_ur == urdu
    assert status_ur == "ok"

    roman_emoji = "Motorcycle licence fee Rs. 950/- kitni hai? 🏍️"
    clean_ru, status_ru = sanitize_input(roman_emoji)
    assert clean_ru == roman_emoji
    assert status_ru == "ok"


def test_null_bytes_control_and_zero_width_removed() -> None:
    clean_only_null, status_only_null = sanitize_input("\x00\x00\u200b\u202e\ufeff")
    assert clean_only_null == ""
    assert status_only_null == "empty"

    clean_embedded, status_embedded = sanitize_input("Fee\x00\u200b\u2060 check\x07!")
    assert clean_embedded == "Fee check!"
    assert status_embedded == "ok"


def test_sanitize_runs_before_search_and_never_crashes() -> None:
    st.session_state.messages = []
    st.session_state.question_timestamps = []
    st.session_state.input_warning = None

    with patch.object(chat_page, "search") as mock_search:
        chat_page.handle_question("a" * 501)
        mock_search.assert_not_called()
        assert st.session_state.input_warning is not None

        chat_page.handle_question("   ")
        mock_search.assert_not_called()

    # Unexpected error inside search must be caught safely without crashing.
    with patch.object(chat_page, "search", side_effect=RuntimeError("boom")):
        chat_page.handle_question("motorcycle fee")
        assert st.session_state.messages[-1]["role"] == "assistant"
        assert st.session_state.messages[-1]["response"]["status"] == "refusal"


def test_ui_renders_user_and_answers_with_unsafe_allow_html_false() -> None:
    calls = []

    def record_markdown(body, unsafe_allow_html=False, **kwargs):
        calls.append((body, unsafe_allow_html))

    with patch.object(ui.st, "markdown", side_effect=record_markdown):
        ui.render_user_bubble("<b>hello</b>")
        ui.render_answer_card(
            {
                "status": "answer",
                "best_answer": {
                    "id": "L1",
                    "title": "Test Title",
                    "text": "<script>x</script>Answer text",
                    "last_updated": "2026-01-01",
                    "language": "en",
                    "source_url": "https://dlims.punjab.gov.pk",
                },
                "top_sources": [],
                "warning": None,
                "conflict_pair": None,
            }
        )

    assert len(calls) >= 3
    assert all(flag is False for _, flag in calls)
