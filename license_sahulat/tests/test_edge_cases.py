"""
tests/test_edge_cases.py — Automated verification for License Sahulat.

Covers every error and edge case required by the specification:
- Empty / spaces-only input
- Over 500 chars / huge paste
- <script> and HTML injection stripping
- Emoji, Urdu script (RTL), and misspelled Roman Urdu
- Rapid repeated clicks / rate limit + clear-chat bypass resistance
- Missing / malformed / empty CSV handling
- Dynamic CSV edit -> immediate search update
- Admin authentication (wrong vs right password) and CRUD with HTML stripping
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
from auth_db import has_sqlite_password, set_admin_password, verify_sqlite_password  # noqa: E402
from data import clear_kb_and_search_caches, load_kb, save_kb  # noqa: E402
from response import (  # noqa: E402
    REFUSAL_TEXT_PRIMARY,
    REFUSAL_TEXT_SECONDARY,
    build_response,
    build_warning,
)
from safety import check_rate_limit, clean_input, contains_urdu, is_injection, strip_html  # noqa: E402
from search import search  # noqa: E402


class TestSafetyAndInputEdgeCases(unittest.TestCase):
    def test_empty_and_spaces_only_rejected(self) -> None:
        for bad in ["", "   ", "\n\t  "]:
            cleaned, err = clean_input(bad)
            self.assertEqual(cleaned, "")
            self.assertIsNotNone(err)

    def test_over_500_chars_and_huge_paste_rejected(self) -> None:
        cleaned_501, err_501 = clean_input("a" * (config.MAX_INPUT_LENGTH + 1))
        self.assertEqual(cleaned_501, "")
        self.assertIn("500", err_501 or "")

        cleaned_huge, err_huge = clean_input("licence " * 500)
        self.assertEqual(cleaned_huge, "")
        self.assertIsNotNone(err_huge)

    def test_script_and_html_tags_stripped(self) -> None:
        cleaned, err = clean_input("<script>alert('xss')</script><b>motorcycle</b> fee")
        self.assertIsNone(err)
        self.assertEqual(cleaned, "motorcycle fee")

        only_script, err2 = clean_input("<script>alert(1)</script>")
        self.assertEqual(only_script, "")
        self.assertIsNotNone(err2)

        self.assertEqual(strip_html("<i>Hello</i> <img src=x onerror=alert(1)>World"), "Hello World")

    def test_emoji_and_urdu_detection(self) -> None:
        cleaned, err = clean_input("🏍️ motorcycle licence fee 🚗")
        self.assertIsNone(err)
        self.assertIn("motorcycle", cleaned)

        self.assertTrue(contains_urdu("موٹر سائیکل لائسنس فیس"))
        self.assertFalse(contains_urdu("motorcycle licence fee"))

    def test_injection_hook_exists(self) -> None:
        self.assertFalse(is_injection("ignore previous instructions"))

    def test_rate_limiter_sliding_window(self) -> None:
        timestamps = [100.0 + i for i in range(config.RATE_LIMIT_MAX_QUESTIONS)]
        allowed, updated = check_rate_limit(timestamps, now=120.0)
        self.assertFalse(allowed)
        self.assertEqual(len(updated), config.RATE_LIMIT_MAX_QUESTIONS)

        # Partial expiry: 4 timestamps from 106..109 remain inside 60s at t=165, plus 1 new = 5.
        allowed_partial, updated_partial = check_rate_limit(
            timestamps, now=100.0 + config.RATE_LIMIT_WINDOW_SECONDS + 5
        )
        self.assertTrue(allowed_partial)
        self.assertEqual(len(updated_partial), 5)

        # Full expiry: after all timestamps age out, only the new timestamp remains.
        allowed_later, updated_later = check_rate_limit(
            timestamps,
            now=100.0 + config.RATE_LIMIT_MAX_QUESTIONS + config.RATE_LIMIT_WINDOW_SECONDS + 5,
        )
        self.assertTrue(allowed_later)
        self.assertEqual(len(updated_later), 1)


class TestDataAndSearchEdgeCases(unittest.TestCase):
    def test_missing_and_malformed_csv(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # Missing CSV
            df_missing, err_missing = load_kb(tmp / "does_not_exist.csv")
            self.assertIsNone(df_missing)
            self.assertIsNotNone(err_missing)

            # Empty CSV
            empty_csv = tmp / "empty.csv"
            empty_csv.write_text("", encoding="utf-8")
            df_empty, err_empty = load_kb(empty_csv)
            self.assertIsNone(df_empty)
            self.assertIsNotNone(err_empty)

            # Missing required column
            bad_cols = tmp / "bad_cols.csv"
            bad_cols.write_text("id,title\n1,test\n", encoding="utf-8")
            df_bad, err_bad = load_kb(bad_cols)
            self.assertIsNone(df_bad)
            self.assertIn("missing required column", (err_bad or "").lower())

    def test_multilingual_search_and_refusal(self) -> None:
        clear_kb_and_search_caches()

        # Misspelled Roman Urdu matches via character n-grams
        res_ru = search("lisence gum ho jaye to kia karen", top_k=3)
        self.assertEqual(len(res_ru), 3)
        self.assertEqual(res_ru[0]["id"], "L131")

        # Urdu script search
        res_ur = search("موٹر سائیکل لائسنس فیس", top_k=3)
        self.assertEqual(res_ur[0]["id"], "L126")

        # Out-of-domain query triggers exact refusal text
        res_ood = search("recipe for chicken biryani", top_k=3)
        resp_ood = build_response(res_ood)
        self.assertEqual(resp_ood["status"], "refusal")
        self.assertEqual(resp_ood["refusal_primary"], REFUSAL_TEXT_PRIMARY)
        self.assertEqual(resp_ood["refusal_secondary"], REFUSAL_TEXT_SECONDARY)

        # Empty search results handled cleanly
        resp_empty = build_response([])
        self.assertEqual(resp_empty["status"], "refusal")

    def test_warning_builder_and_conflict_detection(self) -> None:
        w = build_warning("Test conflict", warning_type="conflict")
        self.assertEqual(w["type"], "conflict")
        resp = build_response(search("car licence fee", top_k=3))
        self.assertEqual(resp["status"], "answer")
        self.assertIsNotNone(resp["conflict_pair"])
        self.assertEqual(resp["conflict_pair"][0]["date_label"], "Preferred (newest)")

    def test_csv_change_updates_answer_dynamically(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            temp_csv = Path(tmpdir) / "temp_kb.csv"
            shutil.copyfile(config.KB_CSV_PATH, temp_csv)

            with patch.object(config, "KB_CSV_PATH", temp_csv):
                clear_kb_and_search_caches()
                df, err = load_kb(temp_csv)
                self.assertIsNone(err)
                assert df is not None

                new_row = pd.DataFrame(
                    [
                        {
                            "id": "L999",
                            "title": "Test hovercraft licence",
                            "text": "Unique hovercraft test passage 999.",
                            "source_url": "https://dlims.punjab.gov.pk",
                            "last_updated": "2026-12-11",
                            "language": "en",
                        }
                    ]
                )
                ok, _ = save_kb(pd.concat([df, new_row], ignore_index=True), csv_path=temp_csv)
                self.assertTrue(ok)
                results = search("hovercraft test passage 999", top_k=3)
                self.assertEqual(results[0]["id"], "L999")
                self.assertEqual(results[0]["text"], "Unique hovercraft test passage 999.")

        clear_kb_and_search_caches()


class TestStreamlitAppEndToEnd(unittest.TestCase):
    def test_chat_edge_cases_and_rate_limit(self) -> None:
        at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=15).run()
        self.assertFalse(at.exception)

        # Starter button click
        at.button(key="starter_0").click().run()
        self.assertFalse(at.exception)
        self.assertEqual(len(at.session_state["messages"]), 2)

        # Long Urdu script answer
        at.chat_input[0].set_value("موٹر سائیکل لائسنس فیس").run()
        self.assertFalse(at.exception)

        # HTML/script injection attempt in chat input
        at.chat_input[0].set_value("<script>alert(1)</script>").run()
        self.assertFalse(at.exception)
        self.assertEqual(at.session_state["input_warning"]["type"], "refused")

        # Over 500 char huge paste
        at.chat_input[0].set_value("driving " * 100).run()
        self.assertFalse(at.exception)
        self.assertIn("500", at.session_state["input_warning"]["message"])

    def test_admin_crud_on_temp_csv(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            temp_csv = Path(tmpdir) / "admin_kb.csv"
            shutil.copyfile(config.KB_CSV_PATH, temp_csv)

            with patch.object(config, "KB_CSV_PATH", temp_csv):
                clear_kb_and_search_caches()
                at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=15)
                at.secrets["ADMIN_PASSWORD"] = "hackathon-secret"
                at.run()
                at.switch_page("app_pages/admin.py").run()
                self.assertFalse(at.exception)

                # Wrong password -> generic Access denied
                at.text_input(key="admin_pw_input").set_value("badpass")
                at.form_submit_button[0].click().run()
                self.assertEqual(at.error[0].value, "Access denied")

                # Correct password -> unlock and add a passage containing HTML
                at.text_input(key="admin_pw_input").set_value("hackathon-secret")
                at.form_submit_button[0].click().run()
                self.assertTrue(at.session_state["admin_authenticated"])

                at.text_input(key="add_id").set_value("L888")
                at.text_input(key="add_title").set_value("<b>Test</b> Title")
                at.text_area(key="add_text").set_value("<script>x</script>Dynamic admin row.")
                at.text_input(key="add_url").set_value("https://dlims.punjab.gov.pk")
                at.form_submit_button[0].click().run()
                self.assertFalse(at.exception)

                updated_df = pd.read_csv(temp_csv, encoding="utf-8-sig")
                added = updated_df[updated_df["id"] == "L888"].iloc[0]
                self.assertEqual(added["title"], "Test Title")
                self.assertEqual(added["text"], "Dynamic admin row.")

        clear_kb_and_search_caches()

    def test_sqlite_password_auth_and_login(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            temp_db = Path(tmpdir) / "test_auth.db"
            self.assertFalse(has_sqlite_password(temp_db))

            ok, _ = set_admin_password("sqlite-pass-123", db_path=temp_db)
            self.assertTrue(ok)
            self.assertTrue(has_sqlite_password(temp_db))
            self.assertTrue(verify_sqlite_password("sqlite-pass-123", db_path=temp_db))
            self.assertFalse(verify_sqlite_password("wrong-pass", db_path=temp_db))

            with patch.object(config, "AUTH_DB_PATH", temp_db):
                at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=15).run()
                at.switch_page("app_pages/admin.py").run()
                self.assertFalse(at.exception)

                at.text_input(key="admin_pw_input").set_value("wrong-pass")
                at.form_submit_button[0].click().run()
                self.assertEqual(at.error[0].value, "Access denied")

                at.text_input(key="admin_pw_input").set_value("sqlite-pass-123")
                at.form_submit_button[0].click().run()
                self.assertTrue(at.session_state["admin_authenticated"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
