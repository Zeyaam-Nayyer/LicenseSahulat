"""
tests/test_secrets_check.py — Verify scripts/check_secrets.py catches secret patterns.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.check_secrets import main as check_secrets_main  # noqa: E402


def test_repo_has_no_hardcoded_secrets() -> None:
    assert check_secrets_main(ROOT) == 0


def test_check_secrets_fails_on_leaked_patterns(tmp_path: Path) -> None:
    bad_file = tmp_path / "leaky.py"
    # Build sample patterns dynamically so this test file itself stays clean.
    bad_file.write_text(
        "\n".join(
            [
                "api" + "_key=" + "'demo123456789'",
                "pass" + "word=" + "'supersecret'",
                "tok = '" + "sk-" + "1234567890abcdef'",
                "groq = '" + "gsk_" + "1234567890abcdef'",
            ]
        ),
        encoding="utf-8",
    )
    assert check_secrets_main(tmp_path) == 1
