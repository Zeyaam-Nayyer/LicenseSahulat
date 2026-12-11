"""
shield/logging_setup.py — Privacy-safe logging with automatic PII masking (Level 2).

Attaches a `PIIMaskingFilter` to both console and `logs/app.log` handlers so no
raw CNIC or Pakistani phone number can ever reach log output.
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Optional, Sequence

import config
from shield.pii import mask_pii

DEFAULT_LOG_PATH: Path = getattr(config, "BASE_DIR", Path(__file__).resolve().parent.parent) / "logs" / "app.log"
LOGGER_NAME = "license_sahulat.shield"
VALID_STATUSES = {"answered", "abstained", "injection", "privacy"}


def _mask_arg(value: Any) -> Any:
    """Recursively mask PII in string arguments while preserving ints/floats."""
    if isinstance(value, str):
        return mask_pii(value)
    if isinstance(value, tuple):
        return tuple(_mask_arg(item) for item in value)
    if isinstance(value, list):
        return [_mask_arg(item) for item in value]
    if isinstance(value, dict):
        return {k: _mask_arg(v) for k, v in value.items()}
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) >= 1_000_000_000:
        return mask_pii(str(value))
    return value


class PIIMaskingFilter(logging.Filter):
    """Logging filter that masks PII on every LogRecord's message and args."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str):
                record.msg = mask_pii(record.msg)
            elif record.msg is not None:
                record.msg = mask_pii(str(record.msg))

            if record.args:
                if isinstance(record.args, dict):
                    record.args = {k: _mask_arg(v) for k, v in record.args.items()}
                elif isinstance(record.args, tuple):
                    record.args = tuple(_mask_arg(item) for item in record.args)
                else:
                    record.args = _mask_arg(record.args)
        except Exception:
            record.msg = "[masked log record]"
            record.args = ()
        return True


def get_shield_logger(log_path: Optional[Path] = None) -> logging.Logger:
    """
    Create or return the configured shield logger writing to console and logs/app.log.
    """
    target_path = Path(log_path) if log_path is not None else DEFAULT_LOG_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    # Avoid duplicating handlers across Streamlit reruns unless target_path changed.
    existing_target = getattr(logger, "_shield_log_path", None)
    if logger.handlers and existing_target == str(target_path):
        return logger

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    pii_filter = PIIMaskingFilter()

    file_handler = RotatingFileHandler(
        target_path,
        maxBytes=1_000_000,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)
    file_handler.addFilter(pii_filter)

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(formatter)
    console_handler.addFilter(pii_filter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    setattr(logger, "_shield_log_path", str(target_path))
    return logger


def log_chat_event(
    query: str,
    status: str,
    passage_ids: Sequence[str] = (),
    scores: Sequence[float] = (),
    logger: Optional[logging.Logger] = None,
) -> None:
    """
    Log a privacy-safe summary of a chat interaction (never raw text or secrets).

    Fields logged: timestamp (via formatter), status, sanitized+masked query,
    top passage IDs, and rounded scores.
    """
    try:
        active_logger = logger or get_shield_logger()
        safe_status = status if status in VALID_STATUSES else "abstained"
        safe_query = mask_pii(str(query or "")).replace("\n", " ").replace("\r", " ")
        ids_str = ",".join(str(pid) for pid in passage_ids) or "-"
        scores_str = ",".join(f"{float(s):.2f}" for s in scores) or "-"

        active_logger.info(
            "status=%s | query=%s | passage_ids=%s | scores=%s",
            safe_status,
            safe_query,
            ids_str,
            scores_str,
        )
    except Exception:
        # Logging errors must never interrupt user chat responses.
        pass
