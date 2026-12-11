"""
data.py — Knowledge Base CSV loader, validator, and persistence helpers.

Loads the UTF-8 CSV once using Streamlit caching so repeated chat questions do
not re-read the file from disk. Validates required columns, cleans empty rows,
and returns friendly error messages instead of raising uncaught exceptions.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Tuple

import pandas as pd
import streamlit as st

import config
from shield.kb_guard import audit_kb, save_kb_audit_report


def validate_kb_dataframe(df: pd.DataFrame) -> Tuple[Optional[pd.DataFrame], Optional[str]]:
    """
    Validate and normalize a loaded Knowledge Base DataFrame.

    Returns:
        (cleaned_df, None) if valid, or (None, friendly_error_message) if invalid.
    """
    if df is None or df.empty:
        return None, (
            "The knowledge base file is empty. Please add at least one passage row "
            f"to `{config.KB_CSV_FILENAME}`."
        )

    # Normalize column header whitespace just in case a CSV export added spaces.
    df = df.copy()
    df.columns = [str(col).strip() for col in df.columns]

    missing_cols = [col for col in config.REQUIRED_COLUMNS if col not in df.columns]
    if missing_cols:
        return None, (
            "The knowledge base CSV is missing required column(s): "
            f"{', '.join(missing_cols)}."
        )

    # Keep only the six expected columns in standard order and convert to strings safely.
    df = df[list(config.REQUIRED_COLUMNS)].copy()
    df = df.dropna(how="all")

    for col in config.REQUIRED_COLUMNS:
        df[col] = df[col].fillna("").astype(str).str.strip()

    # Drop rows that have neither an ID nor passage text (empty/blank trailing lines).
    df = df[(df["id"] != "") & (df["text"] != "")].reset_index(drop=True)

    if df.empty:
        return None, (
            "No valid passages were found in the knowledge base after skipping "
            "blank rows."
        )

    return df, None


@st.cache_data(show_spinner=False)
def _load_kb_cached(csv_path_str: str) -> Tuple[Optional[pd.DataFrame], Optional[str]]:
    """
    Cached CSV reader. Keyed by file path string so changing config.KB_CSV_FILENAME
    automatically loads the new file.
    """
    csv_path = Path(csv_path_str)

    if not csv_path.exists():
        return None, (
            f"Knowledge base file `{csv_path.name}` could not be found. "
            "Please place it in the project root folder and reload the app."
        )

    if not csv_path.is_file():
        return None, f"`{csv_path.name}` is not a readable CSV file."

    try:
        # utf-8-sig gracefully handles both plain UTF-8 and Excel BOM-prefixed UTF-8
        # so English, Urdu script, and Roman Urdu characters read cleanly.
        raw_df = pd.read_csv(csv_path, encoding="utf-8-sig", dtype=str, keep_default_na=False)
    except UnicodeDecodeError:
        try:
            raw_df = pd.read_csv(csv_path, encoding="utf-8", dtype=str, keep_default_na=False)
        except Exception:
            return None, (
                f"Could not read `{csv_path.name}` as UTF-8 text. Please re-save "
                "the file using UTF-8 encoding so Urdu text loads properly."
            )
    except pd.errors.EmptyDataError:
        return None, f"Knowledge base file `{csv_path.name}` is empty."
    except pd.errors.ParserError:
        return None, (
            f"Knowledge base file `{csv_path.name}` appears malformed (CSV syntax error). "
            "Please check quotes and commas."
        )
    except Exception:
        return None, f"Unable to load knowledge base file `{csv_path.name}`."

    cleaned_df, error = validate_kb_dataframe(raw_df)
    if error or cleaned_df is None:
        return None, error

    audited_df = audit_kb(cleaned_df)
    save_kb_audit_report(audited_df)
    return audited_df, None


def load_kb(csv_path: Optional[Path] = None) -> Tuple[Optional[pd.DataFrame], Optional[str]]:
    """
    Load and validate the knowledge base CSV once at startup (cached).

    Returns:
        (dataframe, None) on success, or (None, friendly_error_message) on failure.
    """
    target_path = csv_path or config.KB_CSV_PATH
    return _load_kb_cached(str(target_path))


def save_kb(df: pd.DataFrame, csv_path: Optional[Path] = None) -> Tuple[bool, str]:
    """
    Validate and save an updated DataFrame back to the CSV file in UTF-8,
    then clear caches so the search index rebuilds immediately.
    """
    cleaned_df, error = validate_kb_dataframe(df)
    if error or cleaned_df is None:
        return False, error or "Invalid knowledge base data."

    target_path = csv_path or config.KB_CSV_PATH
    try:
        cleaned_df.to_csv(target_path, index=False, encoding="utf-8-sig")
    except Exception:
        return False, f"Failed to write changes to `{target_path.name}`."

    clear_kb_and_search_caches()
    return True, f"Saved {len(cleaned_df)} passages to `{target_path.name}` and rebuilt the search index."


def clear_kb_and_search_caches() -> None:
    """Clear both data and search-index Streamlit caches after admin edits."""
    st.cache_data.clear()
    st.cache_resource.clear()
