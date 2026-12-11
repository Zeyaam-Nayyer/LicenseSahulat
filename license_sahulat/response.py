"""
response.py — Response builder and warning/conflict logic for License Sahulat.

Decides whether a search result produces:
- "answer": Best matching passage from license_kb.csv + Top 3 sources (+ optional conflict warning).
- "refusal": Official bilingual refusal text when best score < CONFIDENCE_THRESHOLD.

No facts, fees, or rules are ever written here; only retrieved CSV rows and the
required refusal template are used.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set

import config

# Exact refusal strings required by the specification.
REFUSAL_TEXT_PRIMARY: str = (
    "Maazrat! Yeh maloomat official record mein nahi mili. "
    "Baraye meharbani DLIMS ya qareebi licence centre se tasdeeq karein."
)
REFUSAL_TEXT_SECONDARY: str = (
    "(Sorry! This isn't in the official records. "
    "Please confirm on DLIMS or at your nearest licence centre.)"
)

VALID_WARNING_TYPES = {"conflict", "refused", "rate-limit"}

# Common noise words ignored when comparing two passage titles for topic overlap.
_TOPIC_STOPWORDS: Set[str] = {
    "old",
    "new",
    "guide",
    "notice",
    "news",
    "page",
    "district",
    "blog",
    "table",
    "official",
    "for",
    "and",
    "the",
    "in",
    "on",
    "of",
    "to",
    "a",
    "per",
    "with",
    "outdated",
    "dec",
    "jan",
    "2019",
    "2023",
    "2024",
    "2025",
    "2026",
}


def build_warning(message: str, warning_type: str = "conflict") -> Dict[str, str]:
    """
    Create a structured warning payload for the answer card's reserved warning area.

    Args:
        message: Human-readable warning text.
        warning_type: One of "conflict", "refused", or "rate-limit".
    """
    normalized_type = warning_type if warning_type in VALID_WARNING_TYPES else "conflict"
    return {
        "type": normalized_type,
        "message": str(message).strip(),
    }


def _topic_tokens(title: str) -> Set[str]:
    """Extract normalized topic keywords from a passage title."""
    tokens = set(re.findall(r"[a-zA-Z0-9\u0600-\u06FF]+", str(title).lower()))
    return {t for t in tokens if len(t) > 1 and t not in _TOPIC_STOPWORDS}


def _detect_date_conflict(results: List[Dict[str, Any]]) -> Optional[List[Dict[str, Any]]]:
    """
    Check whether two top passages cover the same topic with different `last_updated` dates.

    If found, returns `[newest_passage, older_passage]`, each annotated with
    `date_label` ("Preferred (newest)" vs "Older record"). Otherwise returns None.
    """
    if len(results) < 2:
        return None

    primary = results[0]
    primary_date = str(primary.get("last_updated", "")).strip()
    primary_tokens = _topic_tokens(primary.get("title", ""))

    if not primary_date or not primary_tokens:
        return None

    for candidate in results[1:]:
        cand_date = str(candidate.get("last_updated", "")).strip()
        cand_score = float(candidate.get("score", 0.0))
        primary_score = float(primary.get("score", 0.0))

        # Only compare records that have distinct dates and close relevance scores.
        if not cand_date or cand_date == primary_date:
            continue
        if (primary_score - cand_score) > config.CONFLICT_SCORE_GAP:
            continue

        cand_tokens = _topic_tokens(candidate.get("title", ""))
        overlap = primary_tokens & cand_tokens
        if len(overlap) >= config.CONFLICT_MIN_TOKEN_OVERLAP:
            pair = sorted(
                [dict(primary), dict(candidate)],
                key=lambda item: str(item.get("last_updated", "")),
                reverse=True,
            )
            pair[0]["date_label"] = "Preferred (newest)"
            pair[1]["date_label"] = "Older record"
            return pair

    return None


def build_refusal_response(
    warning_message: str = "No official passage met the confidence threshold.",
    warning_type: str = "refused",
) -> Dict[str, Any]:
    """Build a refusal response payload using the exact required refusal copy."""
    return {
        "status": "refusal",
        "best_answer": None,
        "top_sources": [],
        "warning": build_warning(warning_message, warning_type=warning_type),
        "conflict_pair": None,
        "refusal_primary": REFUSAL_TEXT_PRIMARY,
        "refusal_secondary": REFUSAL_TEXT_SECONDARY,
    }


def build_response(
    results: List[Dict[str, Any]],
    threshold: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Decide whether to show a normal answer, a conflict warning answer, or a refusal.

    Args:
        results: List of passage dicts returned by `search.search()`.
        threshold: Minimum similarity score (defaults to `config.CONFIDENCE_THRESHOLD`).
    """
    min_score = config.CONFIDENCE_THRESHOLD if threshold is None else float(threshold)

    if not results:
        return build_refusal_response(
            warning_message="Request refused: no matching official passages were found.",
            warning_type="refused",
        )

    best = results[0]
    if float(best.get("score", 0.0)) < min_score:
        return build_refusal_response(
            warning_message=(
                f"Request refused: top match score ({float(best.get('score', 0.0)):.2f}) "
                f"is below the confidence threshold ({min_score:.2f})."
            ),
            warning_type="refused",
        )

    conflict_pair = _detect_date_conflict(results)
    warning: Optional[Dict[str, str]] = None
    final_best = best

    if conflict_pair:
        # Prefer the newest passage as the primary displayed answer when dates conflict.
        final_best = conflict_pair[0]
        warning = build_warning(
            "Sources have different update dates for this topic. "
            f"Showing both records — {conflict_pair[0]['id']} ({conflict_pair[0]['last_updated']}) "
            f"is marked Preferred (newest) over {conflict_pair[1]['id']} ({conflict_pair[1]['last_updated']}).",
            warning_type="conflict",
        )

    is_scam_passage = "scam_marker" in (final_best.get("risk_flags") or [])
    if is_scam_passage:
        warning = {
            "type": "scam",
            "message": (
                f"SCAM WARNING ({final_best.get('id', '')}): This passage describes an "
                "unverified/scam claim. Do not pay agents or share OTP/CNIC details."
            ),
        }

    return {
        "status": "answer",
        "best_answer": final_best,
        "top_sources": results[: config.TOP_K_RESULTS],
        "warning": warning,
        "conflict_pair": conflict_pair,
        "is_scam_passage": is_scam_passage,
        "refusal_primary": REFUSAL_TEXT_PRIMARY,
        "refusal_secondary": REFUSAL_TEXT_SECONDARY,
    }
