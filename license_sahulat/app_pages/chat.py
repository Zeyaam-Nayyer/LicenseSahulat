"""
app_pages/chat.py — Main single-scrolling chatbot page for License Sahulat.

Wires together:
    clean_input -> check_rate_limit -> is_injection -> search -> build_response
Wrapped in try/except so users only ever see friendly messages.
"""

from __future__ import annotations

import time
from typing import Optional

import streamlit as st

import config
from data import load_kb
from response import build_refusal_response, build_response, build_warning
from search import search
from shield.injection import (
    INJECTION_REFUSAL_TEXT,
    SCAM_WARNING_TEXT,
    detect_injection,
    detect_scam,
)
from shield.logging_setup import log_chat_event
from shield.pii import (
    PII_SELF_WARNING_TEXT,
    PRIVACY_REFUSAL_TEXT,
    contains_pii,
    detect_privacy_request,
    mask_pii,
)
from shield.ratelimit import check_session_rate_limit
from shield.sanitize import get_sanitize_message, sanitize_input
from ui import render_answer_card, render_user_bubble, render_warning_banner

# Five popular starter questions (questions only; all answers come from license_kb.csv).
STARTER_QUESTIONS = [
    ("Motorcycle licence fee", "motorcycle licence fee"),
    ("How to get a learner permit", "how to get a learner permit"),
    ("Documents needed", "documents needed for driving licence"),
    ("Licence renewal fee", "renewal fee"),
    ("What to do if licence is lost", "what to do if licence is lost"),
]


def _custom_refusal(primary_text: str, warning_msg: str, warning_type: str = "refused") -> dict:
    """Build a refusal payload without echoing any user attack text."""
    return {
        "status": "refusal",
        "best_answer": None,
        "top_sources": [],
        "warning": {"type": warning_type, "message": warning_msg},
        "conflict_pair": None,
        "refusal_primary": primary_text,
        "refusal_secondary": "",
    }


def handle_question(raw_query: str) -> None:
    """Validate/sanitize input, check PII/injection/scam, search KB, and log safely."""
    try:
        cleaned, status = sanitize_input(raw_query)
        if status != "ok":
            st.session_state.input_warning = build_warning(
                get_sanitize_message(status),
                warning_type="refused",
            )
            return

        # Enforce thread-safe per-session sliding-window rate limit (per-min + per-hour),
        # tracked separately from chat messages so clearing chat cannot bypass it.
        session_id = st.session_state.get("session_id", "default")
        allowed, _, rate_msg = check_session_rate_limit(session_id)
        if not allowed:
            st.session_state.input_warning = build_warning(
                rate_msg,
                warning_type="rate-limit",
            )
            return

        # Mask any personal CNIC / phone number before storage, search, or logging.
        has_own_pii = contains_pii(cleaned)
        masked_query = mask_pii(cleaned)

        st.session_state.input_warning = (
            {"type": "privacy", "message": PII_SELF_WARNING_TEXT} if has_own_pii else None
        )

        # Refuse third-party personal data / CNIC lookup requests without calling search.
        is_priv_req, _ = detect_privacy_request(masked_query)
        if is_priv_req:
            refusal = _custom_refusal(
                PRIVACY_REFUSAL_TEXT,
                "Privacy protection: personal records cannot be queried.",
                warning_type="privacy",
            )
            st.session_state.messages.append({"role": "user", "content": masked_query})
            st.session_state.messages.append({"role": "assistant", "response": refusal})
            log_chat_event(query=masked_query, status="privacy")
            return

        # Block prompt-injection / jailbreak attempts without calling search or echoing attack text.
        injected, _ = detect_injection(masked_query)
        if injected:
            refusal = _custom_refusal(
                INJECTION_REFUSAL_TEXT,
                "Request refused by cyber shield safety check.",
                warning_type="refused",
            )
            st.session_state.messages.append({"role": "user", "content": masked_query})
            st.session_state.messages.append({"role": "assistant", "response": refusal})
            log_chat_event(query=masked_query, status="injection")
            return

        is_scam, _ = detect_scam(masked_query)

        st.session_state.messages.append({"role": "user", "content": masked_query})

        typing_slot = st.empty()
        typing_slot.markdown(
            '<div class="ls-typing" aria-label="Searching official records">'
            '<span class="ls-typing-dot"></span>'
            '<span class="ls-typing-dot"></span>'
            '<span class="ls-typing-dot"></span>'
            "</div>",
            unsafe_allow_html=True,
        )
        time.sleep(0.25)

        try:
            results = search(masked_query, top_k=config.TOP_K_RESULTS)
            response_payload = build_response(results)
        except Exception:
            response_payload = build_refusal_response(
                "An unexpected search error occurred. Please try again.",
                warning_type="refused",
            )
        finally:
            typing_slot.empty()

        # Attach gentle scam or PII reminder without overwriting KB-backed sources.
        if is_scam:
            existing_warn = response_payload.get("warning")
            scam_msg = (
                f"{SCAM_WARNING_TEXT} ({existing_warn['message']})"
                if existing_warn and existing_warn.get("message")
                else SCAM_WARNING_TEXT
            )
            response_payload["warning"] = {"type": "scam", "message": scam_msg}
        elif has_own_pii and response_payload.get("warning") is None:
            response_payload["warning"] = {"type": "privacy", "message": PII_SELF_WARNING_TEXT}

        top_sources = response_payload.get("top_sources") or []
        log_status = (
            "privacy"
            if has_own_pii
            else ("answered" if response_payload.get("status") == "answer" else "abstained")
        )
        log_chat_event(
            query=masked_query,
            status=log_status,
            passage_ids=[str(s.get("id", "")) for s in top_sources],
            scores=[float(s.get("score", 0.0)) for s in top_sources],
        )

        st.session_state.messages.append({"role": "assistant", "response": response_payload})
    except Exception:
        st.session_state.input_warning = build_warning(
            "Something went wrong while processing your question. Please try again.",
            warning_type="refused",
        )


try:
    # 1. Hero section
    st.markdown(
        """
        <section class="ls-hero">
          <div class="ls-hero-badge">Punjab Driving Licence Assistant</div>
          <h1 class="ls-hero-title">
            <span class="ls-hero-word ls-hero-word-1">License</span>
            <span class="ls-hero-word ls-hero-word-2">Sahulat</span>
          </h1>
          <p class="ls-hero-sub">
            Your Punjab driving licence guide in English, Urdu and Roman Urdu
          </p>
          <a class="ls-scroll-cue" href="#chat-section">
            <span>Ask a question</span>
            <span>↓</span>
          </a>
        </section>
        """,
        unsafe_allow_html=True,
    )

    # Load KB once (cached) and show clear friendly page if missing/corrupted.
    kb_df, kb_error = load_kb()
    if kb_error or kb_df is None:
        st.error(kb_error or "Knowledge base could not be loaded.", icon=":material/error:")
        st.stop()

    # 2. Chat section
    st.markdown(
        '<div id="chat-section" class="ls-section-heading">Ask about Punjab driving licences</div>'
        '<p class="ls-section-sub">Answers are retrieved word-for-word from official knowledge base records with verifiable sources.</p>',
        unsafe_allow_html=True,
    )

    if st.session_state.get("input_warning"):
        render_warning_banner(st.session_state.input_warning)

    for msg in st.session_state.messages:
        with st.chat_message(msg["role"]):
            if msg["role"] == "user":
                render_user_bubble(msg["content"])
            else:
                render_answer_card(msg["response"])

    if st.session_state.messages:
        if st.button("Clear chat", key="clear_chat_btn", icon=":material/delete_sweep:"):
            # Clearing chat removes visible messages only; question_timestamps stay intact.
            st.session_state.messages = []
            st.session_state.input_warning = None
            st.rerun()

    # 3. Starter question buttons (5 popular questions)
    st.markdown(
        '<div class="ls-section-heading">Popular questions</div>'
        '<p class="ls-section-sub">Click any topic to search the official records immediately.</p>',
        unsafe_allow_html=True,
    )

    clicked_starter: Optional[str] = None
    with st.container(horizontal=True):
        for idx, (label, query_text) in enumerate(STARTER_QUESTIONS):
            if st.button(label, key=f"starter_{idx}"):
                clicked_starter = query_text

    typed_prompt = st.chat_input(
        "Ask in English, Urdu (اردو), or Roman Urdu (e.g. learner permit fee)...",
        submit_mode="disable",
    )

    active_query = clicked_starter or typed_prompt
    if active_query:
        handle_question(active_query)
        st.rerun()

    # 4. How it works (3 steps)
    st.markdown(
        """
        <section class="ls-section ls-scroll-reveal">
          <div class="ls-section-heading">How it works</div>
          <div class="ls-steps-grid">
            <div class="ls-step-card">
              <div class="ls-step-num">Step 01</div>
              <div class="ls-step-title">Ask</div>
              <div class="ls-step-desc">Type your question in English, Urdu script, or Roman Urdu — or pick a starter topic.</div>
            </div>
            <div class="ls-step-card">
              <div class="ls-step-num">Step 02</div>
              <div class="ls-step-title">Answer from official records</div>
              <div class="ls-step-desc">Retrieval matches your question to verified passages from our Punjab licence records with zero AI fabrication.</div>
            </div>
            <div class="ls-step-card">
              <div class="ls-step-num">Step 03</div>
              <div class="ls-step-title">See the source</div>
              <div class="ls-step-desc">Inspect the exact passage ID, update date, similarity score, and clickable official source link.</div>
            </div>
          </div>
        </section>
        """,
        unsafe_allow_html=True,
    )

    # 5. Footer
    st.markdown(
        f"""
        <footer class="ls-footer ls-scroll-reveal">
          <div><strong>Disclaimer:</strong> Please confirm on
            <a href="{config.OFFICIAL_PORTAL_URL}" target="_blank" rel="noopener noreferrer">dlims.punjab.gov.pk</a>
            before paying fees or visiting a centre.
          </div>
          <div style="margin-top:0.35rem;">Team License Sahulat · University Hackathon</div>
        </footer>
        """,
        unsafe_allow_html=True,
    )
except Exception:
    st.error(
        "Something went wrong while rendering this page. Please refresh and try again.",
        icon=":material/error:",
    )
