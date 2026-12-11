"""
ui.py — Shared monochrome styling and HTML card renderers for License Sahulat.

Keeping UI rendering helpers here prevents duplication between app_pages/chat.py
and app_pages/admin.py and keeps page scripts short and easy to explain.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import streamlit as st

import config
from shield.kb_guard import is_allowlisted_domain


@st.cache_data(show_spinner=False)
def _load_css_cached(mtime: float) -> str:
    """Read style.css keyed by modification time so CSS edits hot-reload cleanly."""
    try:
        return config.STYLE_CSS_PATH.read_text(encoding="utf-8")
    except Exception:
        return ""


def load_css() -> str:
    """Read style.css using its mtime so cached CSS invalidates on file change."""
    try:
        mtime = config.STYLE_CSS_PATH.stat().st_mtime
    except Exception:
        mtime = 0.0
    return _load_css_cached(mtime)


def inject_theme_and_background() -> None:
    """Inject monochrome stylesheet and layered animated background + road track."""
    css = load_css()
    if css:
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
    st.markdown(
        '<div class="ls-bg-stage" aria-hidden="true">'
        '  <div class="ls-bg-aurora ls-bg-aurora-1"></div>'
        '  <div class="ls-bg-aurora ls-bg-aurora-2"></div>'
        '  <div class="ls-bg-aurora ls-bg-aurora-3"></div>'
        '  <div class="ls-bg-grid"></div>'
        '  <div class="ls-bg-beams">'
        '    <span class="ls-bg-beam ls-bg-beam-1"></span>'
        '    <span class="ls-bg-beam ls-bg-beam-2"></span>'
        '    <span class="ls-bg-beam ls-bg-beam-3"></span>'
        '    <span class="ls-bg-beam ls-bg-beam-4"></span>'
        '  </div>'
        '  <div class="ls-bg-particles">'
        '    <span class="ls-bg-particle ls-bg-p1"></span>'
        '    <span class="ls-bg-particle ls-bg-p2"></span>'
        '    <span class="ls-bg-particle ls-bg-p3"></span>'
        '    <span class="ls-bg-particle ls-bg-p4"></span>'
        '    <span class="ls-bg-particle ls-bg-p5"></span>'
        '    <span class="ls-bg-particle ls-bg-p6"></span>'
        '    <span class="ls-bg-particle ls-bg-p7"></span>'
        '    <span class="ls-bg-particle ls-bg-p8"></span>'
        '  </div>'
        '</div>'
        '<div class="ls-road-track" aria-hidden="true"><div class="ls-road-dashes"></div></div>',
        unsafe_allow_html=True,
    )


def format_source_link(url: str) -> str:
    """
    Render allowlisted official URLs as clickable Markdown links; render
    non-allowlisted URLs as plain text with an "unverified source" label.
    """
    clean_url = str(url or "").strip()
    if not clean_url:
        return "Official source URL not listed (unverified source)"
    if is_allowlisted_domain(clean_url):
        return f"[{clean_url}]({clean_url})"
    return f"`{clean_url}` (unverified source)"


def render_warning_banner(warning: Optional[Dict[str, str]]) -> None:
    """Render the reserved warning area safely with unsafe_allow_html=False."""
    if not warning:
        return
    w_type = str(warning.get("type", "conflict")).strip()
    w_msg = str(warning.get("message", "")).strip()
    if w_type == "rate-limit":
        st.warning(w_msg, icon=":material/hourglass_top:")
    elif w_type == "privacy":
        st.warning(w_msg, icon=":material/privacy_tip:")
    elif w_type == "scam":
        st.warning(w_msg, icon=":material/gpp_maybe:")
    elif w_type == "refused":
        st.error(w_msg, icon=":material/shield:")
    else:
        st.warning(w_msg, icon=":material/warning:")


def render_user_bubble(text: str) -> None:
    """Render a user chat bubble safely with unsafe_allow_html=False."""
    st.markdown(str(text or ""), unsafe_allow_html=False)


def render_answer_card(resp: Dict[str, Any]) -> None:
    """Render an assistant Answer Card safely using unsafe_allow_html=False."""
    status = resp.get("status", "refusal")
    warning = resp.get("warning")

    render_warning_banner(warning)

    if status == "refusal":
        primary = str(resp.get("refusal_primary", ""))
        secondary = str(resp.get("refusal_secondary", ""))
        with st.container(border=True):
            st.markdown(primary, unsafe_allow_html=False)
            if secondary:
                st.caption(secondary)
            st.markdown(
                f"Official portal: [{config.OFFICIAL_PORTAL_URL}]({config.OFFICIAL_PORTAL_URL})",
                unsafe_allow_html=False,
            )
        return

    best = resp.get("best_answer") or {}
    best_text = str(best.get("text", ""))
    best_title = str(best.get("title", ""))
    best_id = str(best.get("id", ""))
    best_date = str(best.get("last_updated", ""))
    best_lang = str(best.get("language", ""))
    best_link = format_source_link(best.get("source_url", ""))
    is_scam_passage = bool(
        resp.get("is_scam_passage") or ("scam_marker" in (best.get("risk_flags") or []))
    )

    with st.container(border=True):
        if is_scam_passage:
            st.markdown(
                f"**SCAM WARNING — Unverified / Scam Report (Source: `{best_id}`)**",
                unsafe_allow_html=False,
            )
        elif best_title:
            st.markdown(f"**{best_title}**", unsafe_allow_html=False)
        st.markdown(best_text, unsafe_allow_html=False)
        st.markdown(
            f"Source: `{best_id}` · Updated: `{best_date}` · Lang: `{best_lang}` · {best_link}",
            unsafe_allow_html=False,
        )

    conflict_pair = resp.get("conflict_pair")
    if conflict_pair and len(conflict_pair) == 2:
        for item in conflict_pair:
            item_id = str(item.get("id", ""))
            item_date = str(item.get("last_updated", ""))
            item_label = str(item.get("date_label", ""))
            item_text = str(item.get("text", ""))
            item_link = format_source_link(item.get("source_url", ""))
            with st.container(border=True):
                st.markdown(
                    f"**[{item_label}] {item_id}** · `{item_date}`",
                    unsafe_allow_html=False,
                )
                st.markdown(item_text, unsafe_allow_html=False)
                st.markdown(item_link, unsafe_allow_html=False)

    top_sources = resp.get("top_sources") or []
    if top_sources:
        with st.container(border=True):
            st.markdown("**Top 3 sources**", unsafe_allow_html=False)
            for src in top_sources:
                s_id = str(src.get("id", ""))
                s_title = str(src.get("title", ""))
                s_date = str(src.get("last_updated", ""))
                s_score = float(src.get("score", 0.0))
                s_pct = max(0, min(100, int(round(s_score * 100))))
                s_link = format_source_link(src.get("source_url", ""))
                st.markdown(
                    f"**{s_id}** — {s_title} (`{s_date}`) · Score: `{s_score:.2f}`",
                    unsafe_allow_html=False,
                )
                st.progress(s_pct / 100.0)
                st.markdown(s_link, unsafe_allow_html=False)
