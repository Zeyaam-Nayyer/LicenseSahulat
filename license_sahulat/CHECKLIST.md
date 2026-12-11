# License Sahulat — Feature & Hard-Rule Checklist

## Required Features (Levels 1–3)

| # | Requirement | Where Implemented | Notes |
|---|-------------|-------------------|-------|
| 1 | Streamlit chat app: input box, send, persistent session history | `app.py` (`st.session_state.messages`), `app_pages/chat.py` (`st.chat_input`, `handle_question`) | History stays visible across reruns and multiple questions. |
| 2 | Loads `license_kb.csv` once at startup (cached) | `data.py` (`load_kb`, `@st.cache_data` on `_load_kb_cached`), `config.py` (`KB_CSV_FILENAME`) | Validates UTF-8, required 6 columns, and missing/empty/malformed CSV. |
| 3 | Nothing typed into code: all answers come from CSV | `search.py` (`search`), `response.py` (`build_response`), `app_pages/chat.py` | Only exact `text` rows from `license_kb.csv` are shown (plus official refusal text). |
| 4 | Source ID + clickable new-tab source link under every answer | `ui.py` (`render_answer_card`, `format_source_link`) | Every answer card shows passage ID, update date, and `target="_blank"` link. |
| 5 | Deployable on Streamlit Cloud + mobile-responsive | `requirements.txt`, `README.md`, `style.css` (`@media (max-width: 640px)`) | Uses pinned versions and relative paths; URLs wrap with `word-break: break-all`. |
| 6 | Answer card: best answer first + Top 3 sources with ID, title, link, score & bar | `ui.py` (`render_answer_card`), `style.css` (`.ls-sources-wrap`, `.ls-bar-fill`) | Score shown numerically (`0.xx`) and via animated monochrome progress bar. |
| 7 | Admin page with `st.secrets` password, CRUD on all 6 columns, HTML strip, index rebuild, reset notice | `app_pages/admin.py`, `data.py` (`save_kb`, `clear_kb_and_search_caches`), `safety.py` (`strip_html`) | Wrong password shows generic `"Access denied"`; saving clears both caches immediately. |
| 8 | Per-session rate limiting (10/min in config), not bypassed by clearing chat | `config.py` (`RATE_LIMIT_MAX_QUESTIONS`), `safety.py` (`check_rate_limit`), `app_pages/chat.py` | Uses `st.session_state.question_timestamps`; Clear Chat only empties `messages`. |

## Additional Requirements

- **Warning Area & Conflict Detection:** `response.py` (`build_warning`, `_detect_date_conflict`), `ui.py` (`render_warning_banner`), `style.css` (`.ls-warning-conflict` dashed, `.ls-warning-refused` double, `.ls-warning-rate-limit` dotted).
- **Safety Hook:** `safety.py` (`clean_input`, `is_injection` stub returning `False` for teammate extension).
- **Hard Rules 1–5:** Zero LLMs; single-line CSV config in `config.py`; `.gitignore` excludes `.env` and `.streamlit/secrets.toml`; try/except guards in `data.py`, `app_pages/chat.py`, and `app_pages/admin.py`.
