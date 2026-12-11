# License Sahulat — Security Note

## What We Defended (Cyber Shield Levels 1–3)

1. **Secrets & Config Hygiene:** `.env`, `.streamlit/secrets.toml`, `admin_auth.db`, and `logs/` are excluded in `.gitignore`. Config is loaded in one place (`config.py`) via `python-dotenv`, `.env.example` holds placeholders only, and `scripts/check_secrets.py` blocks accidental hardcoded keys or passwords.
2. **Input Sanitization (`shield/sanitize.py`):** Every user question is NFKC-normalized, stripped of null bytes, control/zero-width Unicode, HTML/`<script>`/`<style>` tags (before and after `html.unescape`), `javascript:` schemes, and `on*=` attributes, and capped at 500 characters before reaching search. All user and answer text is rendered with `unsafe_allow_html=False`.
3. **Prompt Injection & Scam Guard (`shield/injection.py`):** Explicit English, Roman Urdu, and Urdu-script phrase rules (plus spacing/leetspeak de-obfuscation) refuse instruction overrides, jailbreaks, and prompt-leak attempts without calling search or echoing attack text. Scam/agent-payment prompts trigger a generic DLIMS warning.
4. **PII Protection & Privacy Logging (`shield/pii.py`, `shield/logging_setup.py`):** CNICs (`*****-*******-X`) and Pakistani mobile numbers are masked before storage, search, or logging, enforced at log time by `PIIMaskingFilter`. Third-party personal data lookups are refused.
5. **Document-Borne Attack Protection (`shield/kb_guard.py`):** `audit_kb()` scans every KB row at startup (including CSV swaps like `license_kb_v2.csv`) and writes `logs/kb_audit.csv`. Rows with scripts, bot instructions, shell/eval strings, base64 blobs, zero-width Unicode, or invalid/shortened URLs are quarantined and excluded from retrieval; non-allowlisted URLs render as plain text labeled `unverified source`.
6. **Per-Session Rate Limiting (`shield/ratelimit.py`):** Thread-safe sliding window (10/min, 100/hr) keyed by session ID with automatic cleanup of expired buckets.
7. **Admin Protection (`shield/auth.py`):** Constant-time `hmac.compare_digest` verification from `st.secrets`/env (or PBKDF2 SQLite hash), 5-minute lockout after 5 failed attempts, session timeout, pre-save row sanitization/auditing, and masked admin audit logs.

## Biggest Remaining Risk & Its Fix

**Biggest remaining risk:** **Single-process in-memory rate limiting and ephemeral local files on cloud hosting.** Our `RateLimiter` and admin lockout state live in Python memory/Streamlit session state, so an attacker who opens fresh browser sessions or hits multiple worker instances can bypass the 10-requests/minute cap, and local CSV edits/logs reset on container redeploy.

**Fix:** Move rate-limit counters and admin lockout state to a shared external store (such as Redis with atomic TTLs) keyed by reverse-proxy client IP/fingerprint behind Cloudflare or an API gateway, and back the KB and audit logs with a persistent database or versioned object storage.
