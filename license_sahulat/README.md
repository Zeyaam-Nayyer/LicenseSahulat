# License Sahulat

A bilingual/trilingual (English, Urdu, and Roman Urdu) chatbot web app that guides users through obtaining, renewing, or replacing a Punjab (Pakistan) driving licence.

**Zero-LLM Guarantee:** Every answer is retrieved word-for-word from `license_kb.csv` using TF-IDF retrieval (`scikit-learn`) and always displays its passage ID and source link.

---

## Project Structure

```text
license_sahulat/
├── app.py                  # Streamlit multipage entrypoint & session initialization
├── config.py               # Single source for CSV filename, thresholds, and limits
├── data.py                 # Cached UTF-8 CSV loader, validator, and save helper
├── search.py               # Single-function TF-IDF baseline: search(query, top_k=3)
├── safety.py               # clean_input(), strip_html(), is_injection() hook, rate limiter
├── response.py             # Refusal logic, warning builder, and conflict/newest detection
├── ui.py                   # Shared HTML cards, warning banners, and CSS loader
├── style.css               # Animated black-and-white website CSS + Urdu RTL fonts
├── license_kb.csv          # Knowledge base (154 passages)
├── requirements.txt        # Pinned Python dependencies
├── .env.example            # Empty environment placeholder template
├── .gitignore              # Excludes .env and .streamlit/secrets.toml
├── CHECKLIST.md            # Feature-to-code mapping for Levels 1–3
├── .streamlit/
│   └── config.toml         # Monochrome Streamlit dark theme
├── app_pages/
│   ├── chat.py             # Hero, chat UI, starter buttons, How It Works, Footer
│   └── admin.py            # Password-protected KB editor (Add / Edit / Delete)
└── tests/
    └── test_edge_cases.py  # Automated tests for safety, retrieval, admin, and UI
```

---

## Run Locally

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Configure Admin Password (never commit secrets or `.db` files):**
   - **Option A — SQLite (local):** Run the interactive setup script to store a salted PBKDF2-SHA256 hash in `admin_auth.db`:
     ```bash
     python set_admin_password.py
     ```
   - **Option B — Streamlit Secrets (recommended for Cloud):** Create `.streamlit/secrets.toml` locally:
     ```toml
     ADMIN_PASSWORD = "your-strong-password"
     ```
   *(Optional: copy `.env.example` to `.env` if you prefer local environment variables.)*

3. **Start the app:**
   ```bash
   streamlit run app.py
   ```

4. **Switch Knowledge Base CSV:**
   Update `KB_CSV_FILENAME` in `config.py` (one line) to point to a newer file such as `license_kb_v2.csv`.

---

## Deploy to Streamlit Community Cloud

1. Push this folder to a GitHub repository (verify `.gitignore` is present so `.env` and `.streamlit/secrets.toml` are **never** committed).
2. Go to [share.streamlit.io](https://share.streamlit.io) and create a new app pointing to your repo, branch, and main file `app.py`.
3. Open **App Settings -> Secrets** and add:
   ```toml
   ADMIN_PASSWORD = "your-strong-password"
   ```
4. Deploy! *(Note: Edits saved in the Admin tab update the local container CSV and may reset if Streamlit Community Cloud restarts or redeploys the app.)*
