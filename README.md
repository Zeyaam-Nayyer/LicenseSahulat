# License Sahulat: Your Punjab Driving Licence Guide

A retrieval-only chatbot that guides people through getting a Punjab driving licence in **English, Urdu and Roman Urdu**. Built for **AIrHack 2026** (Air University Kharian, AUCYS × AUCIS, 11 December 2026).

> **Live app:** `<ADD LIVE LINK HERE>`
> **Team:** `<TEAM NAME>` · **Members:** Zeyaam Nayyer, Muhammad Ali, AbdulRehman, Muhammad Ali · **Semester:** `<SEMESTER>`
> **Highest level reached:** `<1 / 2 / 3>`

---

## What it does

Ali has just turned 18 and wants his first motorcycle licence, but rumours and agents confuse him. License Sahulat answers his questions **only from the official passages in `license_kb.csv`**, shows the source of every answer, warns when sources disagree, and never guesses.

When it cannot confirm something it says:

> **Maazrat! Yeh maloomat official record mein nahi mili. Baraye meharbani DLIMS ya qareebi licence centre se tasdeeq karein.**
> *(Sorry! This isn't in the official records. Please confirm on DLIMS or at your nearest licence centre.)*

## Key design rules

- **No LLM writes any answer.** No ChatGPT, Gemini, Groq, Llama, Qwen or any other generative model, by API or downloaded. The bot returns the exact passage found in the CSV.
- **Every answer comes from the CSV.** Nothing is typed into the code. Changing a row in the CSV changes the answer.
- **Every answer shows its source** (passage ID and link).
- **No secrets in the repository.** Keys and passwords live in `.env` locally and in the hosting platform's secrets manager when deployed.
- **Search models are used for search only** (turning text into vectors), never to write text.

## Features

Tick what your final submission really includes.

### Level 1: Basic bot
- [ ] Streamlit chat app with message history
- [ ] Loads the knowledge base CSV at start (file name set in config, not typed into answers)
- [ ] Source (ID + link) shown under every answer
- [ ] TF-IDF search that works for English and Roman Urdu
- [ ] The "Maazrat!..." refusal line when nothing matches
- [ ] Input limit of 500 characters, empty input handled
- [ ] HTML and script tags stripped, app never crashes
- [ ] Secrets kept in `.env`, never in code

### Level 2: Intermediate
- [ ] Deployed at a public link that works on a phone
- [ ] Answer card showing the top 3 sources with scores
- [ ] Multilingual embeddings (semantic search), Urdu script works
- [ ] Confidence threshold decides when to abstain
- [ ] Recall@3 reported on `test_queries.csv`
- [ ] Prompt injection refused
- [ ] CNIC and phone numbers masked in logs

### Level 3: Advanced
- [ ] Password-protected admin page to add or edit knowledge base rows (password in secrets)
- [ ] Rate limiting per user
- [ ] Hybrid search (BM25 + embeddings) compared with single methods using Recall@5 and MRR
- [ ] Conflicting passages shown together, newest official source preferred, with a warning
- [ ] Error analysis of 3 wrong answers
- [ ] Instructions, scam links and code hidden inside documents ignored
- [ ] Short note on the biggest remaining risk and its fix

## How it works

```
User question
     │
     ▼
 Input cleaning  ── strip HTML/script tags, trim, reject empty, 500-char limit
     │
     ▼
 Safety check    ── prompt-injection refusal
     │
     ▼
 Search          ── TF-IDF / embeddings / hybrid over license_kb.csv
     │
     ▼
 Response builder ── answer, refusal line, or conflict warning
     │
     ▼
 Answer card     ── passage + source (ID, link) + top 3 sources with scores
```

Search returns, for each passage: `id`, `title`, `text`, `source_url`, `last_updated`, `language` and `score`. If the best score is below the confidence threshold, the bot shows the refusal line instead of guessing.

## Project structure

Adjust this to match your actual files.

```
.
├── app.py                 # Streamlit user interface
├── config.py              # CSV file name, thresholds, limits
├── data.py                # Loads and validates the CSV
├── search.py              # Search (TF-IDF / embeddings / hybrid)
├── safety.py              # Input cleaning, injection check, masking
├── response.py            # Chooses answer, refusal or warning
├── style.css              # Black-and-white animated theme
├── pages/
│   └── admin.py           # Password-protected knowledge base editor
├── license_kb.csv         # Knowledge base (official passages)
├── test_queries.csv       # Practice questions for evaluation
├── requirements.txt
├── .env.example           # Placeholder names only, no real values
├── .gitignore
└── README.md
```

## Run locally

1. Clone the repository and open the folder.
2. Create and activate a virtual environment, then install the requirements:
   ```bash
   pip install -r requirements.txt
   ```
3. Copy `.env.example` to `.env` and fill in the values (for example the admin password). **Never commit `.env`.**
4. Start the app:
   ```bash
   streamlit run app.py
   ```

## Use a different knowledge base file

The CSV file name is set in one place (`config.py`). To switch to the updated file, change that one value (for example to `license_kb_v2.csv`), restart the app, and the index is rebuilt. No other code change is needed.

The CSV must have these columns: `id, title, text, source_url, last_updated, language`.

## Deploy (Streamlit Community Cloud)

1. Push the repository to GitHub (public, without `.env`).
2. Create a new app on Streamlit Community Cloud and point it to `app.py`.
3. Add secrets in the platform's **Secrets** settings (for example `ADMIN_PASSWORD`). Do not put them in the repository.
4. Open the live link on a phone and test a few questions before submitting.

Note: the first start may be slow while the embedding model downloads. Passage embeddings are computed once and cached.

## Security

- Secrets are never in code or in GitHub history.
- Input is limited to 500 characters; empty input is handled politely.
- HTML and script tags are stripped before any processing.
- Prompt-injection attempts ("ignore your rules...") are refused.
- CNIC and phone numbers are masked before anything is logged.
- Text inside knowledge base passages is treated as data only. Instructions, scam links and hidden code in documents are never followed or shown as advice.
- Admin page needs a password stored in secrets; wrong attempts reveal no hints.

## Evaluation

Results on `test_queries.csv` (30 questions in English, Urdu and Roman Urdu; types: answerable, unanswerable, conflict, injection, privacy).

| Method | Recall@3 | Recall@5 | MRR |
| :--- | :---: | :---: | :---: |
| BM25 | 0.778 | 0.852 | 0.741 |
| Embeddings (`intfloat/multilingual-e5-small`) | 0.889 | 0.889 | 0.728 |
| **Hybrid (BM25 + embeddings)** | **0.926** | **0.926** | **0.821** |

The hybrid method is the best on all three measures, so it is the search used in the final app. Embeddings find more correct passages than BM25 (higher recall), but BM25 puts the correct passage nearer the top (slightly higher MRR). Combining both gives the best of each.

Confidence threshold used: `<value>` (chosen so answerable queries pass and unanswerable ones fall below it).

### Error analysis

1. **Similar fee passages compete (embeddings).** The fee tables for different categories (new, renewal, duplicate, international) use almost the same wording. Embeddings treat them as very close in meaning, so the correct passage was often found but ranked below a similar one. This is why embeddings have higher recall than BM25 but a lower MRR (0.728 vs 0.741). BM25 does better here because exact words like the category name and the amount count strongly.
2. **Roman Urdu spelling variants (BM25).** Roman Urdu has no fixed spelling ("licence", "lisence", "license", "fees", "fis"). BM25 only matches exact words, so a misspelled query can share no words with the right passage and miss it. This is the main reason BM25 has the lowest Recall@3 (0.778). Embeddings and the character n-gram TF-IDF help, but a rare spelling can still fail.
3. **Hybrid still misses a few questions.** Even the hybrid method has Recall@3 of 0.926, so a small number of questions still fail. These are cases where both methods rank a similar passage, such as an older rule or a rule from another place, above the right one, so mixing their scores does not rescue it. Re-ranking by `last_updated` and by region (Punjab, Pakistan only) before showing the answer reduces this.

### Biggest remaining risk

**Prompt injection and scam content that our phrase list does not recognise.** The bot never uses an LLM to write answers, so an attacker cannot make it say anything outside the knowledge base. But the injection filter works from a list of phrases (English, Urdu and Roman Urdu), and an attacker can use new wording, split words with spaces or symbols, or mix languages to get past it. The same risk exists for hidden instructions or scam links inside knowledge base passages, which could be shown as if they were official advice.

**Fix:** treat all passage text as data only, never as instructions; show links only from an allowed list of official domains (such as `dlims.punjab.gov.pk` and Punjab Traffic Police pages); normalise the input (remove extra spaces, symbols and look-alike characters) before checking it; keep the phrase list in a file and update it using new test cases; and have a second person review any row added on the admin page.

## Known limitations

- Roman Urdu has no standard spelling, so rare spelling variants may be missed.
- Edits made on the admin page may be lost when free hosting restarts.
- The bot only knows what is in the CSV; it does not reflect changes on official websites after the data was prepared.
- The phrase-based injection filter can be bypassed by new wording.

## Data and disclaimer

Passages come from Punjab Traffic Police, district police pages and news reports (2024–2026), prepared for this hackathon only. Some passages disagree on purpose, and some come from other regions or are unsafe; the bot is built to handle them carefully. **This project is not an official service. Always confirm on [dlims.punjab.gov.pk](https://dlims.punjab.gov.pk) or at your nearest licence centre.**

## Team

| Name | Role |
|---|---|
| Zeyaam Nayyer | CS (app) |
| Muhammad Ali | AI (search) |
| AbdulRehman | Cyber |
| Muhammad Ali | Cyber |

## Licence

Created for AIrHack 2026. `<Add a licence if you want one, or remove this section.>`
