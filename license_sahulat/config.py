"""
config.py — Central configuration for License Sahulat.

Keep all file names, retrieval thresholds, and safety/rate limits in this single
file so changing the knowledge base version or tuning thresholds requires editing
only one place.
"""

from pathlib import Path
import os

# Base directory of the project, used to build reliable paths on any OS/host.
BASE_DIR: Path = Path(__file__).resolve().parent

# Load local .env once in config.py (never prints or logs secret values).
try:
    from dotenv import load_dotenv

    _env_file = BASE_DIR / ".env"
    if _env_file.exists():
        load_dotenv(dotenv_path=_env_file, override=False)
except Exception:
    pass


def _get_int_env(name: str, default: int, minimum: int = 1) -> int:
    """Safely read a positive integer from environment variables with a fallback."""
    try:
        value = int(str(os.environ.get(name, default)).strip())
        return value if value >= minimum else default
    except Exception:
        return default


# ---------------------------------------------------------------------------
# Knowledge Base (CSV) settings
# ---------------------------------------------------------------------------
# Change this ONE line (or set KB_CSV_FILENAME in .env) to switch CSV versions.
KB_CSV_FILENAME: str = os.environ.get("KB_CSV_FILENAME", "license_kb.csv").strip() or "license_kb.csv"
AUTH_DB_FILENAME: str = "admin_auth.db"

KB_CSV_PATH: Path = BASE_DIR / KB_CSV_FILENAME
AUTH_DB_PATH: Path = BASE_DIR / AUTH_DB_FILENAME
STYLE_CSS_PATH: Path = BASE_DIR / "style.css"
MODEL_DIR: Path = BASE_DIR / "Model"
SYNONYMS_PATH: Path = MODEL_DIR / "synonyms.json"
LOGS_DIR: Path = BASE_DIR / "logs"
KB_AUDIT_REPORT_PATH: Path = LOGS_DIR / "kb_audit.csv"
ADMIN_AUDIT_LOG_PATH: Path = LOGS_DIR / "admin_audit.log"

# Official Punjab government and police domains allowed for clickable links.
OFFICIAL_DOMAIN_ALLOWLIST: tuple[str, ...] = (
    "dlims.punjab.gov.pk",
    "trafficpolice.punjab.gov.pk",
    "punjab.gov.pk",
    "punjabpolice.gov.pk",
    "pitb.gov.pk",
)

# Exact columns expected in the knowledge base CSV.
REQUIRED_COLUMNS: tuple[str, ...] = (
    "id",
    "title",
    "text",
    "source_url",
    "last_updated",
    "language",
)

# ---------------------------------------------------------------------------
# Search, Model & Confidence thresholds
# ---------------------------------------------------------------------------
# Multilingual embedding model used in Model/collab(1).py (hybrid with BM25).
EMBEDDING_MODEL_NAME: str = "intfloat/multilingual-e5-small"
HYBRID_ALPHA: float = 0.60
EMBEDDING_MIN_CONFIDENCE: float = 0.78
ZERO_BM25_MIN_CONFIDENCE: float = 0.82

# Number of top matching passages returned per user question.
TOP_K_RESULTS: int = 3

# Minimum similarity score (0.0 to 1.0) required to show an answer.
# Any query scoring below this threshold triggers the official refusal message.
CONFIDENCE_THRESHOLD: float = 0.125

# Minimum score and title/topic overlap used to detect conflicting dated sources.
CONFLICT_SCORE_GAP: float = 0.12
CONFLICT_MIN_TOKEN_OVERLAP: int = 2

# ---------------------------------------------------------------------------
# Safety & Rate limiting
# ---------------------------------------------------------------------------
# Maximum allowed characters in a single user question (read from .env or default 500).
MAX_INPUT_CHARS: int = _get_int_env("MAX_INPUT_CHARS", 500)
MAX_INPUT_LENGTH: int = MAX_INPUT_CHARS

# Sliding-window rate limits per session (configurable in .env).
RATE_LIMIT_PER_MIN: int = _get_int_env("RATE_LIMIT_PER_MIN", 10)
RATE_LIMIT_PER_HOUR: int = _get_int_env("RATE_LIMIT_PER_HOUR", 100)
RATE_LIMIT_MAX_QUESTIONS: int = RATE_LIMIT_PER_MIN
RATE_LIMIT_WINDOW_SECONDS: int = 60
RATE_LIMIT_HOUR_WINDOW_SECONDS: int = 3600

# Admin login lockout & session timeout (seconds).
ADMIN_MAX_FAILED_ATTEMPTS: int = _get_int_env("ADMIN_MAX_FAILED_ATTEMPTS", 5)
ADMIN_LOCKOUT_SECONDS: int = _get_int_env("ADMIN_LOCKOUT_SECONDS", 300)
ADMIN_SESSION_TIMEOUT_SECONDS: int = _get_int_env("ADMIN_SESSION_TIMEOUT_SECONDS", 1800)

# ---------------------------------------------------------------------------
# Official reference metadata (UI disclaimer only, never used to answer queries)
# ---------------------------------------------------------------------------
APP_TITLE: str = "License Sahulat"
OFFICIAL_PORTAL_URL: str = "https://dlims.punjab.gov.pk"
