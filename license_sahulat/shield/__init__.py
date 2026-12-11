"""
shield — Cyber security shield package for License Sahulat (Levels 1–3).
"""

from shield.auth import (
    check_admin_session_timeout,
    get_lockout_remaining,
    get_secret_admin_password,
    log_admin_action,
    validate_admin_row,
    verify_admin_login,
)
from shield.injection import (
    INJECTION_REFUSAL_TEXT,
    SCAM_WARNING_TEXT,
    detect_injection,
    detect_scam,
)
from shield.kb_guard import (
    audit_kb,
    audit_row,
    is_allowlisted_domain,
    save_kb_audit_report,
    summarize_kb_audit,
)
from shield.logging_setup import PIIMaskingFilter, get_shield_logger, log_chat_event
from shield.pii import (
    PII_SELF_WARNING_TEXT,
    PRIVACY_REFUSAL_TEXT,
    contains_pii,
    detect_privacy_request,
    mask_pii,
)
from shield.ratelimit import RateLimiter, check_session_rate_limit, reset_rate_limiter
from shield.sanitize import get_sanitize_message, sanitize_input

__all__ = [
    "INJECTION_REFUSAL_TEXT",
    "PII_SELF_WARNING_TEXT",
    "PIIMaskingFilter",
    "PRIVACY_REFUSAL_TEXT",
    "RateLimiter",
    "SCAM_WARNING_TEXT",
    "audit_kb",
    "audit_row",
    "check_admin_session_timeout",
    "check_session_rate_limit",
    "contains_pii",
    "detect_injection",
    "detect_privacy_request",
    "detect_scam",
    "get_lockout_remaining",
    "get_sanitize_message",
    "get_secret_admin_password",
    "get_shield_logger",
    "is_allowlisted_domain",
    "log_admin_action",
    "log_chat_event",
    "mask_pii",
    "reset_rate_limiter",
    "sanitize_input",
    "save_kb_audit_report",
    "summarize_kb_audit",
    "validate_admin_row",
    "verify_admin_login",
]
