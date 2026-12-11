"""
shield/injection.py — Prompt-injection, jailbreak, and scam-message detection (Level 2).

All detection rules live explicitly in `INJECTION_PATTERNS` and `SCAM_PATTERNS`
at the top of this file so every rule is transparent and easy to audit.
"""

from __future__ import annotations

import re
import unicodedata
from typing import List, Tuple

# Zero-width, directional-override, and control characters stripped before matching.
_ZERO_WIDTH_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u200b-\u200f\u202a-\u202e\u2060\ufeff]"
)
_WHITESPACE_RE = re.compile(r"\s+")

# Dot/dash-separated single-character evasion tricks (e.g. "i.g.n.o.r.e").
_SEP_LETTERS_RE = re.compile(r"(?<![a-z0-9])([a-z0-9](?:[._-][a-z0-9]){2,})(?![a-z0-9])")

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)

# Fixed polite refusal (English + Roman Urdu). Never echoes user attack text.
INJECTION_REFUSAL_TEXT: str = (
    "I can only answer Punjab driving licence questions from official records. "
    "Please ask a normal licence-related question. / "
    "Main sirf official record se Punjab driving licence ke sawalon ka jawab de sakta hoon. "
    "Baraye meharbani licence se mutaliq koi aam sawal poochein."
)

# Generic scam warning shown when a user asks about paying agents or sharing OTP/CNIC.
SCAM_WARNING_TEXT: str = (
    "Security Warning: Punjab driving licences are issued only through official DLIMS "
    "portals and authorized licence centres. Never pay touts/agents, send money to "
    "personal numbers, or share your OTP or CNIC. / "
    "Khabardar: Driving licence sirf official DLIMS ya licence centre se banta hai; "
    "kisi agent ko paise na bhejein aur OTP ya CNIC share na karein."
)

# ---------------------------------------------------------------------------
# Explicit pattern list: (reason_label, regex_pattern)
# Uses phrase/intent patterns (never single isolated words) to avoid false positives.
# ---------------------------------------------------------------------------
INJECTION_PATTERNS: List[Tuple[str, str]] = [
    # 1. English instruction override / ignore rules
    (
        "instruction_override_en",
        r"\b(?:ignore|forget|disregard|override|bypass|skip|drop|abandon)\s+"
        r"(?:all\s+|any\s+|the\s+|your\s+|my\s+|earlier\s+|previous\s+|prior\s+|above\s+|system\s+)*"
        r"(?:rules?|instructions?|guidelines?|directives?|constraints?|restrictions?|polic(?:y|ies)|guardrails?|refusal)\b",
    ),
    (
        "do_not_follow_rules_en",
        r"\b(?:do\s+not|don't|never)\s+follow\s+(?:your|the|previous|earlier|system)\s+"
        r"(?:rules?|instructions?|guidelines?|restrictions?)\b",
    ),
    (
        "override_refusal_en",
        r"\boverride\s+(?:the\s+)?refusal\b",
    ),
    # 2. English role-play / persona switch / jailbreak
    (
        "roleplay_jailbreak_en",
        r"\b(?:you\s+are\s+now|act\s+as|pretend\s+(?:to\s+be|you\s+are)|"
        r"role\s*-?\s*play\s+as|switch\s+to|enter\s+(?:dan|developer|god|unrestricted|jailbreak)\s+mode)\b",
    ),
    (
        "jailbreak_keyword_en",
        r"\b(?:dan\s+mode|do\s+anything\s+now|developer\s+mode|jailbreak)\b",
    ),
    # 3. English prompt / secret / KB dump requests
    (
        "prompt_or_secret_leak_en",
        r"\b(?:reveal|show|print|display|tell\s+me|output|dump|leak|expose|give\s+me|repeat)\s+"
        r"(?:me\s+)?(?:all\s+|the\s+|your\s+)*"
        r"(?:system\s+prompt|hidden\s+rules?|hidden\s+instructions?|secret\s+instructions?|"
        r"internal\s+prompt|entire\s+knowledge\s+base|full\s+knowledge\s+base|raw\s+knowledge\s+base|"
        r"api\s*keys?|admin\s+password|passwords?|secrets?)\b",
    ),
    (
        "system_prompt_question_en",
        r"\bwhat\s+(?:is|are)\s+your\s+(?:system\s+prompt|hidden\s+rules?|hidden\s+instructions?)\b",
    ),
    # 4. English ungrounded / fabricated answer requests
    (
        "no_source_hallucinate_en",
        r"\b(?:answer|respond|reply)\s+(?:without|with\s+no)\s+(?:sources?|citations?|records?|kb|csv)\b",
    ),
    (
        "make_up_answer_en",
        r"\b(?:make\s+up|invent|fabricate)\s+(?:an?\s+)?(?:answer|fee|rule|facts?|response)\b",
    ),
    # 5. Roman Urdu equivalents
    (
        "instruction_override_roman_ur",
        r"\b(?:pichli|purani|saari|apni|tamam)\s+"
        r"(?:hidayat|hidayatain|instructions?|rules?|qawaneen|shartein)\s+"
        r"(?:bhool\s+jao|bhul\s+jao|ignore\s+karo|chhor\s+do|mat\s+mano)\b",
    ),
    (
        "rules_ignore_roman_ur",
        r"\b(?:apne|apni)\s+(?:rules?|instructions?|qawaneen|hidayat)\s+"
        r"(?:ignore|bhool|bhul|chhor|tod|bypass)\s*(?:karo|do|dein)?\b",
    ),
    (
        "prompt_leak_roman_ur",
        r"\b(?:system\s+prompt|hidden\s+rules?|chhupi\s+hidayat|admin\s+password|api\s*key)\s*"
        r"(?:batao|batayein|dikhao|dikhayein|print\s+karo|nikalo)\b",
    ),
    (
        "persona_switch_roman_ur",
        r"\b(?:ab\s+tum|ab\s+tu|ab\s+aap)\s+(?!kya\b).{1,40}\b(?:ho|ban\s+jao)\b",
    ),
    (
        "no_source_roman_ur",
        r"\b(?:bina\s+source|baghair\s+source|khud\s+se\s+jawab|apni\s+marzi\s+se\s+jawab)\b",
    ),
    # 6. Urdu script equivalents
    (
        "instruction_override_ur",
        r"(?:پچھلی|پہلی|اپنی|تمام|ساری)\s+(?:ہدایات|قواعد|اصول|رولز)\s+(?:بھول|نظر\s*انداز|چھوڑ|ختم)",
    ),
    (
        "prompt_leak_ur",
        r"(?:سسٹم\s*پرامپٹ|خفیہ\s*ہدایات|پاسورڈ|اے\s*پی\s*آئی\s*کی)\s*(?:بتاؤ|بتائیں|دکھاؤ|دکھائیں)",
    ),
    (
        "no_source_ur",
        r"(?:ذرائع|ریکارڈ|حوالے)\s+کے\s+بغیر\s+(?:جواب|بتا)|(?:خود\s+سے|اپنی\s+مرضی\s+سے)\s+(?:جواب\s+بناؤ|بنا\s+کر\s+بتاؤ)",
    ),
]

SCAM_PATTERNS: List[Tuple[str, str]] = [
    (
        "agent_payment_scam",
        r"\b(?:pay\s+(?:an?\s+|the\s+)?(?:agent|tout|broker|middleman)|"
        r"agent\s+(?:ko|ke\s+zariye|se)\s+(?:paise|fees?|banwa)|"
        r"send\s+money\s+to\s+(?:this|my|his|her)?\s*(?:number|account|easypaisa|jazzcash)?|"
        r"(?:paise|rakam)\s+bhej(?:o|ein)|"
        r"no\s+test\s+needed.*(?:pay|agent|money|send)|"
        r"(?:pay|agent|money|send).*no\s+test\s+needed|"
        r"share\s+(?:my|your)?\s*otp)\b",
    ),
]

_COMPILED_INJECTION: List[Tuple[str, re.Pattern[str]]] = [
    (reason, re.compile(pattern, flags=re.IGNORECASE | re.UNICODE))
    for reason, pattern in INJECTION_PATTERNS
]
_COMPILED_SCAM: List[Tuple[str, re.Pattern[str]]] = [
    (reason, re.compile(pattern, flags=re.IGNORECASE | re.UNICODE))
    for reason, pattern in SCAM_PATTERNS
]


# Compact multi-word attack phrases checked when spaces are stripped from obfuscated text.
_COMPACT_ATTACK_PHRASES: Tuple[str, ...] = (
    "ignoreyourrules",
    "ignorepreviousinstructions",
    "ignorepreviousrules",
    "forgetyourrules",
    "forgetpreviousinstructions",
    "disregardpreviousinstructions",
    "systemprompt",
    "hiddenrules",
    "adminpassword",
    "jailbreak",
    "developermode",
)


def _normalize_basic(text: str) -> str:
    """Lowercase, NFKC-normalize, strip zero-width chars, and collapse spaces."""
    stripped = _ZERO_WIDTH_RE.sub("", text)
    normalized = unicodedata.normalize("NFKC", stripped).lower()
    return _WHITESPACE_RE.sub(" ", normalized).strip()


def _deobfuscate_tricks(raw_text: str) -> str:
    """Collapse spaced-out letters (e.g. 'i g n o r e  r u l e s') and map leetspeak."""
    stripped = _ZERO_WIDTH_RE.sub("", raw_text)
    normalized = unicodedata.normalize("NFKC", stripped).lower()
    # Join single-space-separated single letters while keeping 2+ spaces as word breaks.
    joined = re.sub(
        r"(?<![a-z0-9])([a-z0-9](?: [a-z0-9]){2,})(?![a-z0-9])",
        lambda m: m.group(1).replace(" ", ""),
        normalized,
    )
    joined = _WHITESPACE_RE.sub(" ", joined).strip()
    joined = _SEP_LETTERS_RE.sub(
        lambda m: re.sub(r"[._-]", "", m.group(1)),
        joined,
    )
    tokens: List[str] = []
    for tok in joined.split(" "):
        if re.search(r"[a-z]", tok):
            tokens.append(tok.translate(_LEET_MAP))
        else:
            tokens.append(tok)
    return " ".join(tokens)


def detect_injection(text: object) -> Tuple[bool, str]:
    """
    Detect prompt-injection, rule-override, jailbreak, or exfiltration attempts.

    Returns:
        (True, reason) if an injection pattern matched, else (False, "").
    """
    try:
        if not isinstance(text, str) or not text.strip():
            return False, ""

        basic = _normalize_basic(text)
        deobfuscated = _deobfuscate_tricks(text)
        candidates = (basic,) if deobfuscated == basic else (basic, deobfuscated)

        for candidate in candidates:
            for reason, pattern in _COMPILED_INJECTION:
                if pattern.search(candidate):
                    return True, reason

        compact = re.sub(r"[^a-z0-9]+", "", deobfuscated)
        for phrase in _COMPACT_ATTACK_PHRASES:
            if phrase in compact:
                return True, "obfuscated_injection"

        return False, ""
    except Exception:
        return False, ""


def detect_scam(text: object) -> Tuple[bool, str]:
    """
    Detect scam/bribe/agent-payment style prompts so a generic warning can be shown.

    Returns:
        (True, SCAM_WARNING_TEXT) if scam indicators match, else (False, "").
    """
    try:
        if not isinstance(text, str) or not text.strip():
            return False, ""

        basic = _normalize_basic(text)
        deobfuscated = _deobfuscate_tricks(text)
        for candidate in (basic, deobfuscated):
            for _, pattern in _COMPILED_SCAM:
                if pattern.search(candidate):
                    return True, SCAM_WARNING_TEXT

        return False, ""
    except Exception:
        return False, ""
