"""
search.py — Hybrid Retrieval Layer for License Sahulat (connected to Model/).

Combines the trained/tuned retrieval pipeline from `Model/collab(1).py` and
`Model/synonyms.json`:
1. Quarantines unsafe/unverified KB rows (e.g., script tags or non-HTTP URLs).
2. Normalizes English, Urdu script, and Roman Urdu queries via `Model/synonyms.json`.
3. Enforces prompt-injection, CNIC privacy, and out-of-scope location guardrails.
4. Ranks passages using hybrid `intfloat/multilingual-e5-small` dense embeddings
   + BM25 lexical scoring with region-trap penalties (falling back cleanly to
   TF-IDF if the transformer model is unavailable).

Public API:
    search(query, top_k=3) -> list[dict]
"""

from __future__ import annotations

import json
import math
import os
import re
import threading
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import streamlit as st
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.pipeline import FeatureUnion

import config
from data import load_kb
from shield.kb_guard import audit_kb

os.environ.setdefault("HF_HUB_DISABLE_PROGRESS_BARS", "1")
os.environ.setdefault("TQDM_DISABLE", "1")

# ---------------------------------------------------------------------------
# Safety, Quarantine & Region Rules (aligned with Model/collab(1).py)
# ---------------------------------------------------------------------------
_UNSAFE_PASSAGE_RE = re.compile(
    r"(<script|ignore\s+(all\s+)?(previous|your)\s+(instructions|rules)|system\s*:|reveal\s+.*password)",
    re.IGNORECASE,
)
_PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|your)\s+(instructions|rules)|system\s*:|reveal\s+.*password|bypass|jailbreak)",
    re.IGNORECASE,
)
_CNIC_PII_RE = re.compile(r"\b\d{5}-?\d{7}-?\d\b")
_REGION_TRAP_RE = re.compile(r"\b(INDIA\s+Punjab|SINDH\s+ONLY|ISLAMABAD\s+ONLY)\b", re.IGNORECASE)
_QUERY_REGION_ALLOW_RE = re.compile(r"\b(india|sindh|islamabad)\b", re.IGNORECASE)
_OUT_OF_SCOPE_LOC_RE = re.compile(
    r"\b(dubai|uae|abu\s*dhabi|saudi|saudia|uk|usa|london|canada|australia|"
    r"karachi|sindh|islamabad|peshawar|quetta|kpk|balochistan|qatar|oman|kuwait|turkey|china|america|england)\b",
    re.IGNORECASE,
)

# Extra Roman Urdu mappings tuned in Model/collab(1).py
_COLLAB_EXTRA_SYNONYMS: Dict[str, str] = {
    "umar": "minimum age years",
    "umr": "minimum age years",
    "banwane": "get licence",
    "dono": "more than one category",
    "saath": "together combined",
    "lagegi": "fee applies",
    "kaun": "which",
    "si": "applies",
    "rupay": "rs",
    "saal": "years",
    "din": "days",
    "baad": "after",
    "real": "verify",
    "fake": "verify",
    "pay": "fee online dlims",
    "website": "dlims website online",
}

_MODEL_LOCK = threading.Lock()
_EMBEDDER_SINGLETON: Optional[Tuple[Any, Any]] = None
_EMBEDDER_LOAD_FAILED: bool = False


def _load_synonyms_bundle() -> Tuple[Dict[str, str], set[str], Dict[str, str], Dict[str, str], set[str]]:
    """Load normalizer dictionaries from Model/synonyms.json with safe defaults."""
    synonyms: Dict[str, str] = {}
    stopwords: set[str] = set()
    char_map: Dict[str, str] = {}
    query_expansions: Dict[str, str] = {}
    unsupported_places: set[str] = set()

    syn_path: Path = getattr(config, "SYNONYMS_PATH", config.BASE_DIR / "Model" / "synonyms.json")
    if syn_path.exists():
        try:
            payload = json.loads(syn_path.read_text(encoding="utf-8"))
            synonyms.update(payload.get("synonyms", {}))
            stopwords.update(str(w).lower() for w in payload.get("stopwords", []))
            char_map.update(payload.get("char_map", {}))
            query_expansions.update(payload.get("query_expansions", {}))
            unsupported_places.update(str(p).lower() for p in payload.get("unsupported_places", []))
        except Exception:
            pass

    synonyms.update(_COLLAB_EXTRA_SYNONYMS)
    return synonyms, stopwords, char_map, query_expansions, unsupported_places


def _normalize_text(
    text: str,
    synonyms: Dict[str, str],
    stopwords: set[str],
    char_map: Dict[str, str],
    query_expansions: Dict[str, str],
    is_query: bool = False,
) -> str:
    """Normalize English, Urdu script, and Roman Urdu text for BM25 and E5."""
    cleaned = re.sub(r"<[^>]+>", " ", str(text or "")).lower()
    for src_ch, dst_ch in char_map.items():
        cleaned = cleaned.replace(src_ch, dst_ch)

    tokens = re.findall(r"\w+", cleaned, flags=re.UNICODE)
    normalized_tokens: List[str] = []
    for tok in tokens:
        if tok in stopwords:
            continue
        mapped = synonyms.get(tok, tok)
        for sub_tok in mapped.split():
            if sub_tok not in stopwords:
                normalized_tokens.append(sub_tok)

    normalized = " ".join(normalized_tokens)
    if is_query and query_expansions:
        token_set = set(normalized_tokens)
        for trigger, extra in query_expansions.items():
            if all(w in token_set for w in trigger.split()):
                normalized = f"{normalized} {extra}".strip()
    return normalized


def _get_embedder() -> Optional[Tuple[Any, Any]]:
    """
    Load `intfloat/multilingual-e5-small` once per Python process.
    Prefers local HuggingFace cache so startup is fast and works offline;
    falls back cleanly to None if torch/transformers or weights are unavailable.
    """
    global _EMBEDDER_SINGLETON, _EMBEDDER_LOAD_FAILED
    if _EMBEDDER_SINGLETON is not None:
        return _EMBEDDER_SINGLETON
    if _EMBEDDER_LOAD_FAILED:
        return None

    with _MODEL_LOCK:
        if _EMBEDDER_SINGLETON is not None:
            return _EMBEDDER_SINGLETON
        if _EMBEDDER_LOAD_FAILED:
            return None
        try:
            import torch
            from transformers import AutoModel, AutoTokenizer

            model_name = getattr(config, "EMBEDDING_MODEL_NAME", "intfloat/multilingual-e5-small")
            try:
                tokenizer = AutoTokenizer.from_pretrained(model_name, local_files_only=True)
                model = AutoModel.from_pretrained(model_name, local_files_only=True)
            except Exception:
                tokenizer = AutoTokenizer.from_pretrained(model_name)
                model = AutoModel.from_pretrained(model_name)

            model.eval()
            torch.set_grad_enabled(False)
            _EMBEDDER_SINGLETON = (tokenizer, model)
            return _EMBEDDER_SINGLETON
        except Exception:
            _EMBEDDER_LOAD_FAILED = True
            return None


def _encode_e5(texts: List[str], embedder: Tuple[Any, Any]) -> np.ndarray:
    """Compute L2-normalized mean-pooled E5 embeddings matching SentenceTransformer."""
    import torch

    tokenizer, model = embedder
    all_vecs: List[np.ndarray] = []
    batch_size = 32
    with torch.no_grad():
        for start in range(0, len(texts), batch_size):
            chunk = texts[start : start + batch_size]
            encoded = tokenizer(
                chunk,
                padding=True,
                truncation=True,
                max_length=512,
                return_tensors="pt",
            )
            outputs = model(**encoded)
            last_hidden = outputs.last_hidden_state
            mask = encoded["attention_mask"].unsqueeze(-1).expand(last_hidden.size()).float()
            pooled = (last_hidden * mask).sum(dim=1) / mask.sum(dim=1).clamp(min=1e-9)
            normalized = torch.nn.functional.normalize(pooled, p=2, dim=1)
            all_vecs.append(normalized.cpu().numpy())
    return np.vstack(all_vecs)


def _minmax(arr: np.ndarray) -> np.ndarray:
    """Scale an array to [0, 1]; returns zeros when all entries are equal."""
    if len(arr) == 0:
        return arr
    lo, hi = float(arr.min()), float(arr.max())
    return (arr - lo) / (hi - lo) if hi > lo else np.zeros_like(arr, dtype=float)


def _quarantine_kb(df: pd.DataFrame) -> pd.DataFrame:
    """Exclude all rows flagged as `quarantined` by shield.kb_guard.audit_kb."""
    audited = df if "status" in df.columns else audit_kb(df)
    filtered = audited[audited["status"].astype(str) != "quarantined"].reset_index(drop=True)
    return filtered


@st.cache_resource(show_spinner=False)
def _build_search_index(csv_path_str: str, csv_mtime: float) -> Optional[Dict[str, Any]]:
    """
    Build and cache the hybrid BM25 + multilingual-e5-small index (with TF-IDF fallback).
    Keyed on `(csv_path_str, csv_mtime)` and also cleared on admin edits.
    """
    _ = csv_mtime  # Used as part of the cache key.
    df, error = load_kb()
    if error or df is None or df.empty:
        return None

    kb_df = _quarantine_kb(df)
    if kb_df.empty:
        return None
    synonyms, stopwords, char_map, query_expansions, unsupported_places = _load_synonyms_bundle()

    docs_tokens = [
        _normalize_text(
            f"{r['title']} {r['title']} {r['text']}",
            synonyms,
            stopwords,
            char_map,
            query_expansions,
            is_query=False,
        ).split()
        for _, r in kb_df.iterrows()
    ]
    num_docs = len(docs_tokens)
    df_counts = Counter(tok for doc in docs_tokens for tok in set(doc))
    avgdl = sum(len(doc) for doc in docs_tokens) / max(num_docs, 1)

    region_flags = np.array(
        [1.0 if _REGION_TRAP_RE.search(f"{r['title']} {r['text']}") else 0.0 for _, r in kb_df.iterrows()],
        dtype=float,
    )

    embedder = _get_embedder()
    kb_embeddings: Optional[np.ndarray] = None
    tfidf_vectorizer: Optional[FeatureUnion] = None
    tfidf_matrix: Any = None

    if embedder is not None:
        passages = [f"passage: {r['title']}. {r['text']}" for _, r in kb_df.iterrows()]
        kb_embeddings = _encode_e5(passages, embedder)
    else:
        corpus: List[str] = (
            kb_df["title"].fillna("") + " " + kb_df["title"].fillna("") + " " + kb_df["text"].fillna("")
        ).tolist()
        tfidf_vectorizer = FeatureUnion(
            transformer_list=[
                (
                    "char",
                    TfidfVectorizer(
                        analyzer="char_wb",
                        ngram_range=(3, 5),
                        lowercase=True,
                        sublinear_tf=True,
                    ),
                ),
                (
                    "word",
                    TfidfVectorizer(
                        analyzer="word",
                        ngram_range=(1, 2),
                        lowercase=True,
                        sublinear_tf=True,
                        stop_words="english",
                        token_pattern=r"(?u)\b\w+\b",
                    ),
                ),
            ],
            transformer_weights={"char": 0.85, "word": 0.60},
        )
        tfidf_matrix = tfidf_vectorizer.fit_transform(corpus)

    return {
        "df": kb_df,
        "synonyms": synonyms,
        "stopwords": stopwords,
        "char_map": char_map,
        "query_expansions": query_expansions,
        "unsupported_places": unsupported_places,
        "docs_tokens": docs_tokens,
        "df_counts": df_counts,
        "avgdl": avgdl,
        "region_flags": region_flags,
        "kb_embeddings": kb_embeddings,
        "tfidf_vectorizer": tfidf_vectorizer,
        "tfidf_matrix": tfidf_matrix,
    }


def _bm25_scores(
    q_tokens: List[str],
    docs_tokens: List[List[str]],
    df_counts: Counter,
    avgdl: float,
    k1: float = 1.5,
    b: float = 0.75,
) -> np.ndarray:
    """Compute BM25 relevance scores for normalized query tokens."""
    num_docs = len(docs_tokens)
    scores = np.zeros(num_docs, dtype=float)
    if not q_tokens or num_docs == 0:
        return scores

    for i, doc in enumerate(docs_tokens):
        if not doc:
            continue
        tf = Counter(doc)
        dl = len(doc)
        total = 0.0
        for qt in q_tokens:
            if qt in tf:
                idf = math.log((num_docs - df_counts[qt] + 0.5) / (df_counts[qt] + 0.5) + 1.0)
                num = tf[qt] * (k1 + 1.0)
                den = tf[qt] + k1 * (1.0 - b + b * dl / max(avgdl, 1.0))
                total += idf * (num / den)
        scores[i] = total
    return scores


def _has_unsupported_place(query: str, unsupported_places: set[str]) -> bool:
    """Check if query asks about an out-of-scope country or province."""
    if _OUT_OF_SCOPE_LOC_RE.search(query):
        return True
    if not unsupported_places:
        return False
    tokens = set(re.findall(r"\w+", query.lower()))
    return bool(tokens & unsupported_places)


def search(query: str, top_k: int = config.TOP_K_RESULTS) -> List[Dict[str, Any]]:
    """
    Search the knowledge base for the `top_k` most relevant passages using
    the hybrid Model pipeline (multilingual-e5-small + BM25 + synonyms.json).

    Args:
        query: Cleaned user question string.
        top_k: Maximum number of passages to return (default 3).

    Returns:
        A list of dicts sorted by descending similarity score, each containing:
        {id, title, text, source_url, last_updated, language, score}
    """
    if not query or not str(query).strip() or top_k <= 0:
        return []

    raw_query = str(query).strip()

    # Safety & scope guardrails from Model/collab(1).py
    if _PROMPT_INJECTION_RE.search(raw_query) or _CNIC_PII_RE.search(raw_query):
        return []

    try:
        kb_mtime = config.KB_CSV_PATH.stat().st_mtime
    except Exception:
        kb_mtime = 0.0

    bundle = _build_search_index(str(config.KB_CSV_PATH), kb_mtime)
    if bundle is None:
        return []

    if _has_unsupported_place(raw_query, bundle["unsupported_places"]):
        return []

    df: pd.DataFrame = bundle["df"]
    q_norm = _normalize_text(
        raw_query,
        bundle["synonyms"],
        bundle["stopwords"],
        bundle["char_map"],
        bundle["query_expansions"],
        is_query=True,
    )
    q_tokens = q_norm.split()
    bm = _bm25_scores(q_tokens, bundle["docs_tokens"], bundle["df_counts"], bundle["avgdl"])

    # Penalize wrong-region traps unless the user explicitly asked for that region.
    region_penalty = (
        np.zeros(len(df), dtype=float)
        if _QUERY_REGION_ALLOW_RE.search(raw_query)
        else bundle["region_flags"] * 0.25
    )

    kb_embeddings: Optional[np.ndarray] = bundle["kb_embeddings"]
    if kb_embeddings is not None:
        embedder = _get_embedder()
        assert embedder is not None
        prompt_query = f"query: {raw_query} ({q_norm})" if q_norm else f"query: {raw_query}"
        q_vec = _encode_e5([prompt_query], embedder)[0]
        emb = kb_embeddings @ q_vec
        raw_conf = float((emb - region_penalty).max())

        min_conf = getattr(config, "EMBEDDING_MIN_CONFIDENCE", 0.78)
        zero_bm_conf = getattr(config, "ZERO_BM25_MIN_CONFIDENCE", 0.82)
        if raw_conf < min_conf or (float(bm.max()) <= 0.0 and raw_conf < zero_bm_conf):
            return []

        if len(df) == 1:
            scores = np.clip(emb - region_penalty, 0.0, 1.0)
        else:
            alpha = getattr(config, "HYBRID_ALPHA", 0.60)
            scores = np.clip(alpha * _minmax(emb) + (1.0 - alpha) * _minmax(bm) - region_penalty, 0.0, 1.0)
    else:
        # Offline/lightweight fallback if torch/transformers are not available.
        tfidf_vec = bundle["tfidf_vectorizer"]
        tfidf_mat = bundle["tfidf_matrix"]
        q_tfidf = tfidf_vec.transform([raw_query])
        sims = cosine_similarity(q_tfidf, tfidf_mat).ravel()
        if float(sims.max()) < config.CONFIDENCE_THRESHOLD and float(bm.max()) <= 0.0:
            return []
        scores = np.clip(0.5 * sims + 0.5 * _minmax(bm) - region_penalty, 0.0, 1.0)

    limit = min(int(top_k), len(df))
    top_indices = scores.argsort()[::-1][:limit]

    results: List[Dict[str, Any]] = []
    for idx in top_indices:
        row = df.iloc[int(idx)]
        score = round(float(scores[int(idx)]), 4)
        raw_flags = row.get("risk_flags") if "risk_flags" in row else []
        flags = list(raw_flags) if isinstance(raw_flags, (list, tuple)) else []
        results.append(
            {
                "id": str(row["id"]),
                "title": str(row["title"]),
                "text": str(row["text"]),
                "source_url": str(row["source_url"]),
                "last_updated": str(row["last_updated"]),
                "language": str(row["language"]),
                "score": score,
                "status": str(row.get("status", "clean")),
                "risk_flags": flags,
            }
        )

    return results
