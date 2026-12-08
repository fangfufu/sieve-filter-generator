"""Subject, body n-gram, and embedded URL domain miners."""

from __future__ import annotations

import re
from collections import defaultdict

import numpy as np
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.feature_selection import chi2

from sieve_filter_generator.features.base import (
    CandidatePredicate,
    MiningContext,
)
from sieve_filter_generator.ingest.deduplicator import registrable_domain
from sieve_filter_generator.sieve.ast import BodyTest, HeaderTest
from sieve_filter_generator.sieve.simulator import _ascii_lower

_URL_HOST_RE = re.compile(r"https?://([a-z0-9.-]+\.[a-z]{2,})", re.IGNORECASE)


def _literal_hit_indices(
    term_lower: str,
    corpus_lower: list[str],
) -> set[int]:
    """Return message indices where *term_lower* matches literally."""
    return {idx for idx, text in enumerate(corpus_lower) if term_lower in text}


def _mine_ngrams(
    spam_texts: list[str],
    ham_texts: list[str],
    *,
    verify_spam: list[tuple[str, ...]],
    verify_ham: list[tuple[str, ...]],
    min_support: int,
    max_features: int,
    ngram_range: tuple[int, int],
) -> list[tuple[str, frozenset[int], frozenset[int], float]]:
    if not spam_texts or not ham_texts:
        return []
    docs = spam_texts + ham_texts
    labels = np.array(
        [1] * len(spam_texts) + [0] * len(ham_texts),
        dtype=np.int8,
    )
    vec = CountVectorizer(
        lowercase=True,
        binary=True,
        ngram_range=ngram_range,
        min_df=min_support,
        max_features=4000,
        token_pattern=r"(?u)\b[a-zA-Z0-9][a-zA-Z0-9'-]{2,}\b",
    )
    try:
        matrix = vec.fit_transform(docs)
    except ValueError:
        return []

    if matrix.shape[1] == 0:
        return []

    scores, _ = chi2(matrix, labels)
    vocab = vec.get_feature_names_out()
    n_spam = len(spam_texts)
    spam_mat = matrix[:n_spam]
    ham_mat = matrix[n_spam:]

    # Pre-filter with sparse column counts before literal verification.
    s_counts = np.asarray(spam_mat.sum(axis=0)).ravel()
    h_counts = np.asarray(ham_mat.sum(axis=0)).ravel()

    candidates: list[tuple[int, float, int]] = []
    for col_idx, term in enumerate(vocab):
        term_str = str(term)
        if len(term_str) < 4:
            continue
        s_cnt = int(s_counts[col_idx])
        if s_cnt < min_support:
            continue
        h_cnt = int(h_counts[col_idx])
        if s_cnt <= h_cnt:
            continue
        sc = float(scores[col_idx]) if not np.isnan(scores[col_idx]) else 0.0
        candidates.append((s_cnt - 3 * h_cnt, sc, col_idx))

    if not candidates:
        return []

    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)

    # Pre-lowercase verification corpora once per _mine_ngrams call.
    v_spam_lower = [
        "\n".join(_ascii_lower(v) for v in vals) for vals in verify_spam
    ]
    v_ham_lower = [
        "\n".join(_ascii_lower(v) for v in vals) for vals in verify_ham
    ]

    ranked: list[tuple[str, frozenset[int], frozenset[int], float]] = []
    verify_cap = max(max_features * 10, 400)
    for _, score, col_idx in candidates[:verify_cap]:
        term_str = str(vocab[col_idx])
        term_lower = _ascii_lower(term_str)
        s_rows = _literal_hit_indices(term_lower, v_spam_lower)
        if len(s_rows) < min_support:
            continue
        h_rows = _literal_hit_indices(term_lower, v_ham_lower)
        if len(s_rows) <= len(h_rows):
            continue
        ranked.append((term_str, frozenset(s_rows), frozenset(h_rows), score))

    ranked.sort(
        key=lambda item: (
            len(item[1]) - 3 * len(item[2]),
            item[3],
        ),
        reverse=True,
    )
    return ranked[:max_features]


def mine_pattern_predicates(
    ctx: MiningContext,
) -> tuple[list[CandidatePredicate], list[CandidatePredicate]]:
    """Mine Subject phrases and (if enabled) Body phrases and URL domains."""
    spam_cands: list[CandidatePredicate] = []

    # 1. Subject n-grams (always available via core RFC 5228 `header`)
    spam_subjects = [m.subject() for m in ctx.spam]
    ham_subjects = [m.subject() for m in ctx.ham]
    verify_spam_subj = [m.headers.get("subject", ()) for m in ctx.spam]
    verify_ham_subj = [m.headers.get("subject", ()) for m in ctx.ham]
    subj_terms = _mine_ngrams(
        spam_subjects,
        ham_subjects,
        verify_spam=verify_spam_subj,
        verify_ham=verify_ham_subj,
        min_support=ctx.min_support,
        max_features=ctx.max_candidates_per_miner // 2,
        ngram_range=(1, 3),
    )
    for term, s_hits, h_hits, _ in subj_terms:
        spam_cands.append(
            CandidatePredicate(
                predicate_id=f"subj:{term}",
                category="subject",
                description=f"Subject contains {term!r}",
                test=HeaderTest(
                    headers=("Subject",),
                    keys=(term,),
                    match_type="contains",
                ),
                spam_hits=s_hits,
                ham_hits=h_hits,
            )
        )

    # 2. Body n-grams & URL domains (strictly gated on `body` extension)
    if ctx.capabilities.has("body"):
        spam_bodies = [m.body_text for m in ctx.spam]
        ham_bodies = [m.body_text for m in ctx.ham]
        raw_spam_bodies = [m.body_raw or m.body_text for m in ctx.spam]
        raw_ham_bodies = [m.body_raw or m.body_text for m in ctx.ham]
        body_terms = _mine_ngrams(
            spam_bodies,
            ham_bodies,
            verify_spam=[(b,) for b in raw_spam_bodies],
            verify_ham=[(b,) for b in raw_ham_bodies],
            min_support=ctx.min_support,
            max_features=ctx.max_candidates_per_miner // 2,
            ngram_range=(2, 3),
        )
        for term, s_hits, h_hits, _ in body_terms:
            spam_cands.append(
                CandidatePredicate(
                    predicate_id=f"body:{term}",
                    category="body",
                    description=f"Body contains {term!r}",
                    test=BodyTest(
                        keys=(term,),
                        transform="text",
                        match_type="contains",
                    ),
                    spam_hits=s_hits,
                    ham_hits=h_hits,
                )
            )

        # Embedded URL registrable domains (verified against raw body text)
        url_spam: dict[str, set[int]] = defaultdict(set)
        url_ham: dict[str, set[int]] = defaultdict(set)
        raw_spam_lower = [_ascii_lower(b) for b in raw_spam_bodies]
        raw_ham_lower = [_ascii_lower(b) for b in raw_ham_bodies]
        for idx, body in enumerate(raw_spam_bodies):
            for host in _URL_HOST_RE.findall(body):
                reg = registrable_domain(host)
                if (
                    reg
                    and reg not in ctx.self_addresses.domains
                    and _ascii_lower(reg) in raw_spam_lower[idx]
                ):
                    url_spam[reg].add(idx)
        for idx, body in enumerate(raw_ham_bodies):
            for host in _URL_HOST_RE.findall(body):
                reg = registrable_domain(host)
                if reg and _ascii_lower(reg) in raw_ham_lower[idx]:
                    url_ham[reg].add(idx)

        for reg, url_s_hits in url_spam.items():
            if len(url_s_hits) < ctx.min_support or reg in ctx.trusted.domains:
                continue
            url_h_hits = url_ham.get(reg, set())
            spam_cands.append(
                CandidatePredicate(
                    predicate_id=f"url_dom:{reg}",
                    category="url",
                    description=f"Body links to {reg}",
                    test=BodyTest(
                        keys=(reg,),
                        transform="text",
                        match_type="contains",
                    ),
                    spam_hits=frozenset(url_s_hits),
                    ham_hits=frozenset(url_h_hits),
                )
            )

    return spam_cands, []
