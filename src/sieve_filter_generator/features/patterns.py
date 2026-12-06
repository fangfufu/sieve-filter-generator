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

_URL_HOST_RE = re.compile(r"https?://([a-z0-9.-]+\.[a-z]{2,})", re.IGNORECASE)


def _mine_ngrams(
    spam_texts: list[str],
    ham_texts: list[str],
    *,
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

    ranked: list[tuple[str, frozenset[int], frozenset[int], float]] = []
    for col_idx, term in enumerate(vocab):
        # Require term to be substring-safe and reasonably specific.
        term_str = str(term)
        if len(term_str) < 4:
            continue
        s_rows = set(spam_mat[:, col_idx].nonzero()[0].tolist())
        if len(s_rows) < min_support:
            continue
        h_rows = set(ham_mat[:, col_idx].nonzero()[0].tolist())
        if len(s_rows) <= len(h_rows):
            continue
        score = float(scores[col_idx]) if not np.isnan(scores[col_idx]) else 0.0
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
    subj_terms = _mine_ngrams(
        spam_subjects,
        ham_subjects,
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
        body_terms = _mine_ngrams(
            spam_bodies,
            ham_bodies,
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

        # Embedded URL registrable domains
        url_spam: dict[str, set[int]] = defaultdict(set)
        url_ham: dict[str, set[int]] = defaultdict(set)
        for idx, body in enumerate(spam_bodies):
            for host in _URL_HOST_RE.findall(body):
                reg = registrable_domain(host)
                if reg and reg not in ctx.self_addresses.domains:
                    url_spam[reg].add(idx)
        for idx, body in enumerate(ham_bodies):
            for host in _URL_HOST_RE.findall(body):
                reg = registrable_domain(host)
                if reg:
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
