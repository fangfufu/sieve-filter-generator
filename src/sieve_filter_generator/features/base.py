"""Base types and orchestration for candidate Sieve predicate mining."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from sieve_filter_generator.features.user_features import UserSieveFeature
from sieve_filter_generator.ingest.hygiene import (
    SelfAddresses,
    TrustedCorrespondents,
)
from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.sieve.ast import SieveTest
from sieve_filter_generator.sieve.capabilities import CapabilitySet

PredicateCategory = Literal[
    "domain",
    "tld",
    "auth",
    "header",
    "spam_score",
    "subject",
    "body",
    "url",
    "safe_guard",
    "user_feature",
]


@dataclass(frozen=True, slots=True)
class CandidatePredicate:
    """An atomic Sieve test with precomputed spam and ham hit sets."""

    predicate_id: str
    category: PredicateCategory
    description: str
    test: SieveTest
    spam_hits: frozenset[int]
    ham_hits: frozenset[int]
    is_safe_guard: bool = False

    def spam_count(self) -> int:
        return len(self.spam_hits)

    def ham_count(self) -> int:
        return len(self.ham_hits)


@dataclass(slots=True)
class MiningContext:
    """Shared inputs and thresholds for all feature miners."""

    spam: list[NormalisedMessage]
    ham: list[NormalisedMessage]
    capabilities: CapabilitySet
    self_addresses: SelfAddresses
    trusted: TrustedCorrespondents
    min_support: int = 3
    max_candidates_per_miner: int = 250
    user_features: tuple[UserSieveFeature, ...] = ()


def mine_all_predicates(
    ctx: MiningContext,
) -> tuple[list[CandidatePredicate], list[CandidatePredicate]]:
    """Run all enabled miners and enforce strict capability gating."""
    from sieve_filter_generator.features.domains import mine_domain_predicates
    from sieve_filter_generator.features.headers import mine_header_predicates
    from sieve_filter_generator.features.patterns import mine_pattern_predicates
    from sieve_filter_generator.features.user_features import (
        mine_user_feature_predicates,
    )

    raw_spam: list[CandidatePredicate] = []
    raw_guards: list[CandidatePredicate] = []

    for miner in (
        mine_domain_predicates,
        mine_header_predicates,
        mine_pattern_predicates,
        mine_user_feature_predicates,
    ):
        spam_cands, guard_cands = miner(ctx)
        raw_spam.extend(spam_cands)
        raw_guards.extend(guard_cands)

    # Hard capability gate: drop any predicate requiring a disabled extension.
    spam_cands = [
        cand
        for cand in raw_spam
        if ctx.capabilities.has_all(cand.test.required_capabilities())
    ]
    guard_cands = [
        cand
        for cand in raw_guards
        if ctx.capabilities.has_all(cand.test.required_capabilities())
    ]

    # Deduplicate by predicate_id while preserving order.
    dedup_spam: dict[str, CandidatePredicate] = {}
    for cand in spam_cands:
        dedup_spam.setdefault(cand.predicate_id, cand)
    dedup_guards: dict[str, CandidatePredicate] = {}
    for cand in guard_cands:
        dedup_guards.setdefault(cand.predicate_id, cand)

    return list(dedup_spam.values()), list(dedup_guards.values())
