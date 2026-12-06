"""Near-miss candidate pool for leaked-spam triage in ham folders."""

from __future__ import annotations

from dataclasses import dataclass

from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.learner.matrix import (
    Bitset,
    CandidateRule,
    bits_from_indices,
    bitset_popcount,
    indices_from_bits,
)


@dataclass(frozen=True, slots=True)
class NearMissItem:
    """High-recall candidate rule blocked by 1-2 non-correspondent ham hits."""

    rule: CandidateRule
    blocking_ham_indices: tuple[int, ...]
    marginal_spam_gain: int


def find_near_misses(
    candidates: list[CandidateRule],
    *,
    active_spam_mask: Bitset,
    ham_messages: list[NormalisedMessage],
    ignored_ham_indices: frozenset[int] = frozenset(),
    confirmed_ham_indices: frozenset[int] = frozenset(),
    max_ham_hits: int = 2,
    min_marginal_gain: int = 3,
    limit: int = 30,
) -> list[NearMissItem]:
    """Identify high-recall rules blocked by 1-2 untrusted ham messages."""
    n_ham = len(ham_messages)
    active_ham_indices = frozenset(range(n_ham)) - ignored_ham_indices
    active_ham_mask = bits_from_indices(active_ham_indices, n_ham)

    items: list[NearMissItem] = []
    for rule in candidates:
        eff_ham = rule.ham_bits & active_ham_mask
        h_indices = indices_from_bits(eff_ham, n_ham)
        if not (1 <= len(h_indices) <= max_ham_hits):
            continue
        # Never suspect trusted Sent correspondents or user-confirmed ham.
        if any(
            ham_messages[idx].is_trusted_correspondent
            or idx in confirmed_ham_indices
            for idx in h_indices
        ):
            continue
        gain = bitset_popcount(rule.spam_bits & ~active_spam_mask)
        if gain < min_marginal_gain:
            continue
        items.append(
            NearMissItem(
                rule=rule,
                blocking_ham_indices=h_indices,
                marginal_spam_gain=gain,
            )
        )

    items.sort(
        key=lambda item: (
            item.marginal_spam_gain,
            -len(item.blocking_ham_indices),
            -item.rule.complexity_cost,
        ),
        reverse=True,
    )
    return items[:limit]
