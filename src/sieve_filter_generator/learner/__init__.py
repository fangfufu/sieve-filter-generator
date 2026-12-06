"""Rule learning: bitset coverage, conjunctions, triage, and MILP solver."""

from sieve_filter_generator.learner.conjunctions import synthesise_candidates
from sieve_filter_generator.learner.matrix import (
    CandidateRule,
    bits_from_indices,
    bitset_popcount,
    indices_from_bits,
)
from sieve_filter_generator.learner.optimiser import (
    OptimiserConfig,
    compute_campaign_weights,
    solve_rule_selection,
)
from sieve_filter_generator.learner.triage import (
    NearMissItem,
    find_near_misses,
)

__all__ = [
    "CandidateRule",
    "NearMissItem",
    "OptimiserConfig",
    "bits_from_indices",
    "bitset_popcount",
    "compute_campaign_weights",
    "find_near_misses",
    "indices_from_bits",
    "solve_rule_selection",
    "synthesise_candidates",
]
