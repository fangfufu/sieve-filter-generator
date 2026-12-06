"""Global HiGHS MILP set-cover rule selector with greedy fallback."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

import numpy as np
from scipy import sparse
from scipy.optimize import Bounds, LinearConstraint, milp

from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.learner.matrix import (
    Bitset,
    CandidateRule,
    bitset_popcount,
    empty_bitset,
    indices_from_bits,
)


@dataclass(frozen=True, slots=True)
class OptimiserConfig:
    """Configuration for global MILP rule selection."""

    max_fp: int = 0
    max_rules: int = 40
    fp_penalty: float = 50.0
    complexity_penalty: float = 0.05
    time_limit_seconds: float = 10.0


def compute_campaign_weights(
    spam_messages: list[NormalisedMessage],
) -> np.ndarray:
    """Compute sublinear campaign weights so diverse campaigns rank higher."""
    counts = Counter(
        m.campaign_key or m.uid for m in spam_messages
    )
    weights = np.array(
        [1.0 / np.sqrt(counts[m.campaign_key or m.uid]) for m in spam_messages],
        dtype=np.float64,
    )
    return weights


def _greedy_fallback(
    eligible: list[CandidateRule],
    n_spam: int,
    n_ham: int,
    spam_weights: np.ndarray,
    active_ham_mask: Bitset,
    cfg: OptimiserConfig,
) -> list[CandidateRule]:
    covered_spam = empty_bitset(n_spam)
    covered_ham = empty_bitset(n_ham)
    selected: list[CandidateRule] = []
    remaining = list(eligible)

    while remaining and len(selected) < cfg.max_rules:
        best_rule: CandidateRule | None = None
        best_score = 0.0
        for rule in remaining:
            new_spam = rule.spam_bits & ~covered_spam
            new_indices = indices_from_bits(new_spam, n_spam)
            if not new_indices:
                continue
            gain = float(spam_weights[list(new_indices)].sum())
            new_ham = (rule.ham_bits & active_ham_mask) & ~covered_ham
            new_fp = bitset_popcount(new_ham)
            if bitset_popcount(covered_ham) + new_fp > cfg.max_fp:
                continue
            score = (
                gain
                - cfg.fp_penalty * new_fp
                - cfg.complexity_penalty * rule.complexity_cost
            )
            if score > best_score:
                best_score = score
                best_rule = rule
        if best_rule is None:
            break
        selected.append(best_rule)
        covered_spam |= best_rule.spam_bits
        covered_ham |= best_rule.ham_bits & active_ham_mask
        remaining.remove(best_rule)

    return selected


def solve_rule_selection(
    candidates: list[CandidateRule],
    *,
    n_spam: int,
    n_ham: int,
    spam_weights: np.ndarray | None = None,
    ignored_ham_indices: frozenset[int] = frozenset(),
    config: OptimiserConfig | None = None,
) -> list[CandidateRule]:
    """Select an optimal, non-redundant subset of *candidates* via HiGHS."""
    cfg = config or OptimiserConfig()
    if not candidates or n_spam == 0:
        return []

    weights = (
        spam_weights
        if spam_weights is not None
        else np.ones(n_spam, dtype=np.float64)
    )

    # Build mask of ham indices that are NOT ignored (1 = active ham).
    active_ham_indices = frozenset(range(n_ham)) - ignored_ham_indices
    from sieve_filter_generator.learner.matrix import bits_from_indices

    active_ham_mask = bits_from_indices(active_ham_indices, n_ham)

    # Pre-filter candidates by effective ham FP count.
    eligible: list[CandidateRule] = []
    eff_ham_hits: list[tuple[int, ...]] = []
    for rule in candidates:
        masked_ham = rule.ham_bits & active_ham_mask
        h_cnt = bitset_popcount(masked_ham)
        if h_cnt > cfg.max_fp:
            continue
        if rule.spam_count == 0:
            continue
        eligible.append(rule)
        eff_ham_hits.append(indices_from_bits(masked_ham, n_ham))

    if not eligible:
        return []

    # Sort deterministically and cap pool size for fast MILP.
    eligible_pairs = sorted(
        zip(eligible, eff_ham_hits, strict=True),
        key=lambda pair: (
            pair[0].spam_count - cfg.fp_penalty * len(pair[1]),
            -pair[0].complexity_cost,
        ),
        reverse=True,
    )[:600]
    eligible = [p[0] for p in eligible_pairs]
    eff_ham_hits = [p[1] for p in eligible_pairs]

    n_rules = len(eligible)
    # Variables: x_0..x_{R-1}, y_0..y_{S-1}, z_0..z_{H-1}
    # Minimise: sum(lambda * c_r * x_r) - sum(w_i * y_i) + sum(mu * z_j)
    n_vars = n_rules + n_spam + n_ham
    c = np.zeros(n_vars, dtype=np.float64)
    c[:n_rules] = np.array(
        [cfg.complexity_penalty * r.complexity_cost for r in eligible],
        dtype=np.float64,
    )
    c[n_rules : n_rules + n_spam] = -weights
    c[n_rules + n_spam :] = cfg.fp_penalty

    rows: list[int] = []
    cols: list[int] = []
    data: list[float] = []
    ub_list: list[float] = []
    lb_list: list[float] = []
    row_idx = 0

    # 1. Coverage: y_i - sum_{r: A[i,r]=1} x_r <= 0
    spam_to_rules: list[list[int]] = [[] for _ in range(n_spam)]
    for r_idx, rule in enumerate(eligible):
        for s_idx in indices_from_bits(rule.spam_bits, n_spam):
            spam_to_rules[s_idx].append(r_idx)

    for s_idx in range(n_spam):
        covering = spam_to_rules[s_idx]
        rows.append(row_idx)
        cols.append(n_rules + s_idx)
        data.append(1.0)
        for r_idx in covering:
            rows.append(row_idx)
            cols.append(r_idx)
            data.append(-1.0)
        lb_list.append(-np.inf)
        ub_list.append(0.0)
        row_idx += 1

    # 2. False positives: x_r - z_j <= 0 for each ham hit
    for r_idx, h_indices in enumerate(eff_ham_hits):
        for h_idx in h_indices:
            rows.append(row_idx)
            cols.append(r_idx)
            data.append(1.0)
            rows.append(row_idx)
            cols.append(n_rules + n_spam + h_idx)
            data.append(-1.0)
            lb_list.append(-np.inf)
            ub_list.append(0.0)
            row_idx += 1

    # 3. Max total FP: sum(z_j) <= K_FP
    for h_idx in range(n_ham):
        rows.append(row_idx)
        cols.append(n_rules + n_spam + h_idx)
        data.append(1.0)
    lb_list.append(-np.inf)
    ub_list.append(float(cfg.max_fp))
    row_idx += 1

    # 4. Max rules: sum(x_r) <= R_max
    for r_idx in range(n_rules):
        rows.append(row_idx)
        cols.append(r_idx)
        data.append(1.0)
    lb_list.append(-np.inf)
    ub_list.append(float(cfg.max_rules))
    row_idx += 1

    a_mat = sparse.csc_matrix(
        (data, (rows, cols)), shape=(row_idx, n_vars), dtype=np.float64
    )
    constraints = LinearConstraint(a_mat, lb_list, ub_list)
    bounds = Bounds(np.zeros(n_vars), np.ones(n_vars))
    integrality = np.ones(n_vars, dtype=np.int8)

    res = milp(
        c=c,
        integrality=integrality,
        bounds=bounds,
        constraints=constraints,
        options={"time_limit": cfg.time_limit_seconds},
    )

    if res.x is None or not res.success:
        return _greedy_fallback(
            eligible, n_spam, n_ham, weights, active_ham_mask, cfg
        )

    selected = [
        eligible[i]
        for i in range(n_rules)
        if res.x[i] >= 0.5
    ]
    return selected
