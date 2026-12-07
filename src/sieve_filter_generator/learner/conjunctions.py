"""Depth-bounded conjunction synthesis, safe-guarding, and pruning."""

from __future__ import annotations

import numpy as np
from sklearn.tree import DecisionTreeClassifier

from sieve_filter_generator.features.base import CandidatePredicate
from sieve_filter_generator.learner.matrix import (
    CandidateRule,
    bits_from_indices,
    bitset_popcount,
)
from sieve_filter_generator.sieve.ast import AllOfTest, NotTest, SieveTest


def _predicate_to_rule(
    pred: CandidatePredicate,
    n_spam: int,
    n_ham: int,
) -> CandidateRule:
    s_bits = bits_from_indices(pred.spam_hits, n_spam)
    h_bits = bits_from_indices(pred.ham_hits, n_ham)
    return CandidateRule(
        rule_id=pred.predicate_id,
        category=pred.category,
        description=pred.description,
        test=pred.test,
        spam_bits=s_bits,
        ham_bits=h_bits,
        spam_count=pred.spam_count(),
        ham_count=pred.ham_count(),
        complexity_cost=pred.test.cost(),
        depth=1,
    )


def _precision_score(s_cnt: int, h_cnt: int) -> float:
    return float(s_cnt) / float(s_cnt + 20 * h_cnt + 1)


def _flatten_allof(tests: tuple[SieveTest, ...]) -> tuple[SieveTest, ...]:
    flat: list[SieveTest] = []
    for t in tests:
        if isinstance(t, AllOfTest):
            flat.extend(t.tests)
        else:
            flat.append(t)
    return tuple(flat)


def _extract_tree_conjunctions(
    atomics: list[CandidateRule],
    n_spam: int,
    n_ham: int,
    min_support: int,
) -> list[CandidateRule]:
    if len(atomics) < 2 or n_spam == 0 or n_ham == 0:
        return []
    # Build dense binary feature matrix for top-K atomics.
    top = atomics[:80]
    x_spam = np.zeros((n_spam, len(top)), dtype=np.uint8)
    x_ham = np.zeros((n_ham, len(top)), dtype=np.uint8)
    for col, rule in enumerate(top):
        s_unpacked = np.unpackbits(
            rule.spam_bits.view(np.uint8), bitorder="little"
        )[:n_spam]
        h_unpacked = np.unpackbits(
            rule.ham_bits.view(np.uint8), bitorder="little"
        )[:n_ham]
        x_spam[:, col] = s_unpacked
        x_ham[:, col] = h_unpacked

    x_all = np.vstack([x_spam, x_ham])
    y_all = np.array([1] * n_spam + [0] * n_ham, dtype=np.int8)

    tree = DecisionTreeClassifier(
        max_depth=3,
        min_samples_leaf=max(1, min_support),
        class_weight={0: 25.0, 1: 1.0},
        random_state=42,
    )
    tree.fit(x_all, y_all)
    t_obj = tree.tree_

    results: list[CandidateRule] = []

    def _walk(node: int, path: list[tuple[int, bool]]) -> None:
        left = int(t_obj.children_left[node])
        right = int(t_obj.children_right[node])
        if left == -1 and right == -1:
            # Leaf node: check if positive class dominates with high precision
            neg_val = float(t_obj.value[node][0][0])
            pos_val = float(t_obj.value[node][0][1])
            if pos_val <= 0 or neg_val > 2.0:
                return
            pos_clauses = [top[idx] for idx, take in path if take]
            if len(pos_clauses) < 2:
                return
            s_bits = pos_clauses[0].spam_bits.copy()
            h_bits = pos_clauses[0].ham_bits.copy()
            for clause in pos_clauses[1:]:
                s_bits &= clause.spam_bits
                h_bits &= clause.ham_bits
            s_cnt = bitset_popcount(s_bits)
            h_cnt = bitset_popcount(h_bits)
            if s_cnt < min_support or h_cnt > 2:
                return
            combined_test = AllOfTest(
                tests=_flatten_allof(tuple(c.test for c in pos_clauses))
            )
            results.append(
                CandidateRule(
                    rule_id="tree:" + "&".join(c.rule_id for c in pos_clauses),
                    category="conjunction",
                    description=" AND ".join(
                        c.description for c in pos_clauses
                    ),
                    test=combined_test,
                    spam_bits=s_bits,
                    ham_bits=h_bits,
                    spam_count=s_cnt,
                    ham_count=h_cnt,
                    complexity_cost=combined_test.cost(),
                    depth=len(pos_clauses),
                )
            )
            return

        feat = int(t_obj.feature[node])
        if feat >= 0:
            _walk(left, [*path, (feat, False)])
            _walk(right, [*path, (feat, True)])

    _walk(0, [])
    return results


def synthesise_candidates(
    spam_preds: list[CandidatePredicate],
    guard_preds: list[CandidatePredicate],
    *,
    n_spam: int,
    n_ham: int,
    min_support: int = 3,
    beam_width: int = 35,
    max_guard_ham: int = 5,
) -> list[CandidateRule]:
    """Synthesise atomic, conjunctive, and not-guarded candidate rules."""
    atomics = [
        _predicate_to_rule(pred, n_spam, n_ham) for pred in spam_preds
    ]
    guards = [
        _predicate_to_rule(pred, n_spam, n_ham) for pred in guard_preds
    ]

    pool: dict[str, CandidateRule] = {r.rule_id: r for r in atomics}

    # 1. Beam search for depth-2 and depth-3 positive conjunctions.
    noisy_seeds = [
        r
        for r in atomics
        if r.ham_count > 0
        and (r.spam_count >= min_support or r.category == "user_feature")
    ]
    noisy_seeds.sort(
        key=lambda r: _precision_score(r.spam_count, r.ham_count),
        reverse=True,
    )
    beam_seeds = noisy_seeds[:beam_width]
    partner_pool = sorted(
        atomics,
        key=lambda r: _precision_score(r.spam_count, r.ham_count),
        reverse=True,
    )[:60]

    depth2_rules: list[CandidateRule] = []
    for idx, left in enumerate(beam_seeds):
        for right in partner_pool:
            if left.rule_id == right.rule_id:
                continue
            key_pair = tuple(sorted((left.rule_id, right.rule_id)))
            rid = f"allof:{key_pair[0]}&{key_pair[1]}"
            if rid in pool:
                continue
            s_bits = left.spam_bits & right.spam_bits
            s_cnt = bitset_popcount(s_bits)
            if s_cnt < min_support:
                continue
            h_bits = left.ham_bits & right.ham_bits
            h_cnt = bitset_popcount(h_bits)
            if h_cnt >= min(left.ham_count, right.ham_count) and h_cnt > 0:
                continue
            if h_cnt > 2:
                continue
            test = AllOfTest(
                tests=_flatten_allof((left.test, right.test))
            )
            rule = CandidateRule(
                rule_id=rid,
                category="conjunction",
                description=f"{left.description} AND {right.description}",
                test=test,
                spam_bits=s_bits,
                ham_bits=h_bits,
                spam_count=s_cnt,
                ham_count=h_cnt,
                complexity_cost=test.cost(),
                depth=2,
            )
            pool[rid] = rule
            if h_cnt > 0 and idx < 15:
                depth2_rules.append(rule)

    # Depth-3 extension for promising depth-2 rules with 1-2 ham hits
    for d2 in depth2_rules[:20]:
        for third in partner_pool[:30]:
            if third.rule_id in d2.rule_id:
                continue
            s_bits = d2.spam_bits & third.spam_bits
            s_cnt = bitset_popcount(s_bits)
            if s_cnt < min_support:
                continue
            h_bits = d2.ham_bits & third.ham_bits
            h_cnt = bitset_popcount(h_bits)
            if h_cnt > 0:
                continue
            rid = f"{d2.rule_id}&{third.rule_id}"
            if rid in pool:
                continue
            test = AllOfTest(tests=_flatten_allof((d2.test, third.test)))
            pool[rid] = CandidateRule(
                rule_id=rid,
                category="conjunction",
                description=f"{d2.description} AND {third.description}",
                test=test,
                spam_bits=s_bits,
                ham_bits=h_bits,
                spam_count=s_cnt,
                ham_count=h_cnt,
                complexity_cost=test.cost(),
                depth=3,
            )

    # 2. Decision-tree leaf-path conjunctions
    for tree_rule in _extract_tree_conjunctions(
        atomics, n_spam, n_ham, min_support
    ):
        pool.setdefault(tree_rule.rule_id, tree_rule)

    # 3. Inline `not` guards for high-recall rules with small ham overlap
    guard_targets = [
        r
        for r in atomics
        if 1 <= r.ham_count <= max_guard_ham
        and (r.spam_count >= min_support or r.category == "user_feature")
    ]
    for target in guard_targets[:40]:
        for guard in guards:
            # Guard must eliminate at least one ham hit without losing too much
            # spam coverage.
            h_bits = target.ham_bits & ~guard.ham_bits
            h_cnt = bitset_popcount(h_bits)
            if h_cnt >= target.ham_count or h_cnt > 2:
                continue
            s_bits = target.spam_bits & ~guard.spam_bits
            s_cnt = bitset_popcount(s_bits)
            if s_cnt < min_support:
                continue
            rid = f"guard:{target.rule_id}!{guard.rule_id}"
            if rid in pool:
                continue
            test = AllOfTest(
                tests=_flatten_allof((target.test, NotTest(guard.test)))
            )
            pool[rid] = CandidateRule(
                rule_id=rid,
                category="guarded",
                description=(
                    f"{target.description} AND NOT ({guard.description})"
                ),
                test=test,
                spam_bits=s_bits,
                ham_bits=h_bits,
                spam_count=s_cnt,
                ham_count=h_cnt,
                complexity_cost=test.cost(),
                depth=2,
            )

    # 4. Dominance pruning: drop compound rules whose spam coverage is a subset
    #    of a simpler zero-FP rule.
    zero_fp_atomics = [r for r in atomics if r.ham_count == 0]
    pruned: list[CandidateRule] = []
    for rule in pool.values():
        if rule.depth > 1 and rule.ham_count == 0:
            dominated = any(
                (rule.spam_bits & ~atomic.spam_bits).sum() == 0
                and atomic.complexity_cost <= rule.complexity_cost
                for atomic in zero_fp_atomics
            )
            if dominated:
                continue
        pruned.append(rule)

    return pruned
