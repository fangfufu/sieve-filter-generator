# Stage 4: Conjunction Synthesis, Guarding & Pruning

Many individual predicates (such as a TLD, a freemail-adjacent keyword, or an
SPF failure) are too noisy on their own to satisfy zero false positives.
[`synthesise_candidates`](../src/sieve_filter_generator/learner/conjunctions.py)
converts atomic predicates into `CandidateRule` bitsets and expands them into
compound `allof` and `not`-guarded rules.

## 1. Bitset Representation

Each `CandidatePredicate` is wrapped into a `CandidateRule` with packed
NumPy `uint64` bitsets (`spam_bits`, `ham_bits`) so set intersections,
complements, and popcounts run in vectorised C/NumPy operations.

## 2. Beam Search for Depth-2 and Depth-3 Conjunctions

1. **Seed selection**: Atomic rules with `ham_count > 0` (and
   `spam_count >= min_support`, or `category == "user_feature"`) are ranked by
   precision score:

   ```math
   \text{score}(s, h) = \frac{s}{s + 20 h + 1}
   ```

   The top `beam_width` (default `35`) seeds are paired against the top `60`
   atomic partners (also ranked by `_precision_score`).
2. **Depth-2 `allof` rules**: A pair `(left, right)` is kept if:
   - `spam_count >= min_support`,
   - `ham_count <= 2`, and
   - combining them strictly reduces ham overlap whenever `ham_count > 0`
     (`h_cnt < min(left.ham_count, right.ham_count)`).
   Nested `AllOfTest` clauses are flattened into a single `allof (...)`.
3. **Depth-3 `allof` extension**: Up to `20` promising depth-2 rules that still
   have 1–2 ham hits are combined with the top `30` partner atomics, keeping
   only combinations with `spam_count >= min_support` and `ham_count == 0`.

## 3. Decision-Tree Leaf-Path Conjunctions

`_extract_tree_conjunctions` builds a dense binary matrix over the top `80`
atomic rules and fits a `scikit-learn` `DecisionTreeClassifier` with:

- `max_depth=3`
- `min_samples_leaf=max(1, min_support)`
- `class_weight={0: 25.0, 1: 1.0}` (heavily penalising ham false positives)
- `random_state=42`

Walking the fitted tree, any leaf node with positive spam count and
`neg_val <= 2.0` whose root-to-leaf path contains at least 2 positive
(`take=True`) clauses is re-evaluated via bitsets and emitted if
`spam_count >= min_support` and `ham_count <= 2`.

## 4. Inline `not` Safe-Guards

For up to `40` atomic rules with `1 <= ham_count <= max_guard_ham` (default
`5`), each rule is paired with every safe-guard predicate (`guard`) from Stage 3
(`target AND NOT (guard)`):

- `ham_bits = target.ham_bits & ~guard.ham_bits` must strictly reduce
  `ham_count` and bring it to `<= 2`.
- `spam_bits = target.spam_bits & ~guard.spam_bits` must still satisfy
  `spam_count >= min_support`.

## 5. Dominance Pruning

Finally, any compound rule (`depth > 1`) with `ham_count == 0` is dropped if a
zero-FP atomic rule (`depth == 1`, `ham_count == 0`) already covers a superset
of its spam (`(rule.spam_bits & ~atomic.spam_bits).sum() == 0`) at equal or
lower `complexity_cost`.
