# Stage 5: Global HiGHS MILP Set-Cover Selection

Given the pool of atomic, conjunctive, and guarded candidate rules from Stage 4,
[`solve_rule_selection`](../src/sieve_filter_generator/learner/optimiser.py)
selects a compact, non-redundant subset using SciPy's HiGHS mixed-integer
linear programming (`milp`) solver.

## 1. Sublinear Campaign Weighting

Before solving, `compute_campaign_weights` assigns each spam message $i$ a
weight based on the size of its `campaign_key` cluster:

```math
w_i = \frac{1}{\sqrt{\text{count}(\text{campaign\_key}_i)}}
```

This ensures that catching 10 distinct spam campaigns is valued higher than
catching 100 near-identical messages from a single blast.

Any spam message already covered by an enabled user custom rule has its weight
zeroed out, and `max_rules` is reduced by the number of enabled custom rules.

## 2. Candidate Pre-Filtering

Candidates are filtered against the active ham mask (which excludes any ham
UIDs marked as `leaked_spam_uids`):

- Rules with effective `ham_count > max_fp` (default `0`) are discarded.
- Rules that cover zero uncovered spam messages are discarded.
- Remaining candidates are sorted by
  `(uncovered_spam - fp_penalty * ham_hits, -complexity_cost)` and capped at the
  top `600` for fast MILP solving.

## 3. MILP Formulation

Let $R$ be the number of eligible candidate rules, $S$ the number of spam
messages, and $H$ the number of ham messages. The solver introduces binary
variables:

- $`x_r \in \{0, 1\}`$: whether candidate rule $r$ is selected
- $`y_i \in \{0, 1\}`$: whether spam message $i$ is caught by at least one
  selected rule
- $`z_j \in \{0, 1\}`$: whether ham message $j$ is falsely matched by any
  selected rule

**Objective (minimise)**:

```math
\sum_{r=0}^{R-1} \lambda \, c_r \, x_r
- \sum_{i=0}^{S-1} w_i \, y_i
+ \sum_{j=0}^{H-1} \mu \, z_j
```

where $c_r$ is `rule.complexity_cost`, $\lambda = 0.05$ (`complexity_penalty`),
and $\mu = 50.0$ (`fp_penalty`).

**Subject to**:

1. **Spam coverage**: $`y_i - \sum_{r : i \in \text{spam}(r)} x_r \le 0`$ for
   each spam message $i$ (a spam message is counted as caught only if at least
   one covering rule is selected).
2. **False positives**: $`x_r - z_j \le 0`$ for every ham message $j$ matched
   by rule $r$.
3. **False-positive budget**: $`\sum_{j=0}^{H-1} z_j \le K_{\text{FP}}`$
   (`max_fp`, default `0`).
4. **Rule-count budget**: $`\sum_{r=0}^{R-1} x_r \le R_{\max}`$ (`max_rules`,
   default `40`).

## 4. Greedy Fallback

HiGHS runs with a `time_limit` of `10.0` seconds (`OptimiserConfig`). If the
solver does not return a feasible solution (`res.x is None or not res.success`),
`_greedy_fallback` iteratively selects the rule maximising:

```math
\text{gain} - \mu \cdot \text{new\_fp} - \lambda \cdot c_r
```

over uncovered spam until no positive-score rule remains or `max_rules` is
reached.
