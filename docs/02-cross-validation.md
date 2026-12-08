# Stage 2: Campaign-Grouped $k$-Fold Cross-Validation

Before inducing the final rule set on the full corpus,
[`run_cv`](../src/sieve_filter_generator/learner/validator.py) estimates
out-of-sample recall and false-positive rate via campaign-grouped $k$-fold
cross-validation.

## Why Campaign-Grouped Splits Matter

Spam often arrives in multi-message campaigns sharing a sender domain and
subject template. Random $k$-fold splitting would place near-identical campaign
messages in both training and validation folds, artificially inflating recall
and hiding overfitting.

To prevent this:

- **Spam** is split with `scikit-learn`'s `StratifiedGroupKFold`, grouping by
  `campaign_key` so every message from the same campaign stays in the same
  fold.
- **Ham** is split with `StratifiedKFold(shuffle=True, random_state=42)`.
- The effective fold count is `min(cv_folds, n_unique_groups, len(ham))`
  (default `cv_folds = 5`); CV is skipped if fewer than 2 effective folds are
  possible.

## Support Scaling & Auto-Tuning Loop

Before CV begins, `run_induction_pipeline` computes an initial `eff_min_support`
from `config.min_support` (default `3`):

- On small corpora, it is clamped to `[1, max(1, len(spam) // 2)]`.
- On larger corpora (`len(spam) >= 600`), it is raised to at least
  `round(0.005 * len(spam))` (0.5% of spam).

`run_cv` then runs up to **3 attempts**:

1. For each fold, `_evaluate_fold` mines predicates, synthesises candidates,
   solves the MILP on `(train_spam, train_ham)`, builds a standard
   `SieveScript`, and executes it with the internal simulator against
   `(val_spam, val_ham)`.
2. Validation spam hits (`caught`) and ham hits (`fps`) are summed across all
   folds.
3. If `total_fp <= opt_cfg.max_fp` (or on attempt 3), tuning stops.
4. Otherwise, `tuned_support` is tightened:
   `max(tuned_support + 1, int(tuned_support * 1.5))`, and CV repeats.

The resulting `tuned_min_support` is passed to Stage 3 (full-corpus predicate
mining) and Stage 4 (conjunction synthesis), while the CV metrics (folds, mean
recall, pooled recall, total validation FPs) are recorded in
`CrossValidationSummary`.
