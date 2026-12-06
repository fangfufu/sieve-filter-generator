"""Campaign-grouped k-fold cross-validation and end-to-end pipeline."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

import numpy as np
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold

from sieve_filter_generator.features import MiningContext, mine_all_predicates
from sieve_filter_generator.ingest.deduplicator import (
    assign_campaign_keys,
    deduplicate_messages,
)
from sieve_filter_generator.ingest.hygiene import (
    SelfAddresses,
    TrustedCorrespondents,
    apply_hygiene,
    build_trusted_correspondents,
    infer_self_addresses,
)
from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.learner.conjunctions import synthesise_candidates
from sieve_filter_generator.learner.optimiser import (
    OptimiserConfig,
    compute_campaign_weights,
    solve_rule_selection,
)
from sieve_filter_generator.session import (
    CrossValidationSummary,
    WorkbenchSession,
    build_actions,
)
from sieve_filter_generator.sieve.ast import SieveAction
from sieve_filter_generator.sieve.capabilities import CapabilitySet
from sieve_filter_generator.sieve.serialiser import build_script
from sieve_filter_generator.sieve.simulator import execute_script

StageProgressCallback = Callable[[str, int, int], None]


@dataclass(frozen=True, slots=True)
class PipelineConfig:
    """Settings controlling induction, CV, and rule selection."""

    capabilities: CapabilitySet
    action_kind: str = "fileinto"
    target_folder: str = "Junk"
    mark_read: bool = False
    max_fp: int = 0
    min_support: int = 3
    max_rules: int = 40
    cv_folds: int = 5
    ignore_upstream_spam_headers: bool = False
    leaked_spam_uids: frozenset[str] = frozenset()


def _evaluate_fold(
    train_spam: list[NormalisedMessage],
    train_ham: list[NormalisedMessage],
    val_spam: list[NormalisedMessage],
    val_ham: list[NormalisedMessage],
    *,
    capabilities: CapabilitySet,
    self_addrs: SelfAddresses,
    trusted: TrustedCorrespondents,
    actions: tuple[SieveAction, ...],
    min_support: int,
    opt_cfg: OptimiserConfig,
) -> tuple[int, int]:
    ctx = MiningContext(
        spam=train_spam,
        ham=train_ham,
        capabilities=capabilities,
        self_addresses=self_addrs,
        trusted=trusted,
        min_support=min_support,
    )
    s_preds, g_preds = mine_all_predicates(ctx)
    candidates = synthesise_candidates(
        s_preds,
        g_preds,
        n_spam=len(train_spam),
        n_ham=len(train_ham),
        min_support=min_support,
    )
    selected = solve_rule_selection(
        candidates,
        n_spam=len(train_spam),
        n_ham=len(train_ham),
        spam_weights=compute_campaign_weights(train_spam),
        config=opt_cfg,
    )
    script = build_script(
        tuple(r.test for r in selected),
        actions,
        output_format="standard",
        capabilities=capabilities,
    )
    caught = sum(
        1 for m in val_spam if execute_script(script, m.to_sieve_view()).matched
    )
    fps = sum(
        1 for m in val_ham if execute_script(script, m.to_sieve_view()).matched
    )
    return caught, fps


def run_cv(
    spam: list[NormalisedMessage],
    ham: list[NormalisedMessage],
    *,
    capabilities: CapabilitySet,
    self_addrs: SelfAddresses,
    trusted: TrustedCorrespondents,
    actions: tuple[SieveAction, ...],
    initial_min_support: int,
    opt_cfg: OptimiserConfig,
    folds: int,
    progress_cb: StageProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> CrossValidationSummary | None:
    """Run campaign-grouped k-fold CV and auto-tune min_support if needed."""
    if folds < 2 or len(spam) < folds or len(ham) < folds:
        return None

    # Deduplicate campaign groups for StratifiedGroupKFold
    spam_groups = [m.campaign_key or m.uid for m in spam]
    n_unique_groups = len(set(spam_groups))
    eff_folds = min(folds, n_unique_groups, len(ham))
    if eff_folds < 2:
        return None

    sgkf = StratifiedGroupKFold(n_splits=eff_folds)
    skf = StratifiedKFold(n_splits=eff_folds, shuffle=True, random_state=42)

    spam_splits = list(
        sgkf.split(np.zeros(len(spam)), np.ones(len(spam)), spam_groups)
    )
    ham_splits = list(skf.split(np.zeros(len(ham)), np.zeros(len(ham))))

    tuned_support = initial_min_support
    fold_recalls: list[float] = []
    total_caught = 0
    total_val_spam = 0
    total_fp = 0
    total_val_ham = 0

    for attempt in range(3):
        fold_recalls.clear()
        total_caught = 0
        total_val_spam = 0
        total_fp = 0
        total_val_ham = 0

        for f_idx in range(eff_folds):
            if cancel_event is not None and cancel_event.is_set():
                return None
            if progress_cb is not None:
                progress_cb("Cross-validation", f_idx + 1, eff_folds)
            s_tr, s_va = spam_splits[f_idx]
            h_tr, h_va = ham_splits[f_idx]
            caught, fps = _evaluate_fold(
                [spam[int(i)] for i in s_tr],
                [ham[int(i)] for i in h_tr],
                [spam[int(i)] for i in s_va],
                [ham[int(i)] for i in h_va],
                capabilities=capabilities,
                self_addrs=self_addrs,
                trusted=trusted,
                actions=actions,
                min_support=tuned_support,
                opt_cfg=opt_cfg,
            )
            val_s = len(s_va)
            total_caught += caught
            total_val_spam += val_s
            total_fp += fps
            total_val_ham += len(h_va)
            fold_recalls.append(caught / val_s if val_s else 0.0)

        if total_fp <= opt_cfg.max_fp or attempt == 2:
            break
        # Tighten min_support if out-of-sample FPs occurred.
        tuned_support = max(tuned_support + 1, int(tuned_support * 1.5))

    return CrossValidationSummary(
        folds=eff_folds,
        mean_recall=float(np.mean(fold_recalls)) if fold_recalls else 0.0,
        pooled_recall=(
            total_caught / total_val_spam if total_val_spam else 0.0
        ),
        total_val_fp=total_fp,
        val_ham_count=total_val_ham,
        tuned_min_support=tuned_support,
    )


def run_induction_pipeline(
    raw_spam: list[NormalisedMessage],
    raw_ham: list[NormalisedMessage],
    *,
    config: PipelineConfig,
    sent_messages: list[NormalisedMessage] | None = None,
    progress_cb: StageProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> WorkbenchSession:
    """Run hygiene, CV, feature mining, conjunctions, and MILP selection."""
    if progress_cb is not None:
        progress_cb("Hygiene & deduplication", 0, 1)

    spam = deduplicate_messages(raw_spam)
    ham = deduplicate_messages(raw_ham)
    trusted = (
        build_trusted_correspondents(sent_messages)
        if sent_messages
        else TrustedCorrespondents()
    )
    apply_hygiene(
        spam,
        ignore_upstream_spam_headers=config.ignore_upstream_spam_headers,
        trusted=trusted,
    )
    apply_hygiene(
        ham,
        ignore_upstream_spam_headers=config.ignore_upstream_spam_headers,
        trusted=trusted,
    )
    assign_campaign_keys(spam)
    self_addrs = infer_self_addresses(ham)

    # Filter out any ham messages explicitly marked as leaked spam.
    active_ham = [
        m for m in ham if m.uid not in config.leaked_spam_uids
    ]

    # Auto-scale min_support on tiny corpora.
    eff_min_support = max(
        1, min(config.min_support, max(1, len(spam) // 2))
    )
    eff_min_support = max(
        eff_min_support, int(round(0.005 * len(spam)))
    ) if len(spam) >= 600 else eff_min_support

    actions = build_actions(
        action_kind=config.action_kind,
        target_folder=config.target_folder,
        mark_read=config.mark_read,
        capabilities=config.capabilities,
    )
    opt_cfg = OptimiserConfig(
        max_fp=config.max_fp,
        max_rules=config.max_rules,
    )

    cv_summary = run_cv(
        spam,
        active_ham,
        capabilities=config.capabilities,
        self_addrs=self_addrs,
        trusted=trusted,
        actions=actions,
        initial_min_support=eff_min_support,
        opt_cfg=opt_cfg,
        folds=config.cv_folds,
        progress_cb=progress_cb,
        cancel_event=cancel_event,
    )
    final_support = (
        cv_summary.tuned_min_support
        if cv_summary is not None
        else eff_min_support
    )

    if progress_cb is not None:
        progress_cb("Mining predicates", 0, 1)

    ctx = MiningContext(
        spam=spam,
        ham=active_ham,
        capabilities=config.capabilities,
        self_addresses=self_addrs,
        trusted=trusted,
        min_support=final_support,
    )
    s_preds, g_preds = mine_all_predicates(ctx)

    if progress_cb is not None:
        progress_cb("Synthesising rules & MILP", 0, 1)

    candidates = synthesise_candidates(
        s_preds,
        g_preds,
        n_spam=len(spam),
        n_ham=len(ham),
        min_support=final_support,
    )

    ham_uid_to_idx = {m.uid: idx for idx, m in enumerate(ham)}
    ignored_indices = frozenset(
        ham_uid_to_idx[uid]
        for uid in config.leaked_spam_uids
        if uid in ham_uid_to_idx
    )

    selected = solve_rule_selection(
        candidates,
        n_spam=len(spam),
        n_ham=len(ham),
        spam_weights=compute_campaign_weights(spam),
        ignored_ham_indices=ignored_indices,
        config=opt_cfg,
    )

    return WorkbenchSession(
        spam=spam,
        ham=ham,
        capabilities=config.capabilities,
        candidates=candidates,
        selected_rules=selected,
        actions=actions,
        optimiser_config=opt_cfg,
        cv_summary=cv_summary,
        leaked_spam_uids=set(config.leaked_spam_uids),
    )
