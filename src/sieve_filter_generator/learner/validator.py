"""Campaign-grouped k-fold cross-validation and end-to-end pipeline."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

import numpy as np
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold

from sieve_filter_generator.features import (
    CandidatePredicate,
    MiningContext,
    UserSieveFeature,
    mine_all_predicates,
)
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
from sieve_filter_generator.learner.matrix import (
    CandidateRule,
    bits_from_indices,
    empty_bitset,
    indices_from_bits,
)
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
from sieve_filter_generator.sieve.parser import SieveParseError, parse_test
from sieve_filter_generator.sieve.serialiser import build_script
from sieve_filter_generator.sieve.simulator import evaluate_test, execute_script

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
    user_features: tuple[UserSieveFeature, ...] = ()
    custom_rules: tuple[dict[str, Any], ...] = ()
    fp_confirm_threshold: int | None = None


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
    user_features: tuple[UserSieveFeature, ...] = (),
) -> tuple[int, int]:
    ctx = MiningContext(
        spam=train_spam,
        ham=train_ham,
        capabilities=capabilities,
        self_addresses=self_addrs,
        trusted=trusted,
        min_support=min_support,
        user_features=user_features,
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
    user_features: tuple[UserSieveFeature, ...] = (),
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
                user_features=user_features,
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


def _remap_ham_indices(
    preds: list[CandidatePredicate],
    active_to_full: list[int],
) -> list[CandidatePredicate]:
    if len(active_to_full) == 0:
        return preds
    return [
        CandidatePredicate(
            predicate_id=p.predicate_id,
            category=p.category,
            description=p.description,
            test=p.test,
            spam_hits=p.spam_hits,
            ham_hits=frozenset(active_to_full[i] for i in p.ham_hits),
            is_safe_guard=p.is_safe_guard,
        )
        for p in preds
    ]


def _restore_custom_rules(
    raw_specs: tuple[dict[str, Any], ...],
    spam: list[NormalisedMessage],
    ham: list[NormalisedMessage],
) -> tuple[list[CandidateRule], set[str]]:
    restored: list[CandidateRule] = []
    enabled_ids: set[str] = set()
    for idx, spec in enumerate(raw_specs):
        sieve_text = str(spec.get("sieve_test", "")).strip()
        if not sieve_text:
            continue
        try:
            test = parse_test(sieve_text)
        except SieveParseError:
            continue
        rid = str(spec.get("rule_id") or f"custom:saved_{idx}")
        desc = str(spec.get("description") or sieve_text)
        is_enabled = bool(spec.get("enabled", True))
        s_hits = {
            i
            for i, msg in enumerate(spam)
            if evaluate_test(test, msg.to_sieve_view())
        }
        h_hits = {
            i
            for i, msg in enumerate(ham)
            if evaluate_test(test, msg.to_sieve_view())
        }
        restored.append(
            CandidateRule(
                rule_id=rid,
                category="custom",
                description=desc,
                test=test,
                spam_bits=bits_from_indices(s_hits, len(spam)),
                ham_bits=bits_from_indices(h_hits, len(ham)),
                spam_count=len(s_hits),
                ham_count=len(h_hits),
                complexity_cost=test.cost(),
                depth=1,
                is_custom=True,
            )
        )
        if is_enabled:
            enabled_ids.add(rid)
    return restored, enabled_ids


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

    # Filter out any ham messages explicitly marked as leaked spam,
    # keeping an index map back to the full ham corpus.
    active_to_full_ham: list[int] = [
        idx
        for idx, m in enumerate(ham)
        if m.uid not in config.leaked_spam_uids
    ]
    active_ham = [ham[idx] for idx in active_to_full_ham]

    # Auto-scale min_support on tiny corpora.
    eff_min_support = max(
        1, min(config.min_support, max(1, len(spam) // 2))
    )
    eff_min_support = (
        max(eff_min_support, int(round(0.005 * len(spam))))
        if len(spam) >= 600
        else eff_min_support
    )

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
        user_features=config.user_features,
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
        user_features=config.user_features,
    )
    s_preds, g_preds = mine_all_predicates(ctx)
    if len(active_to_full_ham) != len(ham):
        s_preds = _remap_ham_indices(s_preds, active_to_full_ham)
        g_preds = _remap_ham_indices(g_preds, active_to_full_ham)

    if progress_cb is not None:
        progress_cb("Synthesising rules & MILP", 0, 1)

    candidates = synthesise_candidates(
        s_preds,
        g_preds,
        n_spam=len(spam),
        n_ham=len(ham),
        min_support=final_support,
    )
    guard_rules = [
        CandidateRule(
            rule_id=g.predicate_id,
            category="safe_guard",
            description=g.description,
            test=g.test,
            spam_bits=bits_from_indices(g.spam_hits, len(spam)),
            ham_bits=bits_from_indices(g.ham_hits, len(ham)),
            spam_count=g.spam_count(),
            ham_count=g.ham_count(),
            complexity_cost=g.test.cost(),
        )
        for g in g_preds
    ]

    restored_custom, enabled_custom_ids = _restore_custom_rules(
        config.custom_rules, spam, ham
    )
    active_custom = [
        r for r in restored_custom if r.rule_id in enabled_custom_ids
    ]
    covered_bits = empty_bitset(len(spam))
    for rule in active_custom:
        covered_bits |= rule.spam_bits
    covered_indices = frozenset(indices_from_bits(covered_bits, len(spam)))
    eff_opt_cfg = replace(
        opt_cfg,
        max_rules=max(0, opt_cfg.max_rules - len(active_custom)),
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
        covered_spam_indices=covered_indices,
        config=eff_opt_cfg,
    )
    active_ids = {r.rule_id for r in selected} | enabled_custom_ids

    return WorkbenchSession(
        spam=spam,
        ham=ham,
        capabilities=config.capabilities,
        candidates=candidates,
        selected_rules=selected,
        actions=actions,
        optimiser_config=opt_cfg,
        cv_summary=cv_summary,
        active_rule_ids=active_ids,
        leaked_spam_uids=set(config.leaked_spam_uids),
        guard_rules=guard_rules,
        custom_rules=restored_custom,
        user_features=list(config.user_features),
        fp_confirm_threshold=config.fp_confirm_threshold,
        self_addresses=self_addrs,
        trusted=trusted,
        pipeline_config=config,
    )


def rerun_cv_on_session(
    session: WorkbenchSession,
    *,
    user_features: list[UserSieveFeature] | None = None,
    progress_cb: StageProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> WorkbenchSession:
    """Re-run k-fold CV and induction on an already-loaded session corpus."""
    feats = (
        tuple(user_features)
        if user_features is not None
        else tuple(session.user_features)
    )
    base_cfg = session.pipeline_config or PipelineConfig(
        capabilities=session.capabilities,
        max_fp=session.optimiser_config.max_fp,
        max_rules=session.optimiser_config.max_rules,
    )
    from sieve_filter_generator.sieve.serialiser import serialise_test

    custom_specs = tuple(
        {
            "rule_id": r.rule_id,
            "description": r.description,
            "sieve_test": serialise_test(r.test),
            "enabled": r.rule_id in session.active_rule_ids,
        }
        for r in session.custom_rules
    )
    updated_cfg = replace(
        base_cfg,
        leaked_spam_uids=frozenset(session.leaked_spam_uids),
        user_features=feats,
        custom_rules=custom_specs,
        fp_confirm_threshold=session.fp_confirm_threshold,
    )

    active_to_full_ham = [
        idx
        for idx, m in enumerate(session.ham)
        if m.uid not in session.leaked_spam_uids
    ]
    active_ham = [session.ham[idx] for idx in active_to_full_ham]

    eff_min_support = max(
        1, min(updated_cfg.min_support, max(1, len(session.spam) // 2))
    )
    eff_min_support = (
        max(eff_min_support, int(round(0.005 * len(session.spam))))
        if len(session.spam) >= 600
        else eff_min_support
    )
    self_addrs = session.self_addresses or infer_self_addresses(session.ham)
    trusted = session.trusted or TrustedCorrespondents()

    cv_summary = run_cv(
        session.spam,
        active_ham,
        capabilities=session.capabilities,
        self_addrs=self_addrs,
        trusted=trusted,
        actions=session.actions,
        initial_min_support=eff_min_support,
        opt_cfg=session.optimiser_config,
        folds=updated_cfg.cv_folds,
        user_features=feats,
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
        spam=session.spam,
        ham=active_ham,
        capabilities=session.capabilities,
        self_addresses=self_addrs,
        trusted=trusted,
        min_support=final_support,
        user_features=feats,
    )
    s_preds, g_preds = mine_all_predicates(ctx)
    if len(active_to_full_ham) != len(session.ham):
        s_preds = _remap_ham_indices(s_preds, active_to_full_ham)
        g_preds = _remap_ham_indices(g_preds, active_to_full_ham)

    if progress_cb is not None:
        progress_cb("Synthesising rules & MILP", 0, 1)

    candidates = synthesise_candidates(
        s_preds,
        g_preds,
        n_spam=len(session.spam),
        n_ham=len(session.ham),
        min_support=final_support,
    )
    guard_rules = [
        CandidateRule(
            rule_id=g.predicate_id,
            category="safe_guard",
            description=g.description,
            test=g.test,
            spam_bits=bits_from_indices(g.spam_hits, len(session.spam)),
            ham_bits=bits_from_indices(g.ham_hits, len(session.ham)),
            spam_count=g.spam_count(),
            ham_count=g.ham_count(),
            complexity_cost=g.test.cost(),
        )
        for g in g_preds
    ]

    active_custom = [
        r for r in session.custom_rules if r.rule_id in session.active_rule_ids
    ]
    covered_bits = empty_bitset(len(session.spam))
    for rule in active_custom:
        covered_bits |= rule.spam_bits
    covered_indices = frozenset(
        indices_from_bits(covered_bits, len(session.spam))
    )
    eff_opt_cfg = replace(
        session.optimiser_config,
        max_rules=max(
            0, session.optimiser_config.max_rules - len(active_custom)
        ),
    )
    selected = solve_rule_selection(
        candidates,
        n_spam=len(session.spam),
        n_ham=len(session.ham),
        spam_weights=session._spam_weights,
        ignored_ham_indices=session._ignored_ham_indices(),
        covered_spam_indices=covered_indices,
        config=eff_opt_cfg,
    )
    active_ids = {r.rule_id for r in selected} | {
        r.rule_id for r in active_custom
    }

    return WorkbenchSession(
        spam=session.spam,
        ham=session.ham,
        capabilities=session.capabilities,
        candidates=candidates,
        selected_rules=selected,
        actions=session.actions,
        optimiser_config=session.optimiser_config,
        cv_summary=cv_summary,
        active_rule_ids=active_ids,
        leaked_spam_uids=set(session.leaked_spam_uids),
        confirmed_ham_uids=set(session.confirmed_ham_uids),
        guard_rules=guard_rules,
        custom_rules=list(session.custom_rules),
        user_features=list(feats),
        fp_confirm_threshold=session.fp_confirm_threshold,
        self_addresses=self_addrs,
        trusted=trusted,
        pipeline_config=updated_cfg,
    )
