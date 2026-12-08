"""UI-agnostic stateful workbench session for live rule toggling and triage."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from uuid import uuid4

import numpy as np

from sieve_filter_generator.features.base import (
    CandidatePredicate,
    MiningContext,
)
from sieve_filter_generator.features.user_features import (
    UserSieveFeature,
    mine_user_feature_predicates,
)
from sieve_filter_generator.ingest.hygiene import (
    SelfAddresses,
    TrustedCorrespondents,
)
from sieve_filter_generator.ingest.normaliser import (
    CorpusLabel,
    NormalisedMessage,
)
from sieve_filter_generator.learner.conjunctions import synthesise_candidates
from sieve_filter_generator.learner.matrix import (
    Bitset,
    CandidateRule,
    bits_from_indices,
    bitset_popcount,
    empty_bitset,
    indices_from_bits,
)
from sieve_filter_generator.learner.optimiser import (
    OptimiserConfig,
    compute_campaign_weights,
    solve_rule_selection,
)
from sieve_filter_generator.learner.triage import NearMissItem, find_near_misses
from sieve_filter_generator.sieve.ast import (
    AddFlagAction,
    DiscardAction,
    FileIntoAction,
    KeepAction,
    SieveAction,
    SieveScript,
    SieveTest,
    StopAction,
)
from sieve_filter_generator.sieve.capabilities import CapabilitySet
from sieve_filter_generator.sieve.serialiser import (
    OutputFormat,
    build_script,
    serialise_script,
)
from sieve_filter_generator.sieve.simulator import (
    ScriptExecutionTrace,
    TestExplanation,
    evaluate_test,
    explain_script,
    explain_test,
)

if TYPE_CHECKING:
    from sieve_filter_generator.learner.validator import PipelineConfig


@dataclass(frozen=True, slots=True)
class RuleMetrics:
    """Live per-rule coverage and exclusivity metrics."""

    rule: CandidateRule
    enabled: bool
    spam_hits: int
    exclusive_spam_hits: int
    ham_fp_hits: int


@dataclass(frozen=True, slots=True)
class RuleMatchAttribution:
    """Per-rule evaluation outcome and evidence for a single message."""

    rule: CandidateRule
    enabled: bool
    simulator_matched: bool
    bitset_matched: bool | None
    drift: bool
    explanation: TestExplanation


@dataclass(frozen=True, slots=True)
class SessionSummary:
    """Aggregate live metrics for the current active rule set."""

    caught_spam: int
    total_spam: int
    ham_fp: int
    total_ham: int
    active_rule_count: int
    standard_bytes: int
    roundcube_bytes: int

    @property
    def spam_recall(self) -> float:
        return self.caught_spam / self.total_spam if self.total_spam else 0.0


@dataclass(slots=True)
class CrossValidationSummary:
    """Out-of-sample cross-validation metrics."""

    folds: int
    mean_recall: float
    pooled_recall: float
    total_val_fp: int
    val_ham_count: int
    tuned_min_support: int


def build_actions(
    *,
    action_kind: str = "fileinto",
    target_folder: str = "Junk",
    mark_read: bool = False,
    capabilities: CapabilitySet | None = None,
) -> tuple[SieveAction, ...]:
    """Construct the Sieve action sequence for matched spam."""
    actions: list[SieveAction] = []
    if mark_read and (capabilities is None or capabilities.has("imap4flags")):
        actions.append(AddFlagAction(flags=("\\Seen",)))
    if action_kind == "fileinto":
        actions.append(FileIntoAction(mailbox=target_folder))
    elif action_kind == "discard":
        actions.append(DiscardAction())
    elif action_kind == "keep":
        actions.append(KeepAction())
    else:
        raise ValueError(f"Unsupported action kind: {action_kind}")
    actions.append(StopAction())
    return tuple(actions)


@dataclass(slots=True)
class WorkbenchSession:
    """Stateful session backing both CLI reporting and the PySide6 GUI."""

    spam: list[NormalisedMessage]
    ham: list[NormalisedMessage]
    capabilities: CapabilitySet
    candidates: list[CandidateRule]
    selected_rules: list[CandidateRule]
    actions: tuple[SieveAction, ...]
    optimiser_config: OptimiserConfig
    cv_summary: CrossValidationSummary | None = None
    active_rule_ids: set[str] = field(default_factory=set)
    leaked_spam_uids: set[str] = field(default_factory=set)
    confirmed_ham_uids: set[str] = field(default_factory=set)
    guard_rules: list[CandidateRule] = field(default_factory=list)
    custom_rules: list[CandidateRule] = field(default_factory=list)
    user_features: list[UserSieveFeature] = field(default_factory=list)
    fp_confirm_threshold: int | None = None
    self_addresses: SelfAddresses | None = None
    trusted: TrustedCorrespondents | None = None
    pipeline_config: PipelineConfig | None = None
    _spam_weights: np.ndarray = field(init=False, repr=False)
    _ham_uid_to_idx: dict[str, int] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not self.active_rule_ids:
            self.active_rule_ids = {
                r.rule_id for r in self.all_display_rules()
            }
        self._spam_weights = compute_campaign_weights(self.spam)
        self._ham_uid_to_idx = {
            msg.uid: idx for idx, msg in enumerate(self.ham)
        }

    def _ignored_ham_indices(self) -> frozenset[int]:
        return frozenset(
            self._ham_uid_to_idx[uid]
            for uid in self.leaked_spam_uids
            if uid in self._ham_uid_to_idx
        )

    def _confirmed_ham_indices(self) -> frozenset[int]:
        return frozenset(
            self._ham_uid_to_idx[uid]
            for uid in self.confirmed_ham_uids
            if uid in self._ham_uid_to_idx
        )

    def _active_ham_mask(self) -> Bitset:
        n_ham = len(self.ham)
        active = frozenset(range(n_ham)) - self._ignored_ham_indices()
        return bits_from_indices(active, n_ham)

    def effective_fp_confirm_threshold(self) -> int:
        """Return max ham FPs allowed before showing a confirmation prompt."""
        if self.fp_confirm_threshold is not None:
            return self.fp_confirm_threshold
        return self.optimiser_config.max_fp

    def all_display_rules(self) -> list[CandidateRule]:
        """Return selected induced rules followed by custom rules."""
        return [*self.selected_rules, *self.custom_rules]

    def active_rules(self) -> list[CandidateRule]:
        """Return currently enabled rules in display order."""
        return [
            r
            for r in self.all_display_rules()
            if r.rule_id in self.active_rule_ids
        ]

    def escaped_spam_indices(self) -> tuple[int, ...]:
        """Return indices of spam messages not caught by active rules."""
        n_spam = len(self.spam)
        if n_spam == 0:
            return ()
        s_mask, _ = self.combined_masks()
        all_bits = bits_from_indices(set(range(n_spam)), n_spam)
        return indices_from_bits(all_bits & ~s_mask, n_spam)

    def toggle_rule(self, rule_id: str, enabled: bool) -> None:
        """Enable or disable *rule_id* in the active set."""
        if enabled:
            self.active_rule_ids.add(rule_id)
        else:
            self.active_rule_ids.discard(rule_id)

    def enable_all(self) -> None:
        """Enable every rule in ``selected_rules`` and ``custom_rules``."""
        self.active_rule_ids = {r.rule_id for r in self.all_display_rules()}

    def prune_zero_exclusive(self) -> int:
        """Disable active rules that contribute zero exclusive spam hits."""
        removed = 0
        for row in self.rule_rows():
            if row.enabled and row.exclusive_spam_hits == 0:
                self.active_rule_ids.discard(row.rule.rule_id)
                removed += 1
        return removed

    def mark_leaked_spam(self, ham_uid: str) -> None:
        """Ignore a leaked-spam ham message locally and re-solve MILP."""
        self.leaked_spam_uids.add(ham_uid)
        self.confirmed_ham_uids.discard(ham_uid)
        self._resolve_selected()

    def confirm_valid_ham(self, ham_uid: str) -> None:
        """Confirm a blocking message as valid ham (suppresses near-misses)."""
        self.confirmed_ham_uids.add(ham_uid)
        self.leaked_spam_uids.discard(ham_uid)

    def _build_custom_candidate(
        self,
        test: SieveTest,
        description: str,
        rule_id: str,
    ) -> CandidateRule:
        s_hits = {
            i
            for i, msg in enumerate(self.spam)
            if evaluate_test(test, msg.to_sieve_view())
        }
        h_hits = {
            i
            for i, msg in enumerate(self.ham)
            if evaluate_test(test, msg.to_sieve_view())
        }
        return CandidateRule(
            rule_id=rule_id,
            category="custom",
            description=description,
            test=test,
            spam_bits=bits_from_indices(s_hits, len(self.spam)),
            ham_bits=bits_from_indices(h_hits, len(self.ham)),
            spam_count=len(s_hits),
            ham_count=len(h_hits),
            complexity_cost=test.cost(),
            depth=1,
            is_custom=True,
        )

    def add_custom_rule(
        self,
        test: SieveTest,
        description: str,
        *,
        rule_id: str | None = None,
        enabled: bool = True,
    ) -> CandidateRule:
        """Add a user-crafted custom rule without rearranging MILP rules."""
        rid = rule_id or f"custom:{uuid4().hex[:8]}"
        rule = self._build_custom_candidate(test, description, rid)
        self.custom_rules.append(rule)
        if enabled:
            self.active_rule_ids.add(rid)
        return rule

    def update_custom_rule(
        self,
        rule_id: str,
        test: SieveTest,
        description: str,
    ) -> CandidateRule:
        """Replace an existing custom rule's test and description."""
        updated = self._build_custom_candidate(test, description, rule_id)
        for idx, existing in enumerate(self.custom_rules):
            if existing.rule_id == rule_id:
                self.custom_rules[idx] = updated
                return updated
        raise KeyError(f"Custom rule not found: {rule_id}")

    def remove_custom_rule(self, rule_id: str) -> bool:
        """Delete a custom rule and re-solve MILP to restore coverage."""
        before = len(self.custom_rules)
        self.custom_rules = [
            r for r in self.custom_rules if r.rule_id != rule_id
        ]
        if len(self.custom_rules) == before:
            return False
        self.active_rule_ids.discard(rule_id)
        self._resolve_selected()
        return True

    def reoptimise_rules(self) -> None:
        """Re-solve MILP over uncovered spam using remaining rule budget."""
        self._resolve_selected()

    def apply_user_features(self, features: list[UserSieveFeature]) -> None:
        """Update user features, mine predicates, and re-solve MILP."""
        self.user_features = list(features)
        ctx = MiningContext(
            spam=self.spam,
            ham=self.ham,
            capabilities=self.capabilities,
            self_addresses=self.self_addresses or SelfAddresses(),
            trusted=self.trusted or TrustedCorrespondents(),
            min_support=1,
            user_features=tuple(self.user_features),
        )
        new_spam_preds, new_guard_preds = mine_user_feature_predicates(ctx)

        # Strip prior user-feature candidates and guards before merging.
        base_cands = [
            c
            for c in self.candidates
            if not (
                c.rule_id.startswith("user_feat:")
                or "user_feat:" in c.rule_id
                or "user_guard:" in c.rule_id
            )
        ]
        base_guards = [
            g
            for g in self.guard_rules
            if not g.rule_id.startswith("user_guard:")
        ]

        # Reconstruct guard CandidatePredicates from existing guard_rules.
        n_spam = len(self.spam)
        n_ham = len(self.ham)
        existing_guard_preds = [
            CandidatePredicate(
                predicate_id=g.rule_id,
                category="safe_guard",
                description=g.description,
                test=g.test,
                spam_hits=frozenset(indices_from_bits(g.spam_bits, n_spam)),
                ham_hits=frozenset(indices_from_bits(g.ham_bits, n_ham)),
                is_safe_guard=True,
            )
            for g in base_guards
        ]
        existing_atomic_preds = [
            CandidatePredicate(
                predicate_id=c.rule_id,
                category="domain",
                description=c.description,
                test=c.test,
                spam_hits=frozenset(indices_from_bits(c.spam_bits, n_spam)),
                ham_hits=frozenset(indices_from_bits(c.ham_bits, n_ham)),
            )
            for c in base_cands
            if c.depth == 1
        ]

        synthesised = synthesise_candidates(
            new_spam_preds + existing_atomic_preds[:60],
            new_guard_preds + existing_guard_preds,
            n_spam=n_spam,
            n_ham=n_ham,
            min_support=max(1, self.optimiser_config.max_fp + 1)
            if self.pipeline_config is None
            else self.pipeline_config.min_support,
        )

        merged: dict[str, CandidateRule] = {c.rule_id: c for c in base_cands}
        for rule in synthesised:
            if (
                rule.rule_id.startswith("user_feat:")
                or "user_feat:" in rule.rule_id
                or "user_guard:" in rule.rule_id
            ):
                merged[rule.rule_id] = rule

        new_guard_rules = [
            CandidateRule(
                rule_id=g.predicate_id,
                category="safe_guard",
                description=g.description,
                test=g.test,
                spam_bits=bits_from_indices(g.spam_hits, n_spam),
                ham_bits=bits_from_indices(g.ham_hits, n_ham),
                spam_count=g.spam_count(),
                ham_count=g.ham_count(),
                complexity_cost=g.test.cost(),
            )
            for g in new_guard_preds
        ]
        self.candidates = list(merged.values())
        self.guard_rules = base_guards + new_guard_rules
        self._resolve_selected()

    def _resolve_selected(self) -> None:
        active_custom = [
            r for r in self.custom_rules if r.rule_id in self.active_rule_ids
        ]
        covered_bits = empty_bitset(len(self.spam))
        for rule in active_custom:
            covered_bits |= rule.spam_bits
        covered_indices = frozenset(
            indices_from_bits(covered_bits, len(self.spam))
        )
        eff_cfg = OptimiserConfig(
            max_fp=self.optimiser_config.max_fp,
            max_rules=max(
                0, self.optimiser_config.max_rules - len(active_custom)
            ),
            fp_penalty=self.optimiser_config.fp_penalty,
            complexity_penalty=self.optimiser_config.complexity_penalty,
            time_limit_seconds=self.optimiser_config.time_limit_seconds,
        )
        new_selected = solve_rule_selection(
            self.candidates,
            n_spam=len(self.spam),
            n_ham=len(self.ham),
            spam_weights=self._spam_weights,
            ignored_ham_indices=self._ignored_ham_indices(),
            covered_spam_indices=covered_indices,
            config=eff_cfg,
        )
        self.selected_rules = new_selected
        self.active_rule_ids = {r.rule_id for r in new_selected} | {
            r.rule_id for r in active_custom
        }

    def combined_masks(self) -> tuple[Bitset, Bitset]:
        """Return (caught_spam_bits, fp_ham_bits) for active rules."""
        n_spam = len(self.spam)
        n_ham = len(self.ham)
        s_mask = empty_bitset(n_spam)
        h_mask = empty_bitset(n_ham)
        active_ham = self._active_ham_mask()
        for rule in self.active_rules():
            s_mask |= rule.spam_bits
            h_mask |= rule.ham_bits & active_ham
        return s_mask, h_mask

    def rule_rows(self) -> list[RuleMetrics]:
        """Compute live total, exclusive, and FP counts for each rule."""
        n_spam = len(self.spam)
        active_ham = self._active_ham_mask()
        active_list = self.active_rules()
        rows: list[RuleMetrics] = []
        for rule in self.all_display_rules():
            enabled = rule.rule_id in self.active_rule_ids
            if enabled:
                others = empty_bitset(n_spam)
                for other in active_list:
                    if other.rule_id != rule.rule_id:
                        others |= other.spam_bits
                excl = bitset_popcount(rule.spam_bits & ~others)
            else:
                excl = 0
            fp_cnt = bitset_popcount(rule.ham_bits & active_ham)
            rows.append(
                RuleMetrics(
                    rule=rule,
                    enabled=enabled,
                    spam_hits=rule.spam_count,
                    exclusive_spam_hits=excl,
                    ham_fp_hits=fp_cnt,
                )
            )
        return rows

    def near_misses(self) -> list[NearMissItem]:
        """Return high-recall candidate rules blocked by 1-2 untrusted ham."""
        s_mask, _ = self.combined_masks()
        return find_near_misses(
            self.candidates,
            active_spam_mask=s_mask,
            ham_messages=self.ham,
            ignored_ham_indices=self._ignored_ham_indices(),
            confirmed_ham_indices=self._confirmed_ham_indices(),
        )

    def matched_indices_for_rule(
        self, rule: CandidateRule
    ) -> tuple[tuple[int, ...], tuple[int, ...]]:
        """Return (spam_indices, ham_indices) matched by *rule*."""
        s_idx = indices_from_bits(rule.spam_bits, len(self.spam))
        h_idx = indices_from_bits(
            rule.ham_bits & self._active_ham_mask(), len(self.ham)
        )
        return s_idx, h_idx

    def build_sieve_script(
        self, output_format: OutputFormat = "standard"
    ) -> SieveScript:
        """Build the SieveScript AST for currently active rules."""
        tests = tuple(rule.test for rule in self.active_rules())
        return build_script(
            tests,
            self.actions,
            output_format=output_format,
            capabilities=self.capabilities,
        )

    def serialise(self, output_format: OutputFormat = "standard") -> str:
        """Serialise the active SieveScript into RFC 5228 text."""
        script = self.build_sieve_script(output_format=output_format)
        return serialise_script(script, output_format=output_format)

    def summary(self) -> SessionSummary:
        """Compute live aggregate summary metrics."""
        s_mask, h_mask = self.combined_masks()
        std_text = self.serialise("standard")
        rc_text = self.serialise("roundcube")
        return SessionSummary(
            caught_spam=bitset_popcount(s_mask),
            total_spam=len(self.spam),
            ham_fp=bitset_popcount(h_mask),
            total_ham=len(self.ham) - len(self._ignored_ham_indices()),
            active_rule_count=len(self.active_rules()),
            standard_bytes=len(std_text.encode("utf-8")),
            roundcube_bytes=len(rc_text.encode("utf-8")),
        )

    @staticmethod
    def _bitset_has_index(bits: Bitset, index: int) -> bool:
        word_idx = index >> 6
        if word_idx < 0 or word_idx >= int(bits.size):
            return False
        mask = np.uint64(1 << (index & 63))
        return bool(bits[word_idx] & mask)

    def explain_message(
        self,
        msg: NormalisedMessage,
        *,
        corpus_label: CorpusLabel | None = None,
        corpus_index: int | None = None,
        include_inactive: bool = False,
    ) -> list[RuleMatchAttribution]:
        """Return per-rule match explanations for *msg*."""
        view = msg.to_sieve_view()
        rules = (
            self.all_display_rules()
            if include_inactive
            else self.active_rules()
        )
        out: list[RuleMatchAttribution] = []
        for rule in rules:
            enabled = rule.rule_id in self.active_rule_ids
            expl = explain_test(rule.test, view)
            bitset_hit: bool | None = None
            if corpus_index is not None and corpus_label is not None:
                bits = (
                    rule.spam_bits
                    if corpus_label == "spam"
                    else rule.ham_bits
                )
                bitset_hit = self._bitset_has_index(bits, corpus_index)
            drift = bitset_hit is not None and bitset_hit != expl.matched
            out.append(
                RuleMatchAttribution(
                    rule=rule,
                    enabled=enabled,
                    simulator_matched=expl.matched,
                    bitset_matched=bitset_hit,
                    drift=drift,
                    explanation=expl,
                )
            )
        return out

    def explain_script_for_message(
        self,
        msg: NormalisedMessage,
        *,
        output_format: OutputFormat = "roundcube",
    ) -> ScriptExecutionTrace:
        """Trace the compiled SieveScript against *msg*."""
        script = self.build_sieve_script(output_format=output_format)
        return explain_script(script, msg.to_sieve_view())
