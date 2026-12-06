"""UI-agnostic stateful workbench session for live rule toggling and triage."""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from sieve_filter_generator.ingest.normaliser import NormalisedMessage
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
    StopAction,
)
from sieve_filter_generator.sieve.capabilities import CapabilitySet
from sieve_filter_generator.sieve.serialiser import (
    OutputFormat,
    build_script,
    serialise_script,
)


@dataclass(frozen=True, slots=True)
class RuleMetrics:
    """Live per-rule coverage and exclusivity metrics."""

    rule: CandidateRule
    enabled: bool
    spam_hits: int
    exclusive_spam_hits: int
    ham_fp_hits: int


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
    _spam_weights: np.ndarray = field(init=False, repr=False)
    _ham_uid_to_idx: dict[str, int] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not self.active_rule_ids:
            self.active_rule_ids = {r.rule_id for r in self.selected_rules}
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

    def active_rules(self) -> list[CandidateRule]:
        """Return currently enabled rules in display order."""
        return [
            r for r in self.selected_rules if r.rule_id in self.active_rule_ids
        ]

    def toggle_rule(self, rule_id: str, enabled: bool) -> None:
        """Enable or disable *rule_id* in the active set."""
        if enabled:
            self.active_rule_ids.add(rule_id)
        else:
            self.active_rule_ids.discard(rule_id)

    def enable_all(self) -> None:
        """Enable every rule in ``selected_rules``."""
        self.active_rule_ids = {r.rule_id for r in self.selected_rules}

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

    def _resolve_selected(self) -> None:
        new_selected = solve_rule_selection(
            self.candidates,
            n_spam=len(self.spam),
            n_ham=len(self.ham),
            spam_weights=self._spam_weights,
            ignored_ham_indices=self._ignored_ham_indices(),
            config=self.optimiser_config,
        )
        self.selected_rules = new_selected
        self.active_rule_ids = {r.rule_id for r in new_selected}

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
        for rule in self.selected_rules:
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
