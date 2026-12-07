"""Interactive rule evaluation, safety linting, and FP remediation."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from sieve_filter_generator.learner.escaped import extract_signals_for_selection
from sieve_filter_generator.sieve.ast import (
    AddressTest,
    AllOfTest,
    AnyOfTest,
    BodyTest,
    EnvelopeTest,
    HeaderTest,
    NotTest,
    SieveTest,
)
from sieve_filter_generator.sieve.simulator import evaluate_test

if TYPE_CHECKING:
    from sieve_filter_generator.session import WorkbenchSession

_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*]")


@dataclass(frozen=True, slots=True)
class RuleEvaluationReport:
    """Live simulation results and safety diagnostics for a draft SieveTest."""

    test: SieveTest
    newly_caught_escaped: tuple[int, ...]
    total_spam_hits: tuple[int, ...]
    ham_fp_indices: tuple[int, ...]
    trusted_correspondent_fp_indices: tuple[int, ...]
    confirmed_ham_fp_indices: tuple[int, ...]
    required_capabilities: frozenset[str]
    missing_capabilities: frozenset[str]
    warnings: tuple[str, ...]
    has_unguarded_numeric_score: bool = False


@dataclass(frozen=True, slots=True)
class FpFixSuggestion:
    """Actionable remediation to eliminate or reduce ham false positives."""

    kind: Literal["and_predicate", "and_not_guard", "ignore_leaked_spam"]
    description: str
    new_test: SieveTest | None
    leaked_ham_uid: str
    resulting_escaped_gain: int
    resulting_ham_fp: int


def _iter_atomic_tests(test: SieveTest) -> list[SieveTest]:
    if isinstance(test, (AllOfTest, AnyOfTest)):
        out: list[SieveTest] = []
        for child in test.tests:
            out.extend(_iter_atomic_tests(child))
        return out
    if isinstance(test, NotTest):
        return _iter_atomic_tests(test.test)
    return [test]


def _has_negative_guard_for(
    allof_test: AllOfTest, header_names: tuple[str, ...]
) -> bool:
    low_targets = {h.lower() for h in header_names}
    for child in allof_test.tests:
        if isinstance(child, NotTest) and isinstance(child.test, HeaderTest):
            ht = child.test
            if (
                ht.match_type == "matches"
                and "-*" in ht.keys
                and any(h.lower() in low_targets for h in ht.headers)
            ):
                return True
    return False


def _has_unguarded_ascii_numeric(
    test: SieveTest, enclosing_allof: AllOfTest | None = None
) -> HeaderTest | None:
    if isinstance(test, AllOfTest):
        for child in test.tests:
            found = _has_unguarded_ascii_numeric(child, enclosing_allof=test)
            if found is not None:
                return found
        return None
    if isinstance(test, AnyOfTest):
        for child in test.tests:
            found = _has_unguarded_ascii_numeric(child, enclosing_allof=None)
            if found is not None:
                return found
        return None
    if isinstance(test, NotTest):
        return _has_unguarded_ascii_numeric(test.test, enclosing_allof=None)
    if (
        isinstance(test, HeaderTest)
        and test.comparator == "i;ascii-numeric"
        and test.match_type == "value"
    ):
        if enclosing_allof is not None and _has_negative_guard_for(
            enclosing_allof, test.headers
        ):
            return None
        return test
    return None


def add_ascii_numeric_guard(test: SieveTest) -> SieveTest:
    """Wrap unguarded i;ascii-numeric HeaderTests with a '-*' negation guard."""
    unguarded = _has_unguarded_ascii_numeric(test)
    if unguarded is None:
        return test
    guard = NotTest(
        HeaderTest(
            headers=unguarded.headers,
            keys=("-*",),
            match_type="matches",
        )
    )
    if isinstance(test, AllOfTest):
        return AllOfTest(tests=(guard, *test.tests))
    return AllOfTest(tests=(guard, test))


def _has_roundcube_incompatible_nesting(test: SieveTest) -> bool:
    if isinstance(test, AllOfTest):
        return any(
            isinstance(c, (AllOfTest, AnyOfTest)) for c in test.tests
        )
    if isinstance(test, AnyOfTest):
        return any(
            isinstance(c, (AllOfTest, AnyOfTest)) for c in test.tests
        )
    if isinstance(test, NotTest):
        return isinstance(test.test, (AllOfTest, AnyOfTest, NotTest))
    return False


def validate_test_safety(test: SieveTest) -> tuple[list[str], bool]:
    """Return (warnings, has_unguarded_numeric_score) for *test*."""
    warnings: list[str] = []
    unguarded = _has_unguarded_ascii_numeric(test)
    has_num_trap = unguarded is not None
    if unguarded is not None:
        hdrs = ", ".join(unguarded.headers)
        warnings.append(
            f"RFC 4790 i;ascii-numeric trap on {hdrs}: negative scores "
            "compare greater than positive numbers without a 'not header "
            ":matches \"-*\"' guard."
        )

    for node in _iter_atomic_tests(test):
        if isinstance(node, (HeaderTest, AddressTest, EnvelopeTest, BodyTest)):
            for key in node.keys:
                if node.match_type == "contains" and key == "":
                    warnings.append(
                        "Empty ':contains \"\"' pattern matches every message."
                    )
                elif node.match_type == "matches" and key == "*":
                    warnings.append(
                        "Wildcard ':matches \"*\"' matches every message."
                    )
                elif node.match_type == "regex":
                    try:
                        re.compile(key)
                    except re.error as exc:
                        warnings.append(f"Invalid :regex {key!r}: {exc}")
                    if _NESTED_QUANTIFIER_RE.search(key):
                        warnings.append(
                            f"Regex {key!r} contains nested quantifiers "
                            "that may cause slow backtracking."
                        )

    if _has_roundcube_incompatible_nesting(test):
        warnings.append(
            "Nested allof/anyof logic works in Standard Sieve but may not "
            "be editable in Roundcube's visual builder."
        )

    return warnings, has_num_trap


def evaluate_draft_rule(
    session: WorkbenchSession,
    test: SieveTest,
) -> RuleEvaluationReport:
    """Evaluate *test* via the RFC 5228 simulator against the session."""
    warnings, has_num_trap = validate_test_safety(test)
    req_caps = test.required_capabilities()
    missing_caps = frozenset(
        cap for cap in req_caps if not session.capabilities.has(cap)
    )
    if missing_caps:
        joined = ", ".join(sorted(missing_caps))
        warnings.append(f"Requires disabled extension(s): {joined}")

    # Only run simulator evaluation if regexes compile cleanly.
    regex_invalid = any(w.startswith("Invalid :regex") for w in warnings)
    if regex_invalid:
        return RuleEvaluationReport(
            test=test,
            newly_caught_escaped=(),
            total_spam_hits=(),
            ham_fp_indices=(),
            trusted_correspondent_fp_indices=(),
            confirmed_ham_fp_indices=(),
            required_capabilities=req_caps,
            missing_capabilities=missing_caps,
            warnings=tuple(warnings),
            has_unguarded_numeric_score=has_num_trap,
        )

    escaped_set = set(session.escaped_spam_indices())
    spam_hits: list[int] = []
    new_escaped: list[int] = []
    for idx, msg in enumerate(session.spam):
        if evaluate_test(test, msg.to_sieve_view()):
            spam_hits.append(idx)
            if idx in escaped_set:
                new_escaped.append(idx)

    ignored = session._ignored_ham_indices()
    confirmed = session._confirmed_ham_indices()
    ham_fps: list[int] = []
    trusted_fps: list[int] = []
    confirmed_fps: list[int] = []

    for idx, msg in enumerate(session.ham):
        if idx in ignored:
            continue
        if evaluate_test(test, msg.to_sieve_view()):
            ham_fps.append(idx)
            if msg.is_trusted_correspondent:
                trusted_fps.append(idx)
            if idx in confirmed:
                confirmed_fps.append(idx)

    if trusted_fps:
        warnings.append(
            f"Matches {len(trusted_fps)} Trusted Sent Correspondent(s)!"
        )

    return RuleEvaluationReport(
        test=test,
        newly_caught_escaped=tuple(new_escaped),
        total_spam_hits=tuple(spam_hits),
        ham_fp_indices=tuple(ham_fps),
        trusted_correspondent_fp_indices=tuple(trusted_fps),
        confirmed_ham_fp_indices=tuple(confirmed_fps),
        required_capabilities=req_caps,
        missing_capabilities=missing_caps,
        warnings=tuple(warnings),
        has_unguarded_numeric_score=has_num_trap,
    )


def _flatten_allof(tests: tuple[SieveTest, ...]) -> AllOfTest:
    flat: list[SieveTest] = []
    for child in tests:
        if isinstance(child, AllOfTest):
            flat.extend(child.tests)
        else:
            flat.append(child)
    return AllOfTest(tests=tuple(flat))


def suggest_fp_fixes(
    session: WorkbenchSession,
    report: RuleEvaluationReport,
    *,
    target_spam_indices: Sequence[int] | None = None,
    max_fixes: int = 12,
) -> list[FpFixSuggestion]:
    """Suggest AND, AND NOT, and leaked-spam fixes when a draft hits ham."""
    if not report.ham_fp_indices:
        return []

    fp_views = [
        (idx, session.ham[idx].to_sieve_view())
        for idx in report.ham_fp_indices
    ]
    esc_indices = list(
        target_spam_indices
        if target_spam_indices
        else (report.newly_caught_escaped or report.total_spam_hits)
    )
    esc_views = [
        session.spam[idx].to_sieve_view()
        for idx in esc_indices
        if 0 <= idx < len(session.spam)
    ]

    suggestions: list[FpFixSuggestion] = []

    # 1. Narrow with AND <signal> extracted from the target spam messages.
    if esc_indices:
        signals = extract_signals_for_selection(
            session, esc_indices[:10], max_signals=25
        )
        for sig in signals:
            if sig.test == report.test:
                continue
            rem_fp = sum(
                1 for _, v in fp_views if evaluate_test(sig.test, v)
            )
            if rem_fp >= len(fp_views):
                continue
            kept_esc = sum(
                1 for v in esc_views if evaluate_test(sig.test, v)
            )
            if kept_esc == 0:
                continue
            combined = _flatten_allof((report.test, sig.test))
            suggestions.append(
                FpFixSuggestion(
                    kind="and_predicate",
                    description=f"AND {sig.description}",
                    new_test=combined,
                    leaked_ham_uid="",
                    resulting_escaped_gain=kept_esc,
                    resulting_ham_fp=rem_fp,
                )
            )

    # 2. Add safe AND NOT <guard> from session.guard_rules.
    for guard in session.guard_rules:
        if not session.capabilities.has_all(guard.test.required_capabilities()):
            continue
        rem_fp = sum(
            1 for _, v in fp_views if not evaluate_test(guard.test, v)
        )
        if rem_fp >= len(fp_views):
            continue
        kept_esc = sum(
            1 for v in esc_views if not evaluate_test(guard.test, v)
        )
        if kept_esc == 0:
            continue
        combined = _flatten_allof((report.test, NotTest(guard.test)))
        suggestions.append(
            FpFixSuggestion(
                kind="and_not_guard",
                description=f"AND NOT ({guard.description})",
                new_test=combined,
                leaked_ham_uid="",
                resulting_escaped_gain=kept_esc,
                resulting_ham_fp=rem_fp,
            )
        )

    suggestions.sort(
        key=lambda s: (
            s.resulting_ham_fp == 0,
            -s.resulting_ham_fp,
            s.resulting_escaped_gain,
        ),
        reverse=True,
    )

    # 3. Untrusted, unconfirmed INBOX blockers can be flagged as leaked spam.
    confirmed = session._confirmed_ham_indices()
    leaked_suggestions: list[FpFixSuggestion] = []
    for idx in report.ham_fp_indices:
        msg = session.ham[idx]
        if msg.is_trusted_correspondent or idx in confirmed:
            continue
        subj = msg.subject() or "(no subject)"
        leaked_suggestions.append(
            FpFixSuggestion(
                kind="ignore_leaked_spam",
                description=f"Ignore leaked spam: {subj[:50]}",
                new_test=None,
                leaked_ham_uid=msg.uid,
                resulting_escaped_gain=len(report.newly_caught_escaped),
                resulting_ham_fp=max(0, len(fp_views) - 1),
            )
        )

    combined_out = suggestions[: max(1, max_fixes - len(leaked_suggestions))]
    combined_out.extend(leaked_suggestions[:4])
    return combined_out[:max_fixes]
