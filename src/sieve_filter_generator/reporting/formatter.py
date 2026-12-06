"""Human-readable audit summaries and Roundcube visual-builder guide."""

from __future__ import annotations

from dataclasses import dataclass

from sieve_filter_generator.reporting.analyser import SimulationAudit
from sieve_filter_generator.session import WorkbenchSession
from sieve_filter_generator.sieve.ast import (
    AddressTest,
    AllOfTest,
    AnyOfTest,
    BodyTest,
    ExistsTest,
    HeaderTest,
    NotTest,
    SieveScript,
    SieveTest,
    SizeTest,
)


@dataclass(frozen=True, slots=True)
class VisualGuideRow:
    """Single condition row for manual entry in Roundcube's visual builder."""

    rule_name: str
    logic: str
    field: str
    operator: str
    pattern: str


_OP_LABELS: dict[str, str] = {
    "is": "is equal to",
    "contains": "contains",
    "matches": "matches expression",
    "regex": "matches regular expression",
    "value": "value comparison",
    "count": "count comparison",
}


def _describe_leaf(
    rule_name: str,
    logic: str,
    test: SieveTest,
    negated: bool = False,
) -> list[VisualGuideRow]:
    if isinstance(test, NotTest):
        return _describe_leaf(rule_name, logic, test.test, negated=not negated)

    prefix = "not " if negated else ""
    if isinstance(test, HeaderTest):
        op = prefix + _OP_LABELS.get(test.match_type, test.match_type)
        if test.relational_op:
            op = f"{op} ({test.relational_op})"
        return [
            VisualGuideRow(
                rule_name=rule_name,
                logic=logic,
                field="/".join(test.headers),
                operator=op,
                pattern=", ".join(test.keys),
            )
        ]
    if isinstance(test, AddressTest):
        op = prefix + _OP_LABELS.get(test.match_type, test.match_type)
        return [
            VisualGuideRow(
                rule_name=rule_name,
                logic=logic,
                field=f"{'/'.join(test.headers)} ({test.address_part})",
                operator=op,
                pattern=", ".join(test.keys),
            )
        ]
    if isinstance(test, BodyTest):
        op = prefix + _OP_LABELS.get(test.match_type, test.match_type)
        return [
            VisualGuideRow(
                rule_name=rule_name,
                logic=logic,
                field=f"Body ({test.transform})",
                operator=op,
                pattern=", ".join(test.keys),
            )
        ]
    if isinstance(test, ExistsTest):
        return [
            VisualGuideRow(
                rule_name=rule_name,
                logic=logic,
                field="/".join(test.headers),
                operator="does not exist" if negated else "exists",
                pattern="-",
            )
        ]
    if isinstance(test, SizeTest):
        return [
            VisualGuideRow(
                rule_name=rule_name,
                logic=logic,
                field="Size",
                operator="over" if test.over else "under",
                pattern=f"{test.limit_bytes} bytes",
            )
        ]
    return []


def build_visual_guide_rows(script: SieveScript) -> list[VisualGuideRow]:
    """Flatten a SieveScript into Roundcube visual-builder rows."""
    rows: list[VisualGuideRow] = []
    for rule in script.rules:
        test = rule.test
        if isinstance(test, AnyOfTest):
            for child in test.tests:
                if isinstance(child, AllOfTest):
                    for sub in child.tests:
                        rows.extend(
                            _describe_leaf(f"{rule.name} (sub)", "all", sub)
                        )
                else:
                    rows.extend(_describe_leaf(rule.name, "any", child))
        elif isinstance(test, AllOfTest):
            for child in test.tests:
                rows.extend(_describe_leaf(rule.name, "all", child))
        else:
            rows.extend(_describe_leaf(rule.name, "any", test))
    return rows


def format_visual_guide(script: SieveScript) -> str:
    """Format Roundcube visual-builder steps as plain text."""
    rows = build_visual_guide_rows(script)
    if not rows:
        return "No active rules to display.\n"
    lines = ["Roundcube Visual Rule Builder Guide", "=" * 35]
    cur_rule = ""
    for row in rows:
        if row.rule_name != cur_rule:
            cur_rule = row.rule_name
            lines.append(f"\n[{cur_rule}] (matching {row.logic})")
        lines.append(f"  - {row.field} | {row.operator} | {row.pattern}")
    return "\n".join(lines) + "\n"


def format_audit_report(
    session: WorkbenchSession,
    audit: SimulationAudit,
) -> str:
    """Format a concise evaluation report for stderr output."""
    summary = session.summary()
    lines = [
        "=== Sieve Filter Generator Audit ===",
        f"Spam corpus: {audit.caught_spam}/{audit.total_spam} caught "
        f"({audit.spam_recall * 100:.1f}%)",
        f"Ham corpus : {audit.ham_fp}/{audit.total_ham} false positives",
        f"Active rules: {summary.active_rule_count} "
        f"(standard {summary.standard_bytes} B, "
        f"roundcube {summary.roundcube_bytes} B)",
        f"Simulator parity drift: {audit.drift_count}",
    ]
    if session.cv_summary is not None:
        cv = session.cv_summary
        lines.append(
            f"Out-of-sample {cv.folds}-fold CV: "
            f"mean recall {cv.mean_recall * 100:.1f}%, "
            f"pooled {cv.pooled_recall * 100:.1f}%, "
            f"val FP {cv.total_val_fp}/{cv.val_ham_count} "
            f"(min_support={cv.tuned_min_support})"
        )
    if audit.fp_uids:
        lines.append("False positive UIDs: " + ", ".join(audit.fp_uids[:10]))

    lines.append("\nSelected rules:")
    for idx, row in enumerate(session.rule_rows(), start=1):
        lines.append(
            f"  {idx:2d}. [{row.rule.category}] {row.rule.description} "
            f"(hits={row.spam_hits}, excl={row.exclusive_spam_hits}, "
            f"fp={row.ham_fp_hits})"
        )

    near = session.near_misses()
    if near:
        lines.append("\nTop near-misses (blocked by 1-2 INBOX messages):")
        for item in near[:5]:
            blockers = ", ".join(
                session.ham[i].uid for i in item.blocking_ham_indices
            )
            lines.append(
                f"  + {item.rule.description} "
                f"(+{item.marginal_spam_gain} spam, blocked by: {blockers})"
            )

    return "\n".join(lines) + "\n"
