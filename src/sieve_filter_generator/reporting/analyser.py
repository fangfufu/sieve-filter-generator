"""Independent Sieve simulator verification and drift detection."""

from __future__ import annotations

from dataclasses import dataclass

from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.session import WorkbenchSession
from sieve_filter_generator.sieve.ast import SieveScript
from sieve_filter_generator.sieve.parser import parse_script
from sieve_filter_generator.sieve.serialiser import OutputFormat
from sieve_filter_generator.sieve.simulator import execute_script


@dataclass(frozen=True, slots=True)
class SimulationAudit:
    """Results of executing the parsed .sieve text against both corpora."""

    caught_spam: int
    total_spam: int
    ham_fp: int
    total_ham: int
    drift_count: int
    fp_uids: tuple[str, ...]

    @property
    def spam_recall(self) -> float:
        return self.caught_spam / self.total_spam if self.total_spam else 0.0


def verify_script_against_corpora(
    script: SieveScript,
    spam: list[NormalisedMessage],
    ham: list[NormalisedMessage],
) -> SimulationAudit:
    """Execute *script* against *spam* and *ham* corpora."""
    caught = sum(
        1 for m in spam if execute_script(script, m.to_sieve_view()).matched
    )
    fp_uids: list[str] = []
    for m in ham:
        if execute_script(script, m.to_sieve_view()).matched:
            fp_uids.append(m.uid)
    return SimulationAudit(
        caught_spam=caught,
        total_spam=len(spam),
        ham_fp=len(fp_uids),
        total_ham=len(ham),
        drift_count=0,
        fp_uids=tuple(fp_uids),
    )


def verify_session_with_simulator(
    session: WorkbenchSession,
    output_format: OutputFormat = "standard",
) -> SimulationAudit:
    """Re-parse the serialised script and verify zero bitset drift."""
    text = session.serialise(output_format=output_format)
    reparsed = parse_script(text)
    summary = session.summary()
    active_ham = [
        m for m in session.ham if m.uid not in session.leaked_spam_uids
    ]
    raw_audit = verify_script_against_corpora(
        reparsed, session.spam, active_ham
    )
    drift = abs(raw_audit.caught_spam - summary.caught_spam) + abs(
        raw_audit.ham_fp - summary.ham_fp
    )
    return SimulationAudit(
        caught_spam=raw_audit.caught_spam,
        total_spam=raw_audit.total_spam,
        ham_fp=raw_audit.ham_fp,
        total_ham=raw_audit.total_ham,
        drift_count=drift,
        fp_uids=raw_audit.fp_uids,
    )
