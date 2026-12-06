"""Verification, audit analysis, and Roundcube visual-guide formatting."""

from __future__ import annotations

from sieve_filter_generator.reporting.analyser import (
    SimulationAudit,
    verify_script_against_corpora,
    verify_session_with_simulator,
)
from sieve_filter_generator.reporting.formatter import (
    VisualGuideRow,
    build_visual_guide_rows,
    format_audit_report,
    format_visual_guide,
)

__all__ = [
    "SimulationAudit",
    "VisualGuideRow",
    "build_visual_guide_rows",
    "format_audit_report",
    "format_visual_guide",
    "verify_script_against_corpora",
    "verify_session_with_simulator",
]
