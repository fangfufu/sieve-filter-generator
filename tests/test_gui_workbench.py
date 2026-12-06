"""Headless pytest-qt tests for the PySide6 interactive workbench GUI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt

from sieve_filter_generator.config import ProfileStore
from sieve_filter_generator.features import MiningContext, mine_all_predicates
from sieve_filter_generator.gui.main_window import MainWindow
from sieve_filter_generator.ingest import (
    SelfAddresses,
    TrustedCorrespondents,
    assign_campaign_keys,
    normalise_email_bytes,
)
from sieve_filter_generator.learner import (
    OptimiserConfig,
    compute_campaign_weights,
    solve_rule_selection,
    synthesise_candidates,
)
from sieve_filter_generator.session import WorkbenchSession, build_actions
from sieve_filter_generator.sieve import CapabilitySet


def _build_demo_session() -> WorkbenchSession:
    spam = []
    for i in range(6):
        spam.append(
            normalise_email_bytes(
                (
                    f"From: promo{i}@badshop.biz\r\n"
                    f"Subject: Cheap meds #{i}\r\n\r\nOrder now"
                ).encode(),
                uid=f"s{i}",
                label="spam",
                source="junk",
            )
        )
    ham = [
        normalise_email_bytes(
            (
                f"From: friend{i}@valid.org\r\n"
                f"Subject: Sync #{i}\r\n\r\nNotes"
            ).encode(),
            uid=f"h{i}",
            label="ham",
            source="inbox",
        )
        for i in range(5)
    ]
    # Add one leaked spam inside ham to exercise Near-Miss triage in GUI.
    ham.append(
        normalise_email_bytes(
            b"From: promo99@badshop.biz\r\n"
            b"Subject: Cheap meds #99\r\n\r\nOrder now",
            uid="h_leaked",
            label="ham",
            source="inbox",
        )
    )
    assign_campaign_keys(spam)

    caps = CapabilitySet()
    ctx = MiningContext(
        spam=spam,
        ham=ham,
        capabilities=caps,
        self_addresses=SelfAddresses(),
        trusted=TrustedCorrespondents(),
        min_support=3,
    )
    s_preds, g_preds = mine_all_predicates(ctx)
    cands = synthesise_candidates(
        s_preds, g_preds, n_spam=len(spam), n_ham=len(ham), min_support=3
    )
    opt_cfg = OptimiserConfig(max_fp=0, max_rules=10)
    selected = solve_rule_selection(
        cands,
        n_spam=len(spam),
        n_ham=len(ham),
        spam_weights=compute_campaign_weights(spam),
        config=opt_cfg,
    )
    return WorkbenchSession(
        spam=spam,
        ham=ham,
        capabilities=caps,
        candidates=cands,
        selected_rules=selected,
        actions=build_actions(),
        optimiser_config=opt_cfg,
    )


def test_gui_workbench_triage_and_rule_toggle(
    qtbot: Any, tmp_path: Path
) -> None:
    store = ProfileStore(config_dir=tmp_path)
    win = MainWindow(profile_store=store)
    qtbot.addWidget(win)

    session = _build_demo_session()
    win.set_session(session)

    # Initially blocked by h_leaked -> near-miss count >= 1
    assert win._triage_panel._table.rowCount() >= 1
    assert "0/6" in win._summary_label.text()

    # Click Ignore as Leaked Spam -> rule unlocks and catches 6/6
    win._triage_panel._ignore_btn.click()
    assert "6/6 (100.0%)" in win._summary_label.text()
    assert win._rule_model.rowCount() >= 1
    assert "Simulator verified (0 drift)" in win._code_tabs._parity_label.text()

    # Toggle the first rule off via RuleTableModel
    idx0 = win._rule_model.index(0, 0)
    assert win._rule_model.setData(
        idx0, Qt.CheckState.Unchecked, Qt.ItemDataRole.CheckStateRole
    )
    assert "0/6 (0.0%)" in win._summary_label.text()
