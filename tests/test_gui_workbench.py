"""Headless pytest-qt tests for the PySide6 interactive workbench GUI."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

from PySide6.QtCore import Qt

from sieve_filter_generator.config import Profile, ProfileStore
from sieve_filter_generator.deploy import (
    CheckResult,
    ManageSieveConfig,
    RemoteScriptInfo,
    ScriptBackupStore,
    SweepCandidate,
    SweepReport,
)
from sieve_filter_generator.features import MiningContext, mine_all_predicates
from sieve_filter_generator.gui.deploy_dialog import DeployDialog
from sieve_filter_generator.gui.main_window import MainWindow
from sieve_filter_generator.gui.sweep_dialog import ImapSweepDialog
from sieve_filter_generator.ingest import (
    ImapConfig,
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


def test_gui_profile_loads_managesieve_settings(
    qtbot: Any, tmp_path: Path
) -> None:
    store = ProfileStore(config_dir=tmp_path)
    store.save(
        Profile(
            name="prod",
            sieve_host="sieve.example.org",
            sieve_port=4191,
            sieve_tls_mode="ssl",
            sieve_user="alice",
            sieve_deploy_mode="standalone",
            sieve_script_name="antispam",
            sieve_merge_position="bottom",
        )
    )
    win = MainWindow(profile_store=store)
    qtbot.addWidget(win)
    win._source_panel._profile_combo.setCurrentText("prod")

    cfg, mode, name, pos = win._source_panel.managesieve_settings()
    assert cfg.host == "sieve.example.org"
    assert cfg.port == 4191
    assert cfg.tls_mode == "ssl"
    assert cfg.user == "alice"
    assert mode == "standalone"
    assert name == "antispam"
    assert pos == "bottom"


def test_gui_deploy_dialog_preview_and_apply(
    qtbot: Any, tmp_path: Path
) -> None:
    uploaded: dict[str, str] = {}

    class _FakeClient:
        def __init__(self, cfg: ManageSieveConfig) -> None:
            self.config = cfg

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def list_scripts(self) -> list[RemoteScriptInfo]:
            return [RemoteScriptInfo(name="roundcube", active=True)]

        def get_script(self, name: str) -> str:
            _ = name
            return 'require ["vacation"];\n'

        def check_script(self, content: str) -> CheckResult:
            _ = content
            return CheckResult(ok=True)

        def have_space(self, name: str, size: int) -> bool:
            _ = name, size
            return True

        def put_script(self, name: str, content: str) -> list[str]:
            uploaded[name] = content
            return []

        def set_active(self, name: str) -> None:
            _ = name

    cfg = ManageSieveConfig(
        host="sieve.example.org", user="alice", password="pw"
    )
    with (
        patch(
            "sieve_filter_generator.gui.worker.ManageSieveClient", _FakeClient
        ),
        patch("PySide6.QtWidgets.QMessageBox.information"),
    ):
        dlg = DeployDialog(
            cfg,
            generated_standard=(
                'require ["fileinto"];\n'
                'if address :domain :is "From" "bad.biz" {\n'
                '    fileinto "Junk";\n'
                "}\n"
            ),
            generated_roundcube='require ["fileinto"];\n',
            deploy_mode="merge",
            script_name="sieve-filter-generator",
            position="top",
            backup_store=ScriptBackupStore(backup_dir=tmp_path / "backups"),
        )
        qtbot.addWidget(dlg)
        qtbot.waitUntil(lambda: dlg._apply_btn.isEnabled(), timeout=3000)
        assert "CHECKSCRIPT: Passed" in dlg._check_lbl.text()
        assert "bad.biz" in dlg._final_edit.toPlainText()

        dlg._apply_btn.click()
        qtbot.waitUntil(lambda: "roundcube" in uploaded, timeout=3000)
        assert "vacation" in uploaded["roundcube"]
        assert "bad.biz" in uploaded["roundcube"]


def test_gui_sweep_dialog_scan_and_apply(qtbot: Any) -> None:
    msg = normalise_email_bytes(
        b"From: bad@spam.biz\r\nSubject: Promo\r\n\r\nBuy",
        uid="imap:INBOX:77",
        label="ham",
        source="imap://imap.example.org/INBOX",
    )
    cand = SweepCandidate(
        folder="INBOX",
        uidvalidity="1",
        imap_uid="77",
        message=msg,
        matched_rules=("AutoSpam",),
        actions=(),
        target_mailbox="Junk",
        flags_to_add=(),
        is_discard=False,
    )
    applied_uids: list[str] = []

    class _FakeSweeper:
        def __init__(self, cfg: ImapConfig) -> None:
            self.config = cfg

        def scan_folders(
            self, *args: object, **kwargs: object
        ) -> tuple[list[SweepCandidate], tuple[str, ...], int]:
            _ = args, kwargs
            return [cand], ("Junk",), 1

        def execute_sweep(
            self, candidates: list[SweepCandidate], **kwargs: object
        ) -> SweepReport:
            _ = kwargs
            applied_uids.extend(c.imap_uid for c in candidates)
            return SweepReport(1, 1, 1, 0, 0)

    cfg = ImapConfig(host="imap.example.org", user="alice", password="pw")
    with (
        patch("sieve_filter_generator.gui.worker.ImapSweeper", _FakeSweeper),
        patch("PySide6.QtWidgets.QMessageBox.information"),
    ):
        dlg = ImapSweepDialog(
            cfg,
            'require ["fileinto"];\n',
            all_folders=["INBOX", "Archive"],
            default_folders=["INBOX"],
        )
        qtbot.addWidget(dlg)
        dlg._scan_btn.click()
        qtbot.waitUntil(lambda: dlg._table.rowCount() == 1, timeout=3000)
        assert dlg._apply_btn.isEnabled()

        dlg._apply_btn.click()
        qtbot.waitUntil(lambda: applied_uids == ["77"], timeout=3000)
