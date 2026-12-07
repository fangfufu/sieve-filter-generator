"""Main PySide6 workbench window coordinating rules, triage, and outputs."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableView,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.config import ProfileStore
from sieve_filter_generator.gui.code_tabs import CodeOutputTabs
from sieve_filter_generator.gui.deploy_dialog import DeployDialog
from sieve_filter_generator.gui.inspector import MessageInspectorWidget
from sieve_filter_generator.gui.rule_model import RuleTableModel
from sieve_filter_generator.gui.source_panel import SourceConfigPanel
from sieve_filter_generator.gui.sweep_dialog import ImapSweepDialog
from sieve_filter_generator.gui.triage_panel import TriagePanel
from sieve_filter_generator.gui.worker import InductionJobSpec, InductionWorker
from sieve_filter_generator.reporting import (
    build_visual_guide_rows,
    verify_session_with_simulator,
)
from sieve_filter_generator.session import WorkbenchSession


class MainWindow(QMainWindow):
    """Top-level desktop workbench for sieve-filter-generator."""

    def __init__(
        self,
        profile_store: ProfileStore | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Sieve Filter Generator")
        self.resize(1320, 820)

        self._session: WorkbenchSession | None = None
        self._worker: InductionWorker | None = None

        root_splitter = QSplitter(Qt.Orientation.Horizontal, self)
        self._source_panel = SourceConfigPanel(
            profile_store=profile_store, parent=root_splitter
        )
        self._source_panel.setMinimumWidth(330)
        self._source_panel.generate_requested.connect(self._start_generation)
        self._source_panel.cancel_requested.connect(self._cancel_generation)

        right_widget = QWidget(root_splitter)
        right_layout = QVBoxLayout(right_widget)

        self._summary_label = QLabel(
            "Configure IMAP or local mail sources and click Generate Rules."
        )
        self._summary_label.setWordWrap(True)
        right_layout.addWidget(self._summary_label)

        work_splitter = QSplitter(Qt.Orientation.Vertical, right_widget)

        # Top-right: Rules + Near-Misses Triage tabs
        self._work_tabs = QTabWidget(work_splitter)
        rules_tab = QWidget()
        rules_layout = QVBoxLayout(rules_tab)

        bulk_row = QHBoxLayout()
        enable_all_btn = QPushButton("Enable All")
        enable_all_btn.clicked.connect(self._on_enable_all)
        prune_btn = QPushButton("Prune Zero-Exclusive Rules")
        prune_btn.clicked.connect(self._on_prune_redundant)
        bulk_row.addWidget(enable_all_btn)
        bulk_row.addWidget(prune_btn)
        bulk_row.addStretch(1)
        rules_layout.addLayout(bulk_row)

        self._rule_model = RuleTableModel()
        self._rule_model.rule_toggled.connect(self._on_rule_toggled)
        self._rule_view = QTableView()
        self._rule_view.setModel(self._rule_model)
        self._rule_view.setSelectionBehavior(
            QTableView.SelectionBehavior.SelectRows
        )
        self._rule_view.setSelectionMode(
            QTableView.SelectionMode.SingleSelection
        )
        self._rule_view.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self._rule_view.selectionModel().selectionChanged.connect(
            self._on_rule_selected
        )
        rules_layout.addWidget(self._rule_view)

        self._triage_panel = TriagePanel()
        self._triage_panel.ignore_leaked_spam.connect(self._on_ignore_leaked)
        self._triage_panel.confirm_valid_ham.connect(self._on_confirm_ham)

        self._work_tabs.addTab(rules_tab, "Active Rules (0)")
        self._work_tabs.addTab(self._triage_panel, "Near-Misses (0)")

        # Bottom-right: Inspector + Live Sieve Outputs
        bottom_splitter = QSplitter(Qt.Orientation.Horizontal, work_splitter)
        self._inspector = MessageInspectorWidget(bottom_splitter)
        self._code_tabs = CodeOutputTabs(bottom_splitter)
        self._code_tabs.deploy_requested.connect(self._on_deploy_requested)
        self._code_tabs.sweep_requested.connect(self._on_sweep_requested)
        bottom_splitter.setSizes([450, 500])

        work_splitter.setSizes([340, 420])
        right_layout.addWidget(work_splitter)

        root_splitter.setSizes([350, 970])
        self.setCentralWidget(root_splitter)

    def set_session(self, session: WorkbenchSession) -> None:
        """Bind a new WorkbenchSession and refresh all views."""
        self._session = session
        self._refresh_all()

    def _start_generation(self, spec: InductionJobSpec) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        self._source_panel.set_busy(True, "Starting...")
        self._worker = InductionWorker(spec)
        self._worker.progress.connect(self._source_panel.update_progress)
        self._worker.completed.connect(self._on_generation_completed)
        self._worker.cancelled.connect(self._on_generation_cancelled)
        self._worker.error.connect(self._on_generation_error)
        self._worker.start()

    def _cancel_generation(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.request_cancel()
            self._source_panel.set_busy(True, "Cancelling...")

    def _on_generation_completed(self, session_obj: object) -> None:
        self._source_panel.set_busy(False, "Completed.")
        if isinstance(session_obj, WorkbenchSession):
            self.set_session(session_obj)

    def _on_generation_cancelled(self) -> None:
        self._source_panel.set_busy(False, "Cancelled.")

    def _on_generation_error(self, message: str) -> None:
        self._source_panel.set_busy(False, "Failed.")
        QMessageBox.warning(self, "Generation Error", message)

    def _on_rule_toggled(self, rule_id: str, enabled: bool) -> None:
        if self._session is None:
            return
        self._session.toggle_rule(rule_id, enabled)
        self._refresh_all()

    def _on_enable_all(self) -> None:
        if self._session is None:
            return
        self._session.enable_all()
        self._refresh_all()

    def _on_prune_redundant(self) -> None:
        if self._session is None:
            return
        self._session.prune_zero_exclusive()
        self._refresh_all()

    def _on_ignore_leaked(self, ham_uid: str) -> None:
        if self._session is None:
            return
        self._session.mark_leaked_spam(ham_uid)
        self._source_panel.set_leaked_spam_ids(
            sorted(self._session.leaked_spam_uids)
        )
        self._refresh_all()

    def _on_confirm_ham(self, ham_uid: str) -> None:
        if self._session is None:
            return
        self._session.confirm_valid_ham(ham_uid)
        self._refresh_all()

    def _on_rule_selected(self) -> None:
        if self._session is None:
            return
        rows = self._rule_view.selectionModel().selectedRows()
        if not rows:
            return
        rm = self._rule_model.row_at(rows[0].row())
        if rm is None:
            return
        s_idx, h_idx = self._session.matched_indices_for_rule(rm.rule)
        matched = [self._session.ham[i] for i in h_idx[:20]]
        matched.extend(self._session.spam[i] for i in s_idx[:30])
        self._inspector.set_messages(matched)

    def _refresh_all(self) -> None:
        if self._session is None:
            return
        rows = self._session.rule_rows()
        self._rule_model.set_rows(rows)

        summary = self._session.summary()
        near = self._session.near_misses()
        self._triage_panel.set_near_misses(near, self._session.ham)

        self._work_tabs.setTabText(
            0, f"Active Rules ({summary.active_rule_count})"
        )
        self._work_tabs.setTabText(1, f"Near-Misses ({len(near)})")

        cv_part = ""
        if self._session.cv_summary is not None:
            cv = self._session.cv_summary
            cv_part = (
                f"  |  {cv.folds}-fold CV recall: "
                f"{cv.pooled_recall * 100:.1f}% "
                f"(val FP: {cv.total_val_fp})"
            )
        self._summary_label.setText(
            f"Spam Caught: {summary.caught_spam}/{summary.total_spam} "
            f"({summary.spam_recall * 100:.1f}%)  |  "
            f"Ham FP: {summary.ham_fp}/{summary.total_ham}  |  "
            f"Active Rules: {summary.active_rule_count}  |  "
            f"Size: {summary.standard_bytes} B{cv_part}"
        )

        std_text = self._session.serialise("standard")
        rc_text = self._session.serialise("roundcube")
        guide_rows = build_visual_guide_rows(
            self._session.build_sieve_script("roundcube")
        )
        audit = verify_session_with_simulator(self._session, "standard")
        parity = (
            "Simulator verified (0 drift)"
            if audit.drift_count == 0
            else f"Simulator drift: {audit.drift_count}"
        )
        self._code_tabs.update_outputs(std_text, rc_text, guide_rows, parity)

    def _on_deploy_requested(self) -> None:
        if self._session is None:
            return
        cfg, mode, script_name, pos = self._source_panel.managesieve_settings()
        if not cfg.host or not cfg.user or not cfg.password:
            QMessageBox.warning(
                self,
                "ManageSieve Credentials Required",
                "Enter ManageSieve host, username, and password in the "
                "ManageSieve Server panel first.",
            )
            return
        dlg = DeployDialog(
            cfg,
            generated_standard=self._session.serialise("standard"),
            generated_roundcube=self._session.serialise("roundcube"),
            deploy_mode=mode,
            script_name=script_name,
            position=pos,
            parent=self,
        )
        dlg.exec()

    def _on_sweep_requested(self) -> None:
        if self._session is None:
            return
        cfg, all_folders, ham_folders, sent_folders = (
            self._source_panel.imap_sweep_settings()
        )
        if cfg is None:
            QMessageBox.warning(
                self,
                "IMAP Credentials Required",
                "Enter IMAP host, username, and password in the IMAP tab "
                "before sweeping existing mail.",
            )
            return
        dlg = ImapSweepDialog(
            cfg,
            self._session.serialise("standard"),
            all_folders=all_folders,
            default_folders=ham_folders or ["INBOX"],
            sent_folders=sent_folders,
            confirmed_ham_uids=frozenset(self._session.confirmed_ham_uids),
            parent=self,
        )
        dlg.exec()
