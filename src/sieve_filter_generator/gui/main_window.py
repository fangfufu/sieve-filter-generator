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
from sieve_filter_generator.features.user_features import UserSieveFeature
from sieve_filter_generator.gui.code_tabs import CodeOutputTabs
from sieve_filter_generator.gui.deploy_dialog import DeployDialog
from sieve_filter_generator.gui.escaped_panel import EscapedSpamPanel
from sieve_filter_generator.gui.feature_hints_panel import (
    DetectionFeaturesPanel,
)
from sieve_filter_generator.gui.inspector import MessageInspectorWidget
from sieve_filter_generator.gui.message_explorer_panel import (
    MessageExplorerPanel,
)
from sieve_filter_generator.gui.rule_crafter import RuleCrafterDialog
from sieve_filter_generator.gui.rule_model import RuleTableModel
from sieve_filter_generator.gui.source_panel import SourceConfigPanel
from sieve_filter_generator.gui.sweep_dialog import ImapSweepDialog
from sieve_filter_generator.gui.triage_panel import TriagePanel
from sieve_filter_generator.gui.worker import (
    InductionJobSpec,
    InductionWorker,
    RerunCvWorker,
)
from sieve_filter_generator.learner.crafter import evaluate_draft_rule
from sieve_filter_generator.reporting import (
    build_visual_guide_rows,
    verify_session_with_simulator,
)
from sieve_filter_generator.session import WorkbenchSession
from sieve_filter_generator.sieve.ast import SieveTest
from sieve_filter_generator.sieve.serialiser import serialise_test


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
        self._cv_worker: RerunCvWorker | None = None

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
        reopt_btn = QPushButton("Re-Optimise Rules")
        reopt_btn.clicked.connect(self._on_reoptimise_rules)
        new_custom_btn = QPushButton("New Custom Rule...")
        new_custom_btn.clicked.connect(self._on_new_custom_rule)
        self._edit_custom_btn = QPushButton("Edit Custom Rule...")
        self._edit_custom_btn.setEnabled(False)
        self._edit_custom_btn.clicked.connect(self._on_edit_custom_rule)
        self._del_custom_btn = QPushButton("Remove Custom Rule")
        self._del_custom_btn.setEnabled(False)
        self._del_custom_btn.clicked.connect(self._on_remove_custom_rule)

        bulk_row.addWidget(enable_all_btn)
        bulk_row.addWidget(prune_btn)
        bulk_row.addWidget(reopt_btn)
        bulk_row.addWidget(new_custom_btn)
        bulk_row.addWidget(self._edit_custom_btn)
        bulk_row.addWidget(self._del_custom_btn)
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
        rule_hdr = self._rule_view.horizontalHeader()
        rule_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        rule_hdr.setStretchLastSection(True)
        self._rule_view.setColumnWidth(0, 55)
        self._rule_view.setColumnWidth(1, 320)
        self._rule_view.setColumnWidth(2, 95)
        self._rule_view.setColumnWidth(3, 80)
        self._rule_view.setColumnWidth(4, 75)
        self._rule_view.setColumnWidth(5, 65)
        self._rule_view.selectionModel().selectionChanged.connect(
            self._on_rule_selected
        )
        rules_layout.addWidget(self._rule_view)

        self._triage_panel = TriagePanel()
        self._triage_panel.ignore_leaked_spam.connect(self._on_ignore_leaked)
        self._triage_panel.confirm_valid_ham.connect(self._on_confirm_ham)

        self._escaped_panel = EscapedSpamPanel()
        self._escaped_panel.craft_rule_requested.connect(
            self._open_rule_crafter
        )
        self._escaped_panel.quick_add_rule_requested.connect(
            self._on_quick_add_rule
        )
        self._escaped_panel.suggest_feature_requested.connect(
            self._on_send_to_features
        )

        self._features_panel = DetectionFeaturesPanel()
        self._features_panel.features_changed.connect(
            self._on_features_changed
        )
        self._features_panel.apply_features_requested.connect(
            self._on_apply_features
        )
        self._features_panel.rerun_cv_requested.connect(
            self._on_rerun_cv
        )
        self._features_panel.promote_to_rule_requested.connect(
            lambda t, d: self._open_rule_crafter(t, d, ())
        )
        self._source_panel.user_features_loaded.connect(
            self._on_profile_features_loaded
        )

        self._explorer_panel = MessageExplorerPanel()
        self._explorer_panel.craft_rule_requested.connect(
            self._open_rule_crafter
        )
        self._explorer_panel.suggest_feature_requested.connect(
            self._on_send_to_features
        )

        self._work_tabs.addTab(rules_tab, "Active Rules (0)")
        self._work_tabs.addTab(self._triage_panel, "Near-Misses (0)")
        self._work_tabs.addTab(self._escaped_panel, "Escaped Spam (0)")
        self._work_tabs.addTab(self._features_panel, "Detection Features (0)")
        self._work_tabs.addTab(self._explorer_panel, "Message Explorer (0)")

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
        self._features_panel.set_features(session.user_features)
        self._features_panel.set_session(session)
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
        if self._cv_worker is not None and self._cv_worker.isRunning():
            self._cv_worker.request_cancel()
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
            self._edit_custom_btn.setEnabled(False)
            self._del_custom_btn.setEnabled(False)
            return
        rows = self._rule_view.selectionModel().selectedRows()
        if not rows:
            self._edit_custom_btn.setEnabled(False)
            self._del_custom_btn.setEnabled(False)
            return
        rm = self._rule_model.row_at(rows[0].row())
        if rm is None:
            self._edit_custom_btn.setEnabled(False)
            self._del_custom_btn.setEnabled(False)
            return
        self._edit_custom_btn.setEnabled(rm.rule.is_custom)
        self._del_custom_btn.setEnabled(rm.rule.is_custom)
        s_idx, h_idx = self._session.matched_indices_for_rule(rm.rule)
        matched = []
        attrs = []
        for idx in h_idx[:20]:
            msg = self._session.ham[idx]
            matched.append(msg)
            attrs.append(
                self._session.explain_message(
                    msg, corpus_label="ham", corpus_index=idx
                )
            )
        for idx in s_idx[:30]:
            msg = self._session.spam[idx]
            matched.append(msg)
            attrs.append(
                self._session.explain_message(
                    msg, corpus_label="spam", corpus_index=idx
                )
            )
        self._inspector.set_messages(matched, attributions=attrs)

    def _on_reoptimise_rules(self) -> None:
        if self._session is None:
            return
        self._session.reoptimise_rules()
        self._refresh_all()

    def _on_new_custom_rule(self) -> None:
        self._open_rule_crafter(None, "", ())

    def _on_edit_custom_rule(self) -> None:
        if self._session is None:
            return
        rows = self._rule_view.selectionModel().selectedRows()
        if not rows:
            return
        rm = self._rule_model.row_at(rows[0].row())
        if rm is None or not rm.rule.is_custom:
            return
        self._open_rule_crafter(
            rm.rule.test,
            rm.rule.description,
            (),
            editing_rule_id=rm.rule.rule_id,
        )

    def _on_remove_custom_rule(self) -> None:
        if self._session is None:
            return
        rows = self._rule_view.selectionModel().selectedRows()
        if not rows:
            return
        rm = self._rule_model.row_at(rows[0].row())
        if rm is None or not rm.rule.is_custom:
            return
        self._session.remove_custom_rule(rm.rule.rule_id)
        self._refresh_all()

    def _open_rule_crafter(
        self,
        initial_test: SieveTest | None,
        initial_description: str,
        target_spam_indices: tuple[int, ...],
        *,
        editing_rule_id: str | None = None,
    ) -> None:
        if self._session is None:
            return
        dlg = RuleCrafterDialog(
            self._session,
            initial_test=initial_test,
            initial_description=initial_description,
            target_spam_indices=target_spam_indices,
            editing_rule_id=editing_rule_id,
            parent=self,
        )
        dlg.send_to_features.connect(self._on_send_to_features)
        dlg.leaked_spam_marked.connect(self._on_leaked_marked_in_dialog)
        if dlg.exec() == RuleCrafterDialog.DialogCode.Accepted:
            res = dlg.result_rule()
            if res is not None:
                test, desc, fp_thresh = res
                self._session.fp_confirm_threshold = fp_thresh
                if editing_rule_id is not None:
                    self._session.update_custom_rule(
                        editing_rule_id, test, desc
                    )
                else:
                    self._session.add_custom_rule(test, desc)
                self._refresh_all()

    def _on_leaked_marked_in_dialog(self, _uid: str) -> None:
        if self._session is None:
            return
        self._source_panel.set_leaked_spam_ids(
            sorted(self._session.leaked_spam_uids)
        )
        self._refresh_all()

    def _on_quick_add_rule(self, test: SieveTest, description: str) -> None:
        if self._session is None:
            return
        report = evaluate_draft_rule(self._session, test)
        thresh = self._session.effective_fp_confirm_threshold()
        if (
            len(report.ham_fp_indices) <= thresh
            and not report.missing_capabilities
        ):
            self._session.add_custom_rule(test, description)
            self._refresh_all()
        else:
            self._open_rule_crafter(test, description, ())

    def _on_send_to_features(
        self, test: SieveTest | None, description: str
    ) -> None:
        self._features_panel.load_draft_test(test, description)
        self._work_tabs.setCurrentWidget(self._features_panel)

    def _on_profile_features_loaded(
        self, features: list[UserSieveFeature]
    ) -> None:
        self._features_panel.set_features(features)
        self._work_tabs.setTabText(
            3, f"Detection Features ({len(features)})"
        )

    def _on_features_changed(
        self, features: list[UserSieveFeature]
    ) -> None:
        self._source_panel.set_user_features(features)
        self._work_tabs.setTabText(
            3, f"Detection Features ({len(features)})"
        )

    def _on_apply_features(
        self, features: list[UserSieveFeature]
    ) -> None:
        if self._session is None:
            return
        self._source_panel.set_user_features(features)
        self._session.apply_user_features(features)
        self._refresh_all()

    def _on_rerun_cv(self, features: list[UserSieveFeature]) -> None:
        if self._session is None:
            return
        if self._cv_worker is not None and self._cv_worker.isRunning():
            return
        self._source_panel.set_user_features(features)
        self._source_panel.set_busy(True, "Re-running cross-validation...")
        self._features_panel.set_busy(True)
        self._cv_worker = RerunCvWorker(self._session, features)
        self._cv_worker.progress.connect(self._source_panel.update_progress)
        self._cv_worker.completed.connect(self._on_cv_completed)
        self._cv_worker.cancelled.connect(self._on_cv_cancelled)
        self._cv_worker.error.connect(self._on_cv_error)
        self._cv_worker.start()

    def _on_cv_completed(self, session_obj: object) -> None:
        self._source_panel.set_busy(False, "Cross-validation completed.")
        self._features_panel.set_busy(False)
        if isinstance(session_obj, WorkbenchSession):
            self.set_session(session_obj)

    def _on_cv_cancelled(self) -> None:
        self._source_panel.set_busy(False, "Cancelled.")
        self._features_panel.set_busy(False)

    def _on_cv_error(self, message: str) -> None:
        self._source_panel.set_busy(False, "Cross-validation failed.")
        self._features_panel.set_busy(False)
        QMessageBox.warning(self, "Cross-Validation Error", message)

    def _refresh_all(self) -> None:
        if self._session is None:
            return
        rows = self._session.rule_rows()
        self._rule_model.set_rows(rows)

        summary = self._session.summary()
        near = self._session.near_misses()
        self._triage_panel.set_near_misses(near, self._session.ham)
        escaped_cnt = self._escaped_panel.set_session(self._session)
        self._features_panel.set_session(self._session)
        explorer_cnt = self._explorer_panel.set_session(self._session)

        self._work_tabs.setTabText(
            0, f"Active Rules ({summary.active_rule_count})"
        )
        self._work_tabs.setTabText(1, f"Near-Misses ({len(near)})")
        self._work_tabs.setTabText(2, f"Escaped Spam ({escaped_cnt})")
        self._work_tabs.setTabText(
            3,
            f"Detection Features ({len(self._features_panel.features())})",
        )
        self._work_tabs.setTabText(
            4, f"Message Explorer ({explorer_cnt})"
        )

        # Keep SourceConfigPanel profile state in sync.
        custom_specs = [
            {
                "rule_id": r.rule_id,
                "description": r.description,
                "sieve_test": serialise_test(r.test),
                "enabled": r.rule_id in self._session.active_rule_ids,
            }
            for r in self._session.custom_rules
        ]
        self._source_panel.set_custom_rules(custom_specs)
        self._source_panel.set_user_features(self._session.user_features)
        self._source_panel.set_fp_confirm_threshold(
            self._session.fp_confirm_threshold
        )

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
        cfg, mode, script_name, pos = (
            self._source_panel.managesieve_settings()
        )
        fmt = self._source_panel.managesieve_deploy_format()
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
            deploy_format=fmt,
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
