"""Modal PySide6 dialogue for ManageSieve diff preview and deployment."""

from __future__ import annotations

from typing import cast

from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.deploy import (
    DeployFormat,
    DeploymentOutcome,
    DeploymentPlan,
    DeployMode,
    ManageSieveConfig,
    MergePosition,
    ScriptBackupStore,
)
from sieve_filter_generator.gui.code_tabs import SieveHighlighter
from sieve_filter_generator.gui.worker import (
    ManageSieveApplyWorker,
    ManageSievePrepareWorker,
    ManageSieveRestoreWorker,
)


class DeployDialog(QDialog):
    """Fetch remote script, preview diff/CHECKSCRIPT, and apply rules."""

    def __init__(
        self,
        config: ManageSieveConfig,
        *,
        generated_standard: str,
        generated_roundcube: str,
        deploy_mode: DeployMode,
        deploy_format: DeployFormat = "auto",
        script_name: str,
        position: MergePosition,
        backup_store: ScriptBackupStore | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Deploy to ManageSieve Server")
        self.resize(780, 560)

        self._config = config
        self._generated_standard = generated_standard
        self._generated_roundcube = generated_roundcube
        self._deploy_mode: DeployMode = deploy_mode
        self._script_name = script_name
        self._position: MergePosition = position
        self._backup_store = backup_store or ScriptBackupStore()
        self._plan: DeploymentPlan | None = None
        self._prep_worker: ManageSievePrepareWorker | None = None
        self._apply_worker: ManageSieveApplyWorker | None = None
        self._restore_worker: ManageSieveRestoreWorker | None = None

        layout = QVBoxLayout(self)

        self._status_lbl = QLabel(
            f"Connecting to {config.host}:{config.port}..."
        )
        self._status_lbl.setWordWrap(True)
        layout.addWidget(self._status_lbl)

        fmt_row = QHBoxLayout()
        fmt_row.addWidget(QLabel("Upload Format:"))
        self._format_combo = QComboBox(self)
        self._format_combo.addItem("Auto (match remote)", "auto")
        self._format_combo.addItem("Standard (.sieve)", "standard")
        self._format_combo.addItem("Roundcube (# rule:[...])", "roundcube")
        fmt_idx = self._format_combo.findData(deploy_format)
        if fmt_idx >= 0:
            self._format_combo.setCurrentIndex(fmt_idx)
        self._format_combo.currentIndexChanged.connect(self._prepare_plan)
        fmt_row.addWidget(self._format_combo)
        fmt_row.addStretch(1)
        layout.addLayout(fmt_row)

        self._check_lbl = QLabel("CHECKSCRIPT: Pending...")
        layout.addWidget(self._check_lbl)

        tabs = QTabWidget(self)
        self._diff_edit = self._make_editor()
        self._final_edit = self._make_editor()
        self._final_hl = SieveHighlighter(self._final_edit.document())
        tabs.addTab(self._diff_edit, "Unified Diff")
        tabs.addTab(self._final_edit, "Final Script")
        layout.addWidget(tabs, 1)

        self._activate_cb = QCheckBox("Activate script immediately (SETACTIVE)")
        self._activate_cb.setChecked(True)
        layout.addWidget(self._activate_cb)

        btn_row = QHBoxLayout()
        self._apply_btn = QPushButton("Apply & Upload")
        self._apply_btn.setEnabled(False)
        self._apply_btn.clicked.connect(self._on_apply)

        self._restore_btn = QPushButton("Restore Backup...")
        self._restore_btn.clicked.connect(self._on_restore)

        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.reject)

        btn_row.addWidget(self._apply_btn)
        btn_row.addWidget(self._restore_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

        self._prepare_plan()

    def _prepare_plan(self) -> None:
        self._apply_btn.setEnabled(False)
        self._status_lbl.setText(
            f"Preparing deployment for "
            f"{self._config.host}:{self._config.port}..."
        )
        fmt = cast(DeployFormat, self._format_combo.currentData())
        self._prep_worker = ManageSievePrepareWorker(
            self._config,
            generated_standard=self._generated_standard,
            generated_roundcube=self._generated_roundcube,
            deploy_mode=self._deploy_mode,
            deploy_format=fmt,
            script_name=self._script_name,
            position=self._position,
        )
        self._prep_worker.plan_ready.connect(self._on_plan_ready)
        self._prep_worker.error.connect(self._on_error)
        self._prep_worker.start()

    def _make_editor(self) -> QPlainTextEdit:
        edit = QPlainTextEdit(self)
        edit.setReadOnly(True)
        font = QFont("Monospace")
        font.setStyleHint(QFont.StyleHint.TypeWriter)
        edit.setFont(font)
        return edit

    def _on_plan_ready(self, plan_obj: object) -> None:
        if not isinstance(plan_obj, DeploymentPlan):
            return
        self._plan = plan_obj
        rc_note = (
            " (Roundcube format)" if plan_obj.used_roundcube_format else ""
        )
        self._status_lbl.setText(
            f"Target script: {plan_obj.target_name} | "
            f"Mode: {plan_obj.deploy_mode}{rc_note} | "
            f"Active on server: {plan_obj.previous_active_name or 'none'}"
        )
        self._diff_edit.setPlainText(
            plan_obj.diff_text or "(No changes compared to remote script.)"
        )
        self._final_edit.setPlainText(plan_obj.final_content)

        if plan_obj.check_result.ok and plan_obj.has_space:
            warn = (
                f" | Warnings: {'; '.join(plan_obj.check_result.warnings)}"
                if plan_obj.check_result.warnings
                else ""
            )
            self._check_lbl.setText(f"CHECKSCRIPT: Passed{warn}")
            self._apply_btn.setEnabled(True)
        elif not plan_obj.has_space:
            self._check_lbl.setText("CHECKSCRIPT: Insufficient server quota.")
            self._apply_btn.setEnabled(False)
        else:
            self._check_lbl.setText(
                f"CHECKSCRIPT Failed: {plan_obj.check_result.diagnostics}"
            )
            self._apply_btn.setEnabled(False)

    def _on_apply(self) -> None:
        if self._plan is None:
            return
        if (
            self._plan.deploy_mode == "standalone"
            and self._plan.previous_active_name
            and self._plan.previous_active_name != self._plan.target_name
            and self._activate_cb.isChecked()
        ):
            ans = QMessageBox.question(
                self,
                "Replace Active Script?",
                f"Script {self._plan.previous_active_name!r} is currently "
                f"active. Activate {self._plan.target_name!r} instead?",
            )
            if ans != QMessageBox.StandardButton.Yes:
                return

        self._apply_btn.setEnabled(False)
        self._status_lbl.setText("Uploading script to ManageSieve server...")
        self._apply_worker = ManageSieveApplyWorker(
            self._config,
            self._plan,
            activate=self._activate_cb.isChecked(),
        )
        self._apply_worker.applied.connect(self._on_applied)
        self._apply_worker.error.connect(self._on_error)
        self._apply_worker.start()

    def _on_applied(self, outcome_obj: object) -> None:
        if isinstance(outcome_obj, DeploymentOutcome):
            state = (
                "uploaded and activated"
                if outcome_obj.activated
                else "uploaded (inactive)"
            )
            QMessageBox.information(
                self,
                "Deployment Complete",
                f"Script {outcome_obj.plan.target_name!r} {state}.",
            )
            self.accept()

    def _on_restore(self) -> None:
        entries = self._backup_store.list_backups(
            host=self._config.host,
            port=self._config.port,
            user=self._config.user,
        )
        if not entries:
            QMessageBox.information(
                self, "No Backups", "No local backups found for this account."
            )
            return
        labels = [
            f"{e.timestamp} | {e.script_name} "
            f"({'ACTIVE' if e.was_active else 'inactive'})"
            for e in entries
        ]
        choice, ok = QInputDialog.getItem(
            self,
            "Restore Backup",
            "Select backup to restore:",
            labels,
            0,
            False,
        )
        if not ok or not choice:
            return
        idx = labels.index(choice)
        entry = entries[idx]
        self._restore_btn.setEnabled(False)
        self._status_lbl.setText(f"Restoring {entry.script_name!r}...")
        self._restore_worker = ManageSieveRestoreWorker(self._config, entry)
        self._restore_worker.restored.connect(self._on_restored)
        self._restore_worker.error.connect(self._on_error)
        self._restore_worker.start()

    def _on_restored(self, script_name: str) -> None:
        self._restore_btn.setEnabled(True)
        QMessageBox.information(
            self,
            "Backup Restored",
            f"Restored backup for {script_name!r}.",
        )
        self.accept()

    def _on_error(self, message: str) -> None:
        self._apply_btn.setEnabled(
            self._plan is not None
            and self._plan.check_result.ok
            and self._plan.has_space
        )
        self._restore_btn.setEnabled(True)
        self._status_lbl.setText(f"Error: {message}")
        QMessageBox.warning(self, "ManageSieve Error", message)
