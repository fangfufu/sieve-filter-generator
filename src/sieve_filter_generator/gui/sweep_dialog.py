"""Modal PySide6 dialogue for opt-in retroactive IMAP mail sweeping."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.deploy import SweepCandidate, SweepReport
from sieve_filter_generator.gui.worker import (
    ImapSweepApplyWorker,
    ImapSweepScanWorker,
)
from sieve_filter_generator.ingest import ImapConfig


class ImapSweepDialog(QDialog):
    """Two-phase dry-run scan and selective execution for existing IMAP mail."""

    def __init__(
        self,
        config: ImapConfig,
        script_text: str,
        *,
        all_folders: Sequence[str],
        default_folders: Sequence[str],
        sent_folders: Sequence[str] = (),
        confirmed_ham_uids: frozenset[str] = frozenset(),
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Sweep Existing IMAP Mail")
        self.resize(880, 620)

        self._config = config
        self._script_text = script_text
        self._sent_folders = tuple(sent_folders)
        self._confirmed_ham_uids = confirmed_ham_uids
        self._candidates: list[SweepCandidate] = []
        self._scan_worker: ImapSweepScanWorker | None = None
        self._apply_worker: ImapSweepApplyWorker | None = None

        layout = QVBoxLayout(self)

        top_row = QHBoxLayout()
        folder_box = QVBoxLayout()
        folder_box.addWidget(QLabel("Folders to scan (read-only dry run):"))
        self._folder_list = QListWidget()
        self._folder_list.setMaximumHeight(110)
        folder_choices = list(dict.fromkeys([*default_folders, *all_folders]))
        default_set = set(default_folders)
        sent_set = set(sent_folders)
        for name in folder_choices:
            if name in sent_set:
                continue
            item = QListWidgetItem(name)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            checked = name in default_set
            item.setCheckState(
                Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
            )
            self._folder_list.addItem(item)
        folder_box.addWidget(self._folder_list)
        top_row.addLayout(folder_box, 1)

        ctrl_box = QVBoxLayout()
        self._scan_btn = QPushButton("Scan Folders (Dry Run)")
        self._scan_btn.clicked.connect(self._on_scan)
        self._cancel_btn = QPushButton("Cancel")
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.clicked.connect(self._on_cancel)
        self._create_missing_cb = QCheckBox("Create missing target folders")
        ctrl_box.addWidget(self._scan_btn)
        ctrl_box.addWidget(self._cancel_btn)
        ctrl_box.addWidget(self._create_missing_cb)
        ctrl_box.addStretch(1)
        top_row.addLayout(ctrl_box)
        layout.addLayout(top_row)

        self._status_lbl = QLabel(
            "Select folders and click Scan Folders (Dry Run)."
        )
        layout.addWidget(self._status_lbl)

        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 100)
        layout.addWidget(self._progress_bar)

        splitter = QSplitter(Qt.Orientation.Vertical, self)
        self._table = QTableWidget(0, 6, splitter)
        self._table.setHorizontalHeaderLabels(
            ["Apply", "Folder", "UID", "From", "Trigger", "Subject / Target"]
        )
        sweep_hdr = self._table.horizontalHeader()
        sweep_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        sweep_hdr.setStretchLastSection(True)
        self._table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self._table.itemSelectionChanged.connect(self._on_row_selected)

        self._preview = QPlainTextEdit(splitter)
        self._preview.setReadOnly(True)
        splitter.setSizes([300, 170])
        layout.addWidget(splitter, 1)

        bottom_row = QHBoxLayout()
        sel_all = QPushButton("Select All")
        sel_all.clicked.connect(lambda: self._set_all_checked(True))
        sel_none = QPushButton("Select None")
        sel_none.clicked.connect(lambda: self._set_all_checked(False))
        self._apply_btn = QPushButton("Apply Sweep")
        self._apply_btn.setEnabled(False)
        self._apply_btn.clicked.connect(self._on_apply)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.reject)

        bottom_row.addWidget(sel_all)
        bottom_row.addWidget(sel_none)
        bottom_row.addStretch(1)
        bottom_row.addWidget(self._apply_btn)
        bottom_row.addWidget(close_btn)
        layout.addLayout(bottom_row)

    def _checked_folders(self) -> list[str]:
        out: list[str] = []
        for idx in range(self._folder_list.count()):
            item = self._folder_list.item(idx)
            if item is not None and item.checkState() == Qt.CheckState.Checked:
                out.append(item.text())
        return out

    def _set_all_checked(self, checked: bool) -> None:
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        for row in range(self._table.rowCount()):
            item = self._table.item(row, 0)
            if item is not None:
                item.setCheckState(state)

    def _on_scan(self) -> None:
        folders = self._checked_folders()
        if not folders:
            QMessageBox.information(
                self, "No Folders", "Select at least one folder to scan."
            )
            return
        self._scan_btn.setEnabled(False)
        self._apply_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)
        self._status_lbl.setText("Scanning IMAP folders (read-only)...")
        self._scan_worker = ImapSweepScanWorker(
            self._config,
            self._script_text,
            folders,
            sent_folders=self._sent_folders,
            confirmed_ham_uids=self._confirmed_ham_uids,
        )
        self._scan_worker.progress.connect(self._on_progress)
        self._scan_worker.scan_completed.connect(self._on_scan_completed)
        self._scan_worker.cancelled.connect(self._on_scan_cancelled)
        self._scan_worker.error.connect(self._on_error)
        self._scan_worker.start()

    def _on_cancel(self) -> None:
        if self._scan_worker is not None and self._scan_worker.isRunning():
            self._scan_worker.request_cancel()
        if self._apply_worker is not None and self._apply_worker.isRunning():
            self._apply_worker.request_cancel()

    def _on_progress(self, stage: str, done: int, total: int) -> None:
        self._status_lbl.setText(f"{stage} ({done}/{total})")
        if total > 0:
            self._progress_bar.setRange(0, total)
            self._progress_bar.setValue(min(done, total))

    def _on_scan_completed(
        self,
        candidates: list[SweepCandidate],
        skipped: tuple[str, ...],
        scanned: int,
    ) -> None:
        self._scan_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._candidates = candidates
        self._table.setRowCount(len(candidates))
        for idx, cand in enumerate(candidates):
            chk = QTableWidgetItem()
            chk.setFlags(chk.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            chk.setCheckState(Qt.CheckState.Checked)
            self._table.setItem(idx, 0, chk)
            self._table.setItem(idx, 1, QTableWidgetItem(cand.folder))
            self._table.setItem(idx, 2, QTableWidgetItem(cand.imap_uid))
            from_hdr = ", ".join(cand.message.headers.get("from", ()))
            self._table.setItem(idx, 3, QTableWidgetItem(from_hdr))
            trigger = cand.trigger_summary or ", ".join(cand.matched_rules)
            self._table.setItem(idx, 4, QTableWidgetItem(trigger))
            dest = cand.target_mailbox or (
                "DISCARD" if cand.is_discard else "FLAG"
            )
            self._table.setItem(
                idx, 5, QTableWidgetItem(f"{cand.message.subject()} -> {dest}")
            )
        skip_note = (
            f" (skipped target: {', '.join(skipped)})" if skipped else ""
        )
        self._status_lbl.setText(
            f"Scanned {scanned} message(s); matched {len(candidates)}"
            f"{skip_note}."
        )
        self._apply_btn.setEnabled(bool(candidates))

    def _on_scan_cancelled(self) -> None:
        self._scan_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._status_lbl.setText("Scan cancelled.")

    def _on_row_selected(self) -> None:
        rows = self._table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._candidates):
            cand = self._candidates[idx]
            msg = cand.message
            rules = ", ".join(cand.matched_rules)
            from_hdr = ", ".join(msg.headers.get("from", ()))
            details_block = (
                "\n  - " + "\n  - ".join(cand.match_details)
                if cand.match_details
                else ""
            )
            text = (
                f"From: {from_hdr}\n"
                f"Subject: {msg.subject()}\n"
                f"Matched Rules: {rules}{details_block}\n\n"
                f"{msg.body_text[:4000]}"
            )
            self._preview.setPlainText(text)

    def _selected_candidates(self) -> list[SweepCandidate]:
        chosen: list[SweepCandidate] = []
        for idx, cand in enumerate(self._candidates):
            item = self._table.item(idx, 0)
            if item is not None and item.checkState() == Qt.CheckState.Checked:
                chosen.append(cand)
        return chosen

    def _on_apply(self) -> None:
        chosen = self._selected_candidates()
        if not chosen:
            QMessageBox.information(
                self, "Nothing Selected", "Select at least one message."
            )
            return
        has_discard = any(c.is_discard for c in chosen)
        allow_discard = False
        if has_discard:
            ans = QMessageBox.warning(
                self,
                "Confirm Discard",
                "Some selected messages match a DISCARD rule and will be "
                "permanently deleted. Proceed?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
            allow_discard = True

        self._scan_btn.setEnabled(False)
        self._apply_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)
        self._apply_worker = ImapSweepApplyWorker(
            self._config,
            chosen,
            allow_discard=allow_discard,
            create_missing_folders=self._create_missing_cb.isChecked(),
        )
        self._apply_worker.progress.connect(self._on_progress)
        self._apply_worker.sweep_completed.connect(self._on_sweep_completed)
        self._apply_worker.error.connect(self._on_error)
        self._apply_worker.start()

    def _on_sweep_completed(self, report_obj: object) -> None:
        self._scan_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        if isinstance(report_obj, SweepReport):
            msg = (
                f"Moved: {report_obj.moved_messages}\n"
                f"Flagged: {report_obj.flagged_messages}\n"
                f"Discarded: {report_obj.discarded_messages}"
            )
            if report_obj.errors:
                msg += "\n\nWarnings:\n" + "\n".join(report_obj.errors)
            QMessageBox.information(self, "Sweep Complete", msg)
            self.accept()

    def _on_error(self, message: str) -> None:
        self._scan_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)
        self._apply_btn.setEnabled(bool(self._candidates))
        self._status_lbl.setText(f"Error: {message}")
        QMessageBox.warning(self, "IMAP Sweep Error", message)
