"""Near-misses and leaked-spam triage panel for the desktop workbench."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.gui.inspector import MessageInspectorWidget
from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.learner.triage import NearMissItem


class TriagePanel(QWidget):
    """Displays near-miss rules blocked by 1-2 INBOX messages for triage."""

    ignore_leaked_spam = Signal(str)
    confirm_valid_ham = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._items: list[NearMissItem] = []
        self._ham_messages: list[NormalisedMessage] = []
        self._current_blocker_uid: str = ""

        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)

        info = QLabel(
            "High-recall rules blocked by 1-2 untrusted INBOX messages. "
            "Inspect the blocking email below and mark leaked spam to unlock "
            "the rule without altering your remote mailbox."
        )
        info.setWordWrap(True)
        layout.addWidget(info)

        splitter = QSplitter(Qt.Orientation.Vertical, self)

        self._table = QTableWidget(0, 3, splitter)
        self._table.setHorizontalHeaderLabels(
            ["Candidate Rule", "+Spam Gain", "Blocking Ham"]
        )
        self._table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self._table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        triage_hdr = self._table.horizontalHeader()
        triage_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        triage_hdr.setStretchLastSection(True)
        self._table.setColumnWidth(0, 420)
        self._table.setColumnWidth(1, 95)
        self._table.itemSelectionChanged.connect(self._on_selection_changed)

        bottom = QWidget(splitter)
        bottom_layout = QVBoxLayout(bottom)
        bottom_layout.setContentsMargins(0, 0, 0, 0)

        btn_row = QHBoxLayout()
        self._ignore_btn = QPushButton("Ignore as Leaked Spam")
        self._ignore_btn.setEnabled(False)
        self._ignore_btn.clicked.connect(self._on_ignore_clicked)
        self._confirm_btn = QPushButton("Confirm Valid Ham")
        self._confirm_btn.setEnabled(False)
        self._confirm_btn.clicked.connect(self._on_confirm_clicked)
        btn_row.addWidget(self._ignore_btn)
        btn_row.addWidget(self._confirm_btn)
        btn_row.addStretch(1)
        bottom_layout.addLayout(btn_row)

        self._inspector = MessageInspectorWidget(bottom)
        bottom_layout.addWidget(self._inspector)

        splitter.setSizes([180, 260])
        layout.addWidget(splitter)

    def set_near_misses(
        self,
        items: list[NearMissItem],
        ham_messages: list[NormalisedMessage],
    ) -> None:
        """Populate the near-miss table and clear the inspector."""
        self._items = list(items)
        self._ham_messages = ham_messages
        self._current_blocker_uid = ""
        self._ignore_btn.setEnabled(False)
        self._confirm_btn.setEnabled(False)

        self._table.setRowCount(len(self._items))
        for row_idx, item in enumerate(self._items):
            self._table.setItem(
                row_idx, 0, QTableWidgetItem(item.rule.description)
            )
            self._table.setItem(
                row_idx, 1, QTableWidgetItem(f"+{item.marginal_spam_gain}")
            )
            self._table.setItem(
                row_idx,
                2,
                QTableWidgetItem(str(len(item.blocking_ham_indices))),
            )

        if self._items:
            self._table.selectRow(0)
        else:
            self._inspector.set_messages([])

    def _on_selection_changed(self) -> None:
        rows = self._table.selectionModel().selectedRows()
        if not rows:
            return
        row_idx = rows[0].row()
        if not (0 <= row_idx < len(self._items)):
            return
        item = self._items[row_idx]
        blockers = [self._ham_messages[i] for i in item.blocking_ham_indices]
        self._inspector.set_messages(blockers)
        if blockers:
            self._current_blocker_uid = blockers[0].uid
            self._ignore_btn.setEnabled(True)
            self._confirm_btn.setEnabled(True)

    def _on_ignore_clicked(self) -> None:
        if self._current_blocker_uid:
            self.ignore_leaked_spam.emit(self._current_blocker_uid)

    def _on_confirm_clicked(self) -> None:
        if self._current_blocker_uid:
            self.confirm_valid_ham.emit(self._current_blocker_uid)
