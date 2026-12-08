"""Escaped spam inspection and signal extraction panel."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.gui.inspector import MessageInspectorWidget
from sieve_filter_generator.learner.escaped import (
    EscapedCampaignGroup,
    EscapedSpamItem,
    ExtractedSignal,
    analyse_escaped_spam,
    extract_signals_for_selection,
)
from sieve_filter_generator.session import WorkbenchSession
from sieve_filter_generator.sieve.ast import HeaderTest, SieveTest


class EscapedSpamPanel(QWidget):
    """Displays uncaught spam, escape diagnostics, and quick signals."""

    craft_rule_requested = Signal(object, str, tuple)
    quick_add_rule_requested = Signal(object, str)
    suggest_feature_requested = Signal(object, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._session: WorkbenchSession | None = None
        self._items: list[EscapedSpamItem] = []
        self._groups: list[EscapedCampaignGroup] = []
        self._visible_items: list[EscapedSpamItem] = []
        self._visible_groups: list[EscapedCampaignGroup] = []
        self._signals: list[ExtractedSignal] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)

        top_bar = QHBoxLayout()
        self._search_edit = QLineEdit()
        self._search_edit.setPlaceholderText(
            "Filter escaped spam by sender, subject, or campaign..."
        )
        self._search_edit.textChanged.connect(self._refresh_table)

        self._group_cb = QCheckBox("Group by Campaign")
        self._group_cb.toggled.connect(self._refresh_table)

        self._craft_btn = QPushButton("Craft Rule for Selected...")
        self._craft_btn.setEnabled(False)
        self._craft_btn.clicked.connect(self._on_craft_for_selected)

        self._feat_btn = QPushButton("Send to Detection Features...")
        self._feat_btn.setEnabled(False)
        self._feat_btn.clicked.connect(self._on_suggest_for_selected)

        top_bar.addWidget(self._search_edit, 1)
        top_bar.addWidget(self._group_cb)
        top_bar.addWidget(self._craft_btn)
        top_bar.addWidget(self._feat_btn)
        layout.addLayout(top_bar)

        v_split = QSplitter(Qt.Orientation.Vertical, self)

        self._table = QTableWidget(0, 4, v_split)
        self._table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self._table.setSelectionMode(
            QTableWidget.SelectionMode.ExtendedSelection
        )
        tbl_hdr = self._table.horizontalHeader()
        tbl_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        tbl_hdr.setStretchLastSection(True)
        self._table.itemSelectionChanged.connect(self._on_selection_changed)

        bottom_split = QSplitter(Qt.Orientation.Horizontal, v_split)

        self._inspector = MessageInspectorWidget(bottom_split)
        self._inspector.craft_rule_requested.connect(
            self._on_inspector_craft
        )
        self._inspector.suggest_feature_requested.connect(
            self._on_inspector_suggest
        )

        sig_box = QWidget(bottom_split)
        sig_layout = QVBoxLayout(sig_box)
        sig_layout.setContentsMargins(0, 0, 0, 0)
        sig_layout.addWidget(
            QLabel("Quick Signals & Blocked Candidates for Selection:")
        )

        self._sig_table = QTableWidget(0, 4, sig_box)
        self._sig_table.setHorizontalHeaderLabels(
            ["Signal", "+Escaped", "Total Spam", "Ham FP"]
        )
        self._sig_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self._sig_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        sig_hdr = self._sig_table.horizontalHeader()
        sig_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        sig_hdr.setStretchLastSection(True)
        self._sig_table.setColumnWidth(0, 220)
        self._sig_table.setColumnWidth(1, 75)
        self._sig_table.setColumnWidth(2, 85)
        self._sig_table.setColumnWidth(3, 65)
        self._sig_table.itemSelectionChanged.connect(
            self._on_signal_selection_changed
        )
        sig_layout.addWidget(self._sig_table, 1)

        sig_btns = QHBoxLayout()
        self._sig_craft_btn = QPushButton("Open in Crafter")
        self._sig_craft_btn.setEnabled(False)
        self._sig_craft_btn.clicked.connect(self._on_open_signal_in_crafter)
        self._sig_add_btn = QPushButton("Add Rule")
        self._sig_add_btn.setEnabled(False)
        self._sig_add_btn.clicked.connect(self._on_quick_add_signal)
        self._sig_feat_btn = QPushButton("Add as Feature")
        self._sig_feat_btn.setEnabled(False)
        self._sig_feat_btn.clicked.connect(self._on_add_signal_as_feature)
        sig_btns.addWidget(self._sig_craft_btn)
        sig_btns.addWidget(self._sig_add_btn)
        sig_btns.addWidget(self._sig_feat_btn)
        sig_btns.addStretch(1)
        sig_layout.addLayout(sig_btns)

        bottom_split.setSizes([480, 420])
        v_split.setSizes([200, 280])
        layout.addWidget(v_split, 1)

    def set_session(self, session: WorkbenchSession) -> int:
        """Analyse escaped spam for *session* and return escaped count."""
        self._session = session
        self._items, self._groups = analyse_escaped_spam(session)
        self._refresh_table()
        return len(self._items)

    def _refresh_table(self) -> None:
        query = self._search_edit.text().strip().lower()
        grouped = self._group_cb.isChecked()
        self._table.clearSelection()

        if grouped:
            self._table.setHorizontalHeaderLabels(
                ["Campaign / Domain", "Count", "Sample Subject", "Reason"]
            )
            self._table.setColumnWidth(0, 220)
            self._table.setColumnWidth(1, 70)
            self._table.setColumnWidth(2, 280)
            self._visible_groups = [
                g
                for g in self._groups
                if not query
                or query in g.campaign_key.lower()
                or query in g.from_domain.lower()
                or query in g.sample_subject.lower()
            ]
            self._table.setRowCount(len(self._visible_groups))
            for r_idx, grp in enumerate(self._visible_groups):
                label = f"{grp.campaign_key} ({grp.from_domain or '-'})"
                self._table.setItem(r_idx, 0, QTableWidgetItem(label))
                self._table.setItem(
                    r_idx, 1, QTableWidgetItem(str(len(grp.spam_indices)))
                )
                self._table.setItem(
                    r_idx, 2, QTableWidgetItem(grp.sample_subject)
                )
                self._table.setItem(r_idx, 3, QTableWidgetItem(grp.top_reason))
        else:
            self._table.setHorizontalHeaderLabels(
                ["From", "Subject", "Campaign", "Escape Diagnostic"]
            )
            self._table.setColumnWidth(0, 200)
            self._table.setColumnWidth(1, 280)
            self._table.setColumnWidth(2, 140)
            self._visible_items = [
                it
                for it in self._items
                if not query
                or query in it.from_domain.lower()
                or query in it.campaign_key.lower()
                or query in it.message.subject().lower()
                or query
                in " ".join(it.message.headers.get("from", ())).lower()
            ]
            self._table.setRowCount(len(self._visible_items))
            for r_idx, item in enumerate(self._visible_items):
                from_str = item.message.headers.get("from", ("",))[0]
                subj = item.message.subject() or "(no subject)"
                diag = (
                    item.matching_unselected[0].reason
                    if item.matching_unselected
                    else item.escape_reason
                )
                self._table.setItem(r_idx, 0, QTableWidgetItem(from_str))
                self._table.setItem(r_idx, 1, QTableWidgetItem(subj))
                self._table.setItem(
                    r_idx, 2, QTableWidgetItem(item.campaign_key)
                )
                self._table.setItem(r_idx, 3, QTableWidgetItem(diag))

        if self._table.rowCount() > 0:
            self._table.selectRow(0)
        else:
            self._inspector.set_messages([])
            self._signals = []
            self._sig_table.setRowCount(0)
            self._craft_btn.setEnabled(False)
            self._feat_btn.setEnabled(False)

    def _selected_spam_indices(self) -> tuple[int, ...]:
        rows = sorted(
            {idx.row() for idx in self._table.selectionModel().selectedRows()}
        )
        if not rows:
            return ()
        if self._group_cb.isChecked():
            indices: list[int] = []
            for r in rows:
                if 0 <= r < len(self._visible_groups):
                    indices.extend(self._visible_groups[r].spam_indices)
            return tuple(dict.fromkeys(indices))
        return tuple(
            self._visible_items[r].spam_index
            for r in rows
            if 0 <= r < len(self._visible_items)
        )

    def _on_selection_changed(self) -> None:
        if self._session is None:
            return
        indices = self._selected_spam_indices()
        has_sel = bool(indices)
        self._craft_btn.setEnabled(has_sel)
        self._feat_btn.setEnabled(has_sel)
        if not has_sel:
            self._inspector.set_messages([])
            self._signals = []
            self._sig_table.setRowCount(0)
            return

        msgs = [self._session.spam[i] for i in indices[:30]]
        self._inspector.set_messages(msgs)

        self._signals = extract_signals_for_selection(self._session, indices)
        self._sig_table.setRowCount(len(self._signals))
        for r_idx, sig in enumerate(self._signals):
            self._sig_table.setItem(
                r_idx, 0, QTableWidgetItem(sig.description)
            )
            self._sig_table.setItem(
                r_idx, 1, QTableWidgetItem(f"+{sig.total_escaped_hits}")
            )
            self._sig_table.setItem(
                r_idx, 2, QTableWidgetItem(str(sig.total_spam_hits))
            )
            self._sig_table.setItem(
                r_idx, 3, QTableWidgetItem(str(sig.ham_fp_count))
            )
        if self._signals:
            self._sig_table.selectRow(0)

    def _selected_signal(self) -> ExtractedSignal | None:
        rows = self._sig_table.selectionModel().selectedRows()
        if not rows:
            return None
        r = rows[0].row()
        if 0 <= r < len(self._signals):
            return self._signals[r]
        return None

    def _on_signal_selection_changed(self) -> None:
        has_sig = self._selected_signal() is not None
        self._sig_craft_btn.setEnabled(has_sig)
        self._sig_add_btn.setEnabled(has_sig)
        self._sig_feat_btn.setEnabled(has_sig)

    def _default_test_for_selection(self) -> tuple[SieveTest | None, str]:
        sig = self._selected_signal()
        if sig is not None:
            return sig.test, sig.description
        return None, ""

    def _on_craft_for_selected(self) -> None:
        test, desc = self._default_test_for_selection()
        self.craft_rule_requested.emit(
            test, desc, self._selected_spam_indices()
        )

    def _on_suggest_for_selected(self) -> None:
        test, desc = self._default_test_for_selection()
        self.suggest_feature_requested.emit(test, desc)

    def _on_open_signal_in_crafter(self) -> None:
        sig = self._selected_signal()
        if sig is not None:
            self.craft_rule_requested.emit(
                sig.test, sig.description, self._selected_spam_indices()
            )

    def _on_quick_add_signal(self) -> None:
        sig = self._selected_signal()
        if sig is not None:
            self.quick_add_rule_requested.emit(sig.test, sig.description)

    def _on_add_signal_as_feature(self) -> None:
        sig = self._selected_signal()
        if sig is not None:
            self.suggest_feature_requested.emit(sig.test, sig.description)

    def _test_from_inspector_pair(
        self, target: str, value: str
    ) -> tuple[SieveTest, str]:
        if target == "__body__":
            from sieve_filter_generator.sieve.ast import BodyTest

            return (
                BodyTest(
                    keys=(value,), transform="text", match_type="contains"
                ),
                f"Body contains {value!r}",
            )
        return (
            HeaderTest(
                headers=(target,),
                keys=(value,),
                match_type="contains",
            ),
            f"{target} contains {value!r}",
        )

    def _on_inspector_craft(self, target: str, value: str) -> None:
        test, desc = self._test_from_inspector_pair(target, value)
        self.craft_rule_requested.emit(
            test, desc, self._selected_spam_indices()
        )

    def _on_inspector_suggest(self, target: str, value: str) -> None:
        test, desc = self._test_from_inspector_pair(target, value)
        self.suggest_feature_requested.emit(test, desc)
