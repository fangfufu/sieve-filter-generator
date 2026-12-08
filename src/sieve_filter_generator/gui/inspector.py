"""Safe plain-text and structured-header message inspector widget."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.ingest.normaliser import NormalisedMessage
from sieve_filter_generator.session import RuleMatchAttribution
from sieve_filter_generator.sieve.simulator import ClauseEvidence

_KEY_HEADERS: tuple[str, ...] = (
    "from",
    "reply-to",
    "return-path",
    "sender",
    "subject",
    "authentication-results",
    "x-spam-flag",
    "x-spam-score",
    "x-spam-level",
    "list-id",
    "message-id",
)


class MessageInspectorWidget(QWidget):
    """Displays matched messages strictly as plain text and headers."""

    craft_rule_requested = Signal(str, str)
    suggest_feature_requested = Signal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._messages: list[NormalisedMessage] = []
        self._badges: list[str] = []
        self._attributions: list[list[RuleMatchAttribution]] = []
        self._attr_provider: (
            Callable[[NormalisedMessage], list[RuleMatchAttribution]] | None
        ) = None
        self._current_attrs: list[RuleMatchAttribution] = []
        self._trace_clauses: list[ClauseEvidence | None] = []
        self._current_msg: NormalisedMessage | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        self._msg_list = QListWidget(splitter)
        self._msg_list.currentRowChanged.connect(self._on_select_message)

        right = QWidget(splitter)
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)

        self._header_label = QLabel("Select a rule or message to inspect.")
        self._header_label.setWordWrap(True)
        self._header_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        right_layout.addWidget(self._header_label)

        hdr_bar = QHBoxLayout()
        self._hdr_filter = QLineEdit()
        self._hdr_filter.setPlaceholderText("Filter headers...")
        self._hdr_filter.textChanged.connect(self._populate_headers_table)
        self._craft_hdr_btn = QPushButton("Craft Rule from Selection")
        self._craft_hdr_btn.setEnabled(False)
        self._craft_hdr_btn.clicked.connect(self._on_craft_from_selection)
        self._feat_hdr_btn = QPushButton("Suggest as Detection Feature")
        self._feat_hdr_btn.setEnabled(False)
        self._feat_hdr_btn.clicked.connect(self._on_suggest_from_selection)
        hdr_bar.addWidget(self._hdr_filter, 1)
        hdr_bar.addWidget(self._craft_hdr_btn)
        hdr_bar.addWidget(self._feat_hdr_btn)
        right_layout.addLayout(hdr_bar)

        detail_split = QSplitter(Qt.Orientation.Vertical, right)

        self._trace_box = QWidget(detail_split)
        trace_layout = QVBoxLayout(self._trace_box)
        trace_layout.setContentsMargins(0, 0, 0, 0)
        trace_bar = QHBoxLayout()
        self._trace_label = QLabel("Rule Match Trace:")
        self._show_non_matching_cb = QCheckBox("Show non-matching rules")
        self._show_non_matching_cb.toggled.connect(
            self._populate_trace_table
        )
        trace_bar.addWidget(self._trace_label)
        trace_bar.addStretch(1)
        trace_bar.addWidget(self._show_non_matching_cb)
        trace_layout.addLayout(trace_bar)

        self._trace_table = QTableWidget(0, 4, self._trace_box)
        self._trace_table.setHorizontalHeaderLabels(
            ["Rule", "Result", "Triggered Clause", "Evidence"]
        )
        self._trace_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self._trace_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        trace_hdr = self._trace_table.horizontalHeader()
        trace_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        trace_hdr.setStretchLastSection(True)
        self._trace_table.setColumnWidth(0, 170)
        self._trace_table.setColumnWidth(1, 75)
        self._trace_table.setColumnWidth(2, 170)
        self._trace_table.itemSelectionChanged.connect(
            self._on_trace_clause_selected
        )
        trace_layout.addWidget(self._trace_table)
        self._trace_box.setVisible(False)

        self._headers_table = QTableWidget(0, 2, detail_split)
        self._headers_table.setHorizontalHeaderLabels(["Header", "Value"])
        self._headers_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self._headers_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        hdr_view = self._headers_table.horizontalHeader()
        hdr_view.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr_view.setStretchLastSection(True)
        self._headers_table.setColumnWidth(0, 150)
        self._headers_table.itemSelectionChanged.connect(
            self._update_action_buttons
        )

        self._body_tabs = QTabWidget(detail_split)
        self._body_view = QPlainTextEdit()
        self._body_view.setReadOnly(True)
        self._body_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self._body_view.selectionChanged.connect(self._update_action_buttons)

        self._raw_body_view = QPlainTextEdit()
        self._raw_body_view.setReadOnly(True)
        self._raw_body_view.setLineWrapMode(
            QPlainTextEdit.LineWrapMode.WidgetWidth
        )
        self._raw_body_view.selectionChanged.connect(
            self._update_action_buttons
        )

        self._body_tabs.addTab(self._body_view, "Plain Text")
        self._body_tabs.addTab(self._raw_body_view, "Raw Body")
        detail_split.setSizes([110, 140, 200])
        right_layout.addWidget(detail_split, 1)

        splitter.setSizes([230, 470])
        layout.addWidget(splitter)

    def set_attribution_provider(
        self,
        provider: (
            Callable[[NormalisedMessage], list[RuleMatchAttribution]] | None
        ),
    ) -> None:
        """Register a callback returning rule attributions per message."""
        self._attr_provider = provider

    def set_messages(
        self,
        messages: Sequence[NormalisedMessage],
        *,
        badges: Sequence[str] | None = None,
        attributions: Sequence[Sequence[RuleMatchAttribution]] | None = None,
    ) -> None:
        """Populate the list with *messages* and show the first entry."""
        self._messages = list(messages)
        self._badges = list(badges) if badges is not None else []
        self._attributions = (
            [list(a) for a in attributions] if attributions is not None else []
        )
        self._msg_list.clear()
        for idx, msg in enumerate(self._messages):
            from_vals = msg.headers.get("from", ("",))
            subj = msg.subject() or "(no subject)"
            if idx < len(self._badges) and self._badges[idx]:
                tag = f"[{self._badges[idx]}]"
            else:
                tag = "[SPAM]" if msg.label == "spam" else "[HAM]"
            item = QListWidgetItem(f"{tag} {from_vals[0]} — {subj}")
            self._msg_list.addItem(item)
        if self._messages:
            self._msg_list.setCurrentRow(0)
        else:
            self._current_msg = None
            self._current_attrs = []
            self._trace_clauses = []
            self._trace_box.setVisible(False)
            self._header_label.setText("No matched messages.")
            self._headers_table.setRowCount(0)
            self._body_view.clear()
            self._raw_body_view.clear()
            self._update_action_buttons()

    def show_single_message(
        self,
        msg: NormalisedMessage,
        *,
        attributions: Sequence[RuleMatchAttribution] | None = None,
        show_non_matching: bool = False,
    ) -> None:
        """Display a single message directly."""
        if show_non_matching:
            self._show_non_matching_cb.setChecked(True)
        self.set_messages(
            [msg],
            attributions=[attributions] if attributions is not None else None,
        )

    def _on_select_message(self, row: int) -> None:
        if not (0 <= row < len(self._messages)):
            return
        msg = self._messages[row]
        self._current_msg = msg
        from_val = msg.headers.get("from", ("",))[0]
        subj = msg.subject() or "(no subject)"
        self._header_label.setText(
            f"UID: {msg.uid}  |  Source: {msg.source}  |  "
            f"Size: {msg.size_bytes} B\nFrom: {from_val}  |  Subject: {subj}"
        )
        self._populate_headers_table()
        self._body_view.setPlainText(
            msg.body_text
            or "(no plain text body; enable 'body' extension to fetch)"
        )
        self._raw_body_view.setPlainText(
            msg.body_raw or "(no raw text body)"
        )
        self._body_view.setExtraSelections([])
        self._raw_body_view.setExtraSelections([])

        if row < len(self._attributions):
            self._current_attrs = list(self._attributions[row])
        elif self._attr_provider is not None:
            self._current_attrs = self._attr_provider(msg)
        else:
            self._current_attrs = []
        self._populate_trace_table()
        self._update_action_buttons()

    def _populate_trace_table(self) -> None:
        self._trace_table.setRowCount(0)
        self._trace_clauses = []
        if not self._current_attrs:
            self._trace_box.setVisible(False)
            return

        self._trace_box.setVisible(True)
        show_all = self._show_non_matching_cb.isChecked()
        matched_cnt = sum(1 for a in self._current_attrs if a.simulator_matched)
        drift_cnt = sum(1 for a in self._current_attrs if a.drift)
        drift_note = f"  |  DRIFT: {drift_cnt}" if drift_cnt else ""
        self._trace_label.setText(
            f"Rule Match Trace ({matched_cnt} matched / "
            f"{len(self._current_attrs)} evaluated{drift_note}):"
        )

        rows_data: list[
            tuple[RuleMatchAttribution, ClauseEvidence | None, str, str]
        ] = []
        for attr in self._current_attrs:
            if not show_all and not attr.simulator_matched and not attr.drift:
                continue
            clauses = (
                attr.explanation.winning_clauses()
                if attr.simulator_matched
                else attr.explanation.failing_clauses()
            )
            if not clauses:
                rows_data.append(
                    (
                        attr,
                        None,
                        attr.explanation.summary(),
                        "",
                    )
                )
            else:
                for ev in clauses:
                    clause_lbl = ev.target
                    if ev.matched_key is not None:
                        clause_lbl = f"{ev.target}: {ev.matched_key!r}"
                    rows_data.append(
                        (
                            attr,
                            ev,
                            clause_lbl,
                            ev.matched_value or "",
                        )
                    )

        self._trace_table.setRowCount(len(rows_data))
        for r_idx, (attr, row_ev, clause_lbl, evidence_txt) in enumerate(
            rows_data
        ):
            self._trace_clauses.append(row_ev)
            if attr.drift:
                status = "DRIFT!"
                colour = QColor("#b91c1c")
            elif attr.simulator_matched:
                status = "MATCH"
                colour = QColor("#15803d")
            else:
                status = "NO MATCH"
                colour = QColor("#6b7280")

            rule_item = QTableWidgetItem(attr.rule.description)
            status_item = QTableWidgetItem(status)
            status_item.setForeground(QBrush(colour))
            clause_item = QTableWidgetItem(clause_lbl)
            ev_item = QTableWidgetItem(evidence_txt)

            self._trace_table.setItem(r_idx, 0, rule_item)
            self._trace_table.setItem(r_idx, 1, status_item)
            self._trace_table.setItem(r_idx, 2, clause_item)
            self._trace_table.setItem(r_idx, 3, ev_item)

    def _on_trace_clause_selected(self) -> None:
        rows = self._trace_table.selectionModel().selectedRows()
        if not rows or self._current_msg is None:
            return
        r = rows[0].row()
        if not (0 <= r < len(self._trace_clauses)):
            return
        ev: ClauseEvidence | None = self._trace_clauses[r]
        if ev is None:
            return

        if ev.header_name:
            if self._hdr_filter.text():
                self._hdr_filter.clear()
            target_hdr = ev.header_name.lower()
            for row_idx in range(self._headers_table.rowCount()):
                name_item = self._headers_table.item(row_idx, 0)
                val_item = self._headers_table.item(row_idx, 1)
                if name_item is None or val_item is None:
                    continue
                if name_item.text().lower() != target_hdr:
                    continue
                if ev.matched_value and ev.matched_value != val_item.text():
                    continue
                self._headers_table.selectRow(row_idx)
                self._headers_table.scrollToItem(name_item)
                break
            return

        if ev.body_field is not None and ev.span is not None:
            has_raw = bool(self._current_msg.body_raw)
            use_raw = ev.body_field == "raw" or has_raw
            edit = self._raw_body_view if use_raw else self._body_view
            tab_idx = 1 if use_raw else 0
            self._body_tabs.setCurrentIndex(tab_idx)
            self._highlight_span(edit, ev.span)

    @staticmethod
    def _highlight_span(
        edit: QPlainTextEdit, span: tuple[int, int]
    ) -> None:
        text_len = len(edit.toPlainText())
        start = max(0, min(span[0], text_len))
        end = max(start, min(span[1], text_len))
        cursor = edit.textCursor()
        cursor.setPosition(start)
        cursor.setPosition(end, QTextCursor.MoveMode.KeepAnchor)
        sel = QTextEdit.ExtraSelection()
        sel.cursor = cursor
        fmt = QTextCharFormat()
        fmt.setBackground(QColor("#fef08a"))
        fmt.setForeground(QColor("#111827"))
        sel.format = fmt
        edit.setExtraSelections([sel])
        nav = edit.textCursor()
        nav.setPosition(start)
        edit.setTextCursor(nav)
        edit.ensureCursorVisible()

    def _populate_headers_table(self) -> None:
        self._headers_table.setRowCount(0)
        if self._current_msg is None:
            return
        query = self._hdr_filter.text().strip().lower()
        ordered_keys: list[str] = []
        seen: set[str] = set()
        for key in _KEY_HEADERS:
            if key in self._current_msg.headers:
                ordered_keys.append(key)
                seen.add(key)
        for key in sorted(self._current_msg.headers):
            if key not in seen:
                ordered_keys.append(key)

        rows: list[tuple[str, str]] = []
        for hdr in ordered_keys:
            for val in self._current_msg.headers.get(hdr, ()):
                if query and query not in hdr and query not in val.lower():
                    continue
                rows.append((hdr.title(), val))

        self._headers_table.setRowCount(len(rows))
        for r_idx, (name, val) in enumerate(rows):
            self._headers_table.setItem(r_idx, 0, QTableWidgetItem(name))
            self._headers_table.setItem(r_idx, 1, QTableWidgetItem(val))

    def _selected_target_and_value(self) -> tuple[str, str] | None:
        body_edit = (
            self._body_view
            if self._body_tabs.currentIndex() == 0
            else self._raw_body_view
        )
        selected_text = body_edit.textCursor().selectedText().strip()
        if selected_text:
            return ("__body__", selected_text)
        rows = self._headers_table.selectionModel().selectedRows()
        if rows:
            r = rows[0].row()
            name_item = self._headers_table.item(r, 0)
            val_item = self._headers_table.item(r, 1)
            if name_item is not None and val_item is not None:
                return (name_item.text(), val_item.text())
        return None

    def _update_action_buttons(self) -> None:
        enabled = self._selected_target_and_value() is not None
        self._craft_hdr_btn.setEnabled(enabled)
        self._feat_hdr_btn.setEnabled(enabled)

    def _on_craft_from_selection(self) -> None:
        pair = self._selected_target_and_value()
        if pair is not None:
            self.craft_rule_requested.emit(pair[0], pair[1])

    def _on_suggest_from_selection(self) -> None:
        pair = self._selected_target_and_value()
        if pair is not None:
            self.suggest_feature_requested.emit(pair[0], pair[1])
