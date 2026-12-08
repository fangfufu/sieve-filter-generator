"""Safe plain-text and structured-header message inspector widget."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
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
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.ingest.normaliser import NormalisedMessage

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
        detail_split.setSizes([150, 220])
        right_layout.addWidget(detail_split, 1)

        splitter.setSizes([230, 470])
        layout.addWidget(splitter)

    def set_messages(
        self,
        messages: Sequence[NormalisedMessage],
        *,
        badges: Sequence[str] | None = None,
    ) -> None:
        """Populate the list with *messages* and show the first entry."""
        self._messages = list(messages)
        self._badges = list(badges) if badges is not None else []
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
            self._header_label.setText("No matched messages.")
            self._headers_table.setRowCount(0)
            self._body_view.clear()
            self._raw_body_view.clear()
            self._update_action_buttons()

    def show_single_message(self, msg: NormalisedMessage) -> None:
        """Display a single message directly."""
        self.set_messages([msg])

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
        self._update_action_buttons()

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
