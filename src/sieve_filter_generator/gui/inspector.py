"""Safe plain-text and structured-header message inspector widget."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.ingest.normaliser import NormalisedMessage


class MessageInspectorWidget(QWidget):
    """Displays matched messages strictly as plain text and headers."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._messages: list[NormalisedMessage] = []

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

        self._body_view = QPlainTextEdit(right)
        self._body_view.setReadOnly(True)
        self._body_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        right_layout.addWidget(self._body_view)

        splitter.setSizes([240, 460])
        layout.addWidget(splitter)

    def set_messages(self, messages: list[NormalisedMessage]) -> None:
        """Populate the list with *messages* and show the first entry."""
        self._messages = list(messages)
        self._msg_list.clear()
        for msg in self._messages:
            from_vals = msg.headers.get("from", ("",))
            subj = msg.subject() or "(no subject)"
            tag = "[SPAM]" if msg.label == "spam" else "[HAM]"
            item = QListWidgetItem(f"{tag} {from_vals[0]} — {subj}")
            self._msg_list.addItem(item)
        if self._messages:
            self._msg_list.setCurrentRow(0)
        else:
            self._header_label.setText("No matched messages.")
            self._body_view.clear()

    def show_single_message(self, msg: NormalisedMessage) -> None:
        """Display a single message directly."""
        self.set_messages([msg])

    def _on_select_message(self, row: int) -> None:
        if not (0 <= row < len(self._messages)):
            return
        msg = self._messages[row]
        key_headers = [
            "from",
            "reply-to",
            "return-path",
            "subject",
            "authentication-results",
            "x-spam-flag",
            "x-spam-score",
            "x-spam-level",
        ]
        lines = [f"UID: {msg.uid}  |  Source: {msg.source}"]
        for hdr in key_headers:
            vals = msg.headers.get(hdr)
            if vals:
                lines.append(f"{hdr.title()}: {vals[0]}")
        self._header_label.setText("\n".join(lines))
        self._body_view.setPlainText(msg.body_text or "(no plain text body)")
