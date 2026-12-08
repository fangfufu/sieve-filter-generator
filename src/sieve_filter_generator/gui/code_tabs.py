"""Syntax-highlighted Sieve code tabs and Roundcube visual guide."""

from __future__ import annotations

import re
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import (
    QColor,
    QFont,
    QGuiApplication,
    QSyntaxHighlighter,
    QTextCharFormat,
    QTextDocument,
)
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.reporting.formatter import VisualGuideRow


class SieveHighlighter(QSyntaxHighlighter):
    """Lightweight syntax highlighter for RFC 5228 Sieve scripts."""

    def __init__(self, document: QTextDocument) -> None:
        super().__init__(document)
        self._rules: list[tuple[re.Pattern[str], QTextCharFormat]] = []

        kw_fmt = QTextCharFormat()
        kw_fmt.setForeground(QColor("#1d4ed8"))
        kw_fmt.setFontWeight(QFont.Weight.Bold)
        keywords = (
            r"\b(?:require|if|elsif|else|anyof|allof|not|header|address|"
            r"envelope|exists|size|body|true|false|fileinto|addflag|setflag|"
            r"discard|keep|stop)\b"
        )
        self._rules.append((re.compile(keywords), kw_fmt))

        tag_fmt = QTextCharFormat()
        tag_fmt.setForeground(QColor("#7c3aed"))
        self._rules.append((re.compile(r":[a-zA-Z0-9_]+"), tag_fmt))

        str_fmt = QTextCharFormat()
        str_fmt.setForeground(QColor("#047857"))
        self._rules.append((re.compile(r'"(?:\\.|[^"\\])*"'), str_fmt))

        cmt_fmt = QTextCharFormat()
        cmt_fmt.setForeground(QColor("#6b7280"))
        self._rules.append((re.compile(r"#.*$"), cmt_fmt))

    def highlightBlock(self, text: str) -> None:
        for pattern, fmt in self._rules:
            for match in pattern.finditer(text):
                self.setFormat(match.start(), match.end() - match.start(), fmt)


class CodeOutputTabs(QWidget):
    """Tabbed Standard .sieve, Roundcube .sieve, and Visual Guide viewer."""

    deploy_requested = Signal()
    sweep_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self._tabs = QTabWidget(self)
        self._std_edit = self._make_editor()
        self._rc_edit = self._make_editor()
        self._std_hl = SieveHighlighter(self._std_edit.document())
        self._rc_hl = SieveHighlighter(self._rc_edit.document())

        self._guide_table = QTableWidget(0, 5, self)
        self._guide_table.setHorizontalHeaderLabels(
            ["Rule", "Match", "Field", "Operator", "Pattern"]
        )
        guide_hdr = self._guide_table.horizontalHeader()
        guide_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        guide_hdr.setStretchLastSection(True)

        self._tabs.addTab(self._std_edit, "Standard .sieve")
        self._tabs.addTab(self._rc_edit, "Roundcube .sieve")
        self._tabs.addTab(self._guide_table, "Roundcube Visual Guide")
        layout.addWidget(self._tabs)

        bar = QHBoxLayout()
        self._copy_btn = QPushButton("Copy Active Script")
        self._copy_btn.clicked.connect(self._copy_active)
        self._save_btn = QPushButton("Save .sieve As...")
        self._save_btn.clicked.connect(self._save_active)
        self._deploy_btn = QPushButton("Deploy to Sieve Server...")
        self._deploy_btn.setEnabled(False)
        self._deploy_btn.clicked.connect(self.deploy_requested.emit)
        self._sweep_btn = QPushButton("Sweep Existing Mail...")
        self._sweep_btn.setEnabled(False)
        self._sweep_btn.clicked.connect(self.sweep_requested.emit)
        self._parity_label = QLabel("")
        self._parity_label.setAlignment(Qt.AlignmentFlag.AlignRight)

        bar.addWidget(self._copy_btn)
        bar.addWidget(self._save_btn)
        bar.addWidget(self._deploy_btn)
        bar.addWidget(self._sweep_btn)
        bar.addStretch(1)
        bar.addWidget(self._parity_label)
        layout.addLayout(bar)

    def _make_editor(self) -> QPlainTextEdit:
        editor = QPlainTextEdit(self)
        editor.setReadOnly(True)
        font = QFont("Monospace")
        font.setStyleHint(QFont.StyleHint.TypeWriter)
        editor.setFont(font)
        return editor

    def update_outputs(
        self,
        standard_text: str,
        roundcube_text: str,
        guide_rows: list[VisualGuideRow],
        parity_status: str,
    ) -> None:
        """Refresh all three output views and simulator parity indicator."""
        self._std_edit.setPlainText(standard_text)
        self._rc_edit.setPlainText(roundcube_text)
        self._parity_label.setText(parity_status)
        has_script = bool(standard_text.strip())
        self._deploy_btn.setEnabled(has_script)
        self._sweep_btn.setEnabled(has_script)

        self._guide_table.setRowCount(len(guide_rows))
        for idx, row in enumerate(guide_rows):
            self._guide_table.setItem(idx, 0, QTableWidgetItem(row.rule_name))
            self._guide_table.setItem(idx, 1, QTableWidgetItem(row.logic))
            self._guide_table.setItem(idx, 2, QTableWidgetItem(row.field))
            self._guide_table.setItem(idx, 3, QTableWidgetItem(row.operator))
            self._guide_table.setItem(idx, 4, QTableWidgetItem(row.pattern))

    def active_script_text(self) -> str:
        """Return text of the currently selected .sieve tab."""
        if self._tabs.currentIndex() == 1:
            return self._rc_edit.toPlainText()
        return self._std_edit.toPlainText()

    def _copy_active(self) -> None:
        text = self.active_script_text()
        clipboard = QGuiApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text)

    def _save_active(self) -> None:
        text = self.active_script_text()
        if not text.strip():
            return
        path_str, _ = QFileDialog.getSaveFileName(
            self,
            "Save Sieve Script",
            "spam-filter.sieve",
            "Sieve Scripts (*.sieve);;All Files (*)",
        )
        if path_str:
            try:
                Path(path_str).write_text(text, encoding="utf-8")
            except OSError as exc:
                QMessageBox.warning(self, "Save Failed", str(exc))
