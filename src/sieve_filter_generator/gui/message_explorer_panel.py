"""Corpus-wide message explorer and raw/.eml rule debugger."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.gui.inspector import MessageInspectorWidget
from sieve_filter_generator.ingest.normaliser import (
    CorpusLabel,
    NormalisedMessage,
    normalise_email_bytes,
)
from sieve_filter_generator.session import (
    RuleMatchAttribution,
    WorkbenchSession,
)
from sieve_filter_generator.sieve.ast import BodyTest, HeaderTest, SieveTest


@dataclass(frozen=True, slots=True)
class _ExplorerRow:
    label: CorpusLabel
    index: int
    message: NormalisedMessage
    status: str
    status_colour: str
    attributions: list[RuleMatchAttribution]
    matched_summary: str
    trigger_summary: str
    has_drift: bool


class RawEmailTestDialog(QDialog):
    """Dialogue to test a pasted RFC 5322 email or .eml file against rules."""

    def __init__(
        self,
        session: WorkbenchSession,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Test .eml / Raw Email Against Active Rules")
        self.resize(940, 680)
        self._session = session

        layout = QVBoxLayout(self)

        top_bar = QHBoxLayout()
        load_btn = QPushButton("Load .eml File...")
        load_btn.clicked.connect(self._on_load_file)
        eval_btn = QPushButton("Evaluate Against Active Rules")
        eval_btn.clicked.connect(self._on_evaluate)
        self._result_lbl = QLabel(
            "Paste raw RFC 5322 source or load a .eml file, then click "
            "Evaluate."
        )
        self._result_lbl.setWordWrap(True)
        top_bar.addWidget(load_btn)
        top_bar.addWidget(eval_btn)
        top_bar.addWidget(self._result_lbl, 1)
        layout.addLayout(top_bar)

        splitter = QSplitter(Qt.Orientation.Vertical, self)
        self._raw_edit = QPlainTextEdit(splitter)
        self._raw_edit.setPlaceholderText(
            "Paste full RFC 5322 raw email (headers + blank line + body)..."
        )
        self._inspector = MessageInspectorWidget(splitter)
        splitter.setSizes([210, 430])
        layout.addWidget(splitter, 1)

    def _on_load_file(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            "Open .eml Message",
            "",
            "Email Files (*.eml *.msg *.txt);;All Files (*)",
        )
        if not path_str:
            return
        try:
            raw_bytes = Path(path_str).read_bytes()
        except OSError as exc:
            QMessageBox.warning(self, "Read Error", str(exc))
            return
        self._raw_edit.setPlainText(
            raw_bytes.decode("utf-8", errors="replace")
        )
        self.evaluate_raw_bytes(raw_bytes, source=Path(path_str).name)

    def _on_evaluate(self) -> None:
        raw_text = self._raw_edit.toPlainText()
        if not raw_text.strip():
            QMessageBox.information(
                self, "Empty Input", "Paste raw email text or load a .eml file."
            )
            return
        self.evaluate_raw_bytes(raw_text.encode("utf-8"), source="pasted-raw")

    def evaluate_raw_bytes(
        self, raw_bytes: bytes, *, source: str = "raw-test"
    ) -> list[RuleMatchAttribution]:
        """Normalise *raw_bytes*, evaluate active rules, and display trace."""
        msg = normalise_email_bytes(
            raw_bytes,
            uid="manual-test",
            label="spam",
            source=source,
            include_body=True,
        )
        attrs = self._session.explain_message(msg, include_inactive=False)
        trace = self._session.explain_script_for_message(
            msg, output_format="roundcube"
        )
        matched_rules = [a for a in attrs if a.simulator_matched]
        if trace.matched:
            triggers = [
                rt.explanation.summary()
                for rt in trace.rule_traces
                if rt.matched
            ]
            self._result_lbl.setText(
                f"MATCHED ({len(matched_rules)} rule(s); script rules: "
                f"{', '.join(trace.matched_rules)}) — "
                f"{'; '.join(triggers)}"
            )
        else:
            self._result_lbl.setText(
                f"NO MATCH (0/{len(attrs)} active rules matched)."
            )
        self._inspector.show_single_message(
            msg,
            attributions=attrs,
            show_non_matching=True,
        )
        return attrs


class MessageExplorerPanel(QWidget):
    """Searchable corpus explorer with per-message rule attribution."""

    craft_rule_requested = Signal(object, str, tuple)
    suggest_feature_requested = Signal(object, str)

    _FILTERS: tuple[tuple[str, str], ...] = (
        ("Caught Spam", "caught_spam"),
        ("Escaped Spam", "escaped_spam"),
        ("Ham False Positives", "ham_fp"),
        ("Simulator Drift Only", "drift"),
        ("All Spam", "all_spam"),
        ("All Ham", "all_ham"),
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._session: WorkbenchSession | None = None
        self._all_rows: list[_ExplorerRow] = []
        self._visible_rows: list[_ExplorerRow] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)

        top_bar = QHBoxLayout()
        top_bar.addWidget(QLabel("View:"))
        self._filter_combo = QComboBox()
        for label, key in self._FILTERS:
            self._filter_combo.addItem(label, key)
        self._filter_combo.currentIndexChanged.connect(self._refresh_table)

        self._search_edit = QLineEdit()
        self._search_edit.setPlaceholderText(
            "Filter by From, Subject, UID, rule name, or body..."
        )
        self._search_edit.textChanged.connect(self._refresh_table)

        self._test_raw_btn = QPushButton("Test .eml / Raw Email...")
        self._test_raw_btn.setEnabled(False)
        self._test_raw_btn.clicked.connect(self._on_open_raw_tester)

        top_bar.addWidget(self._filter_combo)
        top_bar.addWidget(self._search_edit, 1)
        top_bar.addWidget(self._test_raw_btn)
        layout.addLayout(top_bar)

        v_split = QSplitter(Qt.Orientation.Vertical, self)

        self._table = QTableWidget(0, 5, v_split)
        self._table.setHorizontalHeaderLabels(
            ["Status", "From", "Subject", "Matched Rules", "Trigger"]
        )
        self._table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self._table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        hdr = self._table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(True)
        self._table.setColumnWidth(0, 95)
        self._table.setColumnWidth(1, 200)
        self._table.setColumnWidth(2, 230)
        self._table.setColumnWidth(3, 190)
        self._table.itemSelectionChanged.connect(self._on_selection_changed)

        self._inspector = MessageInspectorWidget(v_split)
        self._inspector.craft_rule_requested.connect(self._on_inspector_craft)
        self._inspector.suggest_feature_requested.connect(
            self._on_inspector_suggest
        )

        v_split.setSizes([200, 320])
        layout.addWidget(v_split, 1)

    def set_session(self, session: WorkbenchSession) -> int:
        """Build message attribution rows and return total message count."""
        self._session = session
        self._test_raw_btn.setEnabled(True)
        self._all_rows = []

        ignored = session._ignored_ham_indices()
        for idx, msg in enumerate(session.spam):
            attrs = session.explain_message(
                msg, corpus_label="spam", corpus_index=idx
            )
            self._all_rows.append(
                self._make_row("spam", idx, msg, attrs)
            )
        for idx, msg in enumerate(session.ham):
            if idx in ignored:
                continue
            attrs = session.explain_message(
                msg, corpus_label="ham", corpus_index=idx
            )
            self._all_rows.append(
                self._make_row("ham", idx, msg, attrs)
            )

        self._refresh_table()
        return len(self._all_rows)

    @staticmethod
    def _make_row(
        label: CorpusLabel,
        index: int,
        msg: NormalisedMessage,
        attrs: list[RuleMatchAttribution],
    ) -> _ExplorerRow:
        matched = [a for a in attrs if a.simulator_matched]
        has_drift = any(a.drift for a in attrs)
        if has_drift:
            status = "Drift!"
            colour = "#b91c1c"
        elif label == "spam":
            status = "Caught" if matched else "Escaped"
            colour = "#15803d" if matched else "#b45309"
        else:
            status = "Ham FP" if matched else "Clean Ham"
            colour = "#b91c1c" if matched else "#4b5563"

        if matched:
            names = ", ".join(a.rule.description for a in matched[:2])
            if len(matched) > 2:
                names += f" (+{len(matched) - 2})"
            matched_summary = f"{len(matched)}: {names}"
            trigger_summary = matched[0].explanation.summary()
        else:
            matched_summary = "0"
            trigger_summary = ""

        return _ExplorerRow(
            label=label,
            index=index,
            message=msg,
            status=status,
            status_colour=colour,
            attributions=attrs,
            matched_summary=matched_summary,
            trigger_summary=trigger_summary,
            has_drift=has_drift,
        )

    def _matches_filter(self, row: _ExplorerRow, mode: str) -> bool:
        if mode == "caught_spam":
            return row.label == "spam" and any(
                a.simulator_matched for a in row.attributions
            )
        if mode == "escaped_spam":
            return row.label == "spam" and not any(
                a.simulator_matched for a in row.attributions
            )
        if mode == "ham_fp":
            return row.label == "ham" and any(
                a.simulator_matched for a in row.attributions
            )
        if mode == "drift":
            return row.has_drift
        if mode == "all_spam":
            return row.label == "spam"
        if mode == "all_ham":
            return row.label == "ham"
        return True

    def _refresh_table(self) -> None:
        mode = str(self._filter_combo.currentData() or "caught_spam")
        query = self._search_edit.text().strip().lower()
        visible: list[_ExplorerRow] = []
        for row in self._all_rows:
            if not self._matches_filter(row, mode):
                continue
            if query:
                msg = row.message
                from_val = " ".join(msg.headers.get("from", ())).lower()
                subj = msg.subject().lower()
                hay = (
                    f"{from_val} {subj} {msg.uid.lower()} "
                    f"{row.matched_summary.lower()} "
                    f"{row.trigger_summary.lower()} "
                    f"{msg.body_text[:1024].lower()}"
                )
                if query not in hay:
                    continue
            visible.append(row)

        self._visible_rows = visible
        self._table.setRowCount(len(visible))
        for r_idx, row in enumerate(visible):
            status_item = QTableWidgetItem(row.status)
            status_item.setForeground(QBrush(QColor(row.status_colour)))
            from_val = row.message.headers.get("from", ("",))[0]
            subj = row.message.subject() or "(no subject)"
            self._table.setItem(r_idx, 0, status_item)
            self._table.setItem(r_idx, 1, QTableWidgetItem(from_val))
            self._table.setItem(r_idx, 2, QTableWidgetItem(subj))
            self._table.setItem(r_idx, 3, QTableWidgetItem(row.matched_summary))
            self._table.setItem(r_idx, 4, QTableWidgetItem(row.trigger_summary))

        if visible:
            self._table.selectRow(0)
        else:
            self._inspector.set_messages([])

    def _on_selection_changed(self) -> None:
        rows = self._table.selectionModel().selectedRows()
        if not rows:
            return
        r = rows[0].row()
        if 0 <= r < len(self._visible_rows):
            item = self._visible_rows[r]
            self._inspector.set_messages(
                [item.message],
                badges=[item.status.upper()],
                attributions=[item.attributions],
            )

    def _on_open_raw_tester(self) -> None:
        if self._session is None:
            return
        dlg = RawEmailTestDialog(self._session, parent=self)
        dlg.exec()

    @staticmethod
    def _test_from_inspector_pair(
        target: str, value: str
    ) -> tuple[SieveTest, str]:
        if target == "__body__":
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
        self.craft_rule_requested.emit(test, desc, ())

    def _on_inspector_suggest(self, target: str, value: str) -> None:
        test, desc = self._test_from_inspector_pair(target, value)
        self.suggest_feature_requested.emit(test, desc)
