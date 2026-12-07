"""Reusable structured and raw RFC 5228 Sieve test builder widget."""

from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.gui.code_tabs import SieveHighlighter
from sieve_filter_generator.learner.crafter import (
    add_ascii_numeric_guard,
    validate_test_safety,
)
from sieve_filter_generator.sieve.ast import (
    AddressPart,
    AddressTest,
    AllOfTest,
    AnyOfTest,
    BodyTest,
    EnvelopeTest,
    ExistsTest,
    HeaderTest,
    MatchType,
    NotTest,
    RelationalOp,
    SieveTest,
    SizeTest,
)
from sieve_filter_generator.sieve.parser import SieveParseError, parse_test
from sieve_filter_generator.sieve.serialiser import (
    escape_matches_literal,
    serialise_test,
)

_DEFAULT_HEADERS: tuple[str, ...] = (
    "From",
    "Subject",
    "Reply-To",
    "Return-Path",
    "Sender",
    "Authentication-Results",
    "X-Spam-Flag",
    "X-Spam-Score",
    "X-Spam-Level",
    "List-Id",
    "Message-ID",
    "Received",
    "X-Mailer",
)


@dataclass(slots=True)
class _ClauseWidgets:
    row: QWidget
    negated: QCheckBox
    kind: QComboBox
    header_combo: QComboBox
    addr_part: QComboBox
    match_type: QComboBox
    rel_op: QComboBox
    value_edit: QLineEdit
    size_bytes: QSpinBox
    remove_btn: QPushButton


class SieveTestBuilderWidget(QWidget):
    """Constructs valid RFC 5228 SieveTest ASTs via clauses or raw syntax."""

    test_changed = Signal(object)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._clauses: list[_ClauseWidgets] = []
        self._available_headers: list[str] = list(_DEFAULT_HEADERS)
        self._syncing = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self._tabs = QTabWidget(self)
        self._status_lbl = QLabel("")
        self._status_lbl.setWordWrap(True)
        self._tabs.currentChanged.connect(self._on_tab_changed)

        # Tab 1: Structured Clause Builder
        struct_tab = QWidget()
        struct_layout = QVBoxLayout(struct_tab)

        top_row = QHBoxLayout()
        top_row.addWidget(QLabel("Combine clauses with:"))
        self._combinator = QComboBox()
        self._combinator.addItem("allof (Match All / AND)", "allof")
        self._combinator.addItem("anyof (Match Any / OR)", "anyof")
        self._combinator.currentIndexChanged.connect(self._on_structured_change)
        top_row.addWidget(self._combinator)

        add_btn = QPushButton("+ Add Clause")
        add_btn.clicked.connect(lambda: self._add_clause_row())
        top_row.addWidget(add_btn)

        self._guard_btn = QPushButton("Insert RFC 4790 -* Guard")
        self._guard_btn.setVisible(False)
        self._guard_btn.clicked.connect(self._on_insert_numeric_guard)
        top_row.addWidget(self._guard_btn)
        top_row.addStretch(1)
        struct_layout.addLayout(top_row)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        self._clause_container = QWidget()
        self._clause_layout = QVBoxLayout(self._clause_container)
        self._clause_layout.setContentsMargins(2, 2, 2, 2)
        self._clause_layout.addStretch(1)
        scroll.setWidget(self._clause_container)
        struct_layout.addWidget(scroll, 1)

        self._preview_lbl = QLabel("Preview: ")
        self._preview_lbl.setWordWrap(True)
        self._preview_lbl.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        struct_layout.addWidget(self._preview_lbl)

        # Tab 2: Raw Sieve Test Editor
        raw_tab = QWidget()
        raw_layout = QVBoxLayout(raw_tab)
        self._raw_edit = QPlainTextEdit()
        font = QFont("Monospace")
        font.setStyleHint(QFont.StyleHint.TypeWriter)
        self._raw_edit.setFont(font)
        self._raw_hl = SieveHighlighter(self._raw_edit.document())
        self._raw_edit.textChanged.connect(self._on_raw_changed)
        raw_layout.addWidget(self._raw_edit, 1)

        self._tabs.addTab(struct_tab, "Structured Builder")
        self._tabs.addTab(raw_tab, "Raw Sieve Test")
        layout.addWidget(self._tabs, 1)
        layout.addWidget(self._status_lbl)

        self._add_clause_row()

    def set_available_headers(self, headers: list[str]) -> None:
        """Update header suggestions from the loaded corpus/message."""
        merged = list(_DEFAULT_HEADERS)
        seen = {h.lower() for h in merged}
        for hdr in headers:
            low = hdr.strip().lower()
            if low and low not in seen:
                seen.add(low)
                merged.append(hdr.strip())
        self._available_headers = merged
        for clause in self._clauses:
            cur = clause.header_combo.currentText()
            clause.header_combo.blockSignals(True)
            clause.header_combo.clear()
            clause.header_combo.addItems(self._available_headers)
            clause.header_combo.setCurrentText(cur)
            clause.header_combo.blockSignals(False)

    def _add_clause_row(
        self,
        *,
        negated: bool = False,
        kind: str = "header",
        header: str = "Subject",
        addr_part: str = "domain",
        match_type: str = "contains",
        rel_op: str = "ge",
        value: str = "",
        size_limit: int = 10240,
    ) -> None:
        row_w = QWidget()
        h = QHBoxLayout(row_w)
        h.setContentsMargins(0, 2, 0, 2)

        neg_cb = QCheckBox("NOT")
        neg_cb.setChecked(negated)

        kind_cb = QComboBox()
        kind_cb.addItems(
            ["header", "address", "body", "exists", "size_over", "size_under"]
        )
        kind_cb.setCurrentText(kind)

        hdr_cb = QComboBox()
        hdr_cb.setEditable(True)
        hdr_cb.addItems(self._available_headers)
        hdr_cb.setCurrentText(header)

        part_cb = QComboBox()
        part_cb.addItems(["domain", "all", "localpart", "user", "detail"])
        part_cb.setCurrentText(addr_part)

        match_cb = QComboBox()
        match_cb.addItems(["contains", "is", "matches", "regex", "value"])
        match_cb.setCurrentText(match_type)

        rel_cb = QComboBox()
        rel_cb.addItems(["ge", "gt", "le", "lt", "eq", "ne"])
        rel_cb.setCurrentText(rel_op)

        val_edit = QLineEdit(value)
        val_edit.setPlaceholderText("Match value(s), comma-separated...")

        size_spin = QSpinBox()
        size_spin.setRange(1, 100_000_000)
        size_spin.setValue(size_limit)
        size_spin.setSuffix(" B")

        rm_btn = QPushButton("×")
        rm_btn.setMaximumWidth(28)

        cw = _ClauseWidgets(
            row=row_w,
            negated=neg_cb,
            kind=kind_cb,
            header_combo=hdr_cb,
            addr_part=part_cb,
            match_type=match_cb,
            rel_op=rel_cb,
            value_edit=val_edit,
            size_bytes=size_spin,
            remove_btn=rm_btn,
        )

        def _sync_visibility() -> None:
            k = kind_cb.currentText()
            is_addr = k == "address"
            is_exists = k == "exists"
            is_size = k in {"size_over", "size_under"}
            is_body = k == "body"
            hdr_cb.setVisible(not is_size and not is_body)
            part_cb.setVisible(is_addr)
            match_cb.setVisible(not is_exists and not is_size)
            rel_cb.setVisible(
                not is_exists
                and not is_size
                and match_cb.currentText() == "value"
            )
            val_edit.setVisible(not is_exists and not is_size)
            size_spin.setVisible(is_size)

        _sync_visibility()

        def _on_clause_modified(*_args: object) -> None:
            _sync_visibility()
            self._on_structured_change()

        for sig in (
            neg_cb.toggled,
            kind_cb.currentTextChanged,
            hdr_cb.currentTextChanged,
            part_cb.currentTextChanged,
            match_cb.currentTextChanged,
            rel_cb.currentTextChanged,
            val_edit.textChanged,
            size_spin.valueChanged,
        ):
            sig.connect(_on_clause_modified)

        rm_btn.clicked.connect(lambda: self._remove_clause(cw))

        h.addWidget(neg_cb)
        h.addWidget(kind_cb)
        h.addWidget(hdr_cb)
        h.addWidget(part_cb)
        h.addWidget(match_cb)
        h.addWidget(rel_cb)
        h.addWidget(val_edit, 1)
        h.addWidget(size_spin)
        h.addWidget(rm_btn)

        # Insert before trailing stretch.
        self._clause_layout.insertWidget(len(self._clauses), row_w)
        self._clauses.append(cw)
        self._on_structured_change()

    def _remove_clause(self, cw: _ClauseWidgets) -> None:
        if len(self._clauses) <= 1:
            return
        self._clauses.remove(cw)
        self._clause_layout.removeWidget(cw.row)
        cw.row.deleteLater()
        self._on_structured_change()

    def _build_clause_test(self, cw: _ClauseWidgets) -> SieveTest | None:
        k = cw.kind.currentText()
        hdr = cw.header_combo.currentText().strip() or "Subject"
        raw_val = cw.value_edit.text().strip()
        keys = tuple(
            v.strip() for v in raw_val.split(",") if v.strip()
        )
        base: SieveTest | None = None
        if k == "exists":
            base = ExistsTest(headers=(hdr,))
        elif k == "size_over":
            base = SizeTest(over=True, limit_bytes=cw.size_bytes.value())
        elif k == "size_under":
            base = SizeTest(over=False, limit_bytes=cw.size_bytes.value())
        elif k == "header":
            if not keys:
                return None
            mt = cast(MatchType, cw.match_type.currentText())
            comp = "i;ascii-numeric" if mt == "value" else "i;ascii-casemap"
            rel = (
                cast(RelationalOp, cw.rel_op.currentText())
                if mt == "value"
                else None
            )
            base = HeaderTest(
                headers=(hdr,),
                keys=keys,
                match_type=mt,
                comparator=comp,
                relational_op=rel,
            )
        elif k == "address":
            if not keys:
                return None
            mt = cast(MatchType, cw.match_type.currentText())
            comp = "i;ascii-numeric" if mt == "value" else "i;ascii-casemap"
            rel = (
                cast(RelationalOp, cw.rel_op.currentText())
                if mt == "value"
                else None
            )
            base = AddressTest(
                headers=(hdr,),
                keys=keys,
                address_part=cast(AddressPart, cw.addr_part.currentText()),
                match_type=mt,
                comparator=comp,
                relational_op=rel,
            )
        elif k == "body":
            if not keys:
                return None
            mt = cast(MatchType, cw.match_type.currentText())
            base = BodyTest(
                keys=keys,
                transform="text",
                match_type=mt,
            )

        if base is None:
            return None
        return NotTest(base) if cw.negated.isChecked() else base

    def current_test(self) -> SieveTest | None:
        """Return the currently constructed SieveTest, or None if invalid."""
        if self._tabs.currentIndex() == 1:
            text = self._raw_edit.toPlainText().strip()
            if not text:
                return None
            try:
                return parse_test(text)
            except SieveParseError:
                return None

        built: list[SieveTest] = []
        for cw in self._clauses:
            t = self._build_clause_test(cw)
            if t is not None:
                built.append(t)
        if not built:
            return None
        if len(built) == 1:
            return built[0]
        if self._combinator.currentData() == "anyof":
            return AnyOfTest(tests=tuple(built))
        return AllOfTest(tests=tuple(built))

    def current_test_text(self) -> str:
        """Return the RFC 5228 text for the current test."""
        if self._tabs.currentIndex() == 1:
            return self._raw_edit.toPlainText().strip()
        test = self.current_test()
        return serialise_test(test) if test is not None else ""

    def set_test(self, test: SieveTest) -> None:
        """Populate the builder from an existing SieveTest AST."""
        self._syncing = True
        try:
            text = serialise_test(test)
            self._raw_edit.setPlainText(text)
            while len(self._clauses) > 1:
                cw = self._clauses.pop()
                self._clause_layout.removeWidget(cw.row)
                cw.row.deleteLater()

            nodes: list[SieveTest]
            if isinstance(test, AllOfTest):
                self._combinator.setCurrentIndex(0)
                nodes = list(test.tests)
            elif isinstance(test, AnyOfTest):
                self._combinator.setCurrentIndex(1)
                nodes = list(test.tests)
            else:
                nodes = [test]

            first_cw = self._clauses[0]
            self._clause_layout.removeWidget(first_cw.row)
            first_cw.row.deleteLater()
            self._clauses.clear()

            populated_all = True
            for node in nodes:
                neg = isinstance(node, NotTest)
                inner = node.test if isinstance(node, NotTest) else node
                if isinstance(inner, HeaderTest):
                    self._add_clause_row(
                        negated=neg,
                        kind="header",
                        header=inner.headers[0] if inner.headers else "Subject",
                        match_type=inner.match_type,
                        rel_op=inner.relational_op or "ge",
                        value=", ".join(inner.keys),
                    )
                elif isinstance(inner, AddressTest):
                    self._add_clause_row(
                        negated=neg,
                        kind="address",
                        header=inner.headers[0] if inner.headers else "From",
                        addr_part=inner.address_part,
                        match_type=inner.match_type,
                        rel_op=inner.relational_op or "ge",
                        value=", ".join(inner.keys),
                    )
                elif isinstance(inner, BodyTest):
                    self._add_clause_row(
                        negated=neg,
                        kind="body",
                        match_type=inner.match_type,
                        value=", ".join(inner.keys),
                    )
                elif isinstance(inner, ExistsTest):
                    self._add_clause_row(
                        negated=neg,
                        kind="exists",
                        header=inner.headers[0] if inner.headers else "List-Id",
                    )
                elif isinstance(inner, SizeTest):
                    self._add_clause_row(
                        negated=neg,
                        kind="size_over" if inner.over else "size_under",
                        size_limit=inner.limit_bytes,
                    )
                else:
                    populated_all = False

            if not self._clauses:
                self._add_clause_row()
            if not populated_all or isinstance(
                test, (EnvelopeTest,)
            ):
                self._tabs.setCurrentIndex(1)
        finally:
            self._syncing = False
        self._emit_current()

    def set_raw_test_text(self, text: str) -> None:
        """Load raw Sieve text directly into the Raw Sieve Test tab."""
        self._raw_edit.setPlainText(text)
        self._tabs.setCurrentIndex(1)
        self._on_raw_changed()

    def add_header_contains_preset(self, header: str, value: str) -> None:
        """Add or replace with a header :contains preset."""
        escaped = escape_matches_literal(value) if False else value
        self.set_test(
            HeaderTest(
                headers=(header,),
                keys=(escaped,),
                match_type="contains",
            )
        )

    def _on_tab_changed(self, index: int) -> None:
        if self._syncing:
            return
        if index == 1:
            test = self._build_from_structured()
            if test is not None:
                self._syncing = True
                self._raw_edit.setPlainText(serialise_test(test))
                self._syncing = False
        self._emit_current()

    def _build_from_structured(self) -> SieveTest | None:
        built: list[SieveTest] = []
        for cw in self._clauses:
            t = self._build_clause_test(cw)
            if t is not None:
                built.append(t)
        if not built:
            return None
        if len(built) == 1:
            return built[0]
        if self._combinator.currentData() == "anyof":
            return AnyOfTest(tests=tuple(built))
        return AllOfTest(tests=tuple(built))

    def _on_structured_change(self) -> None:
        if self._syncing:
            return
        test = self._build_from_structured()
        if test is not None:
            text = serialise_test(test)
            self._preview_lbl.setText(f"Preview: {text}")
            self._syncing = True
            self._raw_edit.setPlainText(text)
            self._syncing = False
        else:
            self._preview_lbl.setText(
                "Preview: (enter a match value to construct a valid test)"
            )
        self._emit_current()

    def _on_raw_changed(self) -> None:
        if self._syncing:
            return
        self._emit_current()

    def _on_insert_numeric_guard(self) -> None:
        test = self.current_test()
        if test is None:
            return
        self.set_test(add_ascii_numeric_guard(test))

    def _emit_current(self) -> None:
        test: SieveTest | None = None
        if self._tabs.currentIndex() == 1:
            raw = self._raw_edit.toPlainText().strip()
            if not raw:
                self._status_lbl.setText("Enter a Sieve test expression.")
                self._guard_btn.setVisible(False)
                self.test_changed.emit(None)
                return
            try:
                test = parse_test(raw)
            except SieveParseError as exc:
                self._status_lbl.setText(f"Syntax error: {exc}")
                self._guard_btn.setVisible(False)
                self.test_changed.emit(None)
                return
        else:
            test = self._build_from_structured()
            if test is None:
                self._status_lbl.setText("")
                self._guard_btn.setVisible(False)
                self.test_changed.emit(None)
                return

        warnings, has_num = validate_test_safety(test)
        self._guard_btn.setVisible(has_num)
        self._status_lbl.setText(" | ".join(warnings) if warnings else "Valid")
        self.test_changed.emit(test)
