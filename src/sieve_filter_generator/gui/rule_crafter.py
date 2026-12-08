"""Interactive Sieve rule crafter dialogue with live FP remediation."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sieve_filter_generator.gui.inspector import MessageInspectorWidget
from sieve_filter_generator.gui.sieve_builder import SieveTestBuilderWidget
from sieve_filter_generator.learner.crafter import (
    FpFixSuggestion,
    RuleEvaluationReport,
    evaluate_draft_rule,
    suggest_fp_fixes,
)
from sieve_filter_generator.session import WorkbenchSession
from sieve_filter_generator.sieve.ast import SieveTest
from sieve_filter_generator.sieve.serialiser import serialise_test


class RuleCrafterDialog(QDialog):
    """Crafts a custom Sieve rule with live simulator FP checking."""

    send_to_features = Signal(object, str)
    leaked_spam_marked = Signal(str)

    def __init__(
        self,
        session: WorkbenchSession,
        *,
        initial_test: SieveTest | None = None,
        initial_description: str = "",
        target_spam_indices: Sequence[int] = (),
        editing_rule_id: str | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._session = session
        self._target_spam_indices = tuple(target_spam_indices)
        self._editing_rule_id = editing_rule_id
        self._last_report: RuleEvaluationReport | None = None
        self._fixes: list[FpFixSuggestion] = []
        self._accepted_test: SieveTest | None = None
        self._accepted_desc: str = ""

        title = "Edit Custom Rule" if editing_rule_id else "Craft Custom Rule"
        self.setWindowTitle(title)
        self.resize(920, 680)

        layout = QVBoxLayout(self)

        self._builder = SieveTestBuilderWidget(self)
        headers: set[str] = set()
        for msg in session.spam[:50]:
            headers.update(msg.headers.keys())
        self._builder.set_available_headers(sorted(headers))
        layout.addWidget(self._builder, 1)

        # Live impact & FP bar
        impact_row = QHBoxLayout()
        self._impact_lbl = QLabel("Construct a valid Sieve test above.")
        self._impact_lbl.setWordWrap(True)
        impact_row.addWidget(self._impact_lbl, 1)

        impact_row.addWidget(QLabel("FP Warn >"))
        self._fp_thresh_spin = QSpinBox()
        self._fp_thresh_spin.setRange(0, 100)
        self._fp_thresh_spin.setValue(session.effective_fp_confirm_threshold())
        impact_row.addWidget(self._fp_thresh_spin)
        layout.addLayout(impact_row)

        # FP inspector & remediation pane (shown when Ham FP > 0)
        self._fp_group = QWidget(self)
        fp_layout = QVBoxLayout(self._fp_group)
        fp_layout.setContentsMargins(0, 0, 0, 0)
        fp_hdr = QLabel(
            "False-Positive Ham Hits — inspect matched ham below or apply a "
            "suggested fix:"
        )
        fp_layout.addWidget(fp_hdr)

        fp_split = QSplitter(Qt.Orientation.Horizontal, self._fp_group)
        self._fp_inspector = MessageInspectorWidget(fp_split)

        fix_box = QWidget(fp_split)
        fix_layout = QVBoxLayout(fix_box)
        fix_layout.setContentsMargins(0, 0, 0, 0)
        self._fix_table = QTableWidget(0, 3, fix_box)
        self._fix_table.setHorizontalHeaderLabels(
            ["Suggested Fix", "+Escaped", "Ham FP"]
        )
        self._fix_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self._fix_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        fix_hdr = self._fix_table.horizontalHeader()
        fix_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        fix_hdr.setStretchLastSection(True)
        self._fix_table.setColumnWidth(0, 240)
        self._fix_table.setColumnWidth(1, 80)
        fix_layout.addWidget(self._fix_table, 1)

        self._apply_fix_btn = QPushButton("Apply Selected Fix")
        self._apply_fix_btn.setEnabled(False)
        self._apply_fix_btn.clicked.connect(self._on_apply_fix)
        self._fix_table.itemSelectionChanged.connect(
            lambda: self._apply_fix_btn.setEnabled(
                bool(self._fix_table.selectionModel().selectedRows())
            )
        )
        fix_layout.addWidget(self._apply_fix_btn)

        fp_split.setSizes([470, 410])
        fp_layout.addWidget(fp_split, 1)
        self._fp_group.setVisible(False)
        layout.addWidget(self._fp_group, 1)

        # Footer
        desc_row = QHBoxLayout()
        desc_row.addWidget(QLabel("Description:"))
        self._desc_edit = QLineEdit(initial_description)
        self._desc_edit.setPlaceholderText(
            "Human-readable description (defaults to Sieve test)"
        )
        desc_row.addWidget(self._desc_edit, 1)
        layout.addLayout(desc_row)

        btn_row = QHBoxLayout()
        self._send_feat_btn = QPushButton("Send to Detection Features (CV)")
        self._send_feat_btn.clicked.connect(self._on_send_to_features)
        self._add_btn = QPushButton(
            "Save Changes" if editing_rule_id else "Add Rule to Filter"
        )
        self._add_btn.setEnabled(False)
        self._add_btn.clicked.connect(self._on_accept)
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(self._send_feat_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self._add_btn)
        btn_row.addWidget(cancel_btn)
        layout.addLayout(btn_row)

        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(150)
        self._debounce.timeout.connect(self._run_evaluation)

        self._builder.test_changed.connect(lambda _: self._debounce.start())
        if initial_test is not None:
            self._builder.set_test(initial_test)
            self._run_evaluation()

    def result_rule(self) -> tuple[SieveTest, str, int] | None:
        """Return (test, description, fp_threshold) if accepted."""
        if self._accepted_test is None:
            return None
        return (
            self._accepted_test,
            self._accepted_desc,
            self._fp_thresh_spin.value(),
        )

    def _run_evaluation(self) -> None:
        test = self._builder.current_test()
        if test is None:
            self._last_report = None
            self._add_btn.setEnabled(False)
            self._send_feat_btn.setEnabled(False)
            self._fp_group.setVisible(False)
            self._impact_lbl.setText("Construct a valid Sieve test above.")
            return

        report = evaluate_draft_rule(self._session, test)
        self._last_report = report
        caps = (
            ", ".join(sorted(report.required_capabilities))
            if report.required_capabilities
            else "core"
        )
        n_esc = len(report.newly_caught_escaped)
        n_tot = len(report.total_spam_hits)
        n_fp = len(report.ham_fp_indices)
        n_trusted = len(report.trusted_correspondent_fp_indices)

        fp_text = f"Ham FP: {n_fp}"
        if n_trusted:
            fp_text += f" ({n_trusted} Trusted Sent)"
        warn_text = (
            "  |  Warnings: " + "; ".join(report.warnings)
            if report.warnings
            else ""
        )
        self._impact_lbl.setText(
            f"+{n_esc} Escaped Spam Caught  |  "
            f"Total Spam: {n_tot}  |  {fp_text}  |  "
            f"Extensions: {caps}{warn_text}"
        )

        invalid_regex = any(
            w.startswith("Invalid :regex") for w in report.warnings
        )
        can_submit = not invalid_regex and not report.missing_capabilities
        self._add_btn.setEnabled(can_submit)
        self._send_feat_btn.setEnabled(not invalid_regex)

        if n_fp > 0:
            self._fp_group.setVisible(True)
            confirmed = self._session._confirmed_ham_indices()
            ham_msgs = [self._session.ham[i] for i in report.ham_fp_indices]
            badges = []
            for idx in report.ham_fp_indices:
                msg = self._session.ham[idx]
                if msg.is_trusted_correspondent:
                    badges.append("TRUSTED")
                elif idx in confirmed:
                    badges.append("CONFIRMED HAM")
                else:
                    badges.append("INBOX")
            self._fp_inspector.set_messages(ham_msgs, badges=badges)

            self._fixes = suggest_fp_fixes(
                self._session,
                report,
                target_spam_indices=self._target_spam_indices,
            )
            self._fix_table.setRowCount(len(self._fixes))
            for r_idx, fix in enumerate(self._fixes):
                self._fix_table.setItem(
                    r_idx, 0, QTableWidgetItem(fix.description)
                )
                self._fix_table.setItem(
                    r_idx,
                    1,
                    QTableWidgetItem(f"+{fix.resulting_escaped_gain}"),
                )
                self._fix_table.setItem(
                    r_idx, 2, QTableWidgetItem(str(fix.resulting_ham_fp))
                )
        else:
            self._fp_group.setVisible(False)
            self._fixes = []
            self._fix_table.setRowCount(0)

    def _on_apply_fix(self) -> None:
        rows = self._fix_table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        if not (0 <= idx < len(self._fixes)):
            return
        fix = self._fixes[idx]
        if fix.kind == "ignore_leaked_spam" and fix.leaked_ham_uid:
            self._session.mark_leaked_spam(fix.leaked_ham_uid)
            self.leaked_spam_marked.emit(fix.leaked_ham_uid)
            self._run_evaluation()
        elif fix.new_test is not None:
            self._builder.set_test(fix.new_test)
            self._run_evaluation()

    def _on_send_to_features(self) -> None:
        test = self._builder.current_test()
        if test is None:
            return
        desc = self._desc_edit.text().strip() or serialise_test(test)
        self.send_to_features.emit(test, desc)

    def _on_accept(self) -> None:
        if self._last_report is None:
            self._run_evaluation()
        report = self._last_report
        if report is None:
            return
        n_fp = len(report.ham_fp_indices)
        thresh = self._fp_thresh_spin.value()
        if n_fp > thresh:
            n_trusted = len(report.trusted_correspondent_fp_indices)
            extra = (
                f" (including {n_trusted} Trusted Sent Correspondent(s))"
                if n_trusted
                else ""
            )
            reply = QMessageBox.warning(
                self,
                "False-Positive Warning",
                f"This rule matches {n_fp} ham message(s){extra}, which "
                f"exceeds the threshold ({thresh}). Add it anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        self._accepted_test = report.test
        self._accepted_desc = (
            self._desc_edit.text().strip() or serialise_test(report.test)
        )
        self.accept()
