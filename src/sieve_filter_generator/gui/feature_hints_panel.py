"""Detection Features tab for constructing Sieve rules for CV & MILP."""

from __future__ import annotations

from uuid import uuid4

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QComboBox,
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

from sieve_filter_generator.features.user_features import (
    FeatureRole,
    UserSieveFeature,
    parse_user_sieve_feature,
)
from sieve_filter_generator.gui.sieve_builder import SieveTestBuilderWidget
from sieve_filter_generator.learner.crafter import evaluate_draft_rule
from sieve_filter_generator.session import WorkbenchSession
from sieve_filter_generator.sieve.ast import SieveTest
from sieve_filter_generator.sieve.parser import SieveParseError
from sieve_filter_generator.sieve.serialiser import serialise_test


class DetectionFeaturesPanel(QWidget):
    """Constructs valid Sieve detection features for MILP and k-fold CV."""

    features_changed = Signal(list)
    apply_features_requested = Signal(list)
    rerun_cv_requested = Signal(list)
    promote_to_rule_requested = Signal(object, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._session: WorkbenchSession | None = None
        self._features: list[UserSieveFeature] = []
        self._editing_id: str | None = None
        self._syncing_table = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)

        info = QLabel(
            "Construct valid RFC 5228 Sieve tests to feed into the automated "
            "learner and subsequent k-fold cross-validation (min_support = 1)."
        )
        info.setWordWrap(True)
        layout.addWidget(info)

        splitter = QSplitter(Qt.Orientation.Vertical, self)

        # Top: Sieve test builder + metadata
        top = QWidget(splitter)
        top_layout = QVBoxLayout(top)
        top_layout.setContentsMargins(0, 0, 0, 0)

        self._builder = SieveTestBuilderWidget(top)
        top_layout.addWidget(self._builder, 1)

        meta_row = QHBoxLayout()
        meta_row.addWidget(QLabel("Role:"))
        self._role_combo = QComboBox()
        self._role_combo.addItem("Spam Signal", "spam")
        self._role_combo.addItem("Safe Guard (AND NOT)", "safe_guard")
        meta_row.addWidget(self._role_combo)

        meta_row.addWidget(QLabel("Description:"))
        self._desc_edit = QLineEdit()
        self._desc_edit.setPlaceholderText(
            "Description (defaults to Sieve test)"
        )
        meta_row.addWidget(self._desc_edit, 1)

        self._add_btn = QPushButton("Add Feature")
        self._add_btn.setEnabled(False)
        self._add_btn.clicked.connect(self._on_add_or_update)
        meta_row.addWidget(self._add_btn)

        self._cancel_edit_btn = QPushButton("Cancel Edit")
        self._cancel_edit_btn.setVisible(False)
        self._cancel_edit_btn.clicked.connect(self._clear_edit)
        meta_row.addWidget(self._cancel_edit_btn)
        top_layout.addLayout(meta_row)

        self._preview_lbl = QLabel("Construct a valid Sieve test above.")
        self._preview_lbl.setWordWrap(True)
        top_layout.addWidget(self._preview_lbl)

        # Bottom: Registered features table + actions
        bottom = QWidget(splitter)
        bot_layout = QVBoxLayout(bottom)
        bot_layout.setContentsMargins(0, 0, 0, 0)

        self._table = QTableWidget(0, 7, bottom)
        self._table.setHorizontalHeaderLabels(
            [
                "Enabled",
                "Description",
                "Role",
                "Sieve Test",
                "+Escaped",
                "Total Spam",
                "Ham FP",
            ]
        )
        self._table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self._table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        feat_hdr = self._table.horizontalHeader()
        feat_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        feat_hdr.setStretchLastSection(True)
        self._table.setColumnWidth(0, 65)
        self._table.setColumnWidth(1, 170)
        self._table.setColumnWidth(2, 90)
        self._table.setColumnWidth(3, 250)
        self._table.setColumnWidth(4, 75)
        self._table.setColumnWidth(5, 85)
        self._table.itemChanged.connect(self._on_table_item_changed)
        self._table.itemSelectionChanged.connect(self._update_row_buttons)
        bot_layout.addWidget(self._table, 1)

        btn_row = QHBoxLayout()
        self._edit_btn = QPushButton("Edit")
        self._edit_btn.setEnabled(False)
        self._edit_btn.clicked.connect(self._on_edit_selected)
        self._remove_btn = QPushButton("Remove")
        self._remove_btn.setEnabled(False)
        self._remove_btn.clicked.connect(self._on_remove_selected)
        self._promote_btn = QPushButton("Promote to Custom Rule...")
        self._promote_btn.setEnabled(False)
        self._promote_btn.clicked.connect(self._on_promote_selected)

        self._apply_btn = QPushButton("Apply & Re-Solve Now")
        self._apply_btn.clicked.connect(
            lambda: self.apply_features_requested.emit(list(self._features))
        )
        self._cv_btn = QPushButton("Re-Run Cross-Validation")
        self._cv_btn.clicked.connect(
            lambda: self.rerun_cv_requested.emit(list(self._features))
        )

        btn_row.addWidget(self._edit_btn)
        btn_row.addWidget(self._remove_btn)
        btn_row.addWidget(self._promote_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self._apply_btn)
        btn_row.addWidget(self._cv_btn)
        bot_layout.addLayout(btn_row)

        splitter.setSizes([250, 230])
        layout.addWidget(splitter, 1)

        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(150)
        self._debounce.timeout.connect(self._update_builder_preview)
        self._builder.test_changed.connect(lambda _: self._debounce.start())

    def set_session(self, session: WorkbenchSession) -> None:
        """Bind *session* for live corpus previews and header suggestions."""
        self._session = session
        headers: set[str] = set()
        for msg in session.spam[:50]:
            headers.update(msg.headers.keys())
        self._builder.set_available_headers(sorted(headers))
        self._apply_btn.setEnabled(True)
        self._cv_btn.setEnabled(True)
        self._refresh_table()
        self._update_builder_preview()

    def set_features(self, features: list[UserSieveFeature]) -> None:
        """Replace the feature list (e.g., when loading a profile)."""
        self._features = list(features)
        self._refresh_table()

    def features(self) -> list[UserSieveFeature]:
        """Return a copy of the registered UserSieveFeature list."""
        return list(self._features)

    def load_draft_test(
        self,
        test: SieveTest | None,
        description: str = "",
    ) -> None:
        """Load a SieveTest into the builder for editing or registration."""
        self._clear_edit()
        if test is not None:
            self._builder.set_test(test)
        if description:
            self._desc_edit.setText(description)
        self._update_builder_preview()

    def set_busy(self, busy: bool) -> None:
        """Disable CV/apply buttons while background CV is running."""
        self._cv_btn.setEnabled(not busy and self._session is not None)
        self._apply_btn.setEnabled(not busy and self._session is not None)

    def _update_builder_preview(self) -> None:
        test = self._builder.current_test()
        if test is None:
            self._add_btn.setEnabled(False)
            self._preview_lbl.setText("Construct a valid Sieve test above.")
            return
        self._add_btn.setEnabled(True)
        if self._session is None:
            caps = ", ".join(sorted(test.required_capabilities())) or "core"
            self._preview_lbl.setText(f"Valid Sieve test (Extensions: {caps})")
            return
        rep = evaluate_draft_rule(self._session, test)
        caps = ", ".join(sorted(rep.required_capabilities)) or "core"
        warn = (
            "  |  Warnings: " + "; ".join(rep.warnings) if rep.warnings else ""
        )
        self._preview_lbl.setText(
            f"Preview: +{len(rep.newly_caught_escaped)} Escaped  |  "
            f"Total Spam: {len(rep.total_spam_hits)}  |  "
            f"Ham FP: {len(rep.ham_fp_indices)}  |  "
            f"Extensions: {caps}{warn}"
        )

    def _on_add_or_update(self) -> None:
        test = self._builder.current_test()
        if test is None:
            return
        sieve_text = serialise_test(test)
        desc = self._desc_edit.text().strip() or sieve_text
        role: FeatureRole = (
            "safe_guard"
            if self._role_combo.currentData() == "safe_guard"
            else "spam"
        )
        if self._editing_id is not None:
            fid = self._editing_id
            updated = UserSieveFeature(
                feature_id=fid,
                description=desc,
                sieve_test=sieve_text,
                role=role,
                enabled=True,
            )
            self._features = [
                updated if f.feature_id == fid else f for f in self._features
            ]
            self._clear_edit()
        else:
            fid = f"feat_{uuid4().hex[:8]}"
            self._features.append(
                UserSieveFeature(
                    feature_id=fid,
                    description=desc,
                    sieve_test=sieve_text,
                    role=role,
                    enabled=True,
                )
            )
            self._desc_edit.clear()
        self._refresh_table()
        self.features_changed.emit(list(self._features))

    def _clear_edit(self) -> None:
        self._editing_id = None
        self._add_btn.setText("Add Feature")
        self._cancel_edit_btn.setVisible(False)
        self._desc_edit.clear()

    def _refresh_table(self) -> None:
        self._syncing_table = True
        try:
            self._table.setRowCount(len(self._features))
            for r_idx, feat in enumerate(self._features):
                chk_item = QTableWidgetItem()
                chk_item.setFlags(
                    Qt.ItemFlag.ItemIsEnabled
                    | Qt.ItemFlag.ItemIsSelectable
                    | Qt.ItemFlag.ItemIsUserCheckable
                )
                chk_item.setCheckState(
                    Qt.CheckState.Checked
                    if feat.enabled
                    else Qt.CheckState.Unchecked
                )
                self._table.setItem(r_idx, 0, chk_item)
                self._table.setItem(
                    r_idx, 1, QTableWidgetItem(feat.description)
                )
                self._table.setItem(r_idx, 2, QTableWidgetItem(feat.role))
                self._table.setItem(
                    r_idx, 3, QTableWidgetItem(feat.sieve_test)
                )

                esc_str = "-"
                spam_str = "-"
                fp_str = "-"
                if self._session is not None:
                    try:
                        parsed = parse_user_sieve_feature(feat)
                        rep = evaluate_draft_rule(self._session, parsed)
                        esc_str = f"+{len(rep.newly_caught_escaped)}"
                        spam_str = str(len(rep.total_spam_hits))
                        fp_str = str(len(rep.ham_fp_indices))
                    except SieveParseError:
                        esc_str = "ERR"
                self._table.setItem(r_idx, 4, QTableWidgetItem(esc_str))
                self._table.setItem(r_idx, 5, QTableWidgetItem(spam_str))
                self._table.setItem(r_idx, 6, QTableWidgetItem(fp_str))
        finally:
            self._syncing_table = False
        self._update_row_buttons()

    def _on_table_item_changed(self, item: QTableWidgetItem) -> None:
        if self._syncing_table or item.column() != 0:
            return
        r = item.row()
        if not (0 <= r < len(self._features)):
            return
        old = self._features[r]
        enabled = item.checkState() == Qt.CheckState.Checked
        self._features[r] = UserSieveFeature(
            feature_id=old.feature_id,
            description=old.description,
            sieve_test=old.sieve_test,
            role=old.role,
            enabled=enabled,
        )
        self.features_changed.emit(list(self._features))

    def _selected_row_idx(self) -> int | None:
        rows = self._table.selectionModel().selectedRows()
        if not rows:
            return None
        r = rows[0].row()
        return r if 0 <= r < len(self._features) else None

    def _update_row_buttons(self) -> None:
        has = self._selected_row_idx() is not None
        self._edit_btn.setEnabled(has)
        self._remove_btn.setEnabled(has)
        self._promote_btn.setEnabled(has)

    def _on_edit_selected(self) -> None:
        idx = self._selected_row_idx()
        if idx is None:
            return
        feat = self._features[idx]
        self._editing_id = feat.feature_id
        self._add_btn.setText("Update Feature")
        self._cancel_edit_btn.setVisible(True)
        self._desc_edit.setText(feat.description)
        self._role_combo.setCurrentIndex(
            1 if feat.role == "safe_guard" else 0
        )
        try:
            self._builder.set_test(parse_user_sieve_feature(feat))
        except SieveParseError:
            self._builder.set_raw_test_text(feat.sieve_test)

    def _on_remove_selected(self) -> None:
        idx = self._selected_row_idx()
        if idx is None:
            return
        self._features.pop(idx)
        self._refresh_table()
        self.features_changed.emit(list(self._features))

    def _on_promote_selected(self) -> None:
        idx = self._selected_row_idx()
        if idx is None:
            return
        feat = self._features[idx]
        try:
            test = parse_user_sieve_feature(feat)
        except SieveParseError:
            return
        self.promote_to_rule_requested.emit(test, feat.description)
