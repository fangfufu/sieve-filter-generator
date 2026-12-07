"""Checkable QAbstractTableModel for interactive rule toggling."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QPersistentModelIndex,
    Qt,
    Signal,
)
from PySide6.QtGui import QBrush, QColor

from sieve_filter_generator.session import RuleMetrics


class RuleTableModel(QAbstractTableModel):
    """Table model exposing induced rules with live enable checkboxes."""

    rule_toggled = Signal(str, bool)

    _HEADERS = (
        "Active",
        "Rule Description",
        "Category",
        "Spam Hits",
        "Exclusive",
        "Ham FP",
        "Extensions",
    )

    def __init__(self) -> None:
        super().__init__()
        self._rows: list[RuleMetrics] = []

    def set_rows(self, rows: list[RuleMetrics]) -> None:
        """Replace displayed rows and refresh the view."""
        self.beginResetModel()
        self._rows = list(rows)
        self.endResetModel()

    def row_at(self, row: int) -> RuleMetrics | None:
        """Return RuleMetrics at *row*, or None if out of bounds."""
        if 0 <= row < len(self._rows):
            return self._rows[row]
        return None

    def rowCount(
        self,
        parent: QModelIndex | QPersistentModelIndex = QModelIndex(),  # noqa: B008
    ) -> int:
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(
        self,
        parent: QModelIndex | QPersistentModelIndex = QModelIndex(),  # noqa: B008
    ) -> int:
        if parent.isValid():
            return 0
        return len(self._HEADERS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            orientation == Qt.Orientation.Horizontal
            and role == Qt.ItemDataRole.DisplayRole
            and 0 <= section < len(self._HEADERS)
        ):
            return self._HEADERS[section]
        return None

    def flags(
        self, index: QModelIndex | QPersistentModelIndex
    ) -> Qt.ItemFlag:
        if not index.isValid():
            return Qt.ItemFlag.NoItemFlags
        base = Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
        if index.column() == 0:
            return base | Qt.ItemFlag.ItemIsUserCheckable
        return base

    def data(
        self,
        index: QModelIndex | QPersistentModelIndex,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if not index.isValid():
            return None
        item = self._rows[index.row()]
        col = index.column()

        if col == 0 and role == Qt.ItemDataRole.CheckStateRole:
            return (
                Qt.CheckState.Checked
                if item.enabled
                else Qt.CheckState.Unchecked
            )
        if role == Qt.ItemDataRole.DisplayRole:
            if col == 1:
                return item.rule.description
            if col == 2:
                return item.rule.category
            if col == 3:
                return item.spam_hits
            if col == 4:
                return item.exclusive_spam_hits
            if col == 5:
                return item.ham_fp_hits
            if col == 6:
                caps = sorted(item.rule.test.required_capabilities())
                return ", ".join(caps) if caps else "core"
        if role == Qt.ItemDataRole.ForegroundRole and item.ham_fp_hits > 0:
            return QBrush(QColor("#c62828"))
        if role == Qt.ItemDataRole.TextAlignmentRole and col in {3, 4, 5}:
            return int(
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
            )
        return None

    def setData(
        self,
        index: QModelIndex | QPersistentModelIndex,
        value: Any,
        role: int = Qt.ItemDataRole.EditRole,
    ) -> bool:
        if (
            not index.isValid()
            or index.column() != 0
            or role != Qt.ItemDataRole.CheckStateRole
        ):
            return False
        item = self._rows[index.row()]
        checked = Qt.CheckState(value) == Qt.CheckState.Checked
        self.rule_toggled.emit(item.rule.rule_id, checked)
        return True
