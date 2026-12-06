"""PySide6 application bootstrap and entry point."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from sieve_filter_generator.gui.main_window import MainWindow


def main(argv: list[str] | None = None) -> int:
    """Launch the PySide6 desktop workbench."""
    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("Sieve Filter Generator")
    window = MainWindow()
    window.show()
    return int(app.exec())


if __name__ == "__main__":
    raise SystemExit(main())
