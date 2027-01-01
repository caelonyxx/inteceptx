"""Application entry point."""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from interceptx import __version__
from interceptx.core.config import load_config
from interceptx.core.logging_setup import configure_logging
from interceptx.core.traffic import TrafficStore
from interceptx.ui.main_window import MainWindow


def main() -> int:
    config = load_config()
    data_root = Path.home() / ".interceptx"
    logger = configure_logging(data_root / "logs", config.log_level)
    logger.info("Starting InterceptX %s", __version__)

    app = QApplication(sys.argv)
    app.setApplicationName("InterceptX")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("InterceptX")
    app.setStyle("Fusion")
    app.setStyleSheet(
        "QWidget { background: #171a21; color: #e6e9ef; }"
        "QListWidget { background: #11141a; border: 0; padding: 8px; }"
        "QListWidget::item { padding: 11px 9px; border-radius: 5px; }"
        "QListWidget::item:selected { background: #26364b; color: #ffffff; }"
        "QTextBrowser { background: #1c212b; border: 1px solid #303846; padding: 14px; }"
        "QStatusBar { background: #11141a; color: #aab4c3; }"
    )
    window = MainWindow(TrafficStore(data_root / "traffic.sqlite3"))
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
