import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication  # noqa: E402

from interceptx.ui.main_window import NAV_ITEMS, MainWindow  # noqa: E402


def test_main_window_builds_all_navigation_pages():
    app = QApplication.instance() or QApplication([])
    window = MainWindow()

    assert window.windowTitle() == "InterceptX — Web Security Workbench"
    assert window.navigation.count() == len(NAV_ITEMS)
    assert window.pages.count() == len(NAV_ITEMS)
    assert window.navigation.currentRow() == 0

    window.navigation.setCurrentRow(1)
    assert window.pages.currentIndex() == 1
    window.close()
    app.processEvents()
