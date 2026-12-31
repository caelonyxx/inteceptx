"""Main desktop shell. Unimplemented tools are explicitly marked as planned."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QSplitter,
    QStackedWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)


NAV_ITEMS = (
    "Dashboard", "Proxy", "HTTP History", "Repeater", "Intruder", "WebSocket",
    "Decoder", "Comparer", "Scanner", "Scope", "Reports", "Settings",
)


class MainWindow(QMainWindow):
    """Responsive application shell with honest feature status."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("InterceptX — Web Security Workbench")
        self.resize(1440, 900)
        self.setMinimumSize(980, 640)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        self.navigation = QListWidget()
        self.navigation.setObjectName("mainNavigation")
        self.navigation.setFixedWidth(210)
        self.pages = QStackedWidget()

        for name in NAV_ITEMS:
            self.navigation.addItem(QListWidgetItem(name))
            self.pages.addWidget(self._make_page(name))

        self.navigation.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.navigation.setCurrentRow(0)
        splitter.addWidget(self.navigation)
        splitter.addWidget(self.pages)
        splitter.setStretchFactor(1, 1)
        self.setCentralWidget(splitter)
        self.statusBar().showMessage("Foundation initialized · Proxy stopped · Loopback-only default")

    @staticmethod
    def _make_page(name: str) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        title = QLabel(name)
        title.setObjectName("pageTitle")
        title.setStyleSheet("font-size: 22px; font-weight: 600;")
        detail = QTextBrowser()
        detail.setOpenExternalLinks(False)
        detail.setText(
            f"<h3>{name}</h3>"
            "<p>This subsystem is planned and is not implemented in this build.</p>"
            "<p>InterceptX will only capture or test systems explicitly authorized by the operator. "
            "The initial proxy configuration is restricted to loopback.</p>"
        )
        layout.addWidget(title)
        layout.addWidget(detail, 1)
        return page
