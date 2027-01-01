"""Desktop workbench with a searchable persisted HTTP history view."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
    QPushButton, QSplitter, QStackedWidget, QTableWidget, QTableWidgetItem,
    QTextBrowser, QVBoxLayout, QWidget, QLineEdit,
)
from interceptx.core.traffic import TrafficRecord, TrafficStore

NAV_ITEMS = (
    "Dashboard", "Proxy", "HTTP History", "Repeater", "Intruder", "WebSocket",
    "Decoder", "Comparer", "Scanner", "Scope", "Reports", "Settings",
)


class MainWindow(QMainWindow):
    """Desktop shell; HTTP History displays real local proxy records."""

    def __init__(self, traffic_store: TrafficStore | None = None) -> None:
        super().__init__()
        self.traffic_store = traffic_store
        self.setWindowTitle("InterceptX — Web Security Workbench")
        self.resize(1440, 900)
        self.setMinimumSize(980, 640)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        self.navigation = QListWidget()
        self.navigation.setObjectName("mainNavigation")
        self.navigation.setFixedWidth(210)
        self.pages = QStackedWidget()
        self.history_filter: QLineEdit | None = None
        self.history_table: QTableWidget | None = None
        self.history_detail: QTextBrowser | None = None
        for name in NAV_ITEMS:
            self.navigation.addItem(QListWidgetItem(name))
            page = self._make_history_page() if name == "HTTP History" else self._make_page(name)
            self.pages.addWidget(page)
        self.navigation.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.navigation.currentRowChanged.connect(self._on_navigation_changed)
        self.navigation.setCurrentRow(0)
        splitter.addWidget(self.navigation)
        splitter.addWidget(self.pages)
        splitter.setStretchFactor(1, 1)
        self.setCentralWidget(splitter)
        self.statusBar().showMessage("Foundation initialized · Proxy stopped · Loopback-only default")

    def _on_navigation_changed(self, index: int) -> None:
        if index == NAV_ITEMS.index("HTTP History"):
            self.refresh_history()

    def _make_history_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        heading = QHBoxLayout()
        title = QLabel("HTTP History")
        title.setStyleSheet("font-size: 22px; font-weight: 600;")
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh_history)
        self.history_filter = QLineEdit()
        self.history_filter.setPlaceholderText("Filter method, status, or URL…")
        self.history_filter.textChanged.connect(self._filter_history)
        heading.addWidget(title)
        heading.addWidget(self.history_filter, 1)
        heading.addStretch(1)
        heading.addWidget(refresh)
        layout.addLayout(heading)
        split = QSplitter(Qt.Orientation.Vertical)
        self.history_table = QTableWidget(0, 4)
        self.history_table.setHorizontalHeaderLabels(["Method", "Status", "URL", "Captured"])
        self.history_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.history_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.history_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.history_table.horizontalHeader().setStretchLastSection(True)
        self.history_table.itemSelectionChanged.connect(self._show_selected_record)
        self.history_detail = QTextBrowser()
        self.history_detail.setPlaceholderText("Select an exchange to inspect its details.")
        split.addWidget(self.history_table)
        split.addWidget(self.history_detail)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        layout.addWidget(split, 1)
        self.refresh_history()
        return page

    def refresh_history(self) -> None:
        if self.history_table is None:
            return
        records = self.traffic_store.list(limit=1000) if self.traffic_store else []
        self.history_table.setRowCount(len(records))
        if self.history_filter is not None:
            self.history_filter.blockSignals(True)
            self.history_filter.clear()
            self.history_filter.blockSignals(False)
        for row, record in enumerate(records):
            values = (
                record.method,
                str(record.status_code) if record.status_code is not None else "—",
                record.url,
                f"{record.captured_at:.3f}",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setData(Qt.ItemDataRole.UserRole, record.record_id)
                self.history_table.setItem(row, column, item)
        if self.history_detail is not None:
            message = f"{len(records)} recent exchange(s) · local SQLite history"
            if self.traffic_store is None:
                message = "Traffic history storage is not configured."
            self.history_detail.setPlainText(message)

    def _filter_history(self, query: str) -> None:
        if self.history_table is None:
            return
        needle = query.casefold().strip()
        for row in range(self.history_table.rowCount()):
            values = [self.history_table.item(row, col).text() for col in range(3)]
            self.history_table.setRowHidden(row, bool(needle) and needle not in " ".join(values).casefold())

    def _show_selected_record(self) -> None:
        if self.history_table is None or self.history_detail is None or self.traffic_store is None:
            return
        row = self.history_table.currentRow()
        if row < 0:
            return
        record_id = self.history_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        record = self.traffic_store.get(record_id) if record_id else None
        if record is not None:
            self.history_detail.setPlainText(self._format_record(record))

    @staticmethod
    def _format_record(record: TrafficRecord) -> str:
        request_headers = "\n".join(f"{name}: {value}" for name, value in record.request_headers)
        response_headers = "\n".join(f"{name}: {value}" for name, value in record.response_headers)
        return (
            f"{record.method} {record.url}\nStatus: {record.status_code}\n\n"
            f"--- Request headers ---\n{request_headers}\n\n"
            f"--- Request body ({len(record.request_body)} bytes) ---\n"
            f"{record.request_body.decode('utf-8', errors='replace')}\n\n"
            f"--- Response headers ---\n{response_headers}\n\n"
            f"--- Response body ({len(record.response_body)} bytes) ---\n"
            f"{record.response_body.decode('utf-8', errors='replace')}"
        )

    @staticmethod
    def _make_page(name: str) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        title = QLabel(name)
        title.setStyleSheet("font-size: 22px; font-weight: 600;")
        detail = QTextBrowser()
        detail.setOpenExternalLinks(False)
        detail.setText(
            f"<h3>{name}</h3>"
            "<p>This subsystem is planned and is not implemented in this build.</p>"
            "<p>InterceptX only captures or tests systems explicitly authorized by the operator. "
            "The proxy listener defaults to loopback.</p>"
        )
        layout.addWidget(title)
        layout.addWidget(detail, 1)
        return page
