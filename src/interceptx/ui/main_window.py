"""Desktop workbench with a searchable persisted HTTP history view."""
from __future__ import annotations

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
    QPushButton, QSplitter, QStackedWidget, QTableWidget, QTableWidgetItem,
    QTextBrowser, QVBoxLayout, QWidget, QLineEdit, QComboBox, QPlainTextEdit,
)
from interceptx.core.traffic import TrafficRecord, TrafficStore
from interceptx.core.scope import ScopeManager, ScopeRule
from interceptx.core.workbench import HttpRequest, compare_text, decode_value, decode_websocket_frame, encode_value, encode_websocket_frame, send_repeater_request

NAV_ITEMS = (
    "Dashboard", "Proxy", "HTTP History", "Repeater", "Intruder", "WebSocket",
    "Decoder", "Comparer", "Scanner", "Scope", "Reports", "Settings",
)


class RepeaterWorker(QThread):
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, request: HttpRequest, scope: ScopeManager) -> None:
        super().__init__()
        self.request = request
        self.scope = scope

    def run(self) -> None:
        try:
            self.completed.emit(send_repeater_request(self.request, self.scope))
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class MainWindow(QMainWindow):
    """Desktop shell; HTTP History displays real local proxy records."""

    def __init__(self, traffic_store: TrafficStore | None = None) -> None:
        super().__init__()
        self.traffic_store = traffic_store
        self.scope = ScopeManager()
        self._repeater_worker: RepeaterWorker | None = None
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
        needle = self.history_filter.text().casefold().strip() if self.history_filter else ""
        if needle:
            records = [
                record for record in records
                if needle in f"{record.method} {record.status_code} {record.url}".casefold()
            ]
        self.history_table.setRowCount(len(records))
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
        self.refresh_history()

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
    def _decoder_page() -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        mode = QComboBox()
        mode.addItems(["base64", "base64url", "hex", "url", "html", "jwt"])
        source, result = QPlainTextEdit(), QPlainTextEdit()
        result.setReadOnly(True)
        actions = QHBoxLayout()
        def run(operation: str) -> None:
            try:
                fn = decode_value if operation == "decode" else encode_value
                result.setPlainText(fn(source.toPlainText(), mode.currentText()))
            except (ValueError, UnicodeError) as exc:
                result.setPlainText("Error: " + str(exc))
        decode, encode = QPushButton("Decode"), QPushButton("Encode")
        decode.clicked.connect(lambda: run("decode"))
        encode.clicked.connect(lambda: run("encode"))
        actions.addWidget(mode)
        actions.addWidget(decode)
        actions.addWidget(encode)
        layout.addLayout(actions)
        layout.addWidget(QLabel("Input"))
        layout.addWidget(source, 1)
        layout.addWidget(QLabel("Result"))
        layout.addWidget(result, 1)
        return page

    @staticmethod
    def _comparer_page() -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        panes = QSplitter(Qt.Orientation.Horizontal)
        left, right = QPlainTextEdit(), QPlainTextEdit()
        left.setPlaceholderText("Original message")
        right.setPlaceholderText("Modified message")
        panes.addWidget(left)
        panes.addWidget(right)
        result = QPlainTextEdit()
        result.setReadOnly(True)
        button = QPushButton("Compare")
        button.clicked.connect(lambda: result.setPlainText(compare_text(
            left.toPlainText(), right.toPlainText()
        )))
        layout.addWidget(panes, 2)
        layout.addWidget(button)
        layout.addWidget(QLabel("Unified diff"))
        layout.addWidget(result, 1)
        return page


    def _repeater_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        method, target = QComboBox(), QLineEdit()
        method.addItems(["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
        target.setPlaceholderText("Absolute URL, e.g. https://example.test/api")
        headers, body, response_view, diff_view = (
            QPlainTextEdit(), QPlainTextEdit(), QPlainTextEdit(), QPlainTextEdit()
        )
        headers.setPlaceholderText("Accept: application/json")
        body.setPlaceholderText("Request body")
        response_view.setReadOnly(True)
        diff_view.setReadOnly(True)
        response_state = {"previous": "", "current": ""}
        status = QLabel("Scope is deny-by-default. Authorize an exact host and port before sending.")
        actions = QHBoxLayout()
        authorize, send, compare = (
            QPushButton("Authorize target"), QPushButton("Send request"), QPushButton("Compare response")
        )
        send.setEnabled(False)

        def authorize_target() -> None:
            from urllib.parse import urlsplit
            try:
                parsed = urlsplit(target.text().strip())
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    raise ValueError("Enter an absolute HTTP or HTTPS URL")
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                self.scope.add_rule(ScopeRule(parsed.hostname, frozenset({port})))
                status.setText(f"Authorized {parsed.hostname}:{port} (all paths; explicit operator action).")
                send.setEnabled(True)
            except (ValueError, UnicodeError) as exc:
                status.setText(f"Cannot authorize target: {exc}")

        def show_response(response) -> None:
            rendered = response.to_text()
            response_view.setPlainText(rendered)
            status.setText(f"Received HTTP {response.status} · {len(response.body)} response bytes")
            response_state["previous"] = response_state["current"]
            response_state["current"] = rendered
            send.setEnabled(True)

        def send_request() -> None:
            try:
                parsed_headers = []
                for line in headers.toPlainText().splitlines():
                    if not line.strip():
                        continue
                    if ":" not in line:
                        raise ValueError("Each header must contain a colon")
                    name, value = line.split(":", 1)
                    parsed_headers.append((name.strip(), value.strip()))
                request = HttpRequest(
                    method.currentText(), target.text().strip(),
                    tuple(parsed_headers), body.toPlainText().encode("utf-8"),
                )
                if self._repeater_worker is not None and self._repeater_worker.isRunning():
                    status.setText("A Repeater request is already running.")
                    return
                worker = RepeaterWorker(request, self.scope)
                self._repeater_worker = worker
                worker.completed.connect(show_response)
                worker.failed.connect(lambda message: (status.setText("Request failed: " + message), send.setEnabled(True)))
                worker.finished.connect(lambda: setattr(self, "_repeater_worker", None))
                worker.finished.connect(worker.deleteLater)
                worker.start()
                send.setEnabled(False)
                status.setText("Sending request…")
            except (ValueError, UnicodeError) as exc:
                status.setText(f"Invalid request: {exc}")

        def compare_response() -> None:
            current = response_state["current"]
            baseline = response_state["previous"]
            if not baseline:
                diff_view.setPlainText("Send a request to establish a response baseline.")
                return
            diff_view.setPlainText(compare_text(baseline, current, "Previous response", "Current response"))

        authorize.clicked.connect(authorize_target)
        send.clicked.connect(send_request)
        compare.clicked.connect(compare_response)
        layout.addWidget(method)
        layout.addWidget(target)
        layout.addWidget(status)
        layout.addWidget(QLabel("Editable request headers"))
        layout.addWidget(headers, 1)
        layout.addWidget(QLabel("Editable request body"))
        layout.addWidget(body, 1)
        layout.addLayout(actions)
        layout.addWidget(QLabel("Response"))
        layout.addWidget(response_view, 2)
        layout.addWidget(QLabel("Response diff (previous vs current)"))
        layout.addWidget(diff_view, 1)
        return page

    @staticmethod
    def _websocket_page() -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        source, result = QPlainTextEdit(), QPlainTextEdit()
        source.setPlaceholderText("UTF-8 payload to encode, or hex frame bytes to decode")
        result.setReadOnly(True)
        opcode = QComboBox()
        opcode.addItem("Text", 1)
        opcode.addItem("Binary", 2)
        actions = QHBoxLayout()
        encode, decode = QPushButton("Encode frame"), QPushButton("Decode hex frame")
        def do_encode() -> None:
            wire = encode_websocket_frame(source.toPlainText().encode(),
                                          opcode=opcode.currentData())
            result.setPlainText(wire.hex())
        def do_decode() -> None:
            try:
                frame = decode_websocket_frame(bytes.fromhex(source.toPlainText()))
                result.setPlainText(
                    "FIN: " + str(frame.fin) + "\nOpcode: " + str(frame.opcode) +
                    "\nMasked: " + str(frame.masked) + "\nPayload: " +
                    frame.payload.decode("utf-8", errors="replace")
                )
            except ValueError as exc:
                result.setPlainText("Error: " + str(exc))
        encode.clicked.connect(do_encode)
        decode.clicked.connect(do_decode)
        actions.addWidget(opcode)
        actions.addWidget(encode)
        actions.addWidget(decode)
        layout.addLayout(actions)
        layout.addWidget(source, 1)
        layout.addWidget(QLabel("Frame result"))
        layout.addWidget(result, 1)
        return page

    def _make_page(self, name: str) -> QWidget:
        if name == "Decoder":
            return MainWindow._decoder_page()
        if name == "Comparer":
            return MainWindow._comparer_page()
        if name == "Repeater":
            return self._repeater_page()
        if name == "WebSocket":
            return MainWindow._websocket_page()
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
