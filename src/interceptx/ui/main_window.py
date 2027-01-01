"""Desktop workbench with a searchable persisted HTTP history view."""
from __future__ import annotations

import asyncio
import socket
import threading
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
    QPushButton, QSplitter, QStackedWidget, QTableWidget, QTableWidgetItem, QCheckBox,
    QTextBrowser, QVBoxLayout, QWidget, QLineEdit, QComboBox, QPlainTextEdit,
)
from interceptx.core.traffic import TrafficRecord, TrafficStore
from interceptx.core.scanner import FindingsStore, run_scan as scan_traffic
from interceptx.core.scope import ScopeManager, ScopeRule
from interceptx.core.proxy import ProxyServer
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
        self._cancelled = threading.Event()
        self._socket_lock = threading.Lock()
        self._active_socket: socket.socket | None = None

    def _set_active_socket(self, sock: socket.socket | None) -> None:
        with self._socket_lock:
            self._active_socket = sock
            if sock is not None and self._cancelled.is_set():
                sock.close()

    def request_stop(self) -> None:
        self._cancelled.set()
        with self._socket_lock:
            active_socket = self._active_socket
        if active_socket is not None:
            try:
                active_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            active_socket.close()

    def run(self) -> None:
        try:
            response = send_repeater_request(
                self.request,
                self.scope,
                timeout=5.0,
                cancelled=self._cancelled.is_set,
                on_socket=self._set_active_socket,
            )
            if not self._cancelled.is_set():
                self.completed.emit(response)
        except InterruptedError:
            self.failed.emit("Repeater request cancelled.")
        except Exception as exc:
            if self._cancelled.is_set():
                self.failed.emit("Repeater request cancelled.")
            else:
                self.failed.emit(f"{type(exc).__name__}: {exc}")



class ProxyWorker(QThread):
    """Own an asyncio proxy server on a dedicated Qt worker thread."""
    listening = Signal(str, int)
    stopped = Signal()
    failed = Signal(str)

    def __init__(self, scope: ScopeManager, traffic_store: TrafficStore | None,
                 host: str, port: int) -> None:
        super().__init__()
        self.scope = scope
        self.traffic_store = traffic_store
        self.host = host
        self.port = port
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._stop_requested = threading.Event()

    def request_stop(self) -> None:
        self._stop_requested.set()
        if self._loop is not None and self._stop_event is not None:
            try:
                self._loop.call_soon_threadsafe(self._stop_event.set)
            except RuntimeError:
                # The event loop may already have started shutting down.
                pass

    def run(self) -> None:
        try:
            asyncio.run(self._serve())
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")

    async def _serve(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._stop_event = asyncio.Event()
        if self._stop_requested.is_set():
            self._stop_event.set()
        proxy = ProxyServer(self.scope, host=self.host, port=self.port,
                            traffic_store=self.traffic_store)
        try:
            address = await proxy.start()
            self.listening.emit(address[0], address[1])
            await self._stop_event.wait()
        finally:
            await proxy.stop()
            self._loop = None
            self._stop_event = None
            self.stopped.emit()


class MainWindow(QMainWindow):
    """Desktop shell; HTTP History displays real local proxy records."""

    def __init__(self, traffic_store: TrafficStore | None = None) -> None:
        super().__init__()
        self.traffic_store = traffic_store
        self.findings_store = FindingsStore(traffic_store.path.with_name("findings.sqlite3")) if traffic_store else None
        self.scanner_table: QTableWidget | None = None
        self.scanner_detail: QPlainTextEdit | None = None
        self.scanner_status: QLabel | None = None
        scope_path = (
            traffic_store.path.with_name("scope.json")
            if traffic_store
            else Path.home() / ".interceptx" / "scope.json"
        )
        self.scope = ScopeManager.load(scope_path)
        self._repeater_worker: RepeaterWorker | None = None
        self._proxy_worker: ProxyWorker | None = None
        self._closing = False
        self.proxy_status: QLabel | None = None
        self.proxy_start_button: QPushButton | None = None
        self.proxy_stop_button: QPushButton | None = None
        self.scope_table: QTableWidget | None = None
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

    def closeEvent(self, event) -> None:
        active = False
        if self._proxy_worker is not None and self._proxy_worker.isRunning():
            self._proxy_worker.request_stop()
            active = True
        if self._repeater_worker is not None and self._repeater_worker.isRunning():
            self._repeater_worker.request_stop()
            active = True
        if active:
            self._closing = True
            self.setEnabled(False)
            self.statusBar().showMessage("Cancelling active workers before shutdown…")
            event.ignore()
            return
        super().closeEvent(event)

    def _finish_close_if_idle(self) -> None:
        proxy_running = (
            self._proxy_worker is not None and self._proxy_worker.isRunning()
        )
        repeater_running = (
            self._repeater_worker is not None and self._repeater_worker.isRunning()
        )
        if not self._closing:
            return
        if proxy_running or repeater_running:
            # QThread.finished can be delivered just before isRunning() flips.
            # Poll until the native thread has actually stopped before closing.
            QTimer.singleShot(25, self._finish_close_if_idle)
            return
        self._closing = False
        QTimer.singleShot(0, self.close)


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
        mode.setObjectName("decoderMode")
        mode.addItems(["base64", "base64url", "hex", "url", "html", "jwt"])
        source, result = QPlainTextEdit(), QPlainTextEdit()
        source.setPlaceholderText("Paste text, encoded data, or a JWT")
        result.setReadOnly(True)
        note = QLabel("JWT decoding displays the payload only; it does not verify the signature.")
        actions = QHBoxLayout()
        decode, encode, clear = QPushButton("Decode"), QPushButton("Encode"), QPushButton("Clear")
        encode.setObjectName("decoderEncodeButton")

        def update_mode() -> None:
            is_jwt = mode.currentText() == "jwt"
            encode.setEnabled(not is_jwt)
            note.setText(
                "JWT decoding displays the payload only; it does not verify the signature."
                if is_jwt else
                "Transforms operate on UTF-8 text. Keep secrets out of shared screenshots and logs."
            )

        def run(operation: str) -> None:
            try:
                fn = decode_value if operation == "decode" else encode_value
                result.setPlainText(fn(source.toPlainText(), mode.currentText()))
            except (ValueError, UnicodeError) as exc:
                result.setPlainText("Error: " + str(exc))

        decode.clicked.connect(lambda: run("decode"))
        encode.clicked.connect(lambda: run("encode"))
        clear.clicked.connect(lambda: (source.clear(), result.clear()))
        mode.currentTextChanged.connect(update_mode)
        actions.addWidget(mode)
        actions.addWidget(decode)
        actions.addWidget(encode)
        actions.addWidget(clear)
        layout.addLayout(actions)
        layout.addWidget(note)
        layout.addWidget(QLabel("Input"))
        layout.addWidget(source, 1)
        layout.addWidget(QLabel("Result"))
        layout.addWidget(result, 1)
        update_mode()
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
        summary = QLabel("Paste two messages and compare them.")
        summary.setObjectName("comparerSummary")
        actions = QHBoxLayout()
        compare, swap, clear = QPushButton("Compare"), QPushButton("Swap sides"), QPushButton("Clear")

        def run_compare() -> None:
            original, modified = left.toPlainText(), right.toPlainText()
            diff = compare_text(original, modified, "Original", "Modified")
            result.setPlainText(diff if diff else "No differences.")
            summary.setText(
                f"Original: {len(original.splitlines())} lines · "
                f"Modified: {len(modified.splitlines())} lines · "
                f"{'Differences found' if diff else 'Identical'}"
            )

        def swap_sides() -> None:
            original = left.toPlainText()
            left.setPlainText(right.toPlainText())
            right.setPlainText(original)
            run_compare()

        def clear_all() -> None:
            left.clear()
            right.clear()
            result.clear()
            summary.setText("Paste two messages and compare them.")

        compare.clicked.connect(run_compare)
        swap.clicked.connect(swap_sides)
        clear.clicked.connect(clear_all)
        actions.addWidget(compare)
        actions.addWidget(swap)
        actions.addWidget(clear)
        layout.addWidget(panes, 2)
        layout.addLayout(actions)
        layout.addWidget(summary)
        layout.addWidget(QLabel("Unified diff"))
        layout.addWidget(result, 1)
        return page

    def _scanner_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        title = QLabel("Passive security scanner")
        title.setStyleSheet("font-size: 22px; font-weight: 600;")
        self.scanner_status = QLabel("Analyzes captured responses only; no requests are sent.")
        actions = QHBoxLayout()
        scan = QPushButton("Scan captured responses")
        refresh = QPushButton("Refresh findings")
        reopen, accept, fixed = QPushButton("Reopen"), QPushButton("Accept risk"), QPushButton("Mark fixed")
        for button in (scan, refresh, reopen, accept, fixed): actions.addWidget(button)
        self.scanner_table = QTableWidget(0, 5)
        self.scanner_table.setHorizontalHeaderLabels(["Severity", "Rule", "Finding", "Status", "URL"])
        self.scanner_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.scanner_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.scanner_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.scanner_table.horizontalHeader().setStretchLastSection(True)
        self.scanner_detail = QPlainTextEdit()
        self.scanner_detail.setReadOnly(True)
        self.scanner_table.itemSelectionChanged.connect(self._show_selected_finding)

        def run_scan() -> None:
            if self.traffic_store is None or self.findings_store is None:
                self.scanner_status.setText("Configure HTTP History storage before scanning.")
                return
            try:
                result = scan_traffic(self.traffic_store, self.findings_store)
                if not result.completed:
                    self.scanner_status.setText("Scan cancelled; previous findings were unchanged.")
                    return
                self.refresh_findings()
                self.scanner_status.setText(
                    f"Analyzed {result.records_scanned} latest response(s); "
                    f"observed {result.findings_observed} finding(s); "
                    f"marked {result.stale_findings} stale finding(s) not observed. "
                    "No network requests were sent."
                )
            except (OSError, ValueError, RuntimeError) as exc:
                self.scanner_status.setText(f"Scan failed: {exc}")


        def set_selected_status(status: str) -> None:
            if self.scanner_table is None or self.findings_store is None:
                return
            row = self.scanner_table.currentRow()
            if row < 0:
                self.scanner_status.setText("Select a finding first.")
                return
            finding_id = self.scanner_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
            try:
                self.findings_store.set_status(finding_id, status)
                self.refresh_findings()
                self.scanner_status.setText(f"Finding marked {status}.")
            except (KeyError, ValueError) as exc:
                self.scanner_status.setText(str(exc))

        scan.clicked.connect(run_scan)
        refresh.clicked.connect(self.refresh_findings)
        reopen.clicked.connect(lambda: set_selected_status("open"))
        accept.clicked.connect(lambda: set_selected_status("accepted"))
        fixed.clicked.connect(lambda: set_selected_status("fixed"))
        layout.addWidget(title)
        layout.addWidget(self.scanner_status)
        layout.addLayout(actions)
        layout.addWidget(self.scanner_table, 3)
        layout.addWidget(QLabel("Finding details"))
        layout.addWidget(self.scanner_detail, 2)
        self.refresh_findings()
        return page

    def refresh_findings(self) -> None:
        if self.scanner_table is None:
            return
        findings = self.findings_store.list() if self.findings_store else []
        self.scanner_table.setRowCount(len(findings))
        for row, finding in enumerate(findings):
            values = (finding.severity.upper(), finding.rule_id, finding.title, finding.status, finding.url)
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setData(Qt.ItemDataRole.UserRole, finding.finding_id)
                self.scanner_table.setItem(row, column, item)
        if self.scanner_status is not None and self.findings_store is None:
            self.scanner_status.setText("Configure HTTP History storage to enable persistent findings.")

    def _show_selected_finding(self) -> None:
        if self.scanner_table is None or self.scanner_detail is None or self.findings_store is None:
            return
        row = self.scanner_table.currentRow()
        if row < 0:
            return
        finding_id = self.scanner_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        finding = next((item for item in self.findings_store.list() if item.finding_id == finding_id), None)
        if finding is not None:
            self.scanner_detail.setPlainText(
                f"{finding.title} [{finding.severity.upper()}]\nRule: {finding.rule_id}\nURL: {finding.url}\n"
                f"Status: {finding.status}\n\nEvidence:\n{finding.evidence}\n\nRecommendation:\n{finding.recommendation}"
            )

    def _proxy_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        title = QLabel("Intercepting proxy")
        title.setStyleSheet("font-size: 22px; font-weight: 600;")
        self.proxy_status = QLabel("Stopped · listener is loopback-only")
        host = QLineEdit("127.0.0.1")
        host.setReadOnly(True)
        port = QLineEdit("8080")
        port.setMaxLength(5)
        controls = QHBoxLayout()
        start, stop = QPushButton("Start proxy"), QPushButton("Stop proxy")
        stop.setEnabled(False)
        self.proxy_start_button, self.proxy_stop_button = start, stop

        def start_proxy() -> None:
            if self._proxy_worker is not None:
                return
            try:
                selected_port = int(port.text())
                if not 1 <= selected_port <= 65535:
                    raise ValueError("Port must be between 1 and 65535")
            except ValueError as exc:
                self.proxy_status.setText(f"Invalid listener port: {exc}")
                return
            worker = ProxyWorker(self.scope, self.traffic_store, "127.0.0.1", selected_port)
            self._proxy_worker = worker
            worker.listening.connect(self._proxy_listening)
            worker.failed.connect(self._proxy_failed)
            worker.stopped.connect(self._proxy_stopped)
            worker.finished.connect(lambda: setattr(self, "_proxy_worker", None))
            worker.finished.connect(self._proxy_worker_finished)
            worker.finished.connect(worker.deleteLater)
            worker.start()
            start.setEnabled(False)
            stop.setEnabled(True)
            self.proxy_status.setText("Starting proxy…")

        def stop_proxy() -> None:
            if self._proxy_worker is not None:
                stop.setEnabled(False)
                self.proxy_status.setText("Stopping proxy…")
                self._proxy_worker.request_stop()

        start.clicked.connect(start_proxy)
        stop.clicked.connect(stop_proxy)
        controls.addWidget(QLabel("Bind address"))
        controls.addWidget(host)
        controls.addWidget(QLabel("Port"))
        controls.addWidget(port)
        controls.addWidget(start)
        controls.addWidget(stop)
        layout.addWidget(title)
        layout.addWidget(self.proxy_status)
        layout.addLayout(controls)
        layout.addWidget(QLabel("The listener binds only to 127.0.0.1. Configure explicit allow rules on the Scope page; all other destinations are denied."))
        layout.addStretch(1)
        return page

    def _proxy_listening(self, host: str, port: int) -> None:
        if self.proxy_status is not None:
            self.proxy_status.setText(f"Running · http://{host}:{port} · scope enforced")
        if self.proxy_start_button is not None:
            self.proxy_start_button.setEnabled(False)
        if self.proxy_stop_button is not None:
            self.proxy_stop_button.setEnabled(True)

    def _proxy_failed(self, message: str) -> None:
        if self.proxy_status is not None:
            self.proxy_status.setText("Proxy error: " + message)
        if self.proxy_stop_button is not None:
            self.proxy_stop_button.setEnabled(False)

    def _proxy_stopped(self) -> None:
        if self.proxy_status is not None:
            self.proxy_status.setText("Stopped · listener is loopback-only")
        if self.proxy_stop_button is not None:
            self.proxy_stop_button.setEnabled(False)

    def _proxy_worker_finished(self) -> None:
        if self.proxy_start_button is not None:
            self.proxy_start_button.setEnabled(True)
        self._finish_close_if_idle()

    def _scope_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        title = QLabel("Target scope")
        title.setStyleSheet("font-size: 22px; font-weight: 600;")
        self.scope_table = QTableWidget(0, 6)
        self.scope_table.setHorizontalHeaderLabels(
            ["Host", "Ports", "Path prefixes", "Subdomains", "All private IPs", "Allowed private CIDRs"]
        )
        self.scope_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.scope_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.scope_table.horizontalHeader().setStretchLastSection(True)
        host, ports, paths = QLineEdit(), QLineEdit("80,443"), QLineEdit("/")
        host.setPlaceholderText("example.test (no wildcard)")
        ports.setPlaceholderText("80,443")
        paths.setPlaceholderText("/ or /api,/admin")
        subdomains = QComboBox()
        subdomains.addItems(["Exact host only", "Include subdomains"])
        allow_private = QCheckBox("Allow all RFC1918/ULA/loopback destinations")
        allow_private.setToolTip(
            "Broad opt-in for this exact host/port/path rule. Prefer the CIDR allowlist "
            "for a narrow lab subnet. Link-local, multicast, reserved, and unspecified "
            "destinations remain blocked."
        )
        private_cidrs = QLineEdit()
        private_cidrs.setPlaceholderText("Narrow CIDRs: 192.168.1.0/24, 10.20.0.0/16, fd00::/8")
        private_cidrs.setToolTip(
            "Optional private destination CIDRs for this exact scope rule. Only RFC1918, "
            "IPv6 ULA, and loopback subnets are accepted."
        )
        actions = QHBoxLayout()
        add, remove = QPushButton("Add allow rule"), QPushButton("Remove selected rule")

        def add_rule() -> None:
            try:
                parsed_ports = frozenset(int(item.strip()) for item in ports.text().split(",") if item.strip())
                parsed_paths = tuple(item.strip() for item in paths.text().split(",") if item.strip())
                parsed_private_networks = tuple(
                    item.strip()
                    for item in private_cidrs.text().split(",")
                    if item.strip()
                )
                rule = ScopeRule(
                    host.text().strip(),
                    parsed_ports,
                    parsed_paths,
                    subdomains.currentIndex() == 1,
                    allow_private.isChecked(),
                    parsed_private_networks,
                )
                self.scope.add_rule(rule)
                self.refresh_scope()
                host.clear()
            except ValueError as exc:
                if self.proxy_status is not None:
                    self.proxy_status.setText(f"Scope rule error: {exc}")

        def remove_rule() -> None:
            if self.scope_table is None or self.scope_table.currentRow() < 0:
                return
            rule = self.scope_table.item(self.scope_table.currentRow(), 0).data(Qt.ItemDataRole.UserRole)
            if isinstance(rule, ScopeRule):
                self.scope.remove_rule(rule)
                self.refresh_scope()

        add.clicked.connect(add_rule)
        remove.clicked.connect(remove_rule)
        actions.addWidget(add)
        actions.addWidget(remove)
        fields = QHBoxLayout()
        fields.addWidget(host, 2)
        fields.addWidget(ports, 1)
        fields.addWidget(paths, 2)
        fields.addWidget(subdomains, 1)
        fields.addWidget(allow_private, 2)
        fields.addWidget(private_cidrs, 3)
        layout.addWidget(title)
        layout.addWidget(QLabel(
            "Default deny. Allow rules are explicit host, port, and path boundaries. "
            "Exclusions override allows. Private destinations require a broad opt-in "
            "or a matching private CIDR allowlist."
        ))
        layout.addLayout(fields)
        layout.addLayout(actions)
        layout.addWidget(self.scope_table, 1)
        self.refresh_scope()
        return page

    def refresh_scope(self) -> None:
        if self.scope_table is None:
            return
        rules = self.scope.rules
        self.scope_table.setRowCount(len(rules))
        for row, rule in enumerate(rules):
            values = (
                rule.host,
                ",".join(map(str, sorted(rule.ports))),
                ",".join(rule.path_prefixes),
                "Yes" if rule.include_subdomains else "No",
                "Yes" if rule.allow_private else "No",
                ",".join(rule.private_networks),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setData(Qt.ItemDataRole.UserRole, rule)
                self.scope_table.setItem(row, column, item)

    def _repeater_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        method, target = QComboBox(), QLineEdit()
        method.addItems(["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
        target.setPlaceholderText("Absolute URL, e.g. https://example.test/api")
        allow_private = QCheckBox("Allow all private/loopback destinations")
        allow_private.setToolTip(
            "Broad authorization for this exact target. Prefer a narrow private CIDR below."
        )
        private_cidrs = QLineEdit()
        private_cidrs.setPlaceholderText("Private CIDRs: 192.168.1.0/24, fd00::/8")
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
                explicit_port = parsed.port
                port = explicit_port if explicit_port is not None else (
                    443 if parsed.scheme == "https" else 80
                )
                if not 1 <= port <= 65535:
                    raise ValueError("Port must be between 1 and 65535")
                parsed_private_networks = tuple(
                    item.strip()
                    for item in private_cidrs.text().split(",")
                    if item.strip()
                )
                self.scope.add_rule(
                    ScopeRule(
                        parsed.hostname,
                        frozenset({port}),
                        allow_private=allow_private.isChecked(),
                        private_networks=parsed_private_networks,
                    )
                )
                status.setText(
                    f"Authorized {parsed.hostname}:{port} (all paths; explicit operator action)."
                )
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
                worker.finished.connect(self._finish_close_if_idle)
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
        layout.addWidget(allow_private)
        layout.addWidget(private_cidrs)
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
        if name == "Proxy":
            return self._proxy_page()
        if name == "Scope":
            return self._scope_page()
        if name == "WebSocket":
            return MainWindow._websocket_page()
        if name == "Scanner":
            return self._scanner_page()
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
