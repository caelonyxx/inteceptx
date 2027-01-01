import socket

from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication

from interceptx.core.traffic import TrafficRecord, TrafficStore
from interceptx.ui.main_window import MainWindow, ProxyWorker
from interceptx.core.scope import ScopeManager, ScopeRule


def test_history_page_displays_and_filters_persisted_records(tmp_path):
    app = QApplication.instance() or QApplication([])
    store = TrafficStore(tmp_path / "history.sqlite3")
    store.add(TrafficRecord(
        method="GET",
        url="http://127.0.0.1:8081/health",
        status_code=200,
        response_body=b"ok",
    ))
    store.add(TrafficRecord(
        method="POST",
        url="http://127.0.0.1:8081/login",
        status_code=401,
    ))
    window = MainWindow(store)
    window.navigation.setCurrentRow(2)
    assert window.history_table is not None
    assert window.history_table.rowCount() == 2

    window.history_filter.setText("health")
    assert window.history_table.rowCount() == 1
    assert window.history_table.item(0, 2).text().endswith("/health")

    window.history_table.selectRow(0)
    assert "HTTP/1.1" not in window.history_detail.toPlainText()
    assert "GET http://127.0.0.1:8081/health" in window.history_detail.toPlainText()
    window.close()
    app.processEvents()



def test_scope_page_shows_explicit_allow_rules_and_default_deny(tmp_path):
    app = QApplication.instance() or QApplication([])
    store = TrafficStore(tmp_path / "scope-history.sqlite3")
    window = MainWindow(store)
    rule = ScopeRule("example.test", frozenset({443}), ("/api",), True)
    window.scope.add_rule(rule)
    window.navigation.setCurrentRow(9)
    window.refresh_scope()
    assert window.scope_table is not None
    assert window.scope_table.rowCount() == 1
    assert window.scope.evaluate("https://example.test/api/users").allowed
    assert window.scope.evaluate("https://example.test/private").allowed is False
    assert window.scope.evaluate("https://other.test/api").allowed is False
    window.close()
    app.processEvents()


def test_proxy_worker_starts_and_stops_loopback_listener():
    app = QApplication.instance() or QApplication([])
    scope = ScopeManager()
    worker = ProxyWorker(scope, None, "127.0.0.1", 0)
    listening = QSignalSpy(worker.listening)
    stopped = QSignalSpy(worker.stopped)
    worker.start()
    assert listening.wait(3000)
    host, port = listening.at(0)
    assert host == "127.0.0.1"
    assert 0 < port <= 65535
    with socket.create_connection((host, port), timeout=1) as client:
        client.sendall(b"GET http://outside.test/ HTTP/1.1\r\nHost: outside.test\r\n\r\n")
        assert client.recv(1024).startswith(b"HTTP/1.1 403 ")
    worker.request_stop()
    assert stopped.wait(3000)
    worker.wait(3000)
    assert not worker.isRunning()
