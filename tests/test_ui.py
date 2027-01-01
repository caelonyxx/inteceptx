from PySide6.QtWidgets import QApplication

from interceptx.core.traffic import TrafficRecord, TrafficStore
from interceptx.ui.main_window import MainWindow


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
