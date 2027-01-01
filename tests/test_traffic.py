from interceptx.core.traffic import TrafficRecord, TrafficStore


def test_traffic_store_round_trip_and_redacts_sensitive_headers(tmp_path):
    store = TrafficStore(tmp_path / "traffic.sqlite3")
    record_id = store.add(
        TrafficRecord(
            method="get",
            url="https://example.test/account",
            status_code=200,
            request_headers=(("Authorization", "Bearer secret"), ("Accept", "*/*")),
            response_headers=(("Set-Cookie", "session=secret"),),
            response_body=b"ok",
            duration_ms=12.5,
        )
    )

    record = store.get(record_id)
    assert record is not None
    assert record.method == "GET"
    assert record.request_headers == (
        ("Authorization", "[REDACTED]"),
        ("Accept", "*/*"),
    )
    assert record.response_headers == (("Set-Cookie", "[REDACTED]"),)
    assert record.response_body == b"ok"


def test_traffic_store_prunes_oldest_records(tmp_path):
    store = TrafficStore(tmp_path / "traffic.sqlite3", max_records=2)
    first = store.add(TrafficRecord("GET", "https://example.test/1", 200, captured_at=1))
    store.add(TrafficRecord("GET", "https://example.test/2", 200, captured_at=2))
    store.add(TrafficRecord("GET", "https://example.test/3", 200, captured_at=3))

    assert store.count() == 2
    assert store.get(first) is None
    assert [item.url for item in store.list()] == [
        "https://example.test/3",
        "https://example.test/2",
    ]


def test_traffic_store_validates_pagination(tmp_path):
    store = TrafficStore(tmp_path / "traffic.sqlite3")
    try:
        store.list(limit=0)
    except ValueError:
        pass
    else:
        raise AssertionError("zero page size should be rejected")


def test_traffic_store_restricts_database_and_parent_permissions(tmp_path):
    import os
    import stat
    import pytest

    if os.name == "nt":
        pytest.skip("POSIX permission bits are not available on Windows")
    path = tmp_path / "private" / "traffic.sqlite3"
    TrafficStore(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700



def test_traffic_store_redacts_nested_secret_values_in_json(tmp_path):
    import json

    store = TrafficStore(tmp_path / "traffic.sqlite3")
    record_id = store.add(
        TrafficRecord(
            method="WS-SEND-TEXT",
            url="https://example.test/socket",
            status_code=101,
            request_headers=(("Content-Type", "application/json"),),
            request_body=b'{"password":"plain-secret","data":"eyJabcdefghijk.opaque"}',
        )
    )
    record = store.get(record_id)
    assert record is not None
    assert json.loads(record.request_body) == {
        "password": "[REDACTED]",
        "data": "[REDACTED]",
    }


def test_traffic_store_omits_unparseable_websocket_text(tmp_path):
    store = TrafficStore(tmp_path / "traffic.sqlite3")
    record_id = store.add(
        TrafficRecord(
            method="WS-SEND-TEXT",
            url="https://example.test/socket",
            status_code=101,
            request_headers=(("Content-Type", "application/json"),),
            request_body=b"plain text that is not JSON",
        )
    )
    record = store.get(record_id)
    assert record is not None
    assert record.request_body.startswith(b"[BODY OMITTED:")
