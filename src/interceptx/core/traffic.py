"""Bounded SQLite traffic history with sensitive-header redaction by default."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Iterable

_REDACTED = "[REDACTED]"
_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
}


@dataclass(frozen=True, slots=True)
class TrafficRecord:
    """One captured HTTP exchange; bodies are stored only when explicitly supplied."""

    method: str
    url: str
    status_code: int | None
    request_headers: tuple[tuple[str, str], ...] = ()
    response_headers: tuple[tuple[str, str], ...] = ()
    request_body: bytes = b""
    response_body: bytes = b""
    duration_ms: float | None = None
    captured_at: float = 0.0
    record_id: int | None = None


class TrafficStore:
    """Small, local, bounded traffic database.

    Header values for authentication and cookie headers are redacted before they
    reach disk. Request/response bodies are retained only when callers explicitly
    pass them to add(); callers should apply their own body-size policy.
    """

    def __init__(self, path: Path, max_records: int = 10_000) -> None:
        if type(max_records) is not int or max_records < 1:
            raise ValueError("max_records must be a positive integer")
        self.path = Path(path)
        self.max_records = max_records
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.path.parent.chmod(0o700)
        except OSError:
            pass
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS traffic (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    captured_at REAL NOT NULL,
                    method TEXT NOT NULL,
                    url TEXT NOT NULL,
                    status_code INTEGER,
                    request_headers TEXT NOT NULL,
                    response_headers TEXT NOT NULL,
                    request_body BLOB NOT NULL,
                    response_body BLOB NOT NULL,
                    duration_ms REAL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_traffic_captured_at "
                "ON traffic(captured_at DESC)"
            )
            connection.commit()
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5.0)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    @staticmethod
    def _headers(values: Iterable[tuple[str, str]]) -> str:
        safe = [
            (str(name), _REDACTED if str(name).lower() in _SENSITIVE_HEADERS else str(value))
            for name, value in values
        ]
        return json.dumps(safe, ensure_ascii=False)

    def add(self, record: TrafficRecord) -> int:
        """Persist an exchange and prune oldest rows to the configured bound."""
        if not record.method or not record.url:
            raise ValueError("method and url are required")
        captured_at = record.captured_at or time.time()
        with closing(self._connect()) as connection:
            cursor = connection.execute(
                """
                INSERT INTO traffic (
                    captured_at, method, url, status_code, request_headers,
                    response_headers, request_body, response_body, duration_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    captured_at,
                    record.method.upper(),
                    record.url,
                    record.status_code,
                    self._headers(record.request_headers),
                    self._headers(record.response_headers),
                    sqlite3.Binary(record.request_body),
                    sqlite3.Binary(record.response_body),
                    record.duration_ms,
                ),
            )
            connection.execute(
                """
                DELETE FROM traffic
                WHERE id NOT IN (
                    SELECT id FROM traffic ORDER BY captured_at DESC, id DESC LIMIT ?
                )
                """,
                (self.max_records,),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def list(self, limit: int = 100, offset: int = 0) -> list[TrafficRecord]:
        """Return newest records first, with a hard upper bound on page size."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        if type(offset) is not int or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT id, captured_at, method, url, status_code, request_headers,
                       response_headers, request_body, response_body, duration_ms
                FROM traffic ORDER BY captured_at DESC, id DESC LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [
            TrafficRecord(
                method=row[2],
                url=row[3],
                status_code=row[4],
                request_headers=tuple(tuple(item) for item in json.loads(row[5])),
                response_headers=tuple(tuple(item) for item in json.loads(row[6])),
                request_body=bytes(row[7]),
                response_body=bytes(row[8]),
                duration_ms=row[9],
                captured_at=row[1],
                record_id=row[0],
            )
            for row in rows
        ]

    def get(self, record_id: int) -> TrafficRecord | None:
        """Retrieve one exchange by its database identifier."""
        if type(record_id) is not int or record_id < 1:
            raise ValueError("record_id must be a positive integer")
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT id, captured_at, method, url, status_code, request_headers,
                       response_headers, request_body, response_body, duration_ms
                FROM traffic WHERE id = ?
                """,
                (record_id,),
            ).fetchone()
        if row is None:
            return None
        return TrafficRecord(
            method=row[2],
            url=row[3],
            status_code=row[4],
            request_headers=tuple(tuple(item) for item in json.loads(row[5])),
            response_headers=tuple(tuple(item) for item in json.loads(row[6])),
            request_body=bytes(row[7]),
            response_body=bytes(row[8]),
            duration_ms=row[9],
            captured_at=row[1],
            record_id=row[0],
        )

    def count(self) -> int:
        """Return the current number of retained exchanges."""
        with closing(self._connect()) as connection:
            return int(connection.execute("SELECT COUNT(*) FROM traffic").fetchone()[0])
