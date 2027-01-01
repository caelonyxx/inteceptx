"""Bounded SQLite traffic history with sensitive-header redaction by default."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Iterable, Iterator
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_REDACTED = "[REDACTED]"
_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-refresh-token",
    "x-csrf-token",
    "x-session-id",
    "authentication-info",
}
_SENSITIVE_NAME = re.compile(
    r"pass(word|wd)?$|secret|token|api[-_]?key|^(code|key|sig|signature|jwt|auth|"
    r"authorization|session([-_]?id)?|sid|pwd)$", re.I
)
_SECRET_TEXT = re.compile(
    r"(password|secret|token|api[_-]?key).{0,3}[=:>]|eyJ[A-Za-z0-9_-]{10,}\\.", re.I
)


def _redact_pairs(text: str) -> str:
    items = parse_qsl(text, keep_blank_values=True)
    if not any(_SENSITIVE_NAME.search(key) for key, _ in items):
        return text
    return urlencode([(key, _REDACTED if _SENSITIVE_NAME.search(key) else value)
                      for key, value in items], safe="[]")


def _redact_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return _REDACTED
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path,
                       _redact_pairs(parts.query), _REDACTED if parts.fragment else ""))


def _redact_json(value):
    if isinstance(value, dict):
        return {
            key: (
                _REDACTED
                if _SENSITIVE_NAME.search(key)
                else _redact_json(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_json(item) for item in value]
    if isinstance(value, str) and _SECRET_TEXT.search(value):
        return _REDACTED
    return value


def _redact_body(headers: Iterable[tuple[str, str]], body: bytes) -> bytes:
    if not body:
        return b""
    found = {name.lower(): value.lower() for name, value in headers}
    kind = found.get("content-type", "").split(";", 1)[0].strip()
    omitted = f"[BODY OMITTED: {len(body)} bytes]".encode()
    if found.get("content-encoding", "identity") != "identity" or kind.startswith("multipart/"):
        return omitted
    try:
        text = body.decode("utf-8")
        if kind == "application/json" or kind.endswith("+json"):
            return json.dumps(_redact_json(json.loads(text))).encode()
        if kind == "application/x-www-form-urlencoded":
            return _redact_pairs(text).encode()
    except (ValueError, UnicodeError, RecursionError):
        return omitted
    return omitted if _SECRET_TEXT.search(text) else body


def _redact_header(name: str, value: str) -> str:
    key = name.lower()
    if key == "set-cookie":
        first, separator, attributes = value.partition(";")
        cookie, equals, _ = first.partition("=")
        return f"{cookie}={_REDACTED}{separator}{attributes}" if equals else _REDACTED
    if key in _SENSITIVE_HEADERS:
        return _REDACTED
    if key in {"location", "referer"}:
        return _redact_url(value)
    return value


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
        safe = [(str(name), _redact_header(str(name), str(value))) for name, value in values]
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
                    _redact_url(record.url),
                    record.status_code,
                    self._headers(record.request_headers),
                    self._headers(record.response_headers),
                    sqlite3.Binary(_redact_body(record.request_headers, record.request_body)),
                    sqlite3.Binary(_redact_body(record.response_headers, record.response_body)),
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

    def iter_scan_records(self, page_size: int = 500) -> Iterator[TrafficRecord]:
        """Stream scan metadata from one SQLite snapshot without loading bodies.

        The read transaction gives the scanner a stable view while new proxy
        records arrive. Body columns are deliberately excluded because passive
        response rules currently inspect only status and response headers.
        """
        if type(page_size) is not int or not 1 <= page_size <= 1000:
            raise ValueError("page_size must be between 1 and 1000")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN")
            cursor = connection.execute(
                """
                SELECT id, captured_at, method, url, status_code,
                       request_headers, response_headers, duration_ms
                FROM traffic
                ORDER BY captured_at DESC, id DESC
                """
            )
            while rows := cursor.fetchmany(page_size):
                for row in rows:
                    yield TrafficRecord(
                        method=row[2],
                        url=row[3],
                        status_code=row[4],
                        request_headers=tuple(tuple(item) for item in json.loads(row[5])),
                        response_headers=tuple(tuple(item) for item in json.loads(row[6])),
                        duration_ms=row[7],
                        captured_at=row[1],
                        record_id=row[0],
                    )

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
