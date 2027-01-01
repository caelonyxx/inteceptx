"""Passive response analysis and persistent findings management.

The scanner never sends requests. It evaluates response metadata already captured
by the proxy or supplied by the operator.
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class Finding:
    fingerprint: str
    rule_id: str
    title: str
    severity: str
    url: str
    evidence: str
    recommendation: str
    status: str = "open"
    first_seen: float = 0.0
    last_seen: float = 0.0
    finding_id: int | None = None


def _header_map(headers: tuple[tuple[str, str], ...]) -> dict[str, str]:
    """Normalize header names while retaining repeated values."""
    result: dict[str, str] = {}
    for name, value in headers:
        key = name.strip().lower()
        result[key] = result.get(key, "") + (", " if key in result else "") + value.strip()
    return result


def _is_html_response(headers: dict[str, str]) -> bool:
    """Only apply document security-header checks to HTML documents."""
    content_type = headers.get("content-type", "")
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type in {"text/html", "application/xhtml+xml"}


def _cookie_attributes(cookie: str) -> tuple[str, set[str]]:
    """Parse cookie attributes without treating Expires commas as delimiters."""
    parts = [part.strip() for part in cookie.split(";")]
    name = parts[0].split("=", 1)[0].strip() or "(unnamed)"
    attributes = {part.split("=", 1)[0].strip().lower() for part in parts[1:] if part}
    return name, attributes


def analyze_response(
    url: str,
    status_code: int | None,
    headers: tuple[tuple[str, str], ...],
    body: bytes = b"",
) -> list[Finding]:
    """Return deterministic passive findings for one captured HTTP response.

    HTML-only controls are not reported for API, image, CSS, or other non-document
    responses. The body is intentionally not inspected; these rules are based on
    response headers and Set-Cookie attributes only.
    """
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        # Accessing .port validates malformed port values.
        parsed.port
    except ValueError:
        return []
    if status_code is None or parsed.scheme.lower() not in {"http", "https"} or not hostname:
        return []

    h = _header_map(headers)
    found: list[Finding] = []

    def add(rule_id: str, title: str, severity: str, evidence: str,
            recommendation: str) -> None:
        stable_evidence = ""
        if rule_id.startswith("COOKIE-"):
            cookie_match = re.search(r"Cookie '([^']+)'", evidence)
            stable_evidence = cookie_match.group(1) if cookie_match else ""
        fingerprint = hashlib.sha256(
            f"{rule_id}\0{url}\0{stable_evidence}".encode("utf-8", errors="replace")
        ).hexdigest()
        found.append(Finding(
            fingerprint, rule_id, title, severity, url, evidence[:1000], recommendation
        ))

    if parsed.scheme.lower() == "https" and "strict-transport-security" not in h:
        add(
            "HDR-HSTS", "HTTP Strict Transport Security missing", "medium",
            "HTTPS response has no Strict-Transport-Security header.",
            "Consider enabling HSTS with an appropriate max-age after confirming all subdomains support HTTPS.",
        )

    if _is_html_response(h):
        if "content-security-policy" not in h:
            add(
                "HDR-CSP", "Content Security Policy missing", "medium",
                "HTML response has no Content-Security-Policy header.",
                "Define a restrictive Content-Security-Policy suited to the application's resources.",
            )
        csp = h.get("content-security-policy", "")
        has_frame_ancestors = bool(
            re.search(r"(?:^|;)\s*frame-ancestors\b", csp, re.IGNORECASE)
        )
        if "x-frame-options" not in h and not has_frame_ancestors:
            add(
                "HDR-FRAME", "Clickjacking protection not declared", "medium",
                "HTML response has neither X-Frame-Options nor a CSP frame-ancestors directive.",
                "Set CSP frame-ancestors; use X-Frame-Options where legacy client support is needed.",
            )
        if "x-content-type-options" not in h:
            add(
                "HDR-NOSNIFF", "MIME sniffing protection missing", "low",
                "HTML response has no X-Content-Type-Options header.",
                "Set X-Content-Type-Options: nosniff.",
            )
        if "referrer-policy" not in h:
            add(
                "HDR-REFERRER", "Referrer-Policy missing", "low",
                "HTML response has no Referrer-Policy header.",
                "Set a deliberate Referrer-Policy, commonly strict-origin-when-cross-origin.",
            )

    server = h.get("server", "")
    if re.search(
        r"\b(?:apache|nginx|iis|tomcat|openssl)(?:[/ ]|\s)*\d+(?:\.\d+)*",
        server, re.IGNORECASE,
    ):
        add(
            "INFO-SERVER-VERSION", "Server version disclosed", "info", f"Server: {server}",
            "Avoid exposing unnecessary product and version details in response headers.",
        )

    allow_origin = h.get("access-control-allow-origin", "").strip()
    allow_credentials = h.get("access-control-allow-credentials", "").strip().lower()
    if allow_origin == "*" and allow_credentials == "true":
        add(
            "CORS-WILDCARD-CREDENTIALS",
            "Invalid wildcard CORS credentials combination",
            "low",
            "Access-Control-Allow-Origin is * while Access-Control-Allow-Credentials is true.",
            "Use an explicit trusted origin allowlist; browsers reject wildcard origins for credentialed responses.",
        )

    cookie_values = [
        value for name, value in headers if name.strip().lower() == "set-cookie"
    ]
    for cookie in cookie_values:
        if not cookie.strip():
            continue
        name, attributes = _cookie_attributes(cookie)
        if "secure" not in attributes:
            add(
                "COOKIE-SECURE", "Cookie missing Secure attribute", "medium",
                f"Cookie {name!r} was set without the Secure attribute.",
                "Set Secure on cookies that should only be sent over HTTPS; avoid issuing sensitive cookies over cleartext HTTP.",
            )
        if "httponly" not in attributes:
            add(
                "COOKIE-HTTPONLY", "Cookie missing HttpOnly attribute", "low",
                f"Cookie {name!r} has no HttpOnly attribute.",
                "Set HttpOnly on cookies that do not need to be read by browser JavaScript.",
            )
        if "samesite" not in attributes:
            add(
                "COOKIE-SAMESITE", "Cookie missing SameSite attribute", "low",
                f"Cookie {name!r} has no SameSite attribute.",
                "Set an appropriate SameSite policy (Lax or Strict where compatible).",
            )
    return found


class FindingsStore:
    """SQLite findings ledger with stable fingerprints and operator-managed status."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.path.parent.chmod(0o700)
        except OSError:
            pass
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE, rule_id TEXT NOT NULL,
                title TEXT NOT NULL, severity TEXT NOT NULL, url TEXT NOT NULL,
                evidence TEXT NOT NULL, recommendation TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                first_seen REAL NOT NULL, last_seen REAL NOT NULL
            )""")
            db.commit()
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    def upsert_many(self, findings: list[Finding]) -> int:
        now = time.time()
        with closing(sqlite3.connect(self.path)) as db:
            for item in findings:
                db.execute("""INSERT INTO findings
                    (fingerprint,rule_id,title,severity,url,evidence,recommendation,status,first_seen,last_seen)
                    VALUES (?,?,?,?,?,?,?,'open',?,?)
                    ON CONFLICT(fingerprint) DO UPDATE SET
                    title=excluded.title,
                    severity=excluded.severity,
                    url=excluded.url,
                    last_seen=excluded.last_seen,
                    evidence=excluded.evidence,
                    recommendation=excluded.recommendation,
                    status=CASE WHEN findings.status='not_observed'
                                THEN 'open' ELSE findings.status END""",
                    (item.fingerprint,item.rule_id,item.title,item.severity,item.url,
                     item.evidence,item.recommendation,now,now))
            db.commit()
        return len(findings)

    def list(self, status: str | None = None) -> list[Finding]:
        if status is not None and status not in {"open", "accepted", "fixed", "not_observed"}:
            raise ValueError("invalid finding status")
        query = "SELECT id,fingerprint,rule_id,title,severity,url,evidence,recommendation,status,first_seen,last_seen FROM findings"
        args: tuple[object, ...] = ()
        if status:
            query += " WHERE status=?"
            args = (status,)
        query += " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, last_seen DESC"
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(query, args).fetchall()
        return [Finding(row[1],row[2],row[3],row[4],row[5],row[6],row[7],
                        row[8],row[9],row[10],row[0]) for row in rows]

    def set_status(self, finding_id: int, status: str) -> None:
        if status not in {"open", "accepted", "fixed"}:
            raise ValueError("status must be open, accepted, or fixed")
        with closing(sqlite3.connect(self.path)) as db:
            cursor = db.execute("UPDATE findings SET status=? WHERE id=?", (status, finding_id))
            if cursor.rowcount != 1:
                raise KeyError(f"finding {finding_id} does not exist")
            db.commit()


    def apply_scan(
        self,
        findings: list[Finding],
        scanned_urls: set[str],
    ) -> tuple[int, int]:
        """Upsert findings and reconcile only URLs included in this scan snapshot."""
        now = time.time()
        observed = {item.fingerprint for item in findings}
        rows = [
            (
                item.fingerprint,
                item.rule_id,
                item.title,
                item.severity,
                item.url,
                item.evidence,
                item.recommendation,
                now,
                now,
            )
            for item in findings
        ]
        with closing(sqlite3.connect(self.path, timeout=5.0)) as db:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TEMP TABLE IF NOT EXISTS scan_observed "
                "(fingerprint TEXT PRIMARY KEY)"
            )
            db.execute(
                "CREATE TEMP TABLE IF NOT EXISTS scan_urls (url TEXT PRIMARY KEY)"
            )
            db.execute("DELETE FROM scan_observed")
            db.execute("DELETE FROM scan_urls")
            db.executemany(
                "INSERT INTO scan_observed(fingerprint) VALUES (?)",
                ((fingerprint,) for fingerprint in observed),
            )
            db.executemany(
                "INSERT INTO scan_urls(url) VALUES (?)",
                ((url,) for url in scanned_urls),
            )
            db.executemany(
                """
                INSERT INTO findings (
                    fingerprint, rule_id, title, severity, url, evidence,
                    recommendation, status, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    title=excluded.title,
                    severity=excluded.severity,
                    url=excluded.url,
                    evidence=excluded.evidence,
                    recommendation=excluded.recommendation,
                    last_seen=excluded.last_seen,
                    status=CASE
                        WHEN findings.status='not_observed' THEN 'open'
                        ELSE findings.status
                    END
                """,
                rows,
            )
            stale_cursor = db.execute(
                """
                UPDATE findings
                SET status='not_observed'
                WHERE status='open'
                  AND url IN (SELECT url FROM scan_urls)
                  AND fingerprint NOT IN (SELECT fingerprint FROM scan_observed)
                """
            )
            db.commit()
            return len(findings), int(stale_cursor.rowcount)


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Outcome of a passive scan of the latest response per URL."""

    completed: bool
    records_scanned: int
    findings_observed: int
    stale_findings: int = 0


def run_scan(
    traffic: "TrafficStore",
    findings_store: FindingsStore,
    cancelled: Callable[[], bool] | None = None,
    *,
    page_size: int = 1000,
) -> ScanResult:
    """Analyze the latest captured response per URL and reconcile stale findings.

    The scanner is passive: it never opens a network connection. Pagination reads
    the entire retained traffic history, while only the newest response for each
    canonical stored URL contributes to the current assessment. Cancellation is
    checked throughout and leaves the findings database untouched.
    """
    if type(page_size) is not int or not 1 <= page_size <= 1000:
        raise ValueError("page_size must be between 1 and 1000")

    def is_cancelled() -> bool:
        return cancelled is not None and bool(cancelled())

    if is_cancelled():
        return ScanResult(False, 0, 0)

    latest_by_url = {}
    for record in traffic.iter_scan_records(page_size=page_size):
        if is_cancelled():
            return ScanResult(False, len(latest_by_url), 0)
        if record.url not in latest_by_url:
            latest_by_url[record.url] = record

    observed: list[Finding] = []
    for record in latest_by_url.values():
        if is_cancelled():
            return ScanResult(False, len(latest_by_url), 0)
        observed.extend(
            analyze_response(
                record.url,
                record.status_code,
                record.response_headers,
                record.response_body,
            )
        )

    if is_cancelled():
        return ScanResult(False, len(latest_by_url), len(observed))

    scanned_urls = set(latest_by_url)
    observed_count, stale_count = findings_store.apply_scan(observed, scanned_urls)
    return ScanResult(True, len(latest_by_url), observed_count, stale_count)
