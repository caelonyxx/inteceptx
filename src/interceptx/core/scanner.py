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
        fingerprint = hashlib.sha256(
            f"{rule_id}\0{url}\0{evidence}".encode("utf-8", errors="replace")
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
                    last_seen=excluded.last_seen,
                    evidence=excluded.evidence,
                    recommendation=excluded.recommendation""",
                    (item.fingerprint,item.rule_id,item.title,item.severity,item.url,
                     item.evidence,item.recommendation,now,now))
            db.commit()
        return len(findings)

    def list(self, status: str | None = None) -> list[Finding]:
        if status is not None and status not in {"open", "accepted", "fixed"}:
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
