"""Default-deny URL scope enforcement for proxy and active-test dispatch."""

from __future__ import annotations

import ipaddress
import threading
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from interceptx.core.paths import canonical_path, path_matches


@dataclass(frozen=True, slots=True)
class ScopeRule:
    """An explicitly authorized host, port set, and optional path boundary."""

    host: str
    ports: frozenset[int] = field(default_factory=lambda: frozenset({80, 443}))
    path_prefixes: tuple[str, ...] = ("/",)
    include_subdomains: bool = False

    def __post_init__(self) -> None:
        normalized = normalize_host(self.host)
        object.__setattr__(self, "host", normalized)
        if not self.ports or any(type(port) is not int or not 1 <= port <= 65535 for port in self.ports):
            raise ValueError("Scope rule ports must be integers between 1 and 65535")
        if not self.path_prefixes:
            raise ValueError("At least one path prefix is required")
        if any(not prefix.startswith("/") or "?" in prefix or "#" in prefix for prefix in self.path_prefixes):
            raise ValueError("Path prefixes must be absolute URL paths without query or fragment")
        if any(canonical_path(prefix) is None for prefix in self.path_prefixes):
            raise ValueError("Path prefixes must not contain ambiguous encoding or dot segments")


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    """Auditable result of a scope check."""

    allowed: bool
    reason: str
    host: str | None = None
    port: int | None = None


class ScopeManager:
    """Evaluate destinations against explicit allow and deny rules."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state: tuple[tuple[ScopeRule, ...], tuple[ScopeRule, ...]] = ((), ())

    @property
    def rules(self) -> tuple[ScopeRule, ...]:
        return self._state[0]

    def add_rule(self, rule: ScopeRule) -> None:
        with self._lock:
            allowed, excluded = self._state
            if rule not in allowed:
                self._state = (allowed + (rule,), excluded)

    def exclude(self, rule: ScopeRule) -> None:
        with self._lock:
            allowed, excluded = self._state
            if rule not in excluded:
                self._state = (allowed, excluded + (rule,))

    def remove_rule(self, rule: ScopeRule) -> None:
        with self._lock:
            allowed, excluded = self._state
            if rule not in allowed:
                raise ValueError("rule is not in scope")
            self._state = (tuple(item for item in allowed if item != rule), excluded)

    def evaluate(self, url: str) -> ScopeDecision:
        """Return a deny-by-default decision for an absolute HTTP(S) URL."""
        try:
            parsed = urlsplit(url)
            if parsed.scheme.lower() not in {"http", "https"}:
                return ScopeDecision(False, "Only HTTP and HTTPS URLs are in scope")
            if parsed.username is not None or parsed.password is not None:
                return ScopeDecision(False, "URLs containing user information are rejected")
            if not parsed.hostname:
                return ScopeDecision(False, "URL has no hostname")
            host = normalize_host(parsed.hostname)
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except (ValueError, UnicodeError):
            return ScopeDecision(False, "Malformed URL or invalid host/port")

        path = canonical_path(parsed.path)
        if path is None:
            return ScopeDecision(False, "Ambiguous URL path", host, port)
        allowed, excluded = self._state
        for rule in excluded:
            if self._matches_host(host, rule) and port in rule.ports and self._matches_path(path, rule):
                return ScopeDecision(False, "Destination matches an explicit exclusion", host, port)

        for rule in allowed:
            if (
                self._matches_host(host, rule)
                and port in rule.ports
                and self._matches_path(path, rule)
            ):
                return ScopeDecision(True, "Destination matches an explicit allow rule", host, port)

        return ScopeDecision(False, "Destination is not explicitly authorized", host, port)

    @staticmethod
    def _matches_host(host: str, rule: ScopeRule) -> bool:
        return host == rule.host or (
            rule.include_subdomains and host.endswith("." + rule.host)
        )

    @staticmethod
    def _matches_path(path: str, rule: ScopeRule) -> bool:
        return path_matches(path, rule.path_prefixes)


def normalize_host(host: str) -> str:
    """Normalize a DNS name or IP literal without permitting wildcard syntax."""
    if not isinstance(host, str) or not host or host != host.strip():
        raise ValueError("Host must be a non-empty DNS name or IP address")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        normalized = host.rstrip(".").encode("idna").decode("ascii").lower()
        labels = normalized.split(".")
        if (
            not normalized
            or len(normalized) > 253
            or any(
                not label
                or len(label) > 63
                or not (label[0].isalnum() and label[-1].isalnum())
                or any(not (char.isalnum() or char == "-") for char in label)
                for label in labels
            )
        ):
            raise ValueError("Invalid DNS hostname")
        return normalized
