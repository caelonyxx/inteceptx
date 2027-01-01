"""Default-deny URL scope enforcement for proxy and active-test dispatch."""

from __future__ import annotations

import ipaddress
import json
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from interceptx.core.paths import canonical_path, path_matches


_PRIVATE_NETWORK_BASES = tuple(
    ipaddress.ip_network(value)
    for value in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
        "127.0.0.0/8",
        "::1/128",
    )
)


def _normalize_private_networks(values: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    if not isinstance(values, (tuple, list)):
        raise ValueError("private_networks must be a tuple or list of CIDR strings")
    normalized = set()
    for value in values:
        if not isinstance(value, str):
            raise ValueError("private network entries must be CIDR strings")
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid private network CIDR: {value}") from exc
        if not any(
            network.version == base.version and network.subnet_of(base)
            for base in _PRIVATE_NETWORK_BASES
        ):
            raise ValueError(
                f"Private network CIDR is outside RFC1918, ULA, or loopback ranges: {value}"
            )
        normalized.add(network.with_prefixlen)
    return tuple(sorted(normalized, key=lambda item: (ipaddress.ip_network(item).version, item)))


@dataclass(frozen=True, slots=True)
class ScopeRule:
    """An explicitly authorized host, port set, and optional path boundary."""

    host: str
    ports: frozenset[int] = field(default_factory=lambda: frozenset({80, 443}))
    path_prefixes: tuple[str, ...] = ("/",)
    include_subdomains: bool = False
    allow_private: bool = False
    private_networks: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        normalized = normalize_host(self.host)
        object.__setattr__(self, "host", normalized)
        if type(self.include_subdomains) is not bool or type(self.allow_private) is not bool:
            raise ValueError("scope flags must be booleans")
        object.__setattr__(
            self, "private_networks", _normalize_private_networks(self.private_networks)
        )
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
    allow_private: bool = False
    private_networks: tuple[str, ...] = ()


class ScopeManager:
    """Evaluate destinations against explicit allow and deny rules."""

    def __init__(self) -> None:
        self._path: Path | None = None
        self._lock = threading.Lock()
        self._state: tuple[tuple[ScopeRule, ...], tuple[ScopeRule, ...]] = ((), ())

    @property
    def rules(self) -> tuple[ScopeRule, ...]:
        return self._state[0]

    @classmethod
    def load(cls, path: Path) -> "ScopeManager":
        manager = cls()
        path = Path(path)
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if set(data) != {"version", "allow", "exclude"} or data["version"] != 1:
                    raise ValueError("unsupported scope file version or keys")
                manager._state = tuple(
                    tuple(_rule_from_dict(item) for item in data[key])
                    for key in ("allow", "exclude")
                )
            except (OSError, TypeError, KeyError, AttributeError, ValueError) as exc:
                raise ValueError(f"Could not load scope from {path}: {exc}") from exc
        manager._path = path
        return manager

    def _publish(self, allowed, excluded) -> None:
        if self._path is not None:
            data = {"version": 1, "allow": [_rule_to_dict(r) for r in allowed],
                    "exclude": [_rule_to_dict(r) for r in excluded]}
            self._path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._path.with_name(self._path.name + ".tmp")
            try:
                self._path.parent.chmod(0o700)
            except OSError:
                pass
            try:
                with temporary.open("w", encoding="utf-8", newline="\n") as stream:
                    try:
                        os.chmod(temporary, 0o600)
                    except OSError:
                        pass
                    stream.write(json.dumps(data, indent=2) + "\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self._path)
                try:
                    os.chmod(self._path, 0o600)
                except OSError:
                    pass
            finally:
                temporary.unlink(missing_ok=True)
        self._state = (allowed, excluded)

    def add_rule(self, rule: ScopeRule) -> None:
        with self._lock:
            allowed, excluded = self._state
            if rule not in allowed:
                self._publish(allowed + (rule,), excluded)

    def exclude(self, rule: ScopeRule) -> None:
        with self._lock:
            allowed, excluded = self._state
            if rule not in excluded:
                self._publish(allowed, excluded + (rule,))

    def remove_rule(self, rule: ScopeRule) -> None:
        with self._lock:
            allowed, excluded = self._state
            if rule not in allowed:
                raise ValueError("rule is not in scope")
            self._publish(tuple(r for r in allowed if r != rule), excluded)

    def evaluate(self, url: str) -> ScopeDecision:
        try:
            parsed = urlsplit(url)
            if parsed.scheme.lower() not in {"http", "https"}:
                return ScopeDecision(False, "Only HTTP and HTTPS URLs are in scope")
            if parsed.username is not None or parsed.password is not None:
                return ScopeDecision(False, "URLs containing user information are rejected")
            if not parsed.hostname:
                return ScopeDecision(False, "URL has no hostname")
            host = normalize_host(parsed.hostname)
            explicit_port = parsed.port
            port = (
                explicit_port
                if explicit_port is not None
                else (443 if parsed.scheme.lower() == "https" else 80)
            )
            if not 1 <= port <= 65535:
                return ScopeDecision(False, "Invalid destination port", host, port)
        except (ValueError, UnicodeError):
            return ScopeDecision(False, "Malformed URL or invalid host/port")

        path = canonical_path(parsed.path)
        if path is None:
            return ScopeDecision(False, "Ambiguous URL path", host, port)
        allowed, excluded = self._state
        for rule in excluded:
            if self._matches_host(host, rule) and port in rule.ports and self._matches_path(path, rule):
                return ScopeDecision(False, "Destination matches an explicit exclusion", host, port)

        matches = [
            rule for rule in allowed
            if self._matches_host(host, rule) and port in rule.ports and self._matches_path(path, rule)
        ]
        if matches:
            private_networks = tuple(sorted({
                network for rule in matches for network in rule.private_networks
            }))
            return ScopeDecision(
                True,
                "Destination matches an explicit allow rule",
                host,
                port,
                any(rule.allow_private for rule in matches),
                private_networks,
            )
        return ScopeDecision(False, "Destination is not explicitly authorized", host, port)

    @staticmethod
    def _matches_host(host: str, rule: ScopeRule) -> bool:
        return host == rule.host or (rule.include_subdomains and host.endswith("." + rule.host))

    @staticmethod
    def _matches_path(path: str, rule: ScopeRule) -> bool:
        return path_matches(path, [canonical_path(p) for p in rule.path_prefixes])


def _rule_to_dict(rule: ScopeRule) -> dict:
    return {
        "host": rule.host,
        "ports": sorted(rule.ports),
        "paths": list(rule.path_prefixes),
        "subdomains": rule.include_subdomains,
        "allow_private": rule.allow_private,
        "private_networks": list(rule.private_networks),
    }


def _rule_from_dict(item: dict) -> ScopeRule:
    legacy_fields = {"host", "ports", "paths", "subdomains", "allow_private"}
    current_fields = legacy_fields | {"private_networks"}
    if set(item) not in (legacy_fields, current_fields):
        raise ValueError("unknown or missing rule fields")
    if not all(type(item[k]) is bool for k in ("subdomains", "allow_private")):
        raise ValueError("rule flags must be booleans")
    return ScopeRule(
        item["host"],
        frozenset(item["ports"]),
        tuple(item["paths"]),
        item["subdomains"],
        item["allow_private"],
        tuple(item.get("private_networks", ())),
    )


def normalize_host(host: str) -> str:
    if not isinstance(host, str) or not host or host != host.strip():
        raise ValueError("Host must be a non-empty DNS name or IP address")
    if "%" in host:
        raise ValueError("Scoped IPv6 literals are not supported")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        normalized = host.rstrip(".").encode("idna").decode("ascii").lower()
        labels = normalized.split(".")
        if (
            not normalized
            or len(normalized) > 253
            or any(
                not label or len(label) > 63
                or not (label[0].isalnum() and label[-1].isalnum())
                or any(not (char.isalnum() or char == "-") for char in label)
                for label in labels
            )
        ):
            raise ValueError("Invalid DNS hostname")
        return normalized
