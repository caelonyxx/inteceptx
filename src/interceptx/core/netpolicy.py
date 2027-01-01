"""Pinned outbound transport with fail-closed DNS address policy.

Every DNS answer is checked before a socket is opened. Connections are made to
the validated sockaddr directly; the original hostname is retained for TLS
SNI and certificate hostname verification.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any

from interceptx.core.scope import normalize_host


class AddressDenied(PermissionError):
    """The requested host resolves to an address forbidden by scope policy."""


@dataclass(frozen=True, slots=True)
class ResolvedAddress:
    family: int
    socktype: int
    proto: int
    sockaddr: tuple[Any, ...]
    address: str


_DNS_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=4, thread_name_prefix="interceptx-dns"
)


_NAT64_PREFIXES = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)
_PRIVATE_NETWORK_BASES = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)


def _address_key(
    value: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if "%" in value:
        raise AddressDenied("Scoped IPv6 destinations are not supported")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise AddressDenied(f"Resolver returned an invalid address: {value!r}") from exc
    if isinstance(address, ipaddress.IPv6Address):
        if (
            address.sixtofour is not None
            or address.teredo is not None
            or any(address in prefix for prefix in _NAT64_PREFIXES)
        ):
            raise AddressDenied("IPv4-embedded IPv6 transition destinations are blocked")
        return address.ipv4_mapped or address
    return address


def _permitted(
    address_text: str,
    allow_private: bool,
    allowed_private_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    address = _address_key(address_text)
    if (
        address.is_multicast
        or address.is_unspecified
        or address.is_link_local
        or address.is_reserved
    ):
        return False

    private_bases = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("::1/128"),
    )
    in_private_space = any(
        address.version == network.version and address in network
        for network in private_bases
    )
    if in_private_space:
        if allow_private:
            return True
        return any(
            address.version == network.version and address in network
            for network in allowed_private_networks
        )
    return address.is_global


def _normalize_allowed_networks(
    networks: tuple[str, ...] | list[str],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    if not isinstance(networks, (tuple, list)):
        raise AddressDenied("Private network policy must be a list or tuple of CIDRs")
    normalized = []
    for value in networks:
        if not isinstance(value, str):
            raise AddressDenied("Private network policy contains a non-string CIDR")
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise AddressDenied(f"Invalid authorized private CIDR: {value}") from exc
        if not any(
            network.version == base.version and network.subnet_of(base)
            for base in _PRIVATE_NETWORK_BASES
        ):
            raise AddressDenied(f"Authorized CIDR is outside private address ranges: {value}")
        normalized.append(network)
    return tuple(normalized)


def _validate_records(
    records: list[tuple[Any, ...]] | tuple[tuple[Any, ...], ...],
    *,
    host: str,
    allow_private: bool,
    allowed_private_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
) -> list[ResolvedAddress]:
    if type(allow_private) is not bool:
        raise ValueError("allow_private must be a boolean")
    validated: list[ResolvedAddress] = []
    denied: list[str] = []
    seen: set[tuple[int, str, tuple[Any, ...]]] = set()

    for record in records:
        if len(record) < 5:
            continue
        family, socktype, proto, _, sockaddr = record
        if family not in (socket.AF_INET, socket.AF_INET6) or socktype != socket.SOCK_STREAM:
            continue
        address_text = str(sockaddr[0])
        try:
            permitted = _permitted(address_text, allow_private, allowed_private_networks)
        except AddressDenied:
            permitted = False
        if not permitted:
            denied.append(address_text)
            continue
        key = (family, address_text, tuple(sockaddr))
        if key in seen:
            continue
        seen.add(key)
        validated.append(
            ResolvedAddress(family, socktype, proto or socket.IPPROTO_TCP, tuple(sockaddr), address_text)
        )

    # Reject the entire answer set when even one address is unsafe. Selecting
    # only the public answer would make multi-answer DNS rebinding nondeterministic.
    if denied or not validated:
        detail = ", ".join(sorted(set(denied))) if denied else "no usable A/AAAA answers"
        raise AddressDenied(f"{host} resolves to a disallowed destination: {detail}")
    return validated


def _resolve_records(host: str, port: int, timeout: float) -> list[tuple[Any, ...]]:
    if not isinstance(host, str) or not host or host != host.strip():
        raise ValueError("host must be a non-empty hostname")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if type(timeout) not in (int, float) or not 0 < timeout <= 300:
        raise ValueError("timeout must be between 0 and 300 seconds")
    host = normalize_host(host)
    future = _DNS_EXECUTOR.submit(
        socket.getaddrinfo,
        host,
        port,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
    )
    try:
        return future.result(timeout=timeout)
    except concurrent.futures.TimeoutError as exc:
        future.cancel()
        raise TimeoutError(f"DNS resolution timed out for {host}") from exc
    except socket.gaierror as exc:
        raise OSError(f"DNS resolution failed for {host}: {exc}") from exc


async def _resolve_records_async(host: str, port: int, timeout: float) -> list[tuple[Any, ...]]:
    if not isinstance(host, str) or not host or host != host.strip():
        raise ValueError("host must be a non-empty hostname")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if type(timeout) not in (int, float) or not 0 < timeout <= 300:
        raise ValueError("timeout must be between 0 and 300 seconds")
    host = normalize_host(host)
    loop = asyncio.get_running_loop()
    future = _DNS_EXECUTOR.submit(
        socket.getaddrinfo,
        host,
        port,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
    )
    wrapped = asyncio.wrap_future(future, loop=loop)
    try:
        return await asyncio.wait_for(wrapped, timeout=timeout)
    except asyncio.TimeoutError:
        future.cancel()
        raise TimeoutError(f"DNS resolution timed out for {host}") from None
    except socket.gaierror as exc:
        raise OSError(f"DNS resolution failed for {host}: {exc}") from exc


def resolve(
    host: str,
    port: int,
    allow_private: bool = False,
    *,
    timeout: float = 5.0,
    allowed_private_networks: tuple[str, ...] | list[str] = (),
) -> list[str]:
    """Resolve and validate all DNS answers (synchronous compatibility API)."""
    if type(allow_private) is not bool:
        raise ValueError("allow_private must be a boolean")
    networks = _normalize_allowed_networks(allowed_private_networks)
    records = _resolve_records(host, port, timeout)
    addresses = _validate_records(
        records,
        host=host,
        allow_private=allow_private,
        allowed_private_networks=networks,
    )
    return list(dict.fromkeys(item.address for item in addresses))


def connect_socket(
    host: str,
    port: int,
    *,
    allow_private: bool = False,
    allowed_private_networks: tuple[str, ...] | list[str] = (),
    timeout: float = 10.0,
) -> socket.socket:
    """Connect to one validated sockaddr without performing a second DNS lookup."""
    if type(allow_private) is not bool:
        raise ValueError("allow_private must be a boolean")
    networks = _normalize_allowed_networks(allowed_private_networks)
    deadline = time.monotonic() + timeout
    records = _resolve_records(host, port, timeout)
    candidates = _validate_records(
        records,
        host=host,
        allow_private=allow_private,
        allowed_private_networks=networks,
    )
    last_error: OSError | None = None

    for index, candidate in enumerate(candidates):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"Connection timed out for {host}:{port}") from last_error
        attempt_timeout = remaining / (len(candidates) - index)
        sock = socket.socket(candidate.family, candidate.socktype, candidate.proto)
        try:
            sock.settimeout(attempt_timeout)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            sock.connect(candidate.sockaddr)
            return sock
        except OSError as exc:
            last_error = exc
            sock.close()

    if isinstance(last_error, TimeoutError):
        raise TimeoutError(f"Connection timed out for {host}:{port}") from last_error
    raise OSError(f"Could not connect to validated address for {host}:{port}") from last_error


async def open_connection(
    host: str,
    port: int,
    *,
    allow_private: bool = False,
    allowed_private_networks: tuple[str, ...] | list[str] = (),
    timeout: float = 10.0,
    ssl_context=None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open an asyncio stream to a validated address, preserving TLS hostname checks."""
    if type(timeout) not in (int, float) or not 0 < timeout <= 300:
        raise ValueError("timeout must be between 0 and 300 seconds")
    if ssl_context is not None and (
        ssl_context.verify_mode != ssl.CERT_REQUIRED
        or not ssl_context.check_hostname
    ):
        raise ValueError("upstream TLS must require CA and hostname verification")
    if type(allow_private) is not bool:
        raise ValueError("allow_private must be a boolean")
    networks = _normalize_allowed_networks(allowed_private_networks)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    records = await _resolve_records_async(host, port, timeout)
    candidates = _validate_records(
        records,
        host=host,
        allow_private=allow_private,
        allowed_private_networks=networks,
    )
    last_error: BaseException | None = None

    for index, candidate in enumerate(candidates):
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise TimeoutError(f"Connection timed out for {host}:{port}") from last_error
        attempt_timeout = remaining / (len(candidates) - index)
        sock = socket.socket(candidate.family, candidate.socktype, candidate.proto)
        sock.setblocking(False)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            await asyncio.wait_for(
                loop.sock_connect(sock, candidate.sockaddr), timeout=attempt_timeout
            )
            if ssl_context is None:
                result = await asyncio.open_connection(sock=sock)
            else:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise TimeoutError(f"TLS handshake timed out for {host}:{port}")
                result = await asyncio.wait_for(
                    asyncio.open_connection(
                        sock=sock,
                        ssl=ssl_context,
                        server_hostname=host,
                        ssl_handshake_timeout=remaining,
                    ),
                    timeout=remaining,
                )
            return result
        except asyncio.CancelledError:
            sock.close()
            raise
        except (OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
            last_error = exc
            sock.close()

    if isinstance(last_error, asyncio.TimeoutError):
        raise TimeoutError(f"Connection timed out for {host}:{port}") from last_error
    raise OSError(f"Could not connect to validated address for {host}:{port}") from last_error

