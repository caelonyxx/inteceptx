"""Loopback-only HTTP proxy with scoped, DNS-pinned outbound transport.

HTTP/1.1 requests use the shared bounded framing parser. Client keep-alive is
supported by processing multiple requests per connection; upstream exchanges
are deliberately isolated to one request per connection.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import ssl
import time
from urllib.parse import urlsplit

from interceptx.core.certificates import CertificateAuthority
from interceptx.core.http1 import (
    FramingError, framing, parse_headers, read_block, read_chunked, read_response, tokens, values,
)
from interceptx.core.netpolicy import AddressDenied, open_connection
from interceptx.core.scope import ScopeManager, normalize_host
from interceptx.core.traffic import TrafficRecord, TrafficStore
from interceptx.core.websocket import ProtocolError, accept_key, relay as websocket_relay


_HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_END = b"\r\n\r\n"


class ProxyError(Exception):
    """A client-visible proxy protocol error."""


class ProxyServer:
    """Async HTTP forward proxy with explicit target-scope enforcement."""

    def __init__(
        self,
        scope: ScopeManager,
        host: str = "127.0.0.1",
        port: int = 8080,
        *,
        connect_timeout: float = 10.0,
        io_timeout: float = 30.0,
        max_header_bytes: int = 65_536,
        max_body_bytes: int = 5_000_000,
        max_response_bytes: int = 10_000_000,
        max_connections: int = 16,
        traffic_store: TrafficStore | None = None,
        certificate_authority: CertificateAuthority | None = None,
        ca_password: str | None = None,
        intercept_https: bool = False,
        upstream_ssl_context: ssl.SSLContext | None = None,
        websocket_hook=None,
        max_websocket_message_bytes: int = 10_000_000,
        websocket_idle_timeout: float = 600.0,
        tunnel_idle_timeout: float = 600.0,
        max_requests_per_connection: int = 100,
    ) -> None:
        if host not in {"127.0.0.1", "::1"}:
            raise ValueError("Proxy listener must bind to loopback")
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        if min(connect_timeout, io_timeout, websocket_idle_timeout, tunnel_idle_timeout) <= 0:
            raise ValueError("timeouts must be positive")
        limits = (
            max_header_bytes, max_body_bytes, max_response_bytes, max_connections,
            max_websocket_message_bytes, max_requests_per_connection,
        )
        if any(type(limit) is not int or limit <= 0 for limit in limits):
            raise ValueError("proxy limits must be positive integers")
        self.scope = scope
        if intercept_https and (certificate_authority is None or not ca_password):
            raise ValueError("HTTPS interception requires an initialized CA and its password")
        self.traffic_store = traffic_store
        self.certificate_authority = certificate_authority
        self.ca_password = ca_password
        self.intercept_https = intercept_https
        self.upstream_ssl_context = upstream_ssl_context or ssl.create_default_context()
        self.websocket_hook = websocket_hook
        self.max_websocket_message_bytes = max_websocket_message_bytes
        self.websocket_idle_timeout = websocket_idle_timeout
        self.tunnel_idle_timeout = tunnel_idle_timeout
        self.max_requests_per_connection = max_requests_per_connection
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self.io_timeout = io_timeout
        self.max_header_bytes = max_header_bytes
        self.max_body_bytes = max_body_bytes
        self.max_response_bytes = max_response_bytes
        self.max_connections = max_connections
        self._server: asyncio.AbstractServer | None = None
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._client_tasks: set[asyncio.Task] = set()
        self._stopping = False
        self._tls_contexts: dict[tuple[str, str], ssl.SSLContext] = {}

    @property
    def is_running(self) -> bool:
        return self._server is not None and self._server.is_serving()

    @property
    def address(self) -> tuple[str, int] | None:
        if self._server is None or not self._server.sockets:
            return None
        host, port, *_ = self._server.sockets[0].getsockname()
        return str(host), int(port)

    async def start(self) -> tuple[str, int]:
        if self.is_running:
            raise RuntimeError("Proxy is already running")
        self._stopping = False
        self._server = await asyncio.start_server(
            self._handle_client,
            self.host,
            self.port,
            limit=self.max_header_bytes + 1,
        )
        address = self.address
        if address is None:
            raise RuntimeError("Proxy listener failed to bind")
        return address

    async def stop(self) -> None:
        self._stopping = True
        server, self._server = self._server, None
        if server is not None:
            server.close()
            await server.wait_closed()

        writers = tuple(self._active_writers)
        for writer in writers:
            writer.close()

        tasks = tuple(self._client_tasks)
        current = asyncio.current_task()
        for task in tasks:
            if task is not current and not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(
                *(task for task in tasks if task is not current),
                return_exceptions=True,
            )
        if writers:
            await asyncio.gather(
                *(writer.wait_closed() for writer in writers),
                return_exceptions=True,
            )
        self._active_writers.clear()
        self._client_tasks.clear()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        self._active_writers.add(writer)
        if task is not None:
            self._client_tasks.add(task)
        try:
            if self._stopping:
                return
            if len(self._client_tasks) > self.max_connections:
                await self._send_error(writer, 503, "Proxy Connection Capacity Reached")
                return
            await self._serve_http_session(reader, writer)
        except asyncio.LimitOverrunError:
            await self._send_error(writer, 431, "Request Header Fields Too Large")
        except asyncio.IncompleteReadError:
            pass
        except asyncio.TimeoutError:
            await self._send_error(writer, 504, "Gateway Timeout")
        except FramingError as exc:
            await self._send_error(writer, exc.status, exc.reason)
        except ProxyError as exc:
            code, _, reason = str(exc).partition(" ")
            await self._send_error(writer, int(code), reason or "Proxy Error")
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()
            await asyncio.gather(writer.wait_closed(), return_exceptions=True)
            self._active_writers.discard(writer)
            if task is not None:
                self._client_tasks.discard(task)

    @staticmethod
    def _parse_request_head(
        header: bytes,
    ) -> tuple[bytes, bytes, bytes, list[tuple[bytes, bytes]]]:
        lines = header[:-4].split(b"\r\n")
        if not lines:
            raise ProxyError("400 Bad Request")
        parts = lines[0].split(b" ")
        if (
            len(parts) != 3
            or parts[2] not in {b"HTTP/1.0", b"HTTP/1.1"}
            or not _HEADER_NAME.fullmatch(parts[0])
            or not parts[1]
        ):
            raise ProxyError("400 Bad Request")
        try:
            headers = parse_headers(lines[1:])
        except FramingError as exc:
            raise ProxyError(f"{exc.status} {exc.reason}") from None
        return parts[0].upper(), parts[1], parts[2], headers

    async def _read_request(
        self, reader: asyncio.StreamReader
    ) -> tuple[bytes, bytes, bytes, list[tuple[bytes, bytes]]]:
        header = await read_block(reader, self.max_header_bytes, self.io_timeout)
        return self._parse_request_head(header)

    async def _serve_http_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        scheme: str = "http",
        tls_host: str | None = None,
        tls_port: int | None = None,
    ) -> None:
        for _ in range(self.max_requests_per_connection):
            try:
                method, target, version, headers = await self._read_request(reader)
            except asyncio.IncompleteReadError as exc:
                if exc.partial:
                    raise ProxyError("400 Incomplete Request Header") from None
                return
            if method == b"CONNECT":
                if scheme == "https":
                    raise ProxyError("400 Nested CONNECT Is Not Supported")
                await self._handle_connect(target, reader, writer, headers)
                return
            keep_alive = await self._handle_http(
                method, target, version, headers, reader, writer,
                scheme=scheme, tls_host=tls_host, tls_port=tls_port,
            )
            if not keep_alive:
                return
        await self._send_error(writer, 429, "Connection Request Limit Reached")

    @staticmethod
    def _keep_alive(version: bytes, headers: list[tuple[bytes, bytes]]) -> bool:
        connection = tokens(headers, b"connection") | tokens(headers, b"proxy-connection")
        if b"close" in connection:
            return False
        return version == b"HTTP/1.1" or b"keep-alive" in connection

    async def _read_request_body(
        self, reader: asyncio.StreamReader, headers: list[tuple[bytes, bytes]]
    ) -> tuple[bytes, bool]:
        try:
            is_chunked, length = framing(headers)
        except FramingError as exc:
            raise ProxyError(f"{exc.status} {exc.reason}") from None
        if is_chunked:
            try:
                return await asyncio.wait_for(
                    read_chunked(reader, self.max_body_bytes, self.io_timeout),
                    timeout=self.io_timeout,
                ), True
            except FramingError as exc:
                raise ProxyError(f"{exc.status} {exc.reason}") from None
        if length is None:
            return b"", False
        if length > self.max_body_bytes:
            raise ProxyError("413 Request Entity Too Large")
        try:
            return await asyncio.wait_for(
                reader.readexactly(length), timeout=self.io_timeout
            ), True
        except asyncio.IncompleteReadError:
            raise ProxyError("400 Incomplete Request Body") from None

    @staticmethod
    def _is_websocket_request(
        method: bytes, headers: list[tuple[bytes, bytes]]
    ) -> bool:
        upgrades = [value.strip().lower() for value in values(headers, b"upgrade")]
        return (
            method == b"GET"
            and b"websocket" in upgrades
            and b"upgrade" in tokens(headers, b"connection")
        )

    @staticmethod
    def _request_url(
        target: bytes, scheme: str, tls_host: str | None, tls_port: int | None
    ):
        try:
            target_text = target.decode("ascii")
            if scheme == "https" and target_text.startswith("/"):
                host = tls_host or ""
                if ":" in host and not host.startswith("["):
                    host = "[" + host + "]"
                authority = host
                if tls_port is not None and tls_port != 443:
                    authority += ":" + str(tls_port)
                target_text = "https://" + authority + target_text
            if any(ord(char) <= 32 or ord(char) == 127 for char in target_text):
                raise ValueError
            parsed = urlsplit(target_text)
            if (
                parsed.scheme.lower() != scheme
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.fragment
            ):
                raise ValueError
            host = normalize_host(parsed.hostname)
            explicit_port = parsed.port
            port = explicit_port if explicit_port is not None else (
                443 if scheme == "https" else 80
            )
            if not 1 <= port <= 65535:
                raise ValueError
            return target_text, parsed, host, port
        except (UnicodeError, ValueError):
            raise ProxyError("400 Absolute-form HTTP URL Required") from None

    @staticmethod
    def _validate_tls_host_header(
        headers: list[tuple[bytes, bytes]], tls_host: str, tls_port: int
    ) -> None:
        host_values = values(headers, b"host")
        if len(host_values) > 1:
            raise ProxyError("400 Duplicate Host Header")
        if not host_values:
            return
        try:
            authority = urlsplit("//" + host_values[0].decode("ascii"))
            if (
                authority.hostname is None or authority.username is not None
                or authority.password is not None or authority.path
                or authority.query or authority.fragment
            ):
                raise ValueError
            if normalize_host(authority.hostname) != normalize_host(tls_host):
                raise ValueError
            if authority.port is not None and authority.port != tls_port:
                raise ValueError
        except (UnicodeError, ValueError):
            raise ProxyError("421 Request Host Does Not Match CONNECT Authority") from None

    async def _handle_http(
        self,
        method: bytes,
        target: bytes,
        version: bytes,
        headers: list[tuple[bytes, bytes]],
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        *,
        scheme: str = "http",
        tls_host: str | None = None,
        tls_port: int | None = None,
    ) -> bool:
        request_url, parsed, host, port = self._request_url(
            target, scheme, tls_host, tls_port
        )
        if len(values(headers, b"host")) > 1:
            raise ProxyError("400 Duplicate Host Header")
        connection_options = (
            tokens(headers, b"connection") | tokens(headers, b"proxy-connection")
        )
        if connection_options & {b"content-length", b"transfer-encoding", b"host"}:
            raise ProxyError("400 Connection Header Nominates Framing Or Routing Field")
        decision = self.scope.evaluate(request_url)
        if not decision.allowed:
            raise ProxyError("403 Destination Outside Configured Scope")
        if tls_host is not None:
            if decision.host != normalize_host(tls_host):
                raise ProxyError("421 Request Host Does Not Match CONNECT Authority")
            self._validate_tls_host_header(headers, tls_host, tls_port or 443)

        if values(headers, b"expect"):
            raise ProxyError("417 Expectation Failed")
        websocket_request = self._is_websocket_request(method, headers)
        if values(headers, b"upgrade") and not websocket_request:
            raise ProxyError("501 Protocol Upgrade Not Supported")
        if websocket_request:
            if version != b"HTTP/1.1":
                raise ProxyError("400 WebSocket Requires HTTP/1.1")
            keys = values(headers, b"sec-websocket-key")
            versions = values(headers, b"sec-websocket-version")
            if len(keys) != 1 or versions != [b"13"]:
                raise ProxyError("400 Invalid WebSocket Handshake")
            try:
                decoded_key = base64.b64decode(keys[0], validate=True)
            except ValueError:
                raise ProxyError("400 Invalid WebSocket Key") from None
            if len(decoded_key) != 16:
                raise ProxyError("400 Invalid WebSocket Key")
            if values(headers, b"transfer-encoding"):
                raise ProxyError("400 WebSocket Handshake Must Not Be Chunked")
            lengths = values(headers, b"content-length")
            if lengths and lengths != [b"0"]:
                raise ProxyError("400 WebSocket Handshake Must Not Have A Request Body")
            offered_protocols = [
                token.strip()
                for value in values(headers, b"sec-websocket-protocol")
                for token in value.split(b",")
            ]
            if any(not _HEADER_NAME.fullmatch(token) for token in offered_protocols):
                raise ProxyError("400 Invalid WebSocket Subprotocol")
        body, body_framed = await self._read_request_body(client_reader, headers)
        if websocket_request and body:
            raise ProxyError("400 WebSocket Handshake Must Not Have A Request Body")
        keep_alive = self._keep_alive(version, headers)
        started_at = time.perf_counter()
        try:
            upstream_reader, upstream_writer = await open_connection(
                decision.host or host,
                port,
                allow_private=decision.allow_private,
                allowed_private_networks=decision.private_networks,
                timeout=self.connect_timeout,
                ssl_context=self.upstream_ssl_context if scheme == "https" else None,
            )
        except AddressDenied:
            raise ProxyError("403 Resolved Destination Is Outside Network Policy") from None
        except asyncio.TimeoutError:
            raise ProxyError("504 Upstream Connection Timed Out") from None
        except (OSError, ssl.SSLError):
            raise ProxyError("502 Bad Gateway") from None

        self._active_writers.add(upstream_writer)
        try:
            if self._is_websocket_request(method, headers):
                await self._websocket_upgrade(
                    method, parsed, headers, upstream_reader, upstream_writer,
                    client_reader, client_writer, request_url,
                )
                return False

            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            outgoing = [method + b" " + path.encode("ascii") + b" " + version]
            connection_tokens = tokens(headers, b"connection") | tokens(headers, b"proxy-connection")
            removed = connection_tokens | {
                b"connection", b"proxy-connection", b"proxy-authorization",
                b"keep-alive", b"te", b"trailer", b"transfer-encoding",
                b"upgrade", b"content-length", b"host", b"expect",
            }
            kept = [(name, value) for name, value in headers if name.lower() not in removed]
            kept.append((b"Host", parsed.netloc.encode("ascii")))
            if body_framed:
                kept.append((b"Content-Length", str(len(body)).encode("ascii")))
            kept.append((b"Connection", b"close"))
            outgoing.extend(name + b": " + value for name, value in kept)
            upstream_writer.write(b"\r\n".join(outgoing) + _HEADER_END + body)
            await asyncio.wait_for(upstream_writer.drain(), timeout=self.io_timeout)

            try:
                status, status_line, response_headers, response_body = await asyncio.wait_for(
                    read_response(
                        upstream_reader,
                        method,
                        max_header=self.max_header_bytes,
                        max_body=self.max_response_bytes,
                        timeout=self.io_timeout,
                    ),
                    timeout=self.io_timeout,
                )
            except FramingError as exc:
                raise ProxyError(f"{exc.status} {exc.reason}") from None

            if status == 101:
                raise ProxyError("502 Unexpected Protocol Upgrade From Upstream")
            self._write_http_response(
                client_writer, version, method, status, status_line,
                response_headers, response_body, keep_alive,
            )
            await asyncio.wait_for(client_writer.drain(), timeout=self.io_timeout)

            if self.traffic_store is not None:
                self.traffic_store.add(
                    TrafficRecord(
                        method=method.decode("ascii"),
                        url=request_url,
                        status_code=status,
                        request_headers=tuple(
                            (name.decode("latin-1"), value.decode("latin-1"))
                            for name, value in headers
                        ),
                        response_headers=tuple(
                            (name.decode("latin-1"), value.decode("latin-1"))
                            for name, value in response_headers
                        ),
                        request_body=body,
                        response_body=response_body,
                        duration_ms=(time.perf_counter() - started_at) * 1000,
                    )
                )
            return keep_alive
        finally:
            upstream_writer.close()
            await asyncio.gather(upstream_writer.wait_closed(), return_exceptions=True)
            self._active_writers.discard(upstream_writer)

    @staticmethod
    def _write_http_response(
        writer: asyncio.StreamWriter,
        request_version: bytes,
        method: bytes,
        status: int,
        status_line: bytes,
        headers: list[tuple[bytes, bytes]],
        body: bytes,
        keep_alive: bool,
    ) -> None:
        status_parts = status_line.split(b" ", 2)
        reason = status_parts[2] if len(status_parts) == 3 else b""
        lines = [request_version + b" " + str(status).encode("ascii") + b" " + reason]
        connection_tokens = tokens(headers, b"connection")
        removed = connection_tokens | {
            b"connection", b"proxy-connection", b"keep-alive",
            b"transfer-encoding", b"trailer", b"upgrade",
        }
        body_forbidden = method == b"HEAD" or status in (204, 304) or 100 <= status < 200
        for name, value in headers:
            lower = name.lower()
            if lower in removed:
                continue
            if lower == b"content-length" and not body_forbidden:
                continue
            if status == 204 and lower == b"content-length":
                continue
            lines.append(name + b": " + value)
        if not body_forbidden and status != 204:
            lines.append(b"Content-Length: " + str(len(body)).encode("ascii"))
        lines.append(
            b"Connection: " + (b"keep-alive" if keep_alive else b"close")
        )
        writer.write(
            b"\r\n".join(lines) + _HEADER_END + (b"" if body_forbidden else body)
        )

    async def _websocket_upgrade(
        self,
        method: bytes,
        parsed,
        headers: list[tuple[bytes, bytes]],
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        request_url: str,
    ) -> None:
        keys = values(headers, b"sec-websocket-key")
        versions = values(headers, b"sec-websocket-version")
        if len(keys) != 1 or versions != [b"13"]:
            raise ProxyError("400 Invalid WebSocket Handshake")
        try:
            decoded_key = base64.b64decode(keys[0], validate=True)
        except ValueError:
            raise ProxyError("400 Invalid WebSocket Key") from None
        if len(decoded_key) != 16:
            raise ProxyError("400 Invalid WebSocket Key")

        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        connection_tokens = tokens(headers, b"connection") | tokens(headers, b"proxy-connection")
        removed = connection_tokens | {
            b"connection", b"proxy-connection", b"proxy-authorization",
            b"host", b"keep-alive", b"upgrade", b"sec-websocket-extensions",
            b"content-length", b"transfer-encoding",
        }
        kept = [(name, value) for name, value in headers if name.lower() not in removed]
        kept.extend([
            (b"Host", parsed.netloc.encode("ascii")),
            (b"Connection", b"Upgrade"),
            (b"Upgrade", b"websocket"),
        ])
        request = [method + b" " + path.encode("ascii") + b" HTTP/1.1"]
        request.extend(name + b": " + value for name, value in kept)
        upstream_writer.write(b"\r\n".join(request) + _HEADER_END)
        await asyncio.wait_for(upstream_writer.drain(), timeout=self.io_timeout)

        response_block = await read_block(
            upstream_reader, self.max_header_bytes, self.io_timeout
        )
        lines = response_block[:-4].split(b"\r\n")
        if not lines or not re.fullmatch(
            rb"HTTP/1\.[01] 101(?: [^\r\n]*)?", lines[0]
        ):
            raise ProxyError("502 Upstream Rejected WebSocket Upgrade")
        try:
            response_headers = parse_headers(lines[1:])
        except FramingError:
            raise ProxyError("502 Malformed WebSocket Response Headers") from None
        upgrade_values = [value.strip().lower() for value in values(response_headers, b"upgrade")]
        accept_values = values(response_headers, b"sec-websocket-accept")
        requested_protocols = {
            token.strip()
            for value in values(headers, b"sec-websocket-protocol")
            for token in value.split(b",")
        }
        selected_protocols = values(response_headers, b"sec-websocket-protocol")
        selected_protocol_valid = (
            not selected_protocols
            or (
                len(selected_protocols) == 1
                and selected_protocols[0] in requested_protocols
                and bool(_HEADER_NAME.fullmatch(selected_protocols[0]))
            )
        )
        if (
            b"websocket" not in upgrade_values
            or b"upgrade" not in tokens(response_headers, b"connection")
            or accept_values != [accept_key(keys[0])]
            or not selected_protocol_valid
            or values(response_headers, b"sec-websocket-extensions")
            or values(response_headers, b"content-length")
            or values(response_headers, b"transfer-encoding")
        ):
            raise ProxyError("502 Invalid WebSocket Handshake Response")

        client_writer.write(response_block)
        await asyncio.wait_for(client_writer.drain(), timeout=self.io_timeout)

        def record(direction: str, opcode: int, payload: bytes) -> None:
            if self.traffic_store is None:
                return
            message_type = "TEXT" if opcode == 1 else "BINARY"
            safe_headers = (("Content-Type", "application/json"),) if opcode == 1 else ()
            self.traffic_store.add(
                TrafficRecord(
                    method=f"WS-{direction.upper()}-{message_type}",
                    url=request_url,
                    status_code=101,
                    request_headers=safe_headers if direction == "send" else (),
                    response_headers=safe_headers if direction == "receive" else (),
                    request_body=payload if direction == "send" and opcode == 1 else b"",
                    response_body=payload if direction == "receive" and opcode == 1 else b"",
                )
            )

        try:
            await websocket_relay(
                client_reader, client_writer, upstream_reader, upstream_writer,
                record=record,
                hook=self.websocket_hook,
                limit=self.max_websocket_message_bytes,
                idle_timeout=self.websocket_idle_timeout,
            )
        except (ProtocolError, asyncio.TimeoutError):
            return

    async def _handle_connect(
        self,
        target: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        headers: list[tuple[bytes, bytes]],
    ) -> None:
        try:
            is_chunked, body_length = framing(headers)
        except FramingError as exc:
            raise ProxyError(f"{exc.status} {exc.reason}") from None
        if is_chunked or body_length not in (None, 0):
            raise ProxyError("400 CONNECT Request Body Not Supported")
        try:
            authority = target.decode("ascii")
            parsed = urlsplit("//" + authority)
            host = parsed.hostname
            port = parsed.port
            if (
                not host or not port or parsed.username is not None
                or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
            ):
                raise ValueError
        except (UnicodeError, ValueError):
            raise ProxyError("400 Invalid CONNECT Authority") from None

        decision = self.scope.evaluate(f"https://{authority}/")
        if not decision.allowed:
            raise ProxyError("403 Destination Outside Configured Scope")

        if self.intercept_https:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await asyncio.wait_for(client_writer.drain(), timeout=self.io_timeout)
            await self._intercept_tls(host, port, client_reader, client_writer)
            return

        try:
            upstream_reader, upstream_writer = await open_connection(
                decision.host or host,
                port,
                allow_private=decision.allow_private,
                allowed_private_networks=decision.private_networks,
                timeout=self.connect_timeout,
            )
        except AddressDenied:
            raise ProxyError("403 Resolved Destination Is Outside Network Policy") from None
        except asyncio.TimeoutError:
            raise ProxyError("504 Upstream Connection Timed Out") from None
        except OSError:
            raise ProxyError("502 Bad Gateway") from None
        self._active_writers.add(upstream_writer)
        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await asyncio.wait_for(client_writer.drain(), timeout=self.io_timeout)
            try:
                await self._tunnel(client_reader, client_writer, upstream_reader, upstream_writer)
            except asyncio.TimeoutError:
                pass
        finally:
            upstream_writer.close()
            await asyncio.gather(upstream_writer.wait_closed(), return_exceptions=True)
            self._active_writers.discard(upstream_writer)

    @staticmethod
    async def _start_server_tls(
        writer: asyncio.StreamWriter, context: ssl.SSLContext, timeout: float
    ) -> None:
        """Upgrade a server-side stream on Python 3.10+."""
        start_tls = getattr(writer, "start_tls", None)
        if start_tls is not None:
            await start_tls(context, ssl_handshake_timeout=timeout)
            return

        await writer.drain()
        loop = asyncio.get_running_loop()
        protocol = writer._protocol
        transport = await loop.start_tls(
            writer.transport,
            protocol,
            context,
            server_side=True,
            ssl_handshake_timeout=timeout,
        )
        if transport is None:
            raise ConnectionError("TLS transport upgrade failed")
        writer._transport = transport

    async def _intercept_tls(
        self, host: str, port: int, client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        """Terminate client TLS, then serve multiple scoped HTTPS requests."""
        assert self.certificate_authority is not None and self.ca_password is not None
        ca_material = (
            self.certificate_authority.certificate_path.read_bytes()
            + b"\\0"
            + self.certificate_authority.private_key_path.read_bytes()
        )
        ca_identity = hashlib.sha256(ca_material).hexdigest()
        cache_key = (host, ca_identity)
        context = self._tls_contexts.get(cache_key)
        if context is None:
            issued = await asyncio.to_thread(
                self.certificate_authority.issue_host_certificate, host, self.ca_password
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.set_alpn_protocols(["http/1.1"])
            context.load_cert_chain(
                str(issued.certificate_path),
                str(issued.private_key_path),
                password=self.ca_password,
            )
            for previous_key in tuple(self._tls_contexts):
                if previous_key[0] == host and previous_key != cache_key:
                    self._tls_contexts.pop(previous_key, None)
            self._tls_contexts[cache_key] = context
        await asyncio.wait_for(
            self._start_server_tls(client_writer, context, self.io_timeout),
            timeout=self.io_timeout + 1,
        )
        ssl_object = client_writer.get_extra_info("ssl_object")
        if ssl_object is not None and ssl_object.selected_alpn_protocol() not in {None, "http/1.1"}:
            raise ProxyError("501 Negotiated HTTP protocol is not supported")
        await self._serve_http_session(
            client_reader, client_writer, scheme="https", tls_host=host, tls_port=port
        )

    async def _tunnel(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> None:
        async def pipe(source: asyncio.StreamReader, destination: asyncio.StreamWriter) -> None:
            while True:
                chunk = await asyncio.wait_for(
                    source.read(65_536), timeout=self.tunnel_idle_timeout
                )
                if not chunk:
                    # Preserve TCP half-close so a peer can finish its response
                    # after the other side has stopped sending.
                    if destination.can_write_eof():
                        destination.write_eof()
                        await asyncio.wait_for(destination.drain(), timeout=self.io_timeout)
                    return
                destination.write(chunk)
                await asyncio.wait_for(destination.drain(), timeout=self.io_timeout)

        tasks = {
            asyncio.create_task(pipe(client_reader, upstream_writer)),
            asyncio.create_task(pipe(upstream_reader, client_writer)),
        }
        try:
            await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


    @staticmethod
    async def _send_error(writer: asyncio.StreamWriter, status: int, reason: str) -> None:
        body = (reason + "\n").encode("utf-8")
        response = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body
        try:
            writer.write(response)
            await writer.drain()
        except (ConnectionError, OSError):
            pass
