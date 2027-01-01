"""Bounded, loopback-only HTTP proxy with scope-checked CONNECT tunneling.

HTTP/1.1 requests are forwarded one per client connection. HTTPS interception
is opt-in and requires an explicitly initialized local testing CA.
"""

from __future__ import annotations

import asyncio
import re
import ssl
import time
from urllib.parse import urlsplit

from interceptx.core.certificates import CertificateAuthority
from interceptx.core.scope import ScopeManager
from interceptx.core.traffic import TrafficRecord, TrafficStore
from interceptx.core.netpolicy import AddressDenied, open_connection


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
        max_body_bytes: int = 10_000_000,
        max_response_bytes: int = 50_000_000,
        max_connections: int = 64,
        traffic_store: TrafficStore | None = None,
        certificate_authority: CertificateAuthority | None = None,
        ca_password: str | None = None,
        intercept_https: bool = False,
        upstream_ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("Proxy listener must bind to loopback")
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        if min(connect_timeout, io_timeout) <= 0:
            raise ValueError("timeouts must be positive")
        limits = (max_header_bytes, max_body_bytes, max_response_bytes, max_connections)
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
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self.io_timeout = io_timeout
        self.max_header_bytes = max_header_bytes
        self.max_body_bytes = max_body_bytes
        self.max_response_bytes = max_response_bytes
        self._semaphore = asyncio.Semaphore(max_connections)
        self._server: asyncio.AbstractServer | None = None
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._tls_contexts: dict[str, ssl.SSLContext] = {}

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
        server, self._server = self._server, None
        if server is not None:
            server.close()
            await server.wait_closed()
        writers = tuple(self._active_writers)
        for writer in writers:
            writer.close()
        if writers:
            await asyncio.gather(
                *(writer.wait_closed() for writer in writers), return_exceptions=True
            )
        self._active_writers.clear()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        async with self._semaphore:
            self._active_writers.add(writer)
            try:
                header = await asyncio.wait_for(
                    reader.readuntil(_HEADER_END), timeout=self.io_timeout
                )
                if len(header) > self.max_header_bytes:
                    raise ProxyError("431 Request Header Fields Too Large")
                method, target, version, headers = self._parse_request_head(header)
                if method == b"CONNECT":
                    await self._handle_connect(target, reader, writer, headers)
                else:
                    await self._handle_http(method, target, version, headers, reader, writer)
            except asyncio.LimitOverrunError:
                await self._send_error(writer, 431, "Request Header Fields Too Large")
            except asyncio.IncompleteReadError:
                pass
            except asyncio.TimeoutError:
                await self._send_error(writer, 504, "Gateway Timeout")
            except ProxyError as exc:
                code, _, reason = str(exc).partition(" ")
                await self._send_error(writer, int(code), reason or "Proxy Error")
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()
                await asyncio.gather(writer.wait_closed(), return_exceptions=True)
                self._active_writers.discard(writer)

    @staticmethod
    def _parse_request_head(
        header: bytes,
    ) -> tuple[bytes, bytes, bytes, list[tuple[bytes, bytes]]]:
        lines = header[:-4].split(b"\r\n")
        if not lines:
            raise ProxyError("400 Bad Request")
        parts = lines[0].split(b" ")
        if len(parts) != 3 or parts[2] not in {b"HTTP/1.0", b"HTTP/1.1"}:
            raise ProxyError("400 Bad Request")
        method, target, version = parts
        if not _HEADER_NAME.fullmatch(method):
            raise ProxyError("400 Bad Request")
        headers: list[tuple[bytes, bytes]] = []
        for line in lines[1:]:
            if not line or line[:1] in {b" ", b"\t"} or b":" not in line:
                raise ProxyError("400 Bad Request")
            name, value = line.split(b":", 1)
            if not _HEADER_NAME.fullmatch(name):
                raise ProxyError("400 Bad Request")
            value = value.strip(b" \t")
            if any(byte < 32 and byte != 9 or byte == 127 for byte in value):
                raise ProxyError("400 Bad Request")
            headers.append((name, value))
        return method.upper(), target, version, headers

    def _request_body_length(self, headers: list[tuple[bytes, bytes]]) -> int:
        transfer_encoding = [
            value for name, value in headers if name.lower() == b"transfer-encoding"
        ]
        if transfer_encoding:
            raise ProxyError("501 Transfer-Encoding Not Supported")
        lengths = [value for name, value in headers if name.lower() == b"content-length"]
        if len(lengths) > 1:
            raise ProxyError("400 Ambiguous Content-Length")
        if not lengths:
            return 0
        value = lengths[0]
        if not value.isdigit():
            raise ProxyError("400 Invalid Content-Length")
        length = int(value)
        if length > self.max_body_bytes:
            raise ProxyError("413 Request Entity Too Large")
        return length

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
    ) -> None:
        try:
            url = target.decode("ascii")
            parsed = urlsplit(url)
            if parsed.scheme.lower() != scheme or not parsed.hostname:
                raise ValueError
            if parsed.username is not None or parsed.password is not None or parsed.fragment:
                raise ValueError
            host = parsed.hostname
            port = parsed.port or (443 if scheme == "https" else 80)
        except (UnicodeError, ValueError):
            raise ProxyError("400 Absolute-form HTTP URL Required") from None

        decision = self.scope.evaluate(url)
        if not decision.allowed:
            raise ProxyError("403 Destination Outside Configured Scope")
        if any(name.lower() == b"expect" for name, _ in headers):
            raise ProxyError("417 Expectation Failed")
        if any(name.lower() == b"upgrade" for name, _ in headers):
            raise ProxyError("501 Protocol Upgrade Not Supported")
        body_length = self._request_body_length(headers)
        body = await asyncio.wait_for(
            client_reader.readexactly(body_length), timeout=self.io_timeout
        )

        started_at = time.perf_counter()
        try:
            upstream_reader, upstream_writer = await open_connection(
                decision.host or host,
                port,
                allow_private=decision.allow_private,
                timeout=self.connect_timeout,
                ssl_context=self.upstream_ssl_context if scheme == "https" else None,
            )
        except AddressDenied:
            raise ProxyError("403 Resolved Destination Is Outside Network Policy") from None
        except asyncio.TimeoutError:
            raise ProxyError("504 Upstream Connection Timed Out") from None
        except OSError:
            raise ProxyError("502 Bad Gateway") from None
        self._active_writers.add(upstream_writer)
        try:
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            outgoing = [method + b" " + path.encode("ascii") + b" " + version]
            connection_tokens = {
                token.strip().lower()
                for name, value in headers
                if name.lower() == b"connection"
                for token in value.split(b",")
            }
            removed = connection_tokens | {
                b"connection", b"proxy-connection", b"proxy-authorization",
                b"keep-alive", b"te", b"trailer", b"upgrade",
            }
            kept = [
                (name, value)
                for name, value in headers
                if name.lower() not in removed and name.lower() != b"host"
            ]
            authority = parsed.netloc.encode("ascii")
            kept.append((b"Host", authority))
            kept.append((b"Connection", b"close"))
            outgoing.extend(name + b": " + value for name, value in kept)
            upstream_writer.write(b"\r\n".join(outgoing) + _HEADER_END + body)
            await asyncio.wait_for(upstream_writer.drain(), timeout=self.io_timeout)

            response = bytearray()
            while True:
                chunk = await asyncio.wait_for(upstream_reader.read(65_536), timeout=self.io_timeout)
                if not chunk:
                    break
                response.extend(chunk)
                if len(response) > self.max_response_bytes:
                    raise ProxyError("502 Upstream Response Exceeds Configured Limit")
            client_writer.write(response)
            await asyncio.wait_for(client_writer.drain(), timeout=self.io_timeout)
            if self.traffic_store is not None:
                response_head, separator, response_body = bytes(response).partition(_HEADER_END)
                response_lines = response_head.split(b"\r\n")
                status_code = None
                response_headers: list[tuple[str, str]] = []
                if response_lines:
                    status_parts = response_lines[0].split(b" ", 2)
                    if len(status_parts) >= 2 and status_parts[1].isdigit():
                        status_code = int(status_parts[1])
                for line in response_lines[1:]:
                    if b":" in line:
                        name, value = line.split(b":", 1)
                        response_headers.append((
                            name.decode("latin-1"), value.strip().decode("latin-1")
                        ))
                self.traffic_store.add(
                    TrafficRecord(
                        method=method.decode("ascii"),
                        url=url,
                        status_code=status_code,
                        request_headers=tuple(
                            (name.decode("latin-1"), value.decode("latin-1"))
                            for name, value in headers
                        ),
                        response_headers=tuple(response_headers),
                        request_body=body,
                        response_body=response_body if separator else b"",
                        duration_ms=(time.perf_counter() - started_at) * 1000,
                    )
                )
        finally:
            upstream_writer.close()
            await asyncio.gather(upstream_writer.wait_closed(), return_exceptions=True)
            self._active_writers.discard(upstream_writer)

    async def _handle_connect(
        self,
        target: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        headers: list[tuple[bytes, bytes]],
    ) -> None:
        if self._request_body_length(headers):
            raise ProxyError("400 CONNECT Request Body Not Supported")
        try:
            authority = target.decode("ascii")
            parsed = urlsplit("//" + authority)
            host = parsed.hostname
            port = parsed.port
            if not host or not port or parsed.username is not None or parsed.path:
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

    async def _intercept_tls(
        self, host: str, port: int, client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        """Terminate client TLS with an explicit local CA and relay HTTPS requests."""
        assert self.certificate_authority is not None and self.ca_password is not None
        context = self._tls_contexts.get(host)
        if context is None:
            issued = await asyncio.to_thread(
                self.certificate_authority.issue_host_certificate, host, self.ca_password
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.set_alpn_protocols(["http/1.1"])
            context.load_cert_chain(
                str(issued.certificate_path), str(issued.private_key_path), password=self.ca_password
            )
            self._tls_contexts[host] = context
        await asyncio.wait_for(
            client_writer.start_tls(context, ssl_handshake_timeout=self.io_timeout),
            timeout=self.io_timeout + 1,
        )
        ssl_object = client_writer.get_extra_info("ssl_object")
        if ssl_object is not None and ssl_object.selected_alpn_protocol() not in {None, "http/1.1"}:
            raise ProxyError("501 Negotiated HTTP protocol is not supported")
        header = await asyncio.wait_for(
            client_reader.readuntil(_HEADER_END), timeout=self.io_timeout
        )
        if len(header) > self.max_header_bytes:
            raise ProxyError("431 Request Header Fields Too Large")
        method, target, version, headers = self._parse_request_head(header)
        if method == b"CONNECT":
            raise ProxyError("400 Nested CONNECT Is Not Supported")
        if target.startswith(b"/"):
            authority = host.encode("idna")
            if port != 443:
                authority += b":" + str(port).encode("ascii")
            target = b"https://" + authority + target
        await self._handle_http(
            method, target, version, headers, client_reader, client_writer, scheme="https"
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
                chunk = await asyncio.wait_for(source.read(65_536), timeout=self.io_timeout)
                if not chunk:
                    return
                destination.write(chunk)
                await asyncio.wait_for(destination.drain(), timeout=self.io_timeout)

        tasks = {
            asyncio.create_task(pipe(client_reader, upstream_writer)),
            asyncio.create_task(pipe(upstream_reader, client_writer)),
        }
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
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
