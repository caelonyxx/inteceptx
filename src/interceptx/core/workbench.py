"""Core utilities for Repeater, Decoder, Comparer, and WebSocket tooling.

These primitives are transport-independent so the desktop UI and automated tests
share the same parsing and transformation behavior.
"""
from __future__ import annotations

import base64
import difflib
import html
import http.client
import ssl
import socket
import json
import re
import struct
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit
from interceptx.core.netpolicy import connect_socket
from interceptx.core.scope import normalize_host

_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
def _check_content_length(headers, body: bytes) -> None:
    lengths = [value.strip() for name, value in headers if name.lower() == "content-length"]
    if lengths and (len(lengths) != 1 or lengths[0] != str(len(body))):
        raise ValueError("Content-Length must appear once and match the body")


@dataclass(frozen=True, slots=True)
class HttpRequest:
    method: str
    url: str
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""

    def to_bytes(self) -> bytes:
        if not _TOKEN.fullmatch(self.method):
            raise ValueError("invalid HTTP method")
        if "\r" in self.url or "\n" in self.url:
            raise ValueError("invalid request target")
        head = [f"{self.method.upper()} {self.url} HTTP/1.1"]
        for name, value in self.headers:
            if not _TOKEN.fullmatch(name) or any((ord(ch) < 32 and ord(ch) != 9) or ord(ch) == 127 for ch in value):
                raise ValueError("invalid HTTP header")
            head.append(f"{name}: {value}")
        _check_content_length(self.headers, self.body)
        if not any(name.lower() == "content-length" for name, _ in self.headers):
            head.append(f"Content-Length: {len(self.body)}")
        head.append("Connection: close")
        return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + self.body



@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    body: bytes

    def to_text(self) -> str:
        head = [f"HTTP/1.1 {self.status} {self.reason}"]
        head.extend(f"{name}: {value}" for name, value in self.headers)
        return "\r\n".join(head) + "\r\n\r\n" + self.body.decode("utf-8", errors="replace")


def send_repeater_request(
    request: HttpRequest,
    scope,
    *,
    timeout: float = 15.0,
    max_response_bytes: int = 10_000_000,
    max_request_bytes: int = 10_000_000,
    cancelled: Callable[[], bool] | None = None,
    on_socket: Callable[[ssl.SSLSocket | socket.socket | None], None] | None = None,
) -> HttpResponse:
    """Send one HTTP(S) request only after an explicit ScopeManager allow decision."""
    if not isinstance(request.method, str) or not _TOKEN.fullmatch(request.method):
        raise ValueError("Repeater method must be a valid HTTP token")
    if not isinstance(request.url, str):
        raise ValueError("Repeater URL must be a string")
    if not isinstance(request.body, bytes):
        raise ValueError("Repeater body must be bytes")
    if type(timeout) not in {int, float} or not 0 < timeout <= 300:
        raise ValueError("timeout must be between 0 and 300 seconds")
    parsed = urlsplit(request.url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Repeater requires an absolute HTTP or HTTPS URL")
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise ValueError("URL credentials and fragments are not permitted")
    decision = scope.evaluate(request.url)
    if not decision.allowed:
        raise PermissionError(decision.reason)
    if (
        type(max_response_bytes) is not int
        or type(max_request_bytes) is not int
        or max_response_bytes <= 0
        or max_request_bytes <= 0
    ):
        raise ValueError("request/response limits must be positive integers")
    if any(name.lower() in {"transfer-encoding", "connection", "proxy-connection"} for name, _ in request.headers):
        raise ValueError("Repeater manages transfer and connection headers")
    if any(not _TOKEN.fullmatch(name) or any((ord(ch) < 32 and ord(ch) != 9) or ord(ch) == 127 for ch in value) for name, value in request.headers):
        raise ValueError("invalid HTTP header")
    host_headers = [value for name, value in request.headers if name.lower() == "host"]
    if len(host_headers) > 1:
        raise ValueError("duplicate Host headers are not permitted")
    if host_headers:
        try:
            authority = urlsplit("//" + host_headers[0])
            explicit_host_port = authority.port
            host_port = explicit_host_port if explicit_host_port is not None else (
                443 if parsed.scheme == "https" else 80
            )
            if (
                authority.hostname is None
                or authority.username is not None
                or authority.password is not None
                or authority.path or authority.query or authority.fragment
                or normalize_host(authority.hostname) != decision.host
                or host_port != port
            ):
                raise ValueError
        except ValueError:
            raise ValueError("Host header must match the explicitly authorized URL") from None
    lowered_names = [name.lower() for name, _ in request.headers]
    if len(lowered_names) != len(set(lowered_names)):
        raise ValueError("duplicate HTTP header names are not permitted")
    if cancelled is not None and cancelled():
        raise InterruptedError("Repeater request cancelled")
    if len(request.body) > max_request_bytes:
        raise ValueError("request exceeds configured size limit")
    _check_content_length(request.headers, request.body)
    host = parsed.hostname
    explicit_port = parsed.port
    port = explicit_port if explicit_port is not None else (
        443 if parsed.scheme == "https" else 80
    )
    if not 1 <= port <= 65535:
        raise ValueError("Repeater URL port is outside the valid range")
    path = parsed.path or "/"
    if any(ord(char) <= 32 or ord(char) == 127 for char in path + parsed.query):
        raise ValueError("Repeater URL path contains an invalid control or whitespace character")
    if any(ord(char) > 127 for char in path + parsed.query):
        raise ValueError("Repeater URL path must use ASCII percent-encoding")
    if parsed.query:
        path += "?" + parsed.query
    # Resolve and validate the complete DNS answer set, then connect to the
    # selected sockaddr directly. Never hand the hostname to http.client for
    # a second resolution after scope validation.
    pinned_socket = connect_socket(
        decision.host or host,
        port,
        allow_private=decision.allow_private,
        allowed_private_networks=decision.private_networks,
        timeout=timeout,
    )
    if on_socket is not None:
        on_socket(pinned_socket)
    connection = None
    try:
        if cancelled is not None and cancelled():
            raise InterruptedError("Repeater request cancelled")
        if parsed.scheme == "https":
            pinned_socket = ssl.create_default_context().wrap_socket(
                pinned_socket, server_hostname=decision.host or host
            )
            if on_socket is not None:
                on_socket(pinned_socket)
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
        connection.sock = pinned_socket
        headers = {name: value for name, value in request.headers}
        # Route authority is always derived from the normalized URL that passed scope.
        normalized_authority = (
            f"[{decision.host}]" if ":" in (decision.host or host) else (decision.host or host)
        )
        if parsed.port is not None:
            normalized_authority += f":{port}"
        headers["Host"] = normalized_authority
        headers["Connection"] = "close"
        if cancelled is not None and cancelled():
            raise InterruptedError("Repeater request cancelled")
        connection.request(request.method.upper(), path, body=request.body, headers=headers)
        if cancelled is not None and cancelled():
            raise InterruptedError("Repeater request cancelled")
        response = connection.getresponse()
        body = response.read(max_response_bytes + 1)
        if len(body) > max_response_bytes:
            raise ValueError("response exceeds configured size limit")
        if cancelled is not None and cancelled():
            raise InterruptedError("Repeater request cancelled")
        return HttpResponse(response.status, response.reason, tuple(response.getheaders()), body)
    finally:
        if connection is not None:
            connection.close()
        else:
            pinned_socket.close()
        if on_socket is not None:
            on_socket(None)

def decode_value(value: str, encoding: str) -> str:
    """Decode supported text encodings; JWT payloads are decoded, never verified."""
    if encoding == "base64":
        return base64.b64decode(value, validate=True).decode("utf-8")
    if encoding == "base64url":
        if not re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", value):
            raise ValueError("invalid Base64URL characters or padding")
        unpadded = value.rstrip("=")
        supplied_padding = len(value) - len(unpadded)
        required_padding = -len(unpadded) % 4
        if (len(unpadded) % 4 == 1 or supplied_padding > 2
                or (supplied_padding and supplied_padding != required_padding)):
            raise ValueError("invalid Base64URL length or padding")
        padded = unpadded + "=" * required_padding
        return base64.b64decode(padded, altchars=b"-_", validate=True).decode("utf-8")
    if encoding == "hex":
        return bytes.fromhex(value).decode("utf-8")
    if encoding == "url":
        return unquote(value)
    if encoding == "html":
        return html.unescape(value)
    if encoding == "jwt":
        parts = value.split(".")
        if len(parts) != 3:
            raise ValueError("JWT must contain three segments")
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.dumps(json.loads(base64.urlsafe_b64decode(padded)), indent=2)
    raise ValueError(f"unsupported encoding: {encoding}")


def encode_value(value: str, encoding: str) -> str:
    raw = value.encode("utf-8")
    if encoding == "base64":
        return base64.b64encode(raw).decode("ascii")
    if encoding == "base64url":
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if encoding == "hex":
        return raw.hex()
    if encoding == "url":
        return quote(value, safe="")
    if encoding == "html":
        return html.escape(value)
    raise ValueError(f"unsupported encoding: {encoding}")


def compare_text(left: str, right: str, left_name: str = "Original",
                 right_name: str = "Modified") -> str:
    """Return a unified line diff between two messages."""
    return "".join(difflib.unified_diff(
        left.splitlines(keepends=True), right.splitlines(keepends=True),
        fromfile=left_name, tofile=right_name,
    ))


@dataclass(frozen=True, slots=True)
class WebSocketFrame:
    fin: bool
    opcode: int
    payload: bytes
    masked: bool


def encode_websocket_frame(payload: bytes, opcode: int = 1, *, fin: bool = True,
                           mask: bytes | None = None) -> bytes:
    """Encode an RFC 6455 frame. Supply a four-byte mask for client frames."""
    if opcode not in {0, 1, 2, 8, 9, 10}:
        raise ValueError("reserved or unsupported WebSocket opcode")
    if opcode >= 8 and (not fin or len(payload) > 125):
        raise ValueError("invalid WebSocket control frame")
    first = (0x80 if fin else 0) | opcode
    masked = mask is not None
    if masked and len(mask) != 4:
        raise ValueError("WebSocket mask must be exactly four bytes")
    length = len(payload)
    second = (0x80 if masked else 0)
    if length < 126:
        header = bytes((first, second | length))
    elif length <= 65535:
        header = bytes((first, second | 126)) + struct.pack("!H", length)
    else:
        header = bytes((first, second | 127)) + struct.pack("!Q", length)
    if mask is None:
        return header + payload
    transformed = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return header + mask + transformed


def decode_websocket_frame(data: bytes, *, expect_masked: bool | None = None) -> WebSocketFrame:
    """Decode one complete frame and reject malformed lengths or masking."""
    if len(data) < 2:
        raise ValueError("incomplete WebSocket frame")
    first, second = data[0], data[1]
    fin, opcode = bool(first & 0x80), first & 0x0F
    if first & 0x70 or opcode not in {0, 1, 2, 8, 9, 10}:
        raise ValueError("invalid WebSocket frame flags or opcode")
    masked, length = bool(second & 0x80), second & 0x7F
    if expect_masked is not None and masked != expect_masked:
        raise ValueError("unexpected WebSocket masking")
    offset = 2
    if length == 126:
        if len(data) < offset + 2:
            raise ValueError("incomplete WebSocket length")
        length = struct.unpack("!H", data[offset:offset + 2])[0]
        if length < 126:
            raise ValueError("non-canonical WebSocket length")
        offset += 2
    elif length == 127:
        if len(data) < offset + 8:
            raise ValueError("incomplete WebSocket length")
        length = struct.unpack("!Q", data[offset:offset + 8])[0]
        if length < 65536 or length >> 63:
            raise ValueError("invalid WebSocket 64-bit length")
        offset += 8
    if masked:
        if len(data) < offset + 4:
            raise ValueError("incomplete WebSocket mask")
        mask = data[offset:offset + 4]
        offset += 4
    else:
        mask = b""
    if len(data) != offset + length:
        raise ValueError("frame length does not match supplied data")
    payload = data[offset:]
    if masked:
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    if opcode >= 8 and (not fin or length > 125):
        raise ValueError("invalid WebSocket control frame")
    return WebSocketFrame(fin, opcode, payload, masked)
