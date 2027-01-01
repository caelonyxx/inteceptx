"""Strict HTTP/1.1 message framing shared by the proxy."""
from __future__ import annotations

import asyncio
import re

TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
Headers = list[tuple[bytes, bytes]]
MAX_HEADERS = 200


class FramingError(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(f"{status} {reason}")
        self.status, self.reason = status, reason


async def read_block(reader: asyncio.StreamReader, limit: int, timeout: float) -> bytes:
    try:
        block = await asyncio.wait_for(reader.readuntil(b"\\r\\n\\r\\n"), timeout)
    except asyncio.LimitOverrunError:
        raise FramingError(431, "Header Fields Too Large") from None
    if len(block) > limit:
        raise FramingError(431, "Header Fields Too Large")
    return block


def parse_headers(lines: list[bytes]) -> Headers:
    if len(lines) > MAX_HEADERS:
        raise FramingError(431, "Too Many Header Fields")
    headers: Headers = []
    for line in lines:
        name, separator, value = line.partition(b":")
        value = value.strip(b" \\t")
        if not separator or not TOKEN.fullmatch(name) or any(
            byte < 32 and byte != 9 or byte == 127 for byte in value
        ):
            raise FramingError(400, "Bad Header")
        headers.append((name, value))
    return headers


def values(headers: Headers, name: bytes) -> list[bytes]:
    return [v for n, v in headers if n.lower() == name]


def tokens(headers: Headers, name: bytes) -> set[bytes]:
    return {t.strip().lower() for v in values(headers, name) for t in v.split(b",") if t.strip()}


def framing(headers: Headers) -> tuple[bool, int | None]:
    """Return (chunked, content_length); reject anything ambiguous."""
    encodings = values(headers, b"transfer-encoding")
    lengths = values(headers, b"content-length")
    if encodings:
        if lengths:
            raise FramingError(400, "Conflicting Message Framing")
        if len(encodings) != 1 or encodings[0].strip().lower() != b"chunked":
            raise FramingError(501, "Transfer Coding Not Supported")
        return True, None
    if not lengths:
        return False, None
    if len(lengths) != 1 or not re.fullmatch(rb"[0-9]{1,15}", lengths[0]):
        raise FramingError(400, "Invalid Content-Length")
    return False, int(lengths[0])


async def _line(reader: asyncio.StreamReader, timeout: float) -> bytes:
    try:
        line = await asyncio.wait_for(reader.readuntil(b"\\r\\n"), timeout)
    except asyncio.LimitOverrunError:
        raise FramingError(400, "Chunk Line Too Long") from None
    if len(line) > 8192:
        raise FramingError(400, "Chunk Line Too Long")
    return line[:-2]


async def read_chunked(reader: asyncio.StreamReader, limit: int, timeout: float) -> bytes:
    """Decode a chunked body. Trailers are validated and then discarded."""
    body = bytearray()
    while True:
        size_text = (await _line(reader, timeout)).split(b";", 1)[0]
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,12}", size_text):
            raise FramingError(400, "Invalid Chunk Size")
        size = int(size_text, 16)
        if size == 0:
            break
        if len(body) + size > limit:
            raise FramingError(413, "Body Too Large")
        body += await asyncio.wait_for(reader.readexactly(size), timeout)
        if await asyncio.wait_for(reader.readexactly(2), timeout) != b"\\r\\n":
            raise FramingError(400, "Invalid Chunk Terminator")
    for _ in range(MAX_HEADERS):
        trailer = await _line(reader, timeout)
        if not trailer:
            return bytes(body)
        parse_headers([trailer])
    raise FramingError(431, "Too Many Trailers")


async def read_response(
    reader: asyncio.StreamReader, method: bytes, *,
    max_header: int, max_body: int, timeout: float,
) -> tuple[int, bytes, Headers, bytes]:
    """Read the final response: (status, status_line, headers, decoded_body)."""
    for _ in range(10):
        head = await read_block(reader, max_header, timeout)
        lines = head[:-4].split(b"\\r\\n")
        match = re.fullmatch(rb"HTTP/1\\.[01] ([0-9]{3})(?: [^\\r\\n\\x00]*)?", lines[0])
        if not match:
            raise FramingError(502, "Malformed Status Line")
        status = int(match[1])
        headers = parse_headers(lines[1:])
        if status == 101 or status >= 200:
            break
    else:
        raise FramingError(502, "Too Many Informational Responses")
    if method == b"HEAD" or status in (101, 204, 304):
        return status, lines[0], headers, b""
    chunked, length = framing(headers)
    if chunked:
        body = await read_chunked(reader, max_body, timeout)
    elif length is not None:
        if length > max_body:
            raise FramingError(502, "Upstream Response Exceeds Configured Limit")
        body = await asyncio.wait_for(reader.readexactly(length), timeout)
    else:
        buffer = bytearray()
        while chunk := await asyncio.wait_for(reader.read(65_536), timeout):
            buffer += chunk
            if len(buffer) > max_body:
                raise FramingError(502, "Upstream Response Exceeds Configured Limit")
        body = bytes(buffer)
    return status, lines[0], headers, body
