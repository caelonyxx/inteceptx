"""Strict HTTP/1.1 message framing shared by the proxy."""
from __future__ import annotations

import asyncio
import re

TOKEN = re.compile(rb"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+")
Headers = list[tuple[bytes, bytes]]
MAX_HEADERS = 200
_FORBIDDEN_TRAILERS = {
    b"content-length", b"transfer-encoding", b"host", b"connection",
    b"trailer", b"te", b"upgrade", b"proxy-authorization",
    b"proxy-authenticate", b"keep-alive",
}


class FramingError(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(f"{status} {reason}")
        self.status, self.reason = status, reason


async def read_block(reader: asyncio.StreamReader, limit: int, timeout: float) -> bytes:
    if limit <= 0 or timeout <= 0:
        raise ValueError("header limit and timeout must be positive")
    try:
        block = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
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
        value = value.strip(b" \t")
        if not separator or not TOKEN.fullmatch(name) or any(
            byte < 32 and byte != 9 or byte == 127 for byte in value
        ):
            raise FramingError(400, "Bad Header")
        headers.append((name, value))
    return headers


def values(headers: Headers, name: bytes) -> list[bytes]:
    return [value for header_name, value in headers if header_name.lower() == name]


def tokens(headers: Headers, name: bytes) -> set[bytes]:
    return {
        token.strip().lower()
        for value in values(headers, name)
        for token in value.split(b",")
        if token.strip()
    }


def framing(headers: Headers) -> tuple[bool, int | None]:
    """Return (chunked, content_length); reject ambiguous or non-canonical framing."""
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
        line = await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout)
    except asyncio.LimitOverrunError:
        raise FramingError(400, "Chunk Line Too Long") from None
    except asyncio.IncompleteReadError:
        raise FramingError(400, "Truncated Chunked Body") from None
    if len(line) > 8192:
        raise FramingError(400, "Chunk Line Too Long")
    return line[:-2]


def _valid_chunk_extensions(extension: bytes) -> bool:
    """Validate chunk-ext grammar while ignoring extension values."""
    if not extension:
        return True
    pos = 0
    size = len(extension)

    def skip_ows(index: int) -> int:
        while index < size and extension[index] in (0x20, 0x09):
            index += 1
        return index

    while pos < size:
        pos = skip_ows(pos)
        if pos >= size or extension[pos] != 0x3B:
            return False
        pos = skip_ows(pos + 1)
        name_start = pos
        while pos < size and extension[pos] not in (0x20, 0x09, 0x3B, 0x3D):
            pos += 1
        if not TOKEN.fullmatch(extension[name_start:pos]):
            return False
        pos = skip_ows(pos)
        if pos < size and extension[pos] == 0x3D:
            pos = skip_ows(pos + 1)
            if pos >= size:
                return False
            if extension[pos] == 0x22:
                pos += 1
                closed = False
                while pos < size:
                    char = extension[pos]
                    if char == 0x5C:
                        pos += 1
                        if pos >= size or extension[pos] < 0x20 or extension[pos] == 0x7F:
                            return False
                        pos += 1
                    elif char == 0x22:
                        pos += 1
                        closed = True
                        break
                    elif char == 0x09 or char == 0x20 or 0x21 <= char <= 0x7E or char >= 0x80:
                        pos += 1
                    else:
                        return False
                if not closed:
                    return False
            else:
                value_start = pos
                while pos < size and extension[pos] not in (0x20, 0x09, 0x3B):
                    pos += 1
                if not TOKEN.fullmatch(extension[value_start:pos]):
                    return False
            pos = skip_ows(pos)
        if pos < size and extension[pos] != 0x3B:
            return False
    return True


async def read_chunked(
    reader: asyncio.StreamReader,
    limit: int,
    timeout: float,
    *,
    max_trailer_bytes: int = 65_536,
    max_chunks: int = 65_536,
) -> bytes:
    """Decode a bounded chunked body and validate/discard forbidden trailers."""
    if limit < 0 or timeout <= 0 or max_trailer_bytes <= 0 or max_chunks <= 0:
        raise ValueError("chunk limits must be positive and timeout positive")
    body = bytearray()
    chunk_count = 0
    try:
        while True:
            line = await _line(reader, timeout)
            size_text, separator, extension = line.partition(b";")
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,12}", size_text):
                raise FramingError(400, "Invalid Chunk Size")
            if separator and not _valid_chunk_extensions(b";" + extension):
                raise FramingError(400, "Invalid Chunk Extension")
            chunk_size = int(size_text, 16)
            if chunk_size == 0:
                break
            chunk_count += 1
            if chunk_count > max_chunks:
                raise FramingError(413, "Too Many Chunks")
            if len(body) + chunk_size > limit:
                raise FramingError(413, "Body Too Large")
            body += await asyncio.wait_for(reader.readexactly(chunk_size), timeout)
            if await asyncio.wait_for(reader.readexactly(2), timeout) != b"\r\n":
                raise FramingError(400, "Invalid Chunk Terminator")

        trailer_bytes = 0
        trailer_count = 0
        while True:
            trailer = await _line(reader, timeout)
            trailer_bytes += len(trailer) + 2
            if trailer_bytes > max_trailer_bytes:
                raise FramingError(431, "Trailer Section Too Large")
            if not trailer:
                return bytes(body)
            trailer_count += 1
            if trailer_count > MAX_HEADERS:
                raise FramingError(431, "Too Many Trailers")
            parsed = parse_headers([trailer])
            if parsed[0][0].lower() in _FORBIDDEN_TRAILERS:
                raise FramingError(400, "Forbidden Trailer Field")
    except asyncio.IncompleteReadError:
        raise FramingError(400, "Truncated Chunked Body") from None


async def read_response(
    reader: asyncio.StreamReader,
    method: bytes,
    *,
    max_header: int,
    max_body: int,
    timeout: float,
) -> tuple[int, bytes, Headers, bytes]:
    """Read the final response: (status, status_line, headers, decoded_body)."""
    try:
        for _ in range(10):
            head = await read_block(reader, max_header, timeout)
            lines = head[:-4].split(b"\r\n")
            if not lines:
                raise FramingError(502, "Missing Status Line")
            match = re.fullmatch(
                rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: ([\t\x20-\x7e\x80-\xff]*))?",
                lines[0],
            )
            if not match:
                raise FramingError(502, "Malformed Status Line")
            status = int(match[1])
            headers = parse_headers(lines[1:])
            if 100 <= status < 200 and status != 101:
                if values(headers, b"content-length") or values(headers, b"transfer-encoding"):
                    raise FramingError(502, "Body Framing On Informational Response")
                continue
            if status == 101 or status >= 200:
                break
        else:
            raise FramingError(502, "Too Many Informational Responses")

        if method == b"HEAD" or status in (101, 204, 304, 205):
            if status == 204:
                if values(headers, b"content-length") or values(headers, b"transfer-encoding"):
                    raise FramingError(502, "Framing Header On 204 Response")
            else:
                # Even when semantics forbid a body, framing metadata must be
                # syntactically unambiguous before it is reflected downstream.
                chunked, length = framing(headers)
                if status == 205 and (chunked or length not in (None, 0)):
                    raise FramingError(502, "Body Not Permitted On 205 Response")
            return status, lines[0], headers, b""

        chunked, length = framing(headers)
        if chunked:
            body = await read_chunked(
                reader, max_body, timeout, max_trailer_bytes=max_header
            )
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
    except asyncio.IncompleteReadError:
        raise FramingError(502, "Truncated Upstream Response") from None
    except FramingError as exc:
        if exc.status >= 500:
            raise
        raise FramingError(502, f"Invalid Upstream Response: {exc.reason}") from exc
