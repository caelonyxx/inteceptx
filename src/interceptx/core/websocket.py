"""RFC 6455 relay with per-direction state checks and message capture."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import struct
from collections.abc import Callable

from interceptx.core.workbench import encode_websocket_frame

MessageHook = Callable[[str, int, bytes], "bytes | None"]
_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class ProtocolError(Exception):
    pass


def accept_key(key: bytes) -> bytes:
    return base64.b64encode(hashlib.sha1(key + _GUID).digest())


async def read_frame(reader, masked_expected: bool, limit: int, timeout: float):
    async def exactly(n):
        return await asyncio.wait_for(reader.readexactly(n), timeout)

    head = await exactly(2)
    fin, opcode = bool(head[0] & 0x80), head[0] & 0x0F
    masked, length = bool(head[1] & 0x80), head[1] & 0x7F
    if head[0] & 0x70 or opcode not in (0, 1, 2, 8, 9, 10) or masked != masked_expected:
        raise ProtocolError("invalid flags, opcode or masking")
    raw = bytearray(head)
    if length >= 126:
        extended = await exactly(2 if length == 126 else 8)
        raw += extended
        length = struct.unpack("!H" if length == 126 else "!Q", extended)[0]
        if (length < 126 and head[1] & 0x7f == 126) or (length <= 65535 and head[1] & 0x7f == 127):
            raise ProtocolError("non-minimal frame length")
    if opcode >= 8 and (not fin or length > 125):
        raise ProtocolError("invalid control frame")
    if length > limit:
        raise ProtocolError("message too large")
    mask = await exactly(4) if masked else b""
    data = await exactly(length)
    raw += mask + data
    if masked and length:
        data = bytes(value ^ mask[i % 4] for i, value in enumerate(data))
    return fin, opcode, data, bytes(raw)


def _check_close(payload: bytes) -> None:
    if not payload:
        return
    if len(payload) < 2:
        raise ProtocolError("invalid close payload")
    code = struct.unpack("!H", payload[:2])[0]
    if not (1000 <= code <= 1014 and code not in (1004, 1005, 1006) or 3000 <= code <= 4999):
        raise ProtocolError("invalid close code")
    payload[2:].decode("utf-8")


async def _pump(reader, writer, direction, record, hook, limit, timeout, closed):
    from_client = direction == "send"
    opcode, message = None, bytearray()
    while True:
        fin, code, data, raw = await read_frame(reader, from_client, limit, timeout)
        if code >= 8:
            if code == 8:
                _check_close(data)
                record(direction, code, data)
            writer.write(raw)
            await asyncio.wait_for(writer.drain(), timeout)
            if code == 8:
                closed.set()
                return
            continue
        if (code == 0) == (opcode is None):
            raise ProtocolError("invalid fragmentation sequence")
        opcode = code or opcode
        message += data
        if len(message) > limit:
            raise ProtocolError("message too large")
        if hook is None:
            writer.write(raw)
        if fin:
            payload = bytes(message)
            if opcode == 1:
                payload.decode("utf-8")
            if hook is not None:
                payload = hook(direction, opcode, payload)
                if payload is not None:
                    mask = os.urandom(4) if from_client else None
                    writer.write(encode_websocket_frame(payload, opcode, mask=mask))
            if payload is not None:
                record(direction, opcode, payload)
            opcode, message = None, bytearray()
        await asyncio.wait_for(writer.drain(), timeout)


async def relay(client_reader, client_writer, server_reader, server_writer, *,
                record, hook=None, limit=10_000_000, idle_timeout=600.0,
                close_timeout=10.0) -> None:
    """Relay until close handshake, error or idle timeout."""
    closed = asyncio.Event()
    tasks = {
        asyncio.create_task(_pump(client_reader, server_writer, "send", record,
                                  hook, limit, idle_timeout, closed)),
        asyncio.create_task(_pump(server_reader, client_writer, "receive", record,
                                  hook, limit, idle_timeout, closed)),
    }
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        failed = any(task.exception() for task in done)
        if pending and closed.is_set() and not failed:
            await asyncio.wait(pending, timeout=close_timeout)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
