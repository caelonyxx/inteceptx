"""End-to-end self-check used to verify packaged builds."""
from __future__ import annotations

import asyncio
from pathlib import Path

from interceptx.core.certificates import CertificateAuthority
from interceptx.core.proxy import ProxyServer
from interceptx.core.scope import ScopeManager, ScopeRule
from interceptx.core.traffic import TrafficStore


async def _run(directory: Path) -> None:
    async def origin(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(origin, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    scope = ScopeManager()
    scope.add_rule(ScopeRule("127.0.0.1", frozenset({port}), allow_private=True))
    store = TrafficStore(directory / "traffic.sqlite3")
    proxy = ProxyServer(scope, port=0, traffic_store=store)
    try:
        reader, writer = await asyncio.open_connection(*await proxy.start())
        writer.write(f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\nConnection: close\r\n\r\n".encode())
        response = await reader.read()
        writer.close()
        if not response.endswith(b"ok") or store.count() != 1:
            raise RuntimeError(f"proxy smoke request failed: {response[:100]!r}")
    finally:
        await proxy.stop()
        server.close()
        await server.wait_closed()


def run_smoke(directory: Path) -> None:
    CertificateAuthority(directory / "ca").create("smoke-test-password")
    asyncio.run(asyncio.wait_for(_run(directory), 60))
