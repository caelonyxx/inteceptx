import asyncio
import os
import socket
import ssl

import pytest

from interceptx.core import netpolicy
from interceptx.core.certificates import CertificateAuthority
from interceptx.core.proxy import ProxyServer
from interceptx.core.scanner import FindingsStore, run_scan
from interceptx.core.scope import ScopeManager, ScopeRule
from interceptx.core.smoke import run_smoke
from interceptx.core.traffic import TrafficRecord, TrafficStore
from interceptx.core.websocket import accept_key
from interceptx.core.workbench import encode_websocket_frame

async def _start_client_tls(writer, context, server_hostname):
    start_tls = getattr(writer, "start_tls", None)
    if start_tls is not None:
        await start_tls(context, server_hostname=server_hostname)
        return
    await writer.drain()
    transport = await asyncio.get_running_loop().start_tls(
        writer.transport,
        writer._protocol,
        context,
        server_side=False,
        server_hostname=server_hostname,
        ssl_handshake_timeout=10,
    )
    if transport is None:
        raise RuntimeError("TLS client transport upgrade failed")
    writer._transport = transport



async def _with_proxy(origin, scenario, **options):
    server = await asyncio.start_server(origin, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    scope = ScopeManager()
    scope.add_rule(ScopeRule("127.0.0.1", frozenset({port}), allow_private=True))
    proxy = ProxyServer(scope, port=0, io_timeout=3, **options)
    reader, writer = await asyncio.open_connection(*await proxy.start())
    try:
        await asyncio.wait_for(scenario(reader, writer, port), 10)
    finally:
        writer.close()
        await proxy.stop()
        server.close()


def test_chunked_both_ways_on_one_persistent_connection():
    seen = []

    async def origin(reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        seen.append(head + await reader.readexactly(5))
        writer.write(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"
                     b"Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-T: 1\r\n\r\n")
        await writer.drain()
        writer.close()

    async def scenario(reader, writer, port):
        for _ in range(2):
            writer.write(f"POST http://127.0.0.1:{port}/ HTTP/1.1\r\n".encode()
                         + b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
            head = await reader.readuntil(b"\r\n\r\n")
            assert b"Content-Length: 2" in head and b"keep-alive" in head
            assert await reader.readexactly(2) == b"ok"
        assert b"Content-Length: 5" in seen[0] and seen[0].endswith(b"hello")

    asyncio.run(_with_proxy(origin, scenario))


def test_websocket_relay_and_message_hook(tmp_path):
    async def origin(reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        key = head.split(b"Sec-WebSocket-Key: ")[1].split(b"\r\n")[0]
        writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                     b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept_key(key) + b"\r\n\r\n")
        frame = await reader.readexactly(2 + 4 + 5)
        mask, data = frame[2:6], frame[6:]
        plain = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        writer.write(encode_websocket_frame(plain, 1))
        await reader.readexactly(8)
        writer.write(encode_websocket_frame(b"\x03\xe8", 8))
        await writer.drain()
        writer.close()

    store = TrafficStore(tmp_path / "t.sqlite3")

    async def scenario(reader, writer, port):
        writer.write(f"GET http://127.0.0.1:{port}/ws HTTP/1.1\r\nUpgrade: websocket\r\n"
                     "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                     "Sec-WebSocket-Version: 13\r\n\r\n".encode())
        assert b" 101 " in await reader.readuntil(b"\r\n\r\n")
        mask = os.urandom(4)
        writer.write(encode_websocket_frame(b"he", 1, fin=False, mask=mask))
        writer.write(encode_websocket_frame(b"llo", 0, mask=mask))
        assert await reader.readexactly(7) == encode_websocket_frame(b"HELLO", 1)
        writer.write(encode_websocket_frame(b"\x03\xe8", 8, mask=mask))
        assert await reader.readexactly(4) == encode_websocket_frame(b"\x03\xe8", 8)
        recorded = [r for r in store.list() if r.method == "WS-SEND-TEXT"]
        assert recorded
        assert recorded[0].request_body.startswith(b"[BODY OMITTED:")

    hook = lambda direction, opcode, data: data.upper() if direction == "send" else data
    asyncio.run(_with_proxy(origin, scenario, traffic_store=store, websocket_hook=hook))


def _answers(*addresses):
    return lambda host, port, **kw: [(2, 1, 6, "", (a, port)) for a in addresses]


def test_dns_policy(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _answers("93.184.216.34", "127.0.0.1"))
    with pytest.raises(netpolicy.AddressDenied):
        netpolicy.resolve("rebind.test", 80)
    assert netpolicy.resolve("rebind.test", 80, True) == ["93.184.216.34", "127.0.0.1"]
    monkeypatch.setattr(socket, "getaddrinfo", _answers("169.254.169.254"))
    with pytest.raises(netpolicy.AddressDenied):
        netpolicy.resolve("meta.test", 80, True)


def test_scope_persists_and_rejects_damaged_file(tmp_path):
    path = tmp_path / "scope.json"
    rule = ScopeRule("example.test", allow_private=True)
    ScopeManager.load(path).add_rule(rule)
    assert ScopeManager.load(path).rules == (rule,)
    path.write_text("{bad")
    with pytest.raises(ValueError):
        ScopeManager.load(path)


def test_stale_findings_reconcile_and_reopen(tmp_path):
    traffic = TrafficStore(tmp_path / "t.sqlite3")
    findings = FindingsStore(tmp_path / "f.sqlite3")

    def capture(at, *headers):
        traffic.add(TrafficRecord("GET", "https://example.test/", 200,
                                  response_headers=headers, captured_at=at))
        return run_scan(traffic, findings)

    def status():
        return {f.rule_id: f.status for f in findings.list()}

    capture(1)
    assert status()["HDR-HSTS"] == "open"
    capture(2, ("Strict-Transport-Security", "max-age=1"))
    assert status()["HDR-HSTS"] == "not_observed"
    capture(3)
    assert status()["HDR-HSTS"] == "open"
    assert not run_scan(traffic, findings, lambda: True).completed


def test_smoke(tmp_path):
    run_smoke(tmp_path)


def test_https_interception_serves_several_requests_per_connection(tmp_path):
    password = "local-test-password-123"
    ca, origin_ca = CertificateAuthority(tmp_path / "ca"), CertificateAuthority(tmp_path / "o")
    ca.create(password)
    origin_ca.create(password)
    leaf = origin_ca.issue_host_certificate("127.0.0.1", password)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(leaf.certificate_path, leaf.private_key_path, password)

    async def origin(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await writer.drain()
        writer.close()

    async def main():
        server = await asyncio.start_server(origin, "127.0.0.1", 0, ssl=context)
        port = server.sockets[0].getsockname()[1]
        scope = ScopeManager()
        scope.add_rule(ScopeRule("127.0.0.1", frozenset({port}), allow_private=True))
        proxy = ProxyServer(
            scope, port=0, io_timeout=3, certificate_authority=ca, ca_password=password,
            intercept_https=True,
            upstream_ssl_context=ssl.create_default_context(cafile=str(origin_ca.certificate_path)),
        )
        reader, writer = await asyncio.open_connection(*await proxy.start())
        try:
            writer.write(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode())
            await reader.readuntil(b"\r\n\r\n")
            await _start_client_tls(
                writer,
                ssl.create_default_context(cafile=str(ca.certificate_path)),
                "127.0.0.1",
            )
            for _ in range(3):
                writer.write(b"GET / HTTP/1.1\r\n\r\n")
                assert b" 200 " in await reader.readuntil(b"\r\n\r\n")
                assert await reader.readexactly(2) == b"ok"
        finally:
            writer.close()
            await proxy.stop()
            server.close()

    asyncio.run(asyncio.wait_for(main(), 20))
