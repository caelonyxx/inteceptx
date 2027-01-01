import asyncio
import ssl

import pytest

from interceptx.core.certificates import CertificateAuthority

from interceptx.core.proxy import ProxyServer
from interceptx.core.scope import ScopeManager, ScopeRule
from interceptx.core.traffic import TrafficStore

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



def test_http_forwarding_rewrites_absolute_form_and_returns_response():
    async def scenario():
        seen = {}

        async def origin(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            seen["head"] = head
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        origin_server = await asyncio.start_server(origin, "127.0.0.1", 0)
        origin_port = origin_server.sockets[0].getsockname()[1]
        scope = ScopeManager()
        scope.add_rule(ScopeRule("127.0.0.1", ports=frozenset({origin_port}), allow_private=True))
        proxy = ProxyServer(scope, port=0)
        proxy_host, proxy_port = await proxy.start()

        try:
            reader, writer = await asyncio.open_connection(proxy_host, proxy_port)
            writer.write(
                f"GET http://127.0.0.1:{origin_port}/hello?x=1 HTTP/1.1\r\n"
                "Host: wrong.example\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            await writer.drain()
            response = await reader.read()
            writer.close()
            await writer.wait_closed()

            assert response.startswith(b"HTTP/1.1 200 OK")
            assert response.endswith(b"ok")
            assert b"GET /hello?x=1 HTTP/1.1" in seen["head"]
            assert f"Host: 127.0.0.1:{origin_port}".encode() in seen["head"]
            assert b"wrong.example" not in seen["head"]
        finally:
            await proxy.stop()
            origin_server.close()
            await origin_server.wait_closed()

    asyncio.run(scenario())


def test_out_of_scope_http_request_is_blocked_before_connect():
    async def scenario():
        proxy = ProxyServer(ScopeManager(), port=0)
        host, port = await proxy.start()
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.write(
                b"GET http://127.0.0.1:9/private HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            )
            await writer.drain()
            response = await reader.read()
            writer.close()
            await writer.wait_closed()
            assert response.startswith(b"HTTP/1.1 403 ")
        finally:
            await proxy.stop()

    asyncio.run(scenario())


def test_connect_establishes_scoped_raw_tunnel():
    async def scenario():
        async def echo(reader, writer):
            data = await reader.readexactly(4)
            writer.write(data)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        echo_server = await asyncio.start_server(echo, "127.0.0.1", 0)
        target_port = echo_server.sockets[0].getsockname()[1]
        scope = ScopeManager()
        scope.add_rule(ScopeRule("127.0.0.1", ports=frozenset({target_port}), allow_private=True))
        proxy = ProxyServer(scope, port=0)
        host, port = await proxy.start()
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.write(
                f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n\r\n".encode("ascii")
            )
            await writer.drain()
            response_head = await reader.readuntil(b"\r\n\r\n")
            assert response_head.startswith(b"HTTP/1.1 200 Connection Established")
            writer.write(b"ping")
            await writer.drain()
            assert await reader.readexactly(4) == b"ping"
            writer.close()
            await writer.wait_closed()
        finally:
            await proxy.stop()
            echo_server.close()
            await echo_server.wait_closed()

    asyncio.run(scenario())


def test_duplicate_content_length_is_rejected():
    async def scenario():
        scope = ScopeManager()
        scope.add_rule(ScopeRule("127.0.0.1", ports=frozenset({80})))
        proxy = ProxyServer(scope, port=0)
        host, port = await proxy.start()
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.write(
                b"POST http://127.0.0.1:80/ HTTP/1.1\r\n"
                b"Content-Length: 0\r\nContent-Length: 0\r\n\r\n"
            )
            await writer.drain()
            response = await reader.read()
            writer.close()
            await writer.wait_closed()
            assert response.startswith(b"HTTP/1.1 400 ")
        finally:
            await proxy.stop()

    asyncio.run(scenario())


def test_chunked_request_body_is_decoded_before_forwarding():
    async def scenario():
        seen = {}

        async def origin(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            seen["head"] = head
            length = int(next(
                line.split(b":", 1)[1].strip()
                for line in head.split(b"\r\n")
                if line.lower().startswith(b"content-length:")
            ))
            seen["body"] = await reader.readexactly(length)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        origin_server = await asyncio.start_server(origin, "127.0.0.1", 0)
        origin_port = origin_server.sockets[0].getsockname()[1]
        scope = ScopeManager()
        scope.add_rule(ScopeRule(
            "127.0.0.1", ports=frozenset({origin_port}), allow_private=True
        ))
        proxy = ProxyServer(scope, port=0)
        host, port = await proxy.start()
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.write(
                f"POST http://127.0.0.1:{origin_port}/ HTTP/1.1\r\n".encode()
                + b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                + b"5\r\nhello\r\n0\r\n\r\n"
            )
            await writer.drain()
            response = await reader.read()
            writer.close()
            await writer.wait_closed()
            assert response.startswith(b"HTTP/1.1 200 OK")
            assert response.endswith(b"ok")
            assert b"Content-Length: 5" in seen["head"]
            assert b"Transfer-Encoding" not in seen["head"]
            assert seen["body"] == b"hello"
        finally:
            await proxy.stop()
            origin_server.close()
            await origin_server.wait_closed()

    asyncio.run(scenario())


@pytest.mark.parametrize("host", ["0.0.0.0", "localhost", "example.test"])
def test_proxy_refuses_non_literal_loopback_listener(host):
    with pytest.raises(ValueError, match="loopback"):
        ProxyServer(ScopeManager(), host=host)


def test_http_forwarding_persists_redacted_traffic(tmp_path):
    async def scenario():
        async def origin(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(
                b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n"
                b"Set-Cookie: session=private\r\nConnection: close\r\n\r\nok"
            )
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        origin_server = await asyncio.start_server(origin, "127.0.0.1", 0)
        origin_port = origin_server.sockets[0].getsockname()[1]
        scope = ScopeManager()
        scope.add_rule(ScopeRule("127.0.0.1", ports=frozenset({origin_port}), allow_private=True))
        store = TrafficStore(tmp_path / "proxy-history.sqlite3")
        proxy = ProxyServer(scope, port=0, traffic_store=store)
        host, port = await proxy.start()
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.write(
                f"GET http://127.0.0.1:{origin_port}/private HTTP/1.1\r\n"
                "Authorization: Bearer top-secret\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            await writer.drain()
            response = await reader.read()
            writer.close()
            await writer.wait_closed()
            assert response.startswith(b"HTTP/1.1 201 Created")
            records = store.list()
            assert len(records) == 1
            assert records[0].status_code == 201
            assert records[0].url.endswith("/private")
            assert records[0].request_headers[0] == ("Authorization", "[REDACTED]")
            assert ("Set-Cookie", "[REDACTED]") in records[0].response_headers
            assert records[0].response_body == b"ok"
        finally:
            await proxy.stop()
            origin_server.close()
            await origin_server.wait_closed()

    asyncio.run(scenario())


def test_tls_interception_requires_explicit_ca():
    try:
        ProxyServer(ScopeManager(), intercept_https=True)
    except ValueError as exc:
        assert "initialized CA" in str(exc)
    else:
        raise AssertionError("TLS interception without a CA was accepted")


def test_connect_intercepts_tls_and_records_https_exchange(tmp_path):
    async def scenario():
        password = "local-test-password-123"
        ca = CertificateAuthority(tmp_path / "ca")
        ca.create(password)
        origin_ca = CertificateAuthority(tmp_path / "origin-ca")
        origin_ca.create(password)
        leaf = origin_ca.issue_host_certificate("127.0.0.1", password)
        origin_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        origin_context.load_cert_chain(
            str(leaf.certificate_path), str(leaf.private_key_path), password=password
        )
        upstream_context = ssl.create_default_context(cafile=str(origin_ca.certificate_path))
        client_context = ssl.create_default_context(cafile=str(ca.certificate_path))

        async def origin(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                b"Connection: close\r\n\r\nhello"
            )
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        origin_server = await asyncio.start_server(
            origin, "127.0.0.1", 0, ssl=origin_context
        )
        origin_port = origin_server.sockets[0].getsockname()[1]
        scope = ScopeManager()
        scope.add_rule(ScopeRule("127.0.0.1", ports=frozenset({origin_port}), allow_private=True))
        store = TrafficStore(tmp_path / "https-history.sqlite3")
        proxy = ProxyServer(
            scope, port=0, traffic_store=store, certificate_authority=ca,
            ca_password=password, intercept_https=True, upstream_ssl_context=upstream_context,
        )
        host, port = await proxy.start()
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.write(
                f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode()
            )
            await writer.drain()
            assert (await reader.readuntil(b"\r\n\r\n")).startswith(
                b"HTTP/1.1 200 Connection Established"
            )
            await _start_client_tls(writer, client_context, "127.0.0.1")
            writer.write(b"GET /secure HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            await writer.drain()
            response = await reader.read()
            assert response.startswith(b"HTTP/1.1 200 OK")
            assert response.endswith(b"hello")
            records = store.list()
            assert len(records) == 1
            assert records[0].url == f"https://127.0.0.1:{origin_port}/secure"
            assert records[0].status_code == 200
            writer.close()
            await writer.wait_closed()
        finally:
            await proxy.stop()
            origin_server.close()
            await origin_server.wait_closed()

    asyncio.run(scenario())



def test_proxy_stop_closes_active_client_and_excess_clients_are_rejected():
    async def scenario():
        proxy = ProxyServer(
            ScopeManager(),
            port=0,
            max_connections=1,
            io_timeout=60,
        )
        host, port = await proxy.start()
        first_reader, first_writer = await asyncio.open_connection(host, port)
        second_reader, second_writer = await asyncio.open_connection(host, port)
        try:
            await asyncio.sleep(0.05)
            assert len(proxy._client_tasks) == 1
            excess_response = await asyncio.wait_for(second_reader.read(), 2)
            assert excess_response.startswith(b"HTTP/1.1 503 ")
            await proxy.stop()
            assert await asyncio.wait_for(first_reader.read(), 2) == b""
            assert not proxy._client_tasks
            assert not proxy._active_writers
        finally:
            first_writer.close()
            second_writer.close()
            await asyncio.gather(
                first_writer.wait_closed(),
                second_writer.wait_closed(),
                return_exceptions=True,
            )
            await proxy.stop()

    asyncio.run(scenario())
