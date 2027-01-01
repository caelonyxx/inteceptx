import asyncio
import socket
import time

import pytest

from interceptx.core import netpolicy
from interceptx.core.proxy import ProxyServer
from interceptx.core.scope import ScopeManager, ScopeRule
from interceptx.core.workbench import HttpRequest, send_repeater_request


def _answers(*values):
    def resolve(host, port, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (value, port))
            for value in values
        ]
    return resolve


def test_dns_rejects_mixed_public_and_private_answer_set(monkeypatch):
    monkeypatch.setattr(
        socket, "getaddrinfo", _answers("93.184.216.34", "127.0.0.1")
    )
    with pytest.raises(netpolicy.AddressDenied):
        netpolicy.resolve("rebind.test", 443)


def test_private_network_requires_explicit_scope_flag(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _answers("10.23.4.5"))
    with pytest.raises(netpolicy.AddressDenied):
        netpolicy.resolve("private.test", 443)
    assert netpolicy.resolve("private.test", 443, allow_private=True) == ["10.23.4.5"]


def test_private_network_can_be_authorized_by_narrow_cidr(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _answers("10.23.4.5"))
    assert netpolicy.resolve(
        "private.test", 443, allowed_private_networks=("10.23.0.0/16",)
    ) == ["10.23.4.5"]
    with pytest.raises(netpolicy.AddressDenied):
        netpolicy.resolve(
            "private.test", 443, allowed_private_networks=("10.24.0.0/16",)
        )


def test_private_cidr_policy_cannot_authorize_public_or_special_ranges(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _answers("169.254.169.254"))
    with pytest.raises(netpolicy.AddressDenied):
        netpolicy.resolve(
            "metadata.test", 443, allowed_private_networks=("0.0.0.0/0",)
        )


def test_nat64_ipv4_embedded_address_is_rejected(monkeypatch):
    def resolve(host, port, **kwargs):
        return [(
            socket.AF_INET6,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            ("64:ff9b::a9fe:a9fe", port, 0, 0),
        )]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    with pytest.raises(netpolicy.AddressDenied):
        netpolicy.resolve("nat64.test", 443, allow_private=True)


@pytest.mark.parametrize("address", [
    "0.0.0.0",
    "224.0.0.1",
    "169.254.169.254",
    "192.0.2.10",
])
def test_non_routable_special_addresses_remain_blocked_even_when_private_allowed(
    monkeypatch, address
):
    monkeypatch.setattr(socket, "getaddrinfo", _answers(address))
    with pytest.raises(netpolicy.AddressDenied):
        netpolicy.resolve("special.test", 443, allow_private=True)


def test_ipv4_mapped_ipv6_loopback_cannot_bypass_policy(monkeypatch):
    def resolve(host, port, **kwargs):
        return [(
            socket.AF_INET6,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            ("::ffff:127.0.0.1", port, 0, 0),
        )]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    with pytest.raises(netpolicy.AddressDenied):
        netpolicy.resolve("mapped.test", 443)


def test_dns_resolution_timeout_is_bounded(monkeypatch):
    def slow_resolver(host, port, **kwargs):
        time.sleep(0.1)
        return _answers("93.184.216.34")(host, port, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", slow_resolver)
    with pytest.raises(TimeoutError, match="DNS resolution timed out"):
        netpolicy.resolve("slow.test", 443, timeout=0.01)


def test_connect_socket_uses_the_validated_sockaddr(monkeypatch):
    async def scenario():
        async def origin(reader, writer):
            writer.write(b"ok")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(origin, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setattr(socket, "getaddrinfo", _answers("127.0.0.1"))
        sock = netpolicy.connect_socket(
            "pinned.test", port, allow_private=True, timeout=2
        )
        try:
            sock.sendall(b"")
            assert await asyncio.to_thread(sock.recv, 2) == b"ok"
        finally:
            sock.close()
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())


def test_proxy_blocks_dns_rebinding_before_opening_upstream(monkeypatch):
    async def scenario():
        original_getaddrinfo = socket.getaddrinfo

        def resolver(host, port, **kwargs):
            if host == "rebind.test":
                return _answers("93.184.216.34", "127.0.0.1")(
                    host, port, **kwargs
                )
            return original_getaddrinfo(host, port, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", resolver)
        scope = ScopeManager()
        scope.add_rule(ScopeRule("rebind.test", frozenset({80})))
        proxy = ProxyServer(scope, port=0)
        host, port = await proxy.start()
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.write(b"GET http://rebind.test/ HTTP/1.1\r\nHost: rebind.test\r\n\r\n")
            await writer.drain()
            response = await reader.read()
            assert response.startswith(b"HTTP/1.1 403 ")
            writer.close()
            await writer.wait_closed()
        finally:
            await proxy.stop()

    asyncio.run(scenario())


def test_repeater_uses_the_same_dns_policy(monkeypatch):
    monkeypatch.setattr(
        socket, "getaddrinfo", _answers("93.184.216.34", "127.0.0.1")
    )
    scope = ScopeManager()
    scope.add_rule(ScopeRule("rebind.test", frozenset({80})))
    with pytest.raises(netpolicy.AddressDenied):
        send_repeater_request(
            HttpRequest("GET", "http://rebind.test/"),
            scope,
        )
