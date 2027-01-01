"""Destination-IP policy. Resolve once, validate, then connect to that address."""
from __future__ import annotations

import ipaddress
import socket


class AddressDenied(PermissionError):
    pass


def _permitted(address: str, allow_private: bool) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if ip.is_loopback or ip.is_private:
        return allow_private
    return ip.is_global


def resolve(host: str, port: int, allow_private: bool = False) -> list[str]:
    """Resolve and validate all DNS answers to prevent mixed-answer rebinding."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if ip.is_multicast or ip.is_unspecified:
            raise AddressDenied(f"{host} is not a connectable address")
        return [str(ip)]
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(item[4][0] for item in found))
    denied = [a for a in addresses if not _permitted(a, allow_private)]
    if denied or not addresses:
        raise AddressDenied(f"{host} resolves to a disallowed address: {', '.join(denied)}")
    return addresses
