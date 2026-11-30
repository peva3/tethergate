"""Network-address policy.

The server must never be reachable on a public interface. These helpers reject
wildcard and globally routable bind addresses before a socket is created.
"""

from __future__ import annotations

import ipaddress
import socket

# Everything the server is willing to listen on. Tailscale uses 100.64.0.0/10
# (CGNAT) for IPv4 and fd7a:115c:a1e0::/48 inside the IPv6 ULA range.
_ALLOWED_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
)
_ALLOWED_V6 = (
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)
_TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


class AddressPolicyError(ValueError):
    """Raised when an address could expose the server publicly."""


def _unwrap(ip: ipaddress.IPv4Address | ipaddress.IPv6Address):
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_private_address(
    value: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True only for loopback, link-local, RFC1918, or Tailscale space."""
    ip = _unwrap(ipaddress.ip_address(value) if isinstance(value, str) else value)
    if ip.is_unspecified or ip.is_multicast:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in network for network in _ALLOWED_V4)
    return any(ip in network for network in _ALLOWED_V6)


def is_tailscale_address(value: str) -> bool:
    try:
        ip = _unwrap(ipaddress.ip_address(value))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in _TAILSCALE_V4
    return ip in _TAILSCALE_V6


def validate_bind(value: str) -> str:
    """Validate a literal bind IP and return its canonical form.

    Hostnames and wildcard addresses are intentionally refused: a wildcard bind
    can silently become public when an interface is added later.
    """
    value = (value or "").strip()
    if not value:
        raise AddressPolicyError("REMOTE_MCP_BIND is required (LAN or Tailscale IP)")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise AddressPolicyError(
            f"bind address must be a literal IP, not {value!r}"
        ) from exc
    if ip.is_unspecified:
        raise AddressPolicyError(
            "refusing wildcard bind; set REMOTE_MCP_BIND to a LAN/Tailscale IP"
        )
    if not is_private_address(ip):
        raise AddressPolicyError(
            f"refusing public/routable bind address {ip}; use LAN or Tailscale"
        )
    return str(ip)


def validate_public_host(value: str) -> str:
    """Validate the host used in install URLs.

    If a hostname is supplied, every address it resolves to must be private.
    This prevents accidentally handing nodes a public DNS name.
    """
    value = (value or "").strip()
    if not value:
        raise AddressPolicyError("public host is empty")
    if any(ch.isspace() or ch in "/\\@?#" for ch in value):
        raise AddressPolicyError(f"invalid public host {value!r}")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        infos = socket.getaddrinfo(value, None, type=socket.SOCK_STREAM)
        addresses = {info[4][0] for info in infos}
        if not addresses:
            raise AddressPolicyError(f"host {value!r} did not resolve")
        for address in addresses:
            if not is_private_address(address):
                raise AddressPolicyError(
                    f"host {value!r} resolves to public address {address}"
                )
        return value
    if not is_private_address(ip):
        raise AddressPolicyError(f"refusing public host {ip}")
    return str(ip)


def host_port(host: str, port: int) -> str:
    """Format host:port, bracketing IPv6 literals."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return f"{host}:{port}"
    if isinstance(ip, ipaddress.IPv6Address):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def validate_port(port: int, *, allow_zero: bool = False) -> int:
    if allow_zero and port == 0:
        return 0
    if not 1 <= port <= 65535:
        raise AddressPolicyError(f"invalid TCP port {port}")
    return port
