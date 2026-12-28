"""Public destination policy shared by the tracer and the browser gateway."""

import ipaddress
import os
import socket

_PUBLIC_V6 = ipaddress.ip_network("2000::/3")


def public_address(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6:
        if ip.ipv4_mapped:
            return public_address(str(ip.ipv4_mapped))
        # Every public website is in 2000::/3. Outside it are the other ways to
        # write an IPv4 address (::a.b.c.d, ::ffff:0:a.b.c.d, 64:ff9b::a.b.c.d,
        # 64:ff9b:1::a.b.c.d), all of which could lead inside. The tunnels in it,
        # 2002::/16 and 2001::/32, carry one too.
        if ip not in _PUBLIC_V6 or ip.sixtofour or ip.teredo:
            return False
    # Azure's host virtual IP is globally numbered but not on the Internet.
    return ip.is_global and not ip.is_multicast and str(ip) != "168.63.129.16"


def usable(rows: list) -> bool:
    """Whether a DNS answer has an address we may connect to. On somebody's own
    computer (local.py) that is never an IPv6 one: at home every device can have
    one of its own that looks like any website's."""
    at_home = os.environ.get("REPORTIT_LOCAL", "off").strip().lower() in ("1", "true", "on", "yes")
    return not at_home or any(row[0] == socket.AF_INET for row in rows)


def public_ip(host: str, port: int) -> str:
    """Return a numeric connection target or reject the entire DNS answer."""
    if port not in (80, 443) or not host or "%" in host or "\x00" in host:
        raise PermissionError("invalid web destination")
    addrs = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not addrs or not all(public_address(row[4][0]) for row in addrs):
        raise PermissionError("non-public destination")
    if not usable(addrs):
        raise PermissionError("no IPv4 address")
    # Docker's outbound network normally only has an IPv4 default route.
    return next((row[4][0] for row in addrs if row[0] == socket.AF_INET), addrs[0][4][0])
