"""Public destination policy shared by the tracer and the browser gateway."""

import ipaddress
import socket


def public_address(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6:
        # No transition tunnels, mapped private v4 targets or NAT64 relays.
        if ip.ipv4_mapped:
            return public_address(str(ip.ipv4_mapped))
        if ip.sixtofour or ip.teredo or ip.is_site_local or any(
                ip in ipaddress.ip_network(net) for net in ("64:ff9b::/96", "::/96")):
            return False
    # Azure's host virtual IP is globally numbered but not on the Internet.
    return ip.is_global and not ip.is_multicast and str(ip) != "168.63.129.16"


def public_ip(host: str, port: int) -> str:
    """Return a numeric connection target or reject the entire DNS answer."""
    if port not in (80, 443) or not host or "%" in host or "\x00" in host:
        raise PermissionError("invalid web destination")
    addrs = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not addrs or not all(public_address(row[4][0]) for row in addrs):
        raise PermissionError("non-public destination")
    # Docker's outbound network normally only has an IPv4 default route.
    return next((row[4][0] for row in addrs if row[0] == socket.AF_INET), addrs[0][4][0])
