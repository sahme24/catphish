"""Blocks the network while samples are handled.

The samples contain live phishing links. The scan runs in offline mode, so
nothing should try to reach them; this makes sure of it. It uses a Python
audit hook, which sees every DNS lookup and connection made from Python, in
any thread, however the code got hold of its socket functions.

While an AI call is running, only the AI provider's own address can be
looked up, and only port 443 can be connected to.
"""

from __future__ import annotations

import sys
from contextlib import contextmanager

_LOOKUPS = {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"}
_TRAFFIC = {"socket.connect", "socket.sendto", "socket.sendmsg", "socket.getnameinfo"}


class NetworkBlocked(RuntimeError):
    """Something tried to use the network. The message never says where,
    because the address can come from a sample."""


class _State:
    installed = False
    active = False
    host: str | None = None
    blocked = 0


def _allowed(event: str, args: tuple) -> bool:
    if _State.host is None:
        return False
    if event in _LOOKUPS:
        host = args[0]
        if isinstance(host, bytes):
            host = host.decode("ascii", "replace")
        return host == _State.host
    if event == "socket.connect":
        address = args[1]
        return type(address) is tuple and len(address) >= 2 and address[1] == 443
    return False


def _hook(event: str, args: tuple) -> None:
    if not _State.active or (event not in _LOOKUPS and event not in _TRAFFIC):
        return
    if not _allowed(event, args):
        _State.blocked += 1
        raise NetworkBlocked("blocked: a network connection was attempted during the test")


@contextmanager
def no_network():
    """Block everything inside this block. An audit hook can't be removed,
    so it is installed once and does nothing outside these blocks."""
    if not _State.installed:
        sys.addaudithook(_hook)
        _State.installed = True
    before = _State.active
    _State.active = True
    try:
        yield
    finally:
        _State.active = before


@contextmanager
def only(host: str):
    """Inside no_network(): let one AI call through to `host`."""
    _State.host = host
    try:
        yield
    finally:
        _State.host = None


def blocked_count() -> int:
    """Attempts blocked so far. The scanner treats a failed lookup as "no
    result", so callers compare this count instead of relying on an error."""
    return _State.blocked
