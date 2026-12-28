"""CatPhish on somebody's own computer (REPORTIT_LOCAL=on, see compose.yaml).

One person, one computer. The website's rules for many visitors make no sense
there, and another one matters more: only that person may reach it. Three ways in
are closed here.

- Another website open in the same browser: Guard.
- Another device on the network: check_address, and Guard once more.
- Being switched on by mistake on the public server: check_settings.
"""

from __future__ import annotations

import functools
import gc
import ipaddress
import logging
import os
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import PlainTextResponse
from starlette.websockets import WebSocket

# The one that shows in the server's own output.
logger = logging.getLogger("uvicorn.error")

_YES = ("1", "true", "on", "yes")

# Shown once, before the first visit to a link. The pages get it from here.
WARNING = ("The scammer's site will see your internet address and know the message was opened. "
           "It opens in a throwaway browser, never in yours.")

# Only a server people visit has any of these.
_SERVER_SETTINGS = (
    "CATPHISH_DOMAIN", "CATPHISH_ALIASES", "OAUTH_REDIRECT_URL", "MICROSOFT_REDIRECT_URL",
    "REPORTIT_PUBLIC_URL", "GOOGLE_CLIENT_ID", "MICROSOFT_CLIENT_ID", "INBOUND_SHARED_SECRET",
    "REPORTIT_ADMIN_EMAILS", "REPORTIT_ACCESS_LOG_DIR", "CATPHISH_GMAIL_CLIENT_ID")
_SERVER_SWITCHES = ("REPORTIT_TRUST_PROXY", "CATPHISH_OUTLOOK_BUTTON")

# What only the website has. Here these addresses don't exist.
_WEBSITE_ONLY = re.compile(
    r"/(?:auth|login|stats|iphone|outlook)(?:/.*)?|/api/(?:admin|inbound|gmail|extension)(?:/.*)?"
    r"|/api/(?:contact|investigate|logout|guest-ai-cookie)/?")

# Files a container always has. Docker makes the first, Podman the second.
_CONTAINER_FILES = ("/.dockerenv", "/run/.containerenv")
_ROUTES = "/proc/net/route"
# On a Mac, what this computer sends can arrive under this address of Docker
# Desktop's own. Docker runs in a virtual machine there, away from the network.
_DESKTOP, _DESKTOP_SYSTEMS = "192.168.65.1", ("linuxkit", "microsoft")


def on() -> bool:
    return os.environ.get("REPORTIT_LOCAL", "off").strip().lower() in _YES


def _loopback(host: object) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(str(host)).is_loopback
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Before anything starts
# --------------------------------------------------------------------------

def _has_accounts(database: Path) -> bool:
    """Whether people have signed in on this database. Only looks at it."""
    if not database.is_file():
        return False
    with closing(sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)) as conn:
        try:
            conn.row_factory = sqlite3.Row
            people = conn.execute("SELECT * FROM users LIMIT 2").fetchall()
            return any("provider" not in p.keys() or p["provider"] != "local" for p in people)
        except sqlite3.OperationalError as e:
            if "no such table" in str(e):
                return False
            raise


def check_settings(database: Path) -> None:
    """Stop here if this looks like the public server."""
    found = [name for name in _SERVER_SETTINGS if os.environ.get(name, "").strip()]
    found += [name for name in _SERVER_SWITCHES if os.environ.get(name, "").strip().lower() in _YES]
    why = f"these settings belong to a public server: {', '.join(found)}" if found else ""
    if not why and _has_accounts(database):
        why = f"the database {database} holds accounts of people who signed in"
    if why:
        raise SystemExit(f"CatPhish didn't start. REPORTIT_LOCAL is for your own computer, but {why}.")


def published() -> tuple[str, int] | None:
    """The address compose.yaml publishes, or None without Docker.

    In a container the app has to listen on every address of the container, and
    can't see which one of the computer leads there. compose.yaml decides that, so
    it also has to say it. A setting left over outside a container counts for
    nothing."""
    host, _, port = os.environ.get("REPORTIT_LOCAL_PUBLISHED", "").strip().rpartition(":")
    if not (host and port.isdecimal() and _loopback(host)) or not any(map(os.path.exists, _CONTAINER_FILES)):
        return None
    return host, int(port)


def _gateway() -> str:
    """The way out of this container, or "" if there is none."""
    found = []
    try:
        lines = Path(_ROUTES).read_text(encoding="ascii").splitlines()[1:]
    except (OSError, ValueError):
        return ""
    for line in lines:
        try:
            _, target, gateway, flags, _, _, metric, mask, *_ = line.split()
            if int(target, 16) == int(mask, 16) == 0 and int(flags, 16) & 3 == 3:    # up, and a gateway
                address = ipaddress.IPv4Address(int(gateway, 16).to_bytes(4, sys.byteorder))
                found.append((int(metric), str(address)))
        except (ValueError, OverflowError):
            continue
    return min(found)[1] if found else ""


@functools.cache
def _doors() -> tuple[str, ...]:
    """Where this computer's own requests come from, seen from the container.

    Docker sends them on from the gateway of the container's network, with its
    userland proxy (which connects from there) and without it (a rule rewrites
    the sender). Before Docker 28 a neighbour's computer can reach a port that is
    published on 127.0.0.1 as well, but arrives under its own address."""
    desktop = any(name in os.uname().release.lower() for name in _DESKTOP_SYSTEMS)
    return tuple(filter(None, (_gateway(), _DESKTOP if desktop else "")))


def check_address() -> None:
    """Stop, before the port opens, unless only this computer can reach it.
    Uvicorn is asked for the address it is about to open, because it can come from
    its command line, a setting or another program."""
    if published():
        logger.info("CatPhish answers this computer only (%s).", ", ".join(_doors()) or "no gateway found")
        return
    import uvicorn
    servers = [thing for thing in gc.get_objects() if type(thing) is uvicorn.Config]
    if servers and all(_loopback(s.host) and s.uds is None and s.fd is None for s in servers):
        return
    raise RuntimeError("CatPhish didn't start. On your own computer it may only listen on 127.0.0.1. "
                       "Start it with: uvicorn app:app --host 127.0.0.1")


# --------------------------------------------------------------------------
# Every request
# --------------------------------------------------------------------------

class Guard:
    """Lets in only this computer's own browser, on CatPhish's own pages.

    A website can point its own name at 127.0.0.1, and any page can send a request
    there. The first still says that name in Host, the second its own address in
    Origin or that it is another site in Sec-Fetch-Site. A browser never lets a
    page change any of them."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        answer = send

        async def send(message):
            # No other page may use what we answer, not even as a picture or a script.
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["Cross-Origin-Resource-Policy"] = "same-origin"
            await answer(message)

        if problem := _refusal(scope):
            if scope["type"] == "websocket":
                return await WebSocket(scope, receive, send).close(code=1008)
            return await PlainTextResponse(problem, 403, {"Cache-Control": "no-store"})(scope, receive, send)
        if _WEBSITE_ONLY.fullmatch(scope["path"]):
            # The answer any address gets that never existed.
            path = "/api/not-here" if scope["path"].startswith("/api/") else "/not-here"
            scope = {**scope, "path": path, "raw_path": path.encode()}
        return await self.app(scope, receive, send)


def _refusal(scope) -> str:
    headers = Headers(scope=scope)
    docker = published()
    client = scope["client"][0].removeprefix("::ffff:") if scope.get("client") else ""
    # The website's start script believes a proxy about who is asking. There is no
    # proxy here, so whoever says there is one could be anybody.
    if "x-forwarded-for" in headers or "forwarded" in headers or not (
            _loopback(client) or docker and client in _doors()):
        return "CatPhish only answers the computer it runs on."
    ports = {scope["server"][1]} if scope.get("server") else set()
    if docker:
        ports.add(docker[1])
    hosts = headers.getlist("host")
    name, _, port = hosts[0].partition(":") if len(hosts) == 1 else ("", "", "")
    if name.lower() not in ("127.0.0.1", "localhost") or (int(port) if re.fullmatch("[0-9]{1,5}", port) else
                                                         None if port else 80) not in ports:
        return f"Open CatPhish at http://127.0.0.1:{docker[1] if docker else min(ports, default=8000)}"
    if scope["type"] == "http" and scope["method"] in ("GET", "HEAD", "OPTIONS") and (
            headers.get("sec-fetch-mode") == "navigate" and headers.get("sec-fetch-dest", "document") == "document"):
        return ""    # a person followed a link here
    origins = headers.getlist("origin")
    if origins:
        ours = origins[0] in (f"http://{hosts[0].lower()}", f"https://{hosts[0].lower()}") and len(origins) == 1
    else:    # a program, or a browser that says so in another way
        ours = headers.get("sec-fetch-site", "none") in ("none", "same-origin")
    return "" if ours else "Use CatPhish's own page for this."
