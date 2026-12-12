"""SOCKS5 CONNECT only, on a private Unix socket. No HTTP parsing or TLS keys.

Chromium has no network interface outside loopback. Its local proxy socket
relays to this separate gateway. Even a compromised browser cannot select an
unchecked DNS answer, a private target, a non-web port or a UDP destination.
"""

import asyncio
import contextlib
import os
import socket
from pathlib import Path

from .public_net import public_ip

SOCKET = "/run/outbound/egress.sock"
LOCAL_PORT = 1080
_LIMIT = 32


async def _copy(reader, writer):
    remaining = 8 * 1024 * 1024
    while remaining > 0:
        chunk = await reader.read(min(65536, remaining))
        if not chunk:
            break
        remaining -= len(chunk)
        writer.write(chunk)
        await writer.drain()


async def _relay(reader, writer, upstream):
    other, remote = upstream
    tasks = [asyncio.create_task(_copy(reader, remote)), asyncio.create_task(_copy(other, writer))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        remote.close()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _connect(reader, writer):
    version, count = await reader.readexactly(2)
    if version != 5 or 0 not in await reader.readexactly(count):
        return
    writer.write(b"\x05\x00")
    version, command, reserved, kind = await reader.readexactly(4)
    if (version, command, reserved) != (5, 1, 0):
        return
    if kind == 3:
        size = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(size)).decode("ascii")
    elif kind in (1, 4):
        family, size = (socket.AF_INET, 4) if kind == 1 else (socket.AF_INET6, 16)
        host = socket.inet_ntop(family, await reader.readexactly(size))
    else:
        return
    port = int.from_bytes(await reader.readexactly(2), "big")
    try:
        ip = await asyncio.to_thread(public_ip, host, port)
        upstream = await asyncio.wait_for(asyncio.open_connection(ip, port), 6)
    except (OSError, ValueError):
        writer.write(b"\x05\x02\x00\x01" + bytes(6))
        return
    writer.write(b"\x05\x00\x00\x01" + bytes(6))
    await _relay(reader, writer, upstream)


async def bridge(reader, writer):
    await _relay(reader, writer, await asyncio.open_unix_connection(SOCKET))


def limited(handler):
    slots = asyncio.Semaphore(_LIMIT)

    async def serve(reader, writer):
        try:
            if slots.locked():
                return
            async with slots:
                with contextlib.suppress(OSError, ValueError, asyncio.IncompleteReadError):
                    await asyncio.wait_for(handler(reader, writer), 40)
        finally:
            writer.close()
    return serve


async def main():
    os.umask(0o077)
    Path(SOCKET).unlink(missing_ok=True)
    async with await asyncio.start_unix_server(limited(_connect), SOCKET) as server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
