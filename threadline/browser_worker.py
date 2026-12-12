"""One sandboxed Chromium process per batch, accepting only local socket RPC."""

import asyncio
import json
import logging
import os
from pathlib import Path
from urllib.parse import urlsplit

from . import browser_rpc, egress, profiles, sandbox

log = logging.getLogger(__name__)


async def _batch(reader, writer):
    async with sandbox.browser_session() as browser:
        writer.write(b"ready\n")
        await writer.drain()
        for _ in range(12):
            line = await asyncio.wait_for(reader.readline(), 8)
            if not line:
                return
            data = json.loads(line)
            url, timeout = data["url"], data["timeout_ms"]
            parts = urlsplit(url)
            if (parts.scheme not in ("http", "https") or not parts.hostname
                    or type(timeout) is not int or not 0 < timeout <= 30000):
                return
            result = await sandbox.detonate_bounded(
                url, timeout_ms=timeout, browser=browser, profile=profiles.PROFILES[data["profile"]],
                referer=profiles.referer_for("email") if data["email"] else "")
            if len(result.get("screenshot") or "") > 550_000:
                result["screenshot"] = None
            reply = json.dumps(result).encode()
            if len(reply) >= browser_rpc.MAX_REPLY:
                return
            writer.write(reply + b"\n")
            await writer.drain()


async def main():
    gate = asyncio.Lock()

    async def serve(reader, writer):
        try:
            # The preceding batch may still be closing its browser after
            # the app released its queue slot.
            await asyncio.wait_for(gate.acquire(), 3)
            try:
                await asyncio.wait_for(_batch(reader, writer), 65)
            finally:
                gate.release()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            # No URLs, browser output or request data in worker logs.
            log.warning("browser batch stopped (%s)", type(e).__name__)
        finally:
            writer.close()

    os.umask(0o077)
    Path(browser_rpc.SOCKET).unlink(missing_ok=True)
    async with await asyncio.start_server(
            egress.limited(egress.bridge), "127.0.0.1", egress.LOCAL_PORT):
        async with await asyncio.start_unix_server(
                serve, browser_rpc.SOCKET, limit=browser_rpc.MAX_REQUEST, backlog=2) as server:
            await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
