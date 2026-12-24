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
        next_line = asyncio.ensure_future(reader.readline())
        try:
            for _ in range(12):
                line = await asyncio.wait_for(next_line, 8)
                if not line:
                    return
                data = json.loads(line)
                url, timeout = data["url"], data["timeout_ms"]
                until = data.get("until")
                parts = urlsplit(url)
                if (parts.scheme not in ("http", "https") or not parts.hostname
                        or type(timeout) is not int or not 0 < timeout <= 30000
                        or type(until) not in (int, float, type(None))):
                    return
                # The app asks for one visit at a time, so its next line only comes
                # during a visit when it hangs up. Then nobody waits for this page.
                next_line = asyncio.ensure_future(reader.readline())
                visit = asyncio.ensure_future(sandbox.detonate_bounded(
                    url, timeout_ms=timeout, browser=browser, profile=profiles.PROFILES[data["profile"]],
                    referer=profiles.referer_for("email") if data["email"] else "",
                    consented=data.get("consented") is True, until=until, boxes=data.get("boxes") is True))
                try:
                    await asyncio.wait({visit, next_line}, return_when=asyncio.FIRST_COMPLETED)
                    if not visit.done():
                        return
                    result = visit.result()
                finally:
                    visit.cancel()
                    await asyncio.wait({visit})
                if len(result.get("screenshot") or "") > browser_rpc.MAX_SHOT:
                    result["screenshot"], result["traps"] = None, []
                reply = json.dumps(result).encode()
                if len(reply) >= browser_rpc.MAX_REPLY:
                    return
                writer.write(reply + b"\n")
                await writer.drain()
        finally:
            next_line.cancel()


async def main():
    gate = asyncio.Lock()
    ready = asyncio.Event()

    async def warm():
        # Launch the browser once before serving so the container's first
        # real scan does not pay the cold-start cost inside its own timeout.
        try:
            async with gate:
                async with sandbox.browser_session():
                    pass
            log.info("browser warm")
        except Exception as e:
            log.warning("browser warm-up failed (%s)", type(e).__name__)
        finally:
            ready.set()

    async def serve(reader, writer):
        try:
            # The first request waits for the warm-up browser to close.
            await asyncio.wait_for(ready.wait(), 40)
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
    warm_task = asyncio.create_task(warm())
    async with await asyncio.start_server(
            egress.limited(egress.bridge), "127.0.0.1", egress.LOCAL_PORT):
        async with await asyncio.start_unix_server(
                serve, browser_rpc.SOCKET, limit=browser_rpc.MAX_REQUEST, backlog=2) as server:
            await server.serve_forever()
    _ = warm_task


if __name__ == "__main__":
    asyncio.run(main())
