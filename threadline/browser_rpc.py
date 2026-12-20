"""Small, bounded JSON protocol over a private Unix socket, one batch per client."""

import asyncio
import base64
import json
from contextlib import asynccontextmanager

from . import profiles

MAX_REPLY = 750_000
MAX_REQUEST = 32_768
SOCKET = "/run/catphish/browser.sock"


def _check_result(result, url, template):
    """Treat worker replies as untrusted. Never deserialize objects or code."""
    if type(result) is not dict or result.keys() != template.keys() or result["url"] != url:
        raise ValueError("wrong result schema")
    for key, default in template.items():
        v = result[key]
        if key == "screenshot":
            if v is not None and (type(v) is not str or len(v) > 550_000):
                raise ValueError("invalid screenshot")
            if v is not None and not base64.b64decode(v, validate=True).startswith(b"\xff\xd8\xff"):
                raise ValueError("invalid JPEG")
        elif key in ("status", "text_length", "sized_iframe_count"):
            if v is not None and type(v) is not int:
                raise ValueError("invalid number")
        elif type(v) is not type(default):
            raise ValueError("invalid field")
        elif type(v) is list:
            if len(v) > 64:
                raise ValueError("oversized list")
            for item in v:
                if key == "redirects":
                    if (type(item) is not dict or set(item) != {"from", "to", "status"}
                            or type(item["status"]) is not int
                            or type(item["from"]) is not str or type(item["to"]) is not str):
                        raise ValueError("invalid redirect")
                elif type(item) is not str:
                    raise ValueError("invalid list")
    return result


class BrowserClient:
    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.lock = asyncio.Lock()

    async def visit(self, url, timeout_ms, profile, referer, template, consented=False,
                    until=None):
        payload = json.dumps({"url": url, "timeout_ms": timeout_ms, "profile": profile.name,
                              "email": referer == profiles.referer_for("email"),
                              "consented": consented is True, "until": until}).encode()
        if len(payload) >= MAX_REQUEST:
            raise ValueError("oversized URL")
        async with self.lock:
            if self.writer.is_closing():
                raise ConnectionError("worker unavailable")
            try:
                self.writer.write(payload + b"\n")
                await self.writer.drain()
                reply = await asyncio.wait_for(self.reader.readline(), timeout_ms / 1000 + 20)
                return _check_result(json.loads(reply), url, template)
            except (Exception, asyncio.CancelledError):
                # An interrupted request cannot leave a stale reply for the next link.
                self.writer.close()
                raise


@asynccontextmanager
async def connect(path):
    reader, writer = await asyncio.wait_for(
        asyncio.open_unix_connection(path, limit=MAX_REPLY), 3)
    try:
        if await asyncio.wait_for(reader.readline(), 25) != b"ready\n":
            raise ConnectionError("browser unavailable")
        yield BrowserClient(reader, writer)
    finally:
        writer.close()
