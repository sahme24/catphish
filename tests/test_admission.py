"""WorkGuard's upload deadline must cover the upload, not the streamed answer."""
import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.responses import StreamingResponse

from threadline import admission


def _guarded(app):
    return admission.WorkGuard(app, identity=lambda conn: _who())


async def _who():
    return "caller"


def _scope():
    budget = admission.WorkBudget()
    return {"type": "http", "method": "POST", "path": "/api/scan", "headers": [],
            "query_string": b"", "app": SimpleNamespace(state=SimpleNamespace(work_budget=budget))}


async def _run(app, body_chunks, wait=None):
    """Send the body, then stay connected until the response ends, like a browser."""
    queue = list(body_chunks)
    finished = asyncio.Event()
    sent = []

    async def receive():
        if queue:
            return queue.pop(0)
        await finished.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.body" and not message.get("more_body"):
            finished.set()

    await asyncio.wait_for(_guarded(app)(_scope(), receive, send), wait or 5)
    return sent


def test_streamed_answer_outlives_the_upload_deadline(monkeypatch):
    # A long scan streams for longer than the upload deadline. On 2026-12-19
    # the deadline kept running after the body arrived, and Starlette's
    # disconnect watcher hit it 30 s in, so every long scan was cut off.
    monkeypatch.setattr(admission, "_UPLOAD_SECONDS", 0.2)

    async def events():
        yield b'{"type":"ai_started"}\n'
        await asyncio.sleep(0.6)
        yield b'{"type":"scan_complete"}\n'

    async def app(scope, receive, send):
        message = await receive()
        assert message["body"] == b"{}"
        await StreamingResponse(events(), media_type="application/x-ndjson")(scope, receive, send)

    sent = asyncio.run(_run(app, [{"type": "http.request", "body": b"{}", "more_body": False}]))
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    assert sent[0]["status"] == 200
    assert body.endswith(b'{"type":"scan_complete"}\n')


def test_slow_upload_still_times_out(monkeypatch):
    monkeypatch.setattr(admission, "_UPLOAD_SECONDS", 0.1)

    async def app(scope, receive, send):
        while (await receive()).get("more_body"):
            pass

    async def go():
        guard = _guarded(app)
        await guard(_scope(), _slow_receive([{"type": "http.request", "body": b"x", "more_body": True}]),
                    lambda message: asyncio.sleep(0))

    with pytest.raises(HTTPException) as caught:
        asyncio.run(go())
    assert caught.value.status_code == 408


def _slow_receive(first):
    queue = list(first)

    async def receive():
        if queue:
            return queue.pop(0)
        await asyncio.sleep(5)
        return {"type": "http.disconnect"}
    return receive
