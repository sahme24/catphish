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


# ---- a place is taken when the request has arrived, and a short line forms ----

def _budget(monkeypatch, **settings):
    for name, value in settings.items():
        monkeypatch.setenv("REPORTIT_WORK_" + name, str(value))
    return admission.WorkBudget()


def _nobody_leaves():
    return asyncio.get_running_loop().create_future()


async def _arrive(budget, who, size=100, wait_s=5, watch=_nobody_leaves):
    return budget.knock(who) or await budget.enter(who, size, wait_s, watch)


def _is_empty(budget):
    return not budget._active and not budget._held and not budget._line


def test_a_caller_that_has_sent_nothing_does_not_keep_others_out(monkeypatch):
    budget = _budget(monkeypatch, SLOTS=1)

    async def go():
        assert budget.knock("quiet") is None
        assert budget.knock("quiet") == admission._BUSY    # one at a time
        assert await _arrive(budget, "person") is None
        budget.leave("person")
        budget.leave("quiet")
        assert _is_empty(budget)

    asyncio.run(go())


def test_people_wait_in_line_in_order(monkeypatch):
    budget = _budget(monkeypatch, SLOTS=1, WAITERS=2)

    async def go():
        assert await _arrive(budget, "first") is None
        second = asyncio.create_task(_arrive(budget, "second"))
        await asyncio.sleep(0)
        third = asyncio.create_task(_arrive(budget, "third"))
        await asyncio.sleep(0)
        assert await _arrive(budget, "fourth") == admission._BUSY    # the line is full
        budget.leave("fourth")
        budget.leave("first")
        assert await second is None and not third.done()
        budget.leave("second")
        assert await third is None
        budget.leave("third")
        assert _is_empty(budget)

    asyncio.run(go())


def test_waiting_ends_with_the_usual_words(monkeypatch):
    budget = _budget(monkeypatch, SLOTS=1)

    async def go():
        assert await _arrive(budget, "first") is None
        assert await _arrive(budget, "second", wait_s=0.1) == admission._BUSY
        budget.leave("second")
        assert budget._active == {"first"} and not budget._held and not budget._line

    asyncio.run(go())


def test_someone_who_leaves_the_line_gives_their_spot_back(monkeypatch):
    budget = _budget(monkeypatch, SLOTS=1)

    async def go():
        assert await _arrive(budget, "first") is None
        gone = _nobody_leaves()
        second = asyncio.create_task(_arrive(budget, "second", watch=lambda: gone))
        third = asyncio.create_task(_arrive(budget, "third"))
        fourth = asyncio.create_task(_arrive(budget, "fourth"))
        await asyncio.sleep(0.05)
        gone.set_result(None)
        fourth.cancel()    # a server that is stopping
        assert await second == admission._LEFT
        await asyncio.gather(fourth, return_exceptions=True)
        budget.leave("second")
        budget.leave("fourth")
        assert budget._line == ["third"]
        budget.leave("first")
        assert await third is None
        budget.leave("third")
        assert _is_empty(budget)

    asyncio.run(go())


def test_waiting_requests_share_a_memory_ceiling(monkeypatch):
    budget = _budget(monkeypatch, SLOTS=1)
    monkeypatch.setattr(admission, "_HELD_BYTES", 2 * admission._BODY_BYTES)

    async def go():
        assert await _arrive(budget, "first") is None
        big = asyncio.create_task(_arrive(budget, "big", size=admission._BODY_BYTES))
        await asyncio.sleep(0.05)
        assert budget.knock("arriving") is None
        assert budget.knock("one too many") == admission._BUSY
        # What arrived turned out larger than what was set aside for it.
        assert await budget.enter("arriving", 2 * admission._BODY_BYTES, 5,
                                  _nobody_leaves) == admission._BUSY
        budget.leave("arriving")
        budget.leave("first")
        assert await big is None

    asyncio.run(go())


def _slow_app(started, finish):
    async def app(scope, receive, send):
        message = await receive()
        if message["type"] == "http.disconnect":
            return
        started.append(scope["path"])
        await finish.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"done"})
    return app


@pytest.mark.parametrize("ending", ["finishes", "leaves in line", "fails", "sends too much"])
def test_every_place_is_given_back(monkeypatch, ending):
    budget = _budget(monkeypatch, SLOTS=1)
    if ending == "sends too much":
        monkeypatch.setattr(admission, "_BODY_BYTES", 1)

    async def go():
        started, finish = [], asyncio.Event()

        async def failing(scope, receive, send):
            await receive()
            raise ValueError

        guard = admission.WorkGuard(failing if ending == "fails" else _slow_app(started, finish),
                                    identity=lambda conn: _who())
        messages = [{"type": "http.request", "body": b"{}", "more_body": False}]
        if ending == "leaves in line":
            assert await _arrive(budget, "someone else") is None
            messages.append({"type": "http.disconnect"})
        elif ending == "finishes":
            finish.set()
        scope = {**_scope(), "app": SimpleNamespace(state=SimpleNamespace(work_budget=budget))}
        try:
            await asyncio.wait_for(
                guard(scope, _slow_receive(messages), lambda message: asyncio.sleep(0)), 3)
        except (ValueError, HTTPException):
            assert ending in ("fails", "sends too much")
        assert started == (["/api/scan"] if ending == "finishes" else [])
        budget.leave("someone else")
        assert _is_empty(budget)

    asyncio.run(go())
