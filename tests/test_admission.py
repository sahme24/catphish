"""WorkGuard's upload deadline must cover the upload, not the streamed answer."""
import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor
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
    return await budget.knock(who, size, 0) or await budget.enter(who, size, wait_s, watch)


def _is_empty(budget):
    return not (budget._active or budget._held or budget._line or budget._door
                or budget._ending)


def test_a_caller_that_has_sent_nothing_does_not_keep_others_out(monkeypatch):
    budget = _budget(monkeypatch, SLOTS=1)

    async def go():
        assert await budget.knock("quiet", 100, 0) is None
        assert await budget.knock("quiet", 100, 0) == admission._BUSY    # one at a time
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
        assert await budget.knock("arriving", admission._BODY_BYTES, 0) is None
        assert await budget.knock("one too many", 1, 0) == admission._BUSY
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


# ---- room for what a request says it will send ------------------------------

def _guard_scope(budget, who, kind="http", **headers):
    return {"type": kind, "method": "POST", "path": "/ws/scan" if kind == "websocket" else "/api/scan",
            "headers": [(k.replace("_", "-").encode(), str(v).encode()) for k, v in headers.items()],
            "query_string": b"", "who": who,
            "app": SimpleNamespace(state=SimpleNamespace(work_budget=budget))}


async def _named(connection):
    return connection.scope["who"]


async def _read_all(scope, receive, send):
    while (await receive()).get("more_body"):
        pass
    await send({"type": "http.response.start", "status": 200, "headers": []})


async def _until(true, seconds=3):
    end = asyncio.get_running_loop().time() + seconds
    while not true():
        assert asyncio.get_running_loop().time() < end
        await asyncio.sleep(0.01)


def _unfinished(guard, budget, who, kind="http", **headers):
    """Someone who starts a request and then sends nothing more."""
    first = [] if kind == "websocket" else [
        {"type": "http.request", "body": b"x", "more_body": True}]
    return asyncio.create_task(guard(_guard_scope(budget, who, kind, **headers),
                                     _slow_receive(first), lambda message: asyncio.sleep(0)))


async def _one_scan(guard, budget, who):
    sent = []

    async def send(message):
        sent.append(message)

    await guard(_guard_scope(budget, who, content_length=2),
                _slow_receive([{"type": "http.request", "body": b"{}", "more_body": False}]), send)
    return sent[0]["status"]


def test_small_unfinished_uploads_leave_room_for_everyone_else(monkeypatch):
    budget = _budget(monkeypatch)

    async def go():
        guard = admission.WorkGuard(_read_all, identity=_named)
        stuck = [_unfinished(guard, budget, f"slow{n}", content_length=2000) for n in range(40)]
        await _until(lambda: len(budget._held) == 40)
        assert sum(budget._held.values()) == 40 * 2000
        assert await asyncio.wait_for(_one_scan(guard, budget, "person"), 1) == 200
        for task in stuck:
            task.cancel()
        await asyncio.gather(*stuck, return_exceptions=True)
        assert _is_empty(budget)

    asyncio.run(go())


@pytest.mark.parametrize("kind,headers", [
    ("http", {}),    # chunked, or no length at all
    ("http", {"content_length": 10, "transfer_encoding": "chunked"}),
    ("http", {"content_length": "9" * 30}),
    ("http", {"content_length": "-5"}),
    ("websocket", {"content_length": 1})])
def test_the_memory_ceiling_holds_when_the_size_is_unknown(monkeypatch, kind, headers):
    budget = _budget(monkeypatch)
    monkeypatch.setattr(admission, "_ROOM_SECONDS", 0.1)
    room = admission._HELD_BYTES // admission._BODY_BYTES

    async def app(scope, receive, send):
        await receive()

    async def go():
        guard = admission.WorkGuard(app if kind == "websocket" else _read_all, identity=_named)
        tasks = [_unfinished(guard, budget, f"big{n}", kind, **headers) for n in range(room + 3)]
        await _until(lambda: len(budget._held) == room and not budget._door)
        assert sum(budget._held.values()) == room * admission._BODY_BYTES <= admission._HELD_BYTES
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        assert _is_empty(budget)

    asyncio.run(go())


def test_a_body_larger_than_it_said_is_cut_off(monkeypatch):
    budget = _budget(monkeypatch)

    async def go():
        guard = admission.WorkGuard(_read_all, identity=_named)
        with pytest.raises(HTTPException) as caught:
            await guard(_guard_scope(budget, "liar", content_length=10),
                        _slow_receive([{"type": "http.request", "body": b"x" * 11, "more_body": True}]),
                        lambda message: asyncio.sleep(0))
        assert caught.value.status_code == 413 and _is_empty(budget)

    asyncio.run(go())


def test_a_request_waits_a_moment_for_room(monkeypatch):
    budget = _budget(monkeypatch)
    monkeypatch.setattr(admission, "_HELD_BYTES", admission._BODY_BYTES)

    async def go():
        guard = admission.WorkGuard(_read_all, identity=_named)
        big = _unfinished(guard, budget, "big")
        await _until(lambda: budget._held)
        person = asyncio.create_task(_one_scan(guard, budget, "person"))
        await _until(lambda: budget._door == {"person"})
        # Their second tab doesn't get a second spot at the door.
        assert await budget.knock("person", 1, 5) == admission._BUSY
        big.cancel()
        assert await asyncio.wait_for(person, 2) == 200
        assert _is_empty(budget)

    asyncio.run(go())


def test_the_wait_for_room_is_short_and_the_door_is_not_a_crowd(monkeypatch):
    budget = _budget(monkeypatch)
    monkeypatch.setattr(admission, "_HELD_BYTES", 0)
    monkeypatch.setattr(admission, "_ROOM_SECONDS", 0.2)
    monkeypatch.setattr(admission, "_DOOR_WAITERS", 1)

    async def go():
        first = asyncio.create_task(budget.knock("first", 1, 45))
        await _until(lambda: budget._door)
        assert await budget.knock("second", 1, 45) == admission._BUSY
        assert await asyncio.wait_for(first, 2) == admission._BUSY
        assert _is_empty(budget)

    asyncio.run(go())


def test_an_upload_that_goes_quiet_is_dropped(monkeypatch):
    budget = _budget(monkeypatch)
    assert admission._SILENT_SECONDS == 5
    monkeypatch.setattr(admission, "_SILENT_SECONDS", 0.1)

    async def go():
        guard = admission.WorkGuard(_read_all, identity=_named)
        with pytest.raises(HTTPException) as caught:
            await asyncio.wait_for(_unfinished(guard, budget, "quiet", content_length=2000), 2)
        assert caught.value.status_code == 408 and _is_empty(budget)

    asyncio.run(go())


@pytest.mark.parametrize("kind", ["http", "websocket"])
def test_an_answer_nobody_reads_gives_its_place_back(monkeypatch, kind):
    budget = _budget(monkeypatch, SLOTS=1)
    assert admission._WRITE_SECONDS == 30
    monkeypatch.setattr(admission, "_WRITE_SECONDS", 0.1)
    ended = []

    async def app(scope, receive, send):
        await receive()
        try:
            await send({"type": "http.response.start", "status": 200, "headers": []})
        finally:
            ended.append(1)

    async def go():
        guard = admission.WorkGuard(app, identity=_named)
        body = {"type": f"{kind}.{'receive' if kind == 'websocket' else 'request'}", "body": b"{}", "text": "{}",
                "more_body": False}
        await asyncio.wait_for(guard(_guard_scope(budget, "asleep", kind, content_length=2),
                                     _slow_receive([body]), lambda message: asyncio.sleep(30)), 3)
        assert ended and _is_empty(budget)

    asyncio.run(go())


def test_a_real_failure_is_not_taken_for_a_lost_reader(monkeypatch):
    budget = _budget(monkeypatch)

    async def app(scope, receive, send):
        await receive()
        raise TimeoutError

    async def go():
        body = {"type": "http.request", "body": b"{}", "more_body": False}
        with pytest.raises(TimeoutError):
            await admission.WorkGuard(app, identity=_named)(
                _guard_scope(budget, "person", content_length=2), _slow_receive([body]),
                lambda message: asyncio.sleep(0))

    asyncio.run(go())


# ---- a place is kept until the work behind it has ended ---------------------

def test_a_place_is_kept_until_its_thread_ends(monkeypatch):
    budget = _budget(monkeypatch, SLOTS=1)
    working, finish = threading.Event(), threading.Event()

    def work():
        working.set()
        finish.wait(20)

    async def app(scope, receive, send):
        await receive()
        await admission.in_thread(work)

    async def go():
        guard = admission.WorkGuard(app, identity=_named)
        body = [{"type": "http.request", "body": b"{}", "more_body": False}]
        request = asyncio.create_task(guard(_guard_scope(budget, "person", content_length=2),
                                            _slow_receive(body), None))
        assert await asyncio.to_thread(working.wait, 10)
        request.cancel()
        await asyncio.gather(request, return_exceptions=True)
        assert request.cancelled() and budget._active == {"person"}
        assert await _arrive(budget, "someone else", wait_s=0) == admission._BUSY
        budget.leave("someone else")
        # Trying again waits for that work, longer than others wait for room.
        monkeypatch.setattr(admission, "_ROOM_SECONDS", 0)
        again = asyncio.create_task(budget.knock("person", 100, 5))
        await asyncio.sleep(0.2)
        assert not again.done()
        finish.set()
        assert await asyncio.wait_for(again, 2) is None
        budget.leave("person")
        assert _is_empty(budget)

    asyncio.run(go())


def test_work_that_had_not_started_never_does(monkeypatch):
    ran, busy, finish = [], threading.Event(), threading.Event()

    async def go():
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(1))
        first = loop.run_in_executor(None, lambda: (busy.set(), finish.wait(20)))
        assert await loop.run_in_executor(ThreadPoolExecutor(1), busy.wait, 10)
        queued = asyncio.create_task(admission.in_thread(ran.append, 1))
        await asyncio.sleep(0)
        queued.cancel()
        await asyncio.gather(queued, return_exceptions=True)
        finish.set()
        await first
        await asyncio.to_thread(lambda: None)

    asyncio.run(go())
    assert ran == []


# ---- trying the same scan again ---------------------------------------------

ID = "3f0c2a9e-7b1d-4c55"


def test_a_try_can_be_repeated_once_for_the_same_message():
    tries = admission.Attempts()
    first = tries.key("me", ID, "sms", "", "Lunch at noon?")
    assert tries.again(first) is None and not tries.waiting(first)
    tries.note(first, (4, 1))
    for other in (tries.key("someone else", ID, "sms", "", "Lunch at noon?"),
                  tries.key("me", ID[::-1], "sms", "", "Lunch at noon?"),
                  tries.key("me", ID, "sms", "", "Lunch at one?"),
                  tries.key("me", ID, "sms", "Lunch", " at noon?")):
        assert tries.again(other) is None
    assert tries.waiting(first) and tries.again(tries.key("me", ID, "sms", "", "Lunch at noon?")) == (4, 1)
    assert not tries.waiting(first) and tries.again(first) is None
    tries.note(first, (3, 2))
    assert tries.again(first) is None    # so a third try can't be repeated either


def test_a_scan_given_back_is_not_repeated_for_free():
    tries = admission.Attempts()
    key = tries.key("me", ID, b"a picture")
    tries.note(key, (4, 1))
    tries.forget(key)
    assert tries.again(key) is None
    tries.forget(None)


@pytest.mark.parametrize("attempt", [None, 7, "short", "x" * 65, "has a space 12345", ID + "\n", [ID]])
def test_other_ids_are_ignored(attempt):
    tries = admission.Attempts()
    assert tries.key("me", attempt, "words") is None
    tries.note(None, (4, 1))
    assert tries.again(None) is None and not tries.waiting(None) and not tries._tries


def test_tries_are_forgotten_and_never_hold_the_message(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(admission.time, "monotonic", lambda: now[0])
    tries = admission.Attempts(most=2)
    keys = [tries.key(who, ID, "My private words \ud800") for who in ("a", "b", "c")]
    for key in keys:
        tries.note(key, (4, 1))
    assert len(tries._tries) == 2 and "private" not in repr(tries._tries)
    now[0] += 599
    assert tries.waiting(keys[0])
    now[0] += 2
    assert tries.again(keys[0]) is None and not tries._tries
