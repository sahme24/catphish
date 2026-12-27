"""Bound the work accepted by the single Uvicorn process on the hosted VM.

A place is taken only once a request has fully arrived. When every place is
taken, a request waits in a short line instead of being turned away. A place
is given back when the work behind it has ended, threads included.

The minute window of real work never holds more than the server limit. Paid
daily budgets live in SQLite.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import sys
import time
from array import array
from collections import OrderedDict, deque
from contextvars import ContextVar, copy_context
from hashlib import blake2b
from threading import Lock

from fastapi import HTTPException
from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse
from starlette.websockets import WebSocket, WebSocketDisconnect

_PATHS = {"/api/scan", "/api/scan/image", "/api/inbound/email", "/api/explain",
          "/api/investigate", "/api/open-link", "/api/gmail/check", "/outlook/check",
          "/ws/scan", "/ws/investigate"}
# Refused requests to one of these are counted apart, so that a few of them never keep
# their caller from a real one: people in one office share an address. After
# _MANY_REFUSED times the number of real ones a caller may ask for, it has to wait too.
_REFUSED_APART = {"/outlook/check"}
_MANY_REFUSED = 3
_BODY_BYTES = 6 * 1024 * 1024
_UPLOAD_SECONDS = 30
_SILENT_SECONDS = 5    # an upload that sends nothing for this long is dropped
_FIRST_MESSAGE_SECONDS = 10
# A phone that fell asleep or lost its signal stops reading its answer. After
# this long it no longer keeps a place.
_WRITE_SECONDS = 30
# Requests still arriving or waiting in line may hold this much memory together.
_HELD_BYTES = 75 * 1024 * 1024
# How long, and how many, may wait at the door for some of that memory. Nothing
# of their request has been read yet.
_ROOM_SECONDS = 5
_DOOR_WAITERS = 50
# Keeps the memory of turned-down requests small.
_REMEMBERED = 50_000
# Chrome stops an extension whose request has no answer after 30 seconds, so
# the extension's streamed requests leave the line before that.
_STREAM_WAIT_SECONDS = 20
# Gmail ends a tap on our button after 30 seconds, and the check needs most of those.
_GMAIL_WAIT_SECONDS = 6
_BUSY = "The scanner is busy. Please try again shortly."
_NOT_OURS = "Check it on the CatPhish website."
_LIMIT = "Too many scans. Please wait a minute before trying again."
# While our database is stuck or the disk is full. Never names the fault.
TROUBLE = "CatPhish is having trouble right now. Please try again in a few minutes."
SCAN_TROUBLE = ("CatPhish is having trouble right now. Your message wasn't saved. "
                "Please try again in a few minutes.")
_LEFT = "left"    # the caller went away while waiting; nobody reads this
logger = logging.getLogger(__name__)
_running = ContextVar("running", default=None)    # what the current request still has at work


class _Running(set):
    """The jobs a request has at work, and what to do once its real work begins."""

    def __init__(self, begin):
        super().__init__()
        self.begin = begin


def work_began():
    """The current request passed its checks. in_thread() says so by itself."""
    running = _running.get()
    if running is not None and running.begin:
        begin, running.begin = running.begin, None
        begin()


def track(job):
    """Keep the current request's place until this task or thread has ended."""
    running = _running.get()
    if running is not None:
        running.add(job)
        job.add_done_callback(running.discard)


async def in_thread(func, /, *args, **kwargs):
    """asyncio.to_thread for the work a place stands for. If the person leaves,
    the wait ends at once, but their place is kept until the thread is done."""
    work_began()
    left = False
    context = copy_context()

    def work():
        if not left:    # they may leave before a thread is free
            return context.run(func, *args, **kwargs)

    job = asyncio.get_running_loop().run_in_executor(None, work)
    track(job)
    try:
        await asyncio.wait({job})
    except asyncio.CancelledError:
        left = True
        job.add_done_callback(lambda job: job.exception())    # seen, so never logged as lost
        raise
    return job.result()


def trouble(path):
    return SCAN_TROUBLE if path in _PATHS else TROUBLE


def refusal(path, detail, status):
    """What a refused request is told. The iPhone Shortcut only reads a result's
    own fields, and without them it says the day's free scans are used up. So
    for any other reason those fields say that nothing was checked."""
    said = detail.get("message") if isinstance(detail, dict) else detail
    if path != "/api/scan" or isinstance(detail, dict) and detail.get("needs_auth"):
        return {"detail": detail}
    return {"detail": detail, "verdict_label": "Not checked", "outcome": {"advice": said},
            "verification_step": said if status in (400, 413) else
            "Wait a minute, then share the message again."}


class WorkBudget:
    """One request per caller, a shared ceiling, and a short waiting line.

    A caller goes through knock(), enter() and leave(). Between them it is in
    exactly one place: _held while its request arrives or waits, then _active.
    A second request from the same caller doesn't get past the door until the
    first has ended, so leave() can only ever give back the caller's own place.
    With a place, a request is first in _checking, until its real work begins.
    """

    def __init__(self):
        self.slots = int(os.environ.get("REPORTIT_WORK_SLOTS", "2"))
        self.per_minute = int(os.environ.get("REPORTIT_WORK_PER_MINUTE", "30"))
        self.per_caller = int(os.environ.get("REPORTIT_CALLER_PER_MINUTE", "10"))
        self.waiters = int(os.environ.get("REPORTIT_WORK_WAITERS", "20"))
        self.wait_s = float(os.environ.get("REPORTIT_WORK_WAIT_S", "45"))
        self._active = set()
        self._held = {}     # caller -> bytes its request may hold while it has no place
        self._line = []
        self._door = set()      # callers waiting for room, or for their last request to end
        self._ending = set()    # active callers who left while their work still runs
        self._checking = set()    # active callers whose real work hasn't begun
        self._starts = deque()    # (when, caller) of real work
        self._unused = OrderedDict()    # caller -> when its requests came to nothing, latest caller last
        self._lock = Lock()

    def _over_limit(self, who):
        ago = time.monotonic() - 60
        while self._starts and self._starts[0][0] <= ago:
            self._starts.popleft()
        while self._unused and next(iter(self._unused.values()))[-1] <= ago:
            self._unused.popitem(last=False)
        own = (sum(key == who for _, key in self._starts)
               + sum(when > ago for when in self._unused.get(who, ())))
        apart = sum(when > ago for when in self._unused.get((who, "apart"), ()))
        return (len(self._starts) >= self.per_minute or own >= self.per_caller
                or apart >= _MANY_REFUSED * self.per_caller)

    def _came_to_nothing(self, who):
        now = time.monotonic()
        times = [when for when in self._unused.pop(who, ()) if when > now - 60]
        self._unused[who] = array("d", [*times, now])
        if len(self._unused) > _REMEMBERED:
            self._unused.popitem(last=False)

    def _admit(self, who, size):
        with self._lock:
            if self._over_limit(who):
                return _LIMIT
            if (who in self._active or who in self._held
                    or sum(self._held.values()) + size > _HELD_BYTES):
                return _BUSY
            self._held[who] = size
            return None

    async def knock(self, who, size, wait_s):
        """Let a caller start sending a request of up to `size` bytes, or say
        why not. Without room for it, wait a little. Someone who lost their
        connection and tries again waits up to `wait_s` for their own last
        request to end."""
        if who in self._door or len(self._door) >= _DOOR_WAITERS:
            return _BUSY
        self._door.add(who)
        try:
            began = time.monotonic()
            while (reason := self._admit(who, size)) == _BUSY:
                patience = wait_s if who in self._ending else min(_ROOM_SECONDS, wait_s)
                if time.monotonic() - began >= patience:
                    break
                await asyncio.sleep(0.05)
            return reason
        finally:
            self._door.discard(who)

    def _take(self, who):
        with self._lock:
            if len(self._active) >= self.slots:
                return _BUSY
            if self._over_limit(who):
                return _LIMIT
            if len(self._starts) + len(self._checking) >= self.per_minute:
                return _BUSY    # the ones still being checked may leave room
            self._active.add(who)
            self._checking.add(who)
            self._held.pop(who, None)
            return None

    async def enter(self, who, size, wait_s, watch):
        """Take a place for a request of `size` bytes that has arrived, waiting
        in line when all are taken. Returns None, or why not. `watch()` gives a
        task that ends when the caller leaves."""
        reason = _BUSY if self._line else self._take(who)
        if reason != _BUSY:
            return reason
        with self._lock:
            self._held[who] = size
            if len(self._line) >= self.waiters or sum(self._held.values()) > _HELD_BYTES:
                return _BUSY
            self._line.append(who)
        try:
            leaving = watch()
            deadline = time.monotonic() + wait_s
            while not leaving.done():
                if self._line[0] == who and (reason := self._take(who)) is None:
                    return None
                if time.monotonic() >= deadline:
                    return reason
                await asyncio.wait({leaving}, timeout=0.1)
            return _LEFT
        finally:
            self._line.remove(who)

    def begin(self, who):
        """The caller's real work starts now."""
        with self._lock:
            self._checking.discard(who)
            self._starts.append((time.monotonic(), who))

    def leave(self, who, turned_down=False, apart=False):
        with self._lock:
            if turned_down or who in self._checking:
                self._came_to_nothing((who, "apart") if apart else who)
            self._checking.discard(who)
            self._held.pop(who, None)
            self._active.discard(who)
            self._ending.discard(who)

    def leave_after(self, who, running, apart=False):
        """leave(), once everything in `running` has ended."""
        if not running:
            return self.leave(who, apart=apart)
        self._ending.add(who)
        next(iter(running)).add_done_callback(lambda _: self.leave_after(who, running, apart))


class Attempts:
    """Lets a guest whose connection dropped try the same scan again without
    using a second free scan. The page sends the same random id with both tries.
    One reuse per id, within ten minutes of the first try, by the same caller
    and for the very same message. So it holds even when an answer was sent and
    never arrived, and nothing new is ever checked for free. One process, so
    memory is enough. Of the message only a keyed fingerprint is kept."""

    def __init__(self, seconds=600, most=1000):
        self.seconds, self.most = seconds, most
        self._tries = {}    # key -> (first try, the scan it used, None once reused)
        self._secret = os.urandom(32)
        self._lock = Lock()

    def key(self, who, attempt, *message):
        """This try at this message, or None without an id we can use."""
        if not isinstance(attempt, str) or not re.fullmatch("[A-Za-z0-9-]{16,64}", attempt):
            return None
        about = blake2b(key=self._secret, digest_size=16)
        for part in message:
            part = part if isinstance(part, bytes) else str(part).encode("utf-8", "surrogatepass")
            about.update(len(part).to_bytes(8, "big") + part)
        return who, attempt, about.digest()

    def _live(self, key):
        now = time.monotonic()
        self._tries = {k: v for k, v in self._tries.items() if now - v[0] < self.seconds}
        return self._tries.get(key, (now, None))

    def note(self, key, counted):
        """A first try used this free scan."""
        with self._lock:
            now, _ = self._live(None)
            if key and key not in self._tries and len(self._tries) < self.most:
                self._tries[key] = (now, counted)

    def waiting(self, key):
        """Whether again() would find something."""
        with self._lock:
            return self._live(key)[1] is not None

    def again(self, key):
        """The free scan this try already used, once, or None."""
        with self._lock:
            began, counted = self._live(key)
            if counted is not None:
                self._tries[key] = (began, None)
            return counted

    def forget(self, key):
        """The first try's scan was given back, so the next one counts."""
        with self._lock:
            self._tries.pop(key, None)


class WorkGuard:
    """Apply the same limits before parsing HTTP uploads and WebSocket scans."""

    def __init__(self, app, identity, switched_off=lambda path: False, not_ours=lambda connection: False):
        self.app = app
        self.identity = identity
        self.switched_off = switched_off    # an address nobody can use yet has nothing to limit
        self.not_ours = not_ours    # sent from somewhere else, so it goes no further

    async def __call__(self, scope, receive, send):
        websocket = scope["type"] == "websocket"
        if not websocket and (scope["type"] != "http" or scope["method"] != "POST"):
            return await self.app(scope, receive, send)

        connection = HTTPConnection(scope)
        path = scope["path"]
        if path not in _PATHS or self.switched_off(path):
            return await self.app(scope, receive, send)
        if self.not_ours(connection):
            if websocket:
                return await WebSocket(scope, receive, send).close(code=1008)
            return await JSONResponse(refusal(path, _NOT_OURS, 403), 403)(scope, receive, send)
        budget = connection.app.state.work_budget
        try:
            who = await self.identity(connection)
        except sqlite3.OperationalError as exc:
            logger.warning("database unavailable: %s", exc)
            return await _refuse(scope, receive, send, trouble(path), 503)
        streamed = connection.headers.get("accept") == "application/x-ndjson"
        wait_s = min(budget.wait_s, _STREAM_WAIT_SECONDS) if streamed else budget.wait_s
        if path == "/api/gmail/check":
            wait_s = min(wait_s, _GMAIL_WAIT_SECONDS)
        reserved = _BODY_BYTES if websocket else _declared(connection.headers)
        arrived = time.monotonic()
        reason = await budget.knock(who, reserved, wait_s)
        # Time spent at the door comes off the time in line.
        wait_s = max(0, wait_s - (time.monotonic() - arrived))
        if reason:
            return await _refuse(scope, receive, send, reason)
        started = None    # a receive() begun early, to notice someone leaving
        uploaded = False
        arrived_whole = turned_down = False    # turned down: answered with a no before that

        async def next_message():
            nonlocal started
            if started is None:
                return await receive()
            task, started = started, None
            return await task

        def watch():
            nonlocal started
            started = started or asyncio.ensure_future(receive())
            return started

        async def first_message():
            """The caller's one message, handed on once it has a place."""
            nonlocal uploaded, arrived_whole
            if uploaded:
                return await next_message()
            try:
                message = await asyncio.wait_for(receive(), _FIRST_MESSAGE_SECONDS)
            except asyncio.TimeoutError:
                return await hang_up(1008)
            if message["type"] != "websocket.receive":
                return message
            uploaded = arrived_whole = True
            # A string can take more memory than the bytes it arrived as.
            size = sys.getsizeof(message.get("text") or message.get("bytes") or b"")
            reason = await budget.enter(who, size, wait_s, watch)
            if reason is None:
                return message
            if reason == _LEFT:
                message = await next_message()
                # Nothing more should come before the answer.
                return message if message["type"] == "websocket.disconnect" else await hang_up(1008)
            await send({"type": "websocket.send",
                        "text": json.dumps({"type": "error", "message": reason})})
            return await hang_up(1013)

        async def hang_up(code):
            nonlocal uploaded
            uploaded = True
            await send({"type": "websocket.close", "code": code})
            return {"type": "websocket.disconnect", "code": code}

        # This is a wire-size ceiling, independent of decoded text/image limits.
        # Content-Length alone would leave chunked requests unbounded.
        deadline = time.monotonic() + _UPLOAD_SECONDS
        total = 0

        async def bounded_receive():
            nonlocal total, uploaded, arrived_whole
            # The deadline is for the upload only. A streamed answer keeps
            # calling receive() to watch for a disconnect, and a long scan
            # must not be cut off when the upload deadline passes.
            if uploaded:
                return await next_message()
            try:
                message = await asyncio.wait_for(
                    receive(), min(_SILENT_SECONDS, deadline - time.monotonic()))
            except asyncio.TimeoutError:
                raise HTTPException(408, "Upload timed out.", headers={"Connection": "close"})
            total += len(message.get("body", b""))
            # Never more than was set aside, whatever Content-Length said.
            if total > reserved:
                raise HTTPException(413, "Request body is too large.")
            if message["type"] != "http.request":
                uploaded = True
            elif not message.get("more_body", False):
                uploaded = arrived_whole = True
                reason = await budget.enter(who, total, wait_s, watch)
                if reason == _LEFT:
                    return await next_message()
                if reason:
                    raise HTTPException(429, {"message": reason}, headers=_retry_headers(reason))
            return message

        stalled = False

        async def bounded_send(message):
            nonlocal stalled, turned_down
            if not arrived_whole and (message["type"] == "websocket.close" or
                                      400 <= message.get("status", 0) < 500):
                turned_down = True
            try:
                await asyncio.wait_for(send(message), _WRITE_SECONDS)
            except TimeoutError:
                stalled = True
                raise    # an OSError, which is how a closed connection looks

        running = _Running(lambda: budget.begin(who))
        token = _running.set(running)
        try:
            return await self.app(scope, first_message if websocket else bounded_receive, bounded_send)
        except Exception:
            if not stalled:
                raise
            logger.info("an answer was given up: nobody was reading it")
        finally:
            _running.reset(token)
            if started is not None:
                started.cancel()
            if turned_down:
                budget.leave(who, turned_down=True, apart=path in _REFUSED_APART)
            else:
                budget.leave_after(who, running, path in _REFUSED_APART)


def _declared(headers):
    """How much memory to set aside for a request that is about to arrive."""
    length = headers.get("content-length", "")
    if "transfer-encoding" in headers or not (length.isascii() and length.isdigit()):
        return _BODY_BYTES
    return min(int(length[:20]), _BODY_BYTES)


def _retry_headers(reason):
    return {"Retry-After": "5" if reason == _BUSY else "60", "Cache-Control": "no-store"}


async def _refuse(scope, receive, send, reason, status=429):
    """Say why a request can't start, the way its caller can read it."""
    if scope["type"] == "websocket":
        ws = WebSocket(scope, receive, send)
        await ws.accept()
        await ws.send_json({"type": "error", "message": reason})
        return await ws.close(code=1013)
    response = JSONResponse(refusal(scope["path"], {"message": reason}, status), status_code=status,
                            headers=_retry_headers(reason))
    return await response(scope, receive, send)


async def read_request(websocket: WebSocket):
    """A silent socket should not hold a work slot indefinitely."""
    try:
        # WorkGuard times the silence itself. The rest is time spent in line.
        return await asyncio.wait_for(websocket.receive_json(),
                                      timeout=_FIRST_MESSAGE_SECONDS + 5
                                      + websocket.app.state.work_budget.wait_s)
    except (asyncio.TimeoutError, KeyError, ValueError, RecursionError):
        await websocket.close(code=1008)
        raise WebSocketDisconnect(code=1008)
