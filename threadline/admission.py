"""Bound the work accepted by the single Uvicorn process on the hosted VM.

A place is taken only once a request has fully arrived. When every place is
taken, a request waits in a short line instead of being turned away.

The minute window only keeps accepted requests, so even a stream of new IPs
cannot grow it beyond the server limit. Paid daily budgets live in SQLite.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
import sys
import time
from collections import deque
from threading import Lock

from fastapi import HTTPException
from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse
from starlette.websockets import WebSocket, WebSocketDisconnect

_PATHS = {"/api/scan", "/api/scan/image", "/api/inbound/email", "/api/explain",
          "/api/investigate", "/api/open-link", "/ws/scan", "/ws/investigate"}
_BODY_BYTES = 6 * 1024 * 1024
_UPLOAD_SECONDS = 30
_FIRST_MESSAGE_SECONDS = 10
# Requests still arriving or waiting in line may hold this much memory together.
_HELD_BYTES = 75 * 1024 * 1024
# Chrome stops an extension whose request has no answer after 30 seconds, so
# the extension's streamed requests leave the line before that.
_STREAM_WAIT_SECONDS = 20
_BUSY = "The scanner is busy. Please try again shortly."
_LIMIT = "Too many scans. Please wait a minute before trying again."
# While our database is stuck or the disk is full. Never names the fault.
TROUBLE = "CatPhish is having trouble right now. Please try again in a few minutes."
SCAN_TROUBLE = ("CatPhish is having trouble right now. Your message wasn't saved. "
                "Please try again in a few minutes.")
_LEFT = "left"    # the caller went away while waiting; nobody reads this
logger = logging.getLogger(__name__)


def trouble(path):
    return SCAN_TROUBLE if path in _PATHS else TROUBLE


class WorkBudget:
    """One request per caller, a shared ceiling, and a short waiting line.

    A caller goes through knock(), enter() and leave(). Between them it is in
    exactly one place: _held while its request arrives or waits, then _active.
    A second request from the same caller is refused at the door, so leave()
    can only ever give back the caller's own place.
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
        self._starts = deque()
        self._lock = Lock()

    def _over_limit(self, who):
        now = time.monotonic()
        while self._starts and self._starts[0][0] <= now - 60:
            self._starts.popleft()
        return (len(self._starts) >= self.per_minute or
                sum(key == who for _, key in self._starts) >= self.per_caller)

    def knock(self, who):
        """Let a caller start sending its request, or say why not."""
        with self._lock:
            if (who in self._active or who in self._held
                    or sum(self._held.values()) + _BODY_BYTES > _HELD_BYTES):
                return _BUSY
            if self._over_limit(who):
                return _LIMIT
            self._held[who] = _BODY_BYTES
            return None

    def _take(self, who):
        with self._lock:
            if len(self._active) >= self.slots:
                return _BUSY
            if self._over_limit(who):
                return _LIMIT
            self._starts.append((time.monotonic(), who))
            self._active.add(who)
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

    def leave(self, who):
        with self._lock:
            self._held.pop(who, None)
            self._active.discard(who)


class WorkGuard:
    """Apply the same limits before parsing HTTP uploads and WebSocket scans."""

    def __init__(self, app, identity):
        self.app = app
        self.identity = identity

    async def __call__(self, scope, receive, send):
        websocket = scope["type"] == "websocket"
        if not websocket and (scope["type"] != "http" or scope["method"] != "POST"):
            return await self.app(scope, receive, send)

        connection = HTTPConnection(scope)
        path = scope["path"]
        if path not in _PATHS:
            return await self.app(scope, receive, send)
        budget = connection.app.state.work_budget
        try:
            who = await self.identity(connection)
        except sqlite3.OperationalError as exc:
            logger.warning("database unavailable: %s", exc)
            return await _refuse(scope, receive, send, trouble(path), 503)
        reason = budget.knock(who)
        if reason:
            return await _refuse(scope, receive, send, reason)
        started = None    # a receive() begun early, to notice someone leaving
        uploaded = False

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
            nonlocal uploaded
            if uploaded:
                return await next_message()
            try:
                message = await asyncio.wait_for(receive(), _FIRST_MESSAGE_SECONDS)
            except asyncio.TimeoutError:
                return await hang_up(1008)
            if message["type"] != "websocket.receive":
                return message
            uploaded = True
            # A string can take more memory than the bytes it arrived as.
            size = sys.getsizeof(message.get("text") or message.get("bytes") or b"")
            reason = await budget.enter(who, size, budget.wait_s, watch)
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
            nonlocal total, uploaded
            # The deadline is for the upload only. A streamed answer keeps
            # calling receive() to watch for a disconnect, and a long scan
            # must not be cut off when the upload deadline passes.
            if uploaded:
                return await next_message()
            try:
                message = await asyncio.wait_for(receive(), deadline - time.monotonic())
            except asyncio.TimeoutError:
                raise HTTPException(408, "Upload timed out.")
            total += len(message.get("body", b""))
            if total > _BODY_BYTES:
                raise HTTPException(413, "Request body is too large.")
            if message["type"] != "http.request":
                uploaded = True
            elif not message.get("more_body", False):
                uploaded = True
                streamed = connection.headers.get("accept") == "application/x-ndjson"
                wait_s = min(budget.wait_s, _STREAM_WAIT_SECONDS) if streamed else budget.wait_s
                reason = await budget.enter(who, total, wait_s, watch)
                if reason == _LEFT:
                    return await next_message()
                if reason:
                    raise HTTPException(429, {"message": reason}, headers=_retry_headers(reason))
            return message

        try:
            return await self.app(scope, first_message if websocket else bounded_receive, send)
        finally:
            if started is not None:
                started.cancel()
            budget.leave(who)


def _retry_headers(reason):
    return {"Retry-After": "5" if reason == _BUSY else "60", "Cache-Control": "no-store"}


async def _refuse(scope, receive, send, reason, status=429):
    """Say why a request can't start, the way its caller can read it."""
    if scope["type"] == "websocket":
        ws = WebSocket(scope, receive, send)
        await ws.accept()
        await ws.send_json({"type": "error", "message": reason})
        return await ws.close(code=1013)
    response = JSONResponse({"detail": {"message": reason}}, status_code=status,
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
