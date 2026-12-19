"""Bound the work accepted by the single Uvicorn process on the hosted VM.

The minute window only keeps accepted requests, so even a stream of new IPs
cannot grow it beyond the server limit. Paid daily budgets live in SQLite.
"""

from __future__ import annotations

import asyncio
import os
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
_BUSY = "The scanner is busy. Please try again shortly."
_LIMIT = "Too many scans. Please wait a minute before trying again."


class WorkBudget:
    """One active scan per caller and a shared ceiling, with no waiting list."""

    def __init__(self):
        self.slots = int(os.environ.get("REPORTIT_WORK_SLOTS", "2"))
        self.per_minute = int(os.environ.get("REPORTIT_WORK_PER_MINUTE", "30"))
        self.per_caller = int(os.environ.get("REPORTIT_CALLER_PER_MINUTE", "10"))
        self._active = set()
        self._starts = deque()
        self._lock = Lock()

    def acquire(self, who):
        with self._lock:
            now = time.monotonic()
            while self._starts and self._starts[0][0] <= now - 60:
                self._starts.popleft()
            if who in self._active or len(self._active) >= self.slots:
                return _BUSY
            if (len(self._starts) >= self.per_minute or
                    sum(key == who for _, key in self._starts) >= self.per_caller):
                return _LIMIT
            self._starts.append((now, who))
            self._active.add(who)
            return None

    def release(self, who):
        with self._lock:
            self._active.remove(who)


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
        who = await self.identity(connection)
        reason = budget.acquire(who)
        if reason:
            if websocket:
                ws = WebSocket(scope, receive, send)
                await ws.accept()
                await ws.send_json({"type": "error", "message": reason})
                await ws.close(code=1013)
                return
            delay = "5" if reason == _BUSY else "60"
            response = JSONResponse({"detail": {"message": reason}}, status_code=429,
                                    headers={"Retry-After": delay, "Cache-Control": "no-store"})
            return await response(scope, receive, send)

        # This is a wire-size ceiling, independent of decoded text/image limits.
        # Content-Length alone would leave chunked requests unbounded.
        deadline = time.monotonic() + _UPLOAD_SECONDS
        total = 0
        uploaded = False

        async def bounded_receive():
            nonlocal total, uploaded
            # The deadline is for the upload only. A streamed answer keeps
            # calling receive() to watch for a disconnect, and a long scan
            # must not be cut off when the upload deadline passes.
            if uploaded:
                return await receive()
            try:
                message = await asyncio.wait_for(receive(), deadline - time.monotonic())
            except asyncio.TimeoutError:
                raise HTTPException(408, "Upload timed out.")
            total += len(message.get("body", b""))
            if total > _BODY_BYTES:
                raise HTTPException(413, "Request body is too large.")
            uploaded = message["type"] != "http.request" or not message.get("more_body", False)
            return message

        try:
            return await self.app(scope, receive if websocket else bounded_receive, send)
        finally:
            budget.release(who)


async def read_request(websocket: WebSocket):
    """A silent socket should not hold a work slot indefinitely."""
    try:
        return await asyncio.wait_for(websocket.receive_json(), timeout=10)
    except (asyncio.TimeoutError, KeyError, ValueError, RecursionError):
        await websocket.close(code=1008)
        raise WebSocketDisconnect(code=1008)
