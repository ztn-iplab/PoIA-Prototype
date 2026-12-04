"""Opt-in per-request server timing.

With POIA_SERVER_TIMING=true, every response carries a W3C ``Server-Timing``
header: ``total`` (the whole request inside the application) and the time spent
in each named part of the PoIA path:

  roots      commitment roots: Root A's read and every remote root's signed reply
  signature  verifying the WebAuthn assertion or the ZT-Authenticator signature
  nonce      atomically consuming the approved proof in the persistent store
  referent   the execution-time referent checks (before and inside the transaction)
  execute    the protected operation itself
  commit     SQLite commits, wherever they happen (durable writes reach the disk here)

Parts are exclusive: while a nested part runs, its parent's clock is paused, so
the parts of one request never overlap and ``total`` minus their sum is time in
routing, sessions, templates and everything else. Off by default: timing headers
are diagnostic and do not belong in a deployment.
"""
from __future__ import annotations

import functools
import os
import time
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Dict, List, Optional

ENABLED = os.getenv("POIA_SERVER_TIMING", "false").lower() == "true"


class _Clock:
    def __init__(self) -> None:
        self.parts: Dict[str, float] = {}
        self.stack: List[List] = []  # [name, started_at] of open parts, innermost last


_CLOCK: ContextVar[Optional[_Clock]] = ContextVar("poia_server_timing", default=None)


@contextmanager
def span(name: str):
    clock = _CLOCK.get()
    if clock is None:
        yield
        return
    now = time.perf_counter()
    if clock.stack:  # pause the enclosing part
        parent = clock.stack[-1]
        clock.parts[parent[0]] = clock.parts.get(parent[0], 0.0) + (now - parent[1]) * 1000.0
    clock.stack.append([name, now])
    try:
        yield
    finally:
        now = time.perf_counter()
        _, started = clock.stack.pop()
        clock.parts[name] = clock.parts.get(name, 0.0) + (now - started) * 1000.0
        if clock.stack:  # resume the enclosing part
            clock.stack[-1][1] = now


def timed(name: str):
    def decorate(function):
        @functools.wraps(function)
        def wrapper(*args, **kwargs):
            with span(name):
                return function(*args, **kwargs)
        return wrapper
    return decorate


class ServerTimingMiddleware:
    """Pure ASGI middleware, so the clock is visible to the endpoint whether it
    runs on the event loop or in the thread pool."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        clock = _Clock()
        token = _CLOCK.set(clock)
        started = time.perf_counter()

        async def send_with_timing(message):
            if message["type"] == "http.response.start":
                total = (time.perf_counter() - started) * 1000.0
                value = ", ".join([f"total;dur={total:.3f}"] +
                                  [f"{name};dur={ms:.3f}" for name, ms in sorted(clock.parts.items())])
                message.setdefault("headers", []).append((b"server-timing", value.encode()))
            await send(message)

        try:
            await self.app(scope, receive, send_with_timing)
        finally:
            _CLOCK.reset(token)
