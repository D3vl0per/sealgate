# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Pure-ASGI admission control and streaming body limits, plus the shared JSON error writer.

Admission (a semaphore of ``max_concurrent`` with at most ``queue`` waiters) runs before
any body byte is read, so a rejected client never uploads. The body limiter counts bytes
as they stream and never trusts ``Content-Length`` alone. It also hashes them; with
``check_digest`` a request ``Content-Digest`` must equal the sha-256 of the bytes read
(400 ``request_digest_mismatch`` as soon as the last byte arrives, before any work starts).
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import anyio


async def send_error(
    send: Any, status: int, code: str, message: str, headers: Iterable[tuple[bytes, bytes]] = ()
) -> None:
    """Send ``{"error": {"code", "message"}}``. Messages are fixed texts, never request content."""
    body = json.dumps({"error": {"code": code, "message": message}}).encode()
    head = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), *headers]
    await send({"type": "http.response.start", "status": status, "headers": head})
    await send({"type": "http.response.body", "body": body})


def route_path(scope: dict[str, Any]) -> str:
    """The request path without the ``root_path`` prefix."""
    path: str = scope.get("path", "")
    root: str = scope.get("root_path", "")
    if root and path.startswith(root):
        return path[len(root) :] or "/"
    return path


def is_upload_route(method: str, path: str) -> bool:
    """Routes that take document uploads and run the sandbox: they are admission-controlled."""
    if method != "POST":
        return False
    return path == "/v1/verify" or (
        path.startswith("/v1/templates/") and path.endswith(("/induce", "/learn"))
    )


@dataclass
class AdmissionState:
    """Live admission counters, read by the metrics gauges. ``inflight`` holds a slot; ``waiting`` queues."""

    inflight: int = 0
    waiting: int = 0


class AdmissionMiddleware:
    """At most ``max_concurrent`` upload requests run; ``queue`` more may wait; others get 503.

    A running request gets ``timeout_s`` from the moment it holds a slot (upload included).
    When that passes before a response started, the request is cancelled (which stops and
    reaps its sandbox worker) and 504 goes out; either way the slot is released.
    """

    def __init__(
        self, app: Any, max_concurrent: int, queue: int, timeout_s: float, state: AdmissionState | None = None
    ) -> None:
        self.app = app
        self.state = state or AdmissionState()
        self.queue = queue
        self.timeout_s = timeout_s
        self._sem = anyio.Semaphore(max_concurrent)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or not is_upload_route(scope["method"], route_path(scope)):
            await self.app(scope, receive, send)
            return
        # Single event loop: the check and the increment run without a checkpoint between them.
        if self._sem.value == 0 and self.state.waiting >= self.queue:
            await send_error(send, 503, "overloaded", "server busy, retry later", [(b"retry-after", b"1")])
            return
        self.state.waiting += 1
        try:
            await self._sem.acquire()
        finally:
            self.state.waiting -= 1
        self.state.inflight += 1
        started = False

        async def tracking_send(message: dict[str, Any]) -> None:
            nonlocal started
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            with anyio.move_on_after(self.timeout_s) as deadline:
                await self.app(scope, receive, tracking_send)
        finally:
            self.state.inflight -= 1
            self._sem.release()
        if deadline.cancelled_caught and not started:
            await send_error(send, 504, "timeout", "request timed out")


class BodyTooLarge(Exception):
    """The request body passed the configured limit."""


class RequestDigestMismatch(Exception):
    """The request ``Content-Digest`` does not match the body bytes."""


class BodyLimitMiddleware:
    """413 once more than ``max_bytes`` body bytes arrive, or at once for a larger Content-Length.

    When the limit (or the digest check) trips inside the app, every message the app sends
    afterwards (its error handling) is dropped and a single 413 (or 400) goes out instead.
    Once the whole body was read, ``scope["state"]`` holds ``body_sha256`` (hex) and, when the
    client's ``Content-Digest`` was checked and matched, ``request_digest`` (its value).
    """

    def __init__(self, app: Any, max_bytes: int, check_digest: bool = False) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.check_digest = check_digest

    def _declared(self, scope: dict[str, Any]) -> int | None:
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length":
                try:
                    return int(value)
                except ValueError:
                    return None
        return None

    def _digest_ok(self, scope: dict[str, Any], sha: Any) -> bool:
        """Record the body hash; check the client's Content-Digest (exactly one sha-256 value)."""
        state = scope.setdefault("state", {})
        state["body_sha256"] = sha.hexdigest()
        values = [v for n, v in scope.get("headers", []) if n.lower() == b"content-digest"]
        if not self.check_digest or not values:
            return True
        ours = f"sha-256=:{base64.b64encode(sha.digest()).decode()}:"
        if len(values) != 1 or values[0].decode("latin-1").strip(" \t") != ours:
            return False
        state["request_digest"] = ours
        return True

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = self._declared(scope)
        if declared is not None and declared > self.max_bytes:
            await send_error(send, 413, "too_large", "request body too large")
            return
        seen = 0
        tripped: tuple[int, str, str] | None = None
        started = False
        finished = False
        sha = hashlib.sha256()

        async def limited_receive() -> dict[str, Any]:
            nonlocal seen, tripped, finished
            message = await receive()
            if message["type"] == "http.request" and not finished:
                chunk = message.get("body", b"")
                seen += len(chunk)
                if seen > self.max_bytes:
                    tripped = (413, "too_large", "request body too large")
                    raise BodyTooLarge
                sha.update(chunk)
                if not message.get("more_body", False):
                    finished = True
                    if not self._digest_ok(scope, sha):
                        tripped = (400, "request_digest_mismatch", "Content-Digest does not match the body")
                        raise RequestDigestMismatch
            return message

        async def guarded_send(message: dict[str, Any]) -> None:
            nonlocal started
            if tripped:
                return
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except (BodyTooLarge, RequestDigestMismatch):
            pass
        except Exception:
            if not tripped:
                raise
        if tripped and not started:
            await send_error(send, *tripped)
