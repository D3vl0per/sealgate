# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Upload limits, admission control and cancellation of the sandbox worker."""

from __future__ import annotations

import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable, MutableMapping
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest
from sealgate import sandbox
from sealgate_server.app import create_app
from sealgate_server.config import ServerConfig
from server_helpers import bearer, client_for

pytestmark = pytest.mark.anyio

CHUNK = 8192
MULTIPART = {"Content-Type": "multipart/form-data; boundary=b"}


class Counter:
    """An async body that records how many bytes the app pulled."""

    def __init__(self, total: int, prefix: bytes = b"") -> None:
        self.total = total
        self.prefix = prefix
        self.sent = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        if self.prefix:
            self.sent += len(self.prefix)
            yield self.prefix
        while self.sent < self.total:
            self.sent += CHUNK
            yield b"x" * CHUNK


async def test_chunked_upload_over_limit_is_413(make_cfg: Callable[..., ServerConfig]) -> None:
    limit = 64 * 1024
    prefix = b'--b\r\nContent-Disposition: form-data; name="file"; filename="d.pdf"\r\n\r\n'
    body = Counter(2 * limit, prefix)
    app = create_app(make_cfg(http={"max_upload_bytes": limit}))
    async with client_for(app) as c:
        r = await c.post("/v1/verify", headers={**bearer("verifier"), **MULTIPART}, content=body)
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "too_large"
    assert body.sent <= limit + CHUNK
    assert r.headers["cache-control"] == "no-store"


async def test_content_length_over_limit_is_413_unread(make_cfg: Callable[..., ServerConfig]) -> None:
    limit = 1024
    body = Counter(4 * limit)
    app = create_app(make_cfg(http={"max_upload_bytes": limit}))
    headers = {**bearer("verifier"), **MULTIPART, "Content-Length": str(4 * limit)}
    async with client_for(app) as c:
        r = await c.post("/v1/verify", headers=headers, content=body)
    assert r.status_code == 413
    assert body.sent == 0


async def test_rules_part_over_template_limit_is_413(make_cfg: Callable[..., ServerConfig]) -> None:
    app = create_app(make_cfg(http={"allow_inline_rules": True, "max_template_bytes": 100}))
    async with client_for(app) as c:
        r = await c.post(
            "/v1/verify",
            headers=bearer("inline"),
            files={"file": ("d.pdf", b"%PDF-1.4")},
            data={"rules": "id: x\n" + "#" * 200},
        )
    assert r.status_code == 413


async def test_anonymous_upload_not_read(make_cfg: Callable[..., ServerConfig]) -> None:
    body = Counter(20 * 1024 * 1024)
    async with client_for(create_app(make_cfg())) as c:
        r = await c.post("/v1/verify", headers=MULTIPART, content=body)
    assert r.status_code == 401
    assert body.sent == 0


async def test_forbidden_upload_not_read(make_cfg: Callable[..., ServerConfig]) -> None:
    body = Counter(1024 * 1024)
    async with client_for(create_app(make_cfg())) as c:
        r = await c.post("/v1/verify", headers={**bearer("reader"), **MULTIPART}, content=body)
    assert r.status_code == 403
    assert body.sent == 0


async def _blocked_app(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> tuple[Any, threading.Event, threading.Event]:
    entered, release = threading.Event(), threading.Event()

    def slow_rawscan(data: bytes, allowed: set[str], **kw: Any) -> list[Any]:
        entered.set()
        release.wait(30)
        return []

    monkeypatch.setattr("sealgate.pipeline.rawscan", slow_rawscan)
    app = create_app(make_cfg(http={"max_concurrent": 1, "queue": 0}))
    return app, entered, release


async def _wait_for(event: threading.Event) -> None:
    with anyio.fail_after(30):
        while not event.is_set():
            await anyio.sleep(0.01)


async def test_overload_returns_503(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch, corpus: Path
) -> None:
    app, entered, release = await _blocked_app(make_cfg, monkeypatch)
    pdf = next(corpus.glob("genuine/*.pdf")).read_bytes()
    results: dict[str, httpx.Response] = {}
    unread = Counter(1024 * 1024)
    async with client_for(app) as c:

        async def first() -> None:
            results["first"] = await c.post(
                "/v1/verify", headers=bearer("verifier"), files={"file": ("d", pdf)}
            )

        async with anyio.create_task_group() as tg:
            tg.start_soon(first)
            await _wait_for(entered)
            second = await c.post("/v1/verify", headers={**bearer("verifier"), **MULTIPART}, content=unread)
            info = await c.get("/v1/info", headers=bearer("verifier"))
            release.set()
    assert second.status_code == 503
    assert second.headers["retry-after"] == "1"
    assert second.json()["error"]["code"] == "overloaded"
    assert unread.sent == 0
    assert info.status_code == 200, "GET routes are not queued"
    assert results["first"].status_code == 200


async def test_queue_waits_then_runs(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch, corpus: Path
) -> None:
    entered, release = threading.Event(), threading.Event()
    calls: list[int] = []

    def slow_rawscan(data: bytes, allowed: set[str], **kw: Any) -> list[Any]:
        calls.append(1)
        entered.set()
        release.wait(30)
        return []

    monkeypatch.setattr("sealgate.pipeline.rawscan", slow_rawscan)
    app = create_app(make_cfg(http={"max_concurrent": 1, "queue": 1}))
    pdf = next(corpus.glob("genuine/*.pdf")).read_bytes()
    out: list[int] = []
    async with client_for(app) as c:

        async def call() -> None:
            r = await c.post("/v1/verify", headers=bearer("verifier"), files={"file": ("d", pdf)})
            out.append(r.status_code)

        async with anyio.create_task_group() as tg:
            tg.start_soon(call)
            await _wait_for(entered)
            tg.start_soon(call)
            await anyio.sleep(0.2)
            third = await c.post("/v1/verify", headers=bearer("verifier"), files={"file": ("d", pdf)})
            assert len(calls) == 1, "the queued request waits"
            release.set()
    assert third.status_code == 503
    assert sorted(out) == [200, 200]


async def test_healthz_ok_under_overload(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch, corpus: Path
) -> None:
    app, entered, release = await _blocked_app(make_cfg, monkeypatch)
    pdf = next(corpus.glob("genuine/*.pdf")).read_bytes()
    async with client_for(app) as c:

        async def first() -> None:
            await c.post("/v1/verify", headers=bearer("verifier"), files={"file": ("d", pdf)})

        async with anyio.create_task_group() as tg:
            tg.start_soon(first)
            await _wait_for(entered)
            health = await c.get("/healthz")
            ready = await c.get("/readyz")
            release.set()
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}
    assert ready.status_code == 200


async def test_cancelled_request_kills_worker(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    procs: list[subprocess.Popen[Any]] = []
    real_popen = subprocess.Popen

    def recording_popen(*a: Any, **kw: Any) -> subprocess.Popen[Any]:
        p = real_popen(*a, **kw)
        procs.append(p)
        return p

    monkeypatch.setattr(sandbox, "WORKER_CMD", [sys.executable, "-c", "import time; time.sleep(120)"])
    monkeypatch.setattr(sandbox.subprocess, "Popen", recording_popen)
    app = create_app(make_cfg())
    started = time.monotonic()
    async with client_for(app) as c, anyio.create_task_group() as tg:

        async def call() -> None:
            await c.post(
                "/v1/verify", headers=bearer("verifier"), files={"file": ("d.pdf", b"%PDF-1.4\n%%EOF\n")}
            )

        tg.start_soon(call)
        with anyio.fail_after(30):
            while not procs:
                await anyio.sleep(0.01)
        tg.cancel_scope.cancel()
    assert len(procs) == 1
    assert procs[0].poll() is not None, "the worker was killed and reaped"
    assert time.monotonic() - started < 20


async def test_client_disconnect_kills_worker(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A raw ASGI call whose receive() reports a disconnect while the worker runs."""
    procs: list[subprocess.Popen[Any]] = []
    real_popen = subprocess.Popen

    def recording_popen(*a: Any, **kw: Any) -> subprocess.Popen[Any]:
        p = real_popen(*a, **kw)
        procs.append(p)
        return p

    monkeypatch.setattr(sandbox, "WORKER_CMD", [sys.executable, "-c", "import time; time.sleep(120)"])
    monkeypatch.setattr(sandbox.subprocess, "Popen", recording_popen)
    app = create_app(make_cfg())
    body = b'--b\r\nContent-Disposition: form-data; name="file"\r\n\r\n%PDF-1.4\n%%EOF\n\r\n--b--\r\n'
    sent_body = False
    messages: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        while not procs:
            await anyio.sleep(0.01)
        return {"type": "http.disconnect"}

    async def send(message: MutableMapping[str, Any]) -> None:
        messages.append(dict(message))

    token = bearer("verifier")["Authorization"].encode()
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/v1/verify",
        "raw_path": b"/v1/verify",
        "query_string": b"",
        "root_path": "",
        "headers": [
            (b"host", b"testserver"),
            (b"authorization", token),
            (b"content-type", b"multipart/form-data; boundary=b"),
            (b"content-length", str(len(body)).encode()),
        ],
        "client": ("127.0.0.1", 1),
        "server": ("testserver", 80),
    }
    with anyio.fail_after(20):
        await app(scope, receive, send)
    assert procs and procs[0].poll() is not None
    start = next(m for m in messages if m["type"] == "http.response.start")
    assert start["status"] != 200


async def test_slow_upload_times_out_and_frees_slot(make_cfg: Callable[..., ServerConfig]) -> None:
    class Trickle:
        sent = 0

        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b'--b\r\nContent-Disposition: form-data; name="file"\r\n\r\n'
            while True:
                self.sent += 1
                yield b"x"
                await anyio.sleep(0.2)

    app = create_app(make_cfg(http={"request_timeout_s": 0.5, "max_concurrent": 1, "queue": 0}))
    async with client_for(app) as c:
        with anyio.fail_after(10):
            r = await c.post("/v1/verify", headers={**bearer("verifier"), **MULTIPART}, content=Trickle())
        after = await c.post("/v1/verify", headers={**bearer("verifier"), **MULTIPART}, content=b"--b--\r\n")
    assert r.status_code == 504
    assert r.json() == {"error": {"code": "timeout", "message": "request timed out"}}
    assert after.status_code != 503, "the slot was released"


async def test_sleeping_worker_times_out_and_is_reaped(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    procs: list[subprocess.Popen[Any]] = []
    real_popen = subprocess.Popen

    def recording_popen(*a: Any, **kw: Any) -> subprocess.Popen[Any]:
        p = real_popen(*a, **kw)
        procs.append(p)
        return p

    monkeypatch.setattr(sandbox, "WORKER_CMD", [sys.executable, "-c", "import time; time.sleep(120)"])
    monkeypatch.setattr(sandbox.subprocess, "Popen", recording_popen)
    app = create_app(make_cfg(http={"request_timeout_s": 1}))
    t0 = time.monotonic()
    async with client_for(app) as c:
        r = await c.post(
            "/v1/verify", headers=bearer("verifier"), files={"file": ("d.pdf", b"%PDF-1.4\n%%EOF\n")}
        )
    assert r.status_code == 504
    assert time.monotonic() - t0 < 10
    assert procs and procs[0].poll() is not None
