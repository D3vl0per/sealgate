# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Prometheus metrics: off by default, closed labels, no document data, separate listener."""

from __future__ import annotations

import datetime as dt
import json
import socket
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest
from prometheus_client import CollectorRegistry, generate_latest
from sealgate.types import Verdict
from sealgate_server import metrics
from sealgate_server.app import create_app
from sealgate_server.config import ServerConfig
from sealgate_server.metrics import PrometheusObserver
from server_helpers import bearer, client_for

pytestmark = pytest.mark.anyio

FILENAME = "confidential-name-xyz.pdf"


def _entry(manifest: list[dict[str, Any]], cls: str) -> dict[str, Any]:
    return next(e for e in manifest if e["cls"] == cls)


def _post_args(corpus: Path, entry: dict[str, Any]) -> dict[str, Any]:
    files = {"file": (FILENAME, (corpus / entry["id"]).read_bytes(), "application/pdf")}
    data = {"expected": (corpus / entry["expected_file"]).read_text()} if entry["expected_file"] else {}
    return {"headers": bearer("verifier"), "files": files, "data": data}


def _scrape(app: Any) -> str:
    return generate_latest(app.state.metrics_registry).decode()


def _value(text: str, series: str) -> float:
    for line in text.splitlines():
        if line.startswith(series + " "):
            return float(line.rsplit(" ", 1)[1])
    return 0.0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def test_metrics_disabled_no_listener(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*a: object, **k: object) -> None:
        raise AssertionError("listener started")

    monkeypatch.setattr(metrics, "start_http_server", boom)
    app = create_app(make_cfg())
    assert not hasattr(app.state, "metrics_registry")
    async with app.router.lifespan_context(app), client_for(app) as c:
        r = await c.get("/metrics", headers=bearer("admin"))
    assert r.status_code == 404  # never served on the API port


async def test_metrics_series_after_verify(
    make_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
) -> None:
    app = create_app(make_cfg(metrics={"enabled": True}))
    async with client_for(app) as c:
        ok = await c.post("/v1/verify", **_post_args(corpus, _entry(manifest, "genuine")))
        bad = await c.post("/v1/verify", **_post_args(corpus, _entry(manifest, "embedded_file")))
        await c.get("/healthz")
        await c.get("/nope/" + "x" * 40, headers=bearer("verifier"))
    assert (ok.json()["status"], bad.json()["status"]) == ("PASS", "QUARANTINE")
    text = _scrape(app)
    assert _value(text, 'sealgate_verdicts_total{status="PASS"}') == 1
    assert _value(text, 'sealgate_verdicts_total{status="QUARANTINE"}') == 1
    assert _value(text, 'sealgate_signal_total{level="critical"}') >= 1
    assert "sealgate_findings_total{" in text
    assert _value(text, 'sealgate_check_duration_seconds_count{check="intake"}') == 2
    assert _value(text, 'sealgate_check_duration_seconds_count{check="sandbox"}') == 2
    assert _value(text, 'sealgate_http_requests_total{code="200",route="/v1/verify"}') == 2
    assert _value(text, 'sealgate_http_requests_total{code="200",route="/healthz"}') == 1
    assert _value(text, 'sealgate_http_requests_total{code="404",route="other"}') == 1
    assert _value(text, "sealgate_inflight") == 0
    assert _value(text, "sealgate_queue_depth") == 0
    assert "sealgate_sandbox_errors_total" in text


def _verdict(code: str, detail: str = "", check: str = "structure") -> Verdict:
    f = {"code": code, "severity": "QUARANTINE", "check": check, "detail": detail}
    partial = {"status": "QUARANTINE", "findings": [f], "signal": {"level": "critical"}}
    return cast(Verdict, partial)  # a partial verdict is enough for the observer


def test_metrics_label_cardinality_closed() -> None:
    reg = CollectorRegistry()
    obs = PrometheusObserver(reg)
    obs.verdict(_verdict("NOT_A_REAL_CODE"))
    obs.verdict(_verdict("CHECK_ERROR", "exit_139"))
    obs.verdict(_verdict("CHECK_ERROR", "weird reason with a value 4711"))
    obs.check_done("surprise-check", 0, 1_000_000)
    obs.http_done("other", 99999, None)
    text = generate_latest(reg).decode()
    assert 'code="other"' in text
    assert "NOT_A_REAL_CODE" not in text
    assert 'sealgate_sandbox_errors_total{reason="exit"} 1.0' in text
    assert 'sealgate_sandbox_errors_total{reason="other"} 1.0' in text
    assert "4711" not in text
    assert 'sealgate_check_duration_seconds_count{check="other"} 1.0' in text
    assert 'code="other",route="other"' in text


async def test_metrics_no_values(
    make_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
) -> None:
    app = create_app(make_cfg(metrics={"enabled": True}))
    entry = _entry(manifest, "genuine")
    expected = json.loads((corpus / entry["expected_file"]).read_text())
    async with client_for(app) as c:
        r = await c.post("/v1/verify", **_post_args(corpus, entry))
    assert r.status_code == 200
    text = _scrape(app)
    values = [str(v) for v in expected.values() if isinstance(v, str) and len(v) > 2]
    values += (
        [str(v) for v in expected.get("fields", {}).values()]
        if isinstance(expected.get("fields"), dict)
        else []
    )
    assert values
    for v in values:
        assert v not in text
    assert FILENAME not in text
    assert "xyz" not in text


async def test_metrics_listener_serves_on_separate_port(make_cfg: Callable[..., ServerConfig]) -> None:
    port = _free_port()
    app = create_app(make_cfg(metrics={"enabled": True, "listen": f"127.0.0.1:{port}"}))
    async with app.router.lifespan_context(app):
        body = urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5).read().decode()
        assert "sealgate_inflight" in body
    with pytest.raises(OSError):
        urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=2)


async def test_refused_requests_keep_their_route(
    make_cfg: Callable[..., ServerConfig], caplog: pytest.LogCaptureFixture
) -> None:
    app = create_app(make_cfg(metrics={"enabled": True}, logging={"access_log": True}))
    with caplog.at_level("INFO", logger="sealgate_server.access"):
        async with client_for(app) as c:
            r = await c.post("/v1/verify")  # no token: refused before routing
            r2 = await c.get("/v1/templates/some-id")
    assert (r.status_code, r2.status_code) == (401, 401)
    text = _scrape(app)
    assert _value(text, 'sealgate_http_requests_total{code="401",route="/v1/verify"}') == 1
    assert _value(text, 'sealgate_http_requests_total{code="401",route="/v1/templates/{tid}"}') == 1
    assert any("POST /v1/verify 401" in m for m in caplog.messages)


async def test_admission_refusal_keeps_its_route(
    make_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    fixed_today: dt.date,
) -> None:
    import threading  # noqa: PLC0415

    import anyio  # noqa: PLC0415

    app = create_app(make_cfg(metrics={"enabled": True}, http={"max_concurrent": 1, "queue": 0}))
    gate, entered = threading.Event(), threading.Event()
    real = app.state.engine.verify

    def slow(*a: Any, **k: Any) -> Any:
        entered.set()
        gate.wait(10)
        return real(*a, **k)

    monkeypatch.setattr(app.state.engine, "verify", slow)
    args = _post_args(corpus, _entry(manifest, "genuine"))
    codes: list[int] = []
    async with client_for(app) as c:

        async def first() -> None:
            codes.append((await c.post("/v1/verify", **args)).status_code)

        async with anyio.create_task_group() as tg:
            tg.start_soon(first)
            while not entered.is_set():
                await anyio.sleep(0.05)
            codes.append((await c.post("/v1/verify", **args)).status_code)
            gate.set()
    assert sorted(codes) == [200, 503]
    text = _scrape(app)
    assert _value(text, 'sealgate_http_requests_total{code="503",route="/v1/verify"}') == 1


async def test_failing_sink_logs_once(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from sealgate_server import app as app_module  # noqa: PLC0415

    def boom(self: object, *a: object) -> None:
        raise RuntimeError("secret 4711")

    monkeypatch.setattr(PrometheusObserver, "http_done", boom)
    app_module._sink_reported.clear()
    app = create_app(make_cfg(metrics={"enabled": True}))
    with caplog.at_level("ERROR", logger="sealgate_server.app"):
        async with client_for(app) as c:
            for _ in range(3):
                assert (await c.get("/healthz")).status_code == 200
    msgs = [m for m in caplog.messages if "sink" in m]
    assert len(msgs) == 1
    assert "4711" not in msgs[0]
