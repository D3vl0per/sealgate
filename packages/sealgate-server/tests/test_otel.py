# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""OpenTelemetry: spans and metrics carry no document data; env beats config."""

from __future__ import annotations

import datetime as dt
import functools
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from sealgate_server import app as app_module
from sealgate_server import telemetry
from sealgate_server.app import create_app
from sealgate_server.config import ServerConfig
from server_helpers import bearer, client_for

pytest.importorskip("opentelemetry.sdk")
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

pytestmark = pytest.mark.anyio

FILENAME = "confidential-name-xyz.pdf"
ALLOWED_KEYS = {
    "sealgate.status",
    "sealgate.template_id",
    "sealgate.finding_codes",
    "sealgate.token_id",
    "http.scheme",
    "http.host",
    "net.host.port",
    "http.flavor",
    "http.target",
    "http.url",
    "http.method",
    "http.server_name",
    "http.user_agent",
    "net.peer.ip",
    "net.peer.port",
    "http.route",
    "http.status_code",
    "user_agent.original",
    "http.request.method",
    "http.response.status_code",
    "url.scheme",
    "url.path",
    "server.address",
    "server.port",
    "network.protocol.version",
    "client.address",
    "client.port",
    "network.peer.address",
    "network.peer.port",
}


@pytest.fixture
def sinks(monkeypatch: pytest.MonkeyPatch) -> tuple[InMemorySpanExporter, InMemoryMetricReader]:
    exporter, reader = InMemorySpanExporter(), InMemoryMetricReader()
    monkeypatch.setattr(
        app_module,
        "setup_otel",
        functools.partial(telemetry.setup_otel, span_exporter=exporter, metric_reader=reader),
    )
    return exporter, reader


def _args(corpus: Path, entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "headers": bearer("verifier"),
        "files": {"file": (FILENAME, (corpus / entry["id"]).read_bytes(), "application/pdf")},
        "data": {"expected": (corpus / entry["expected_file"]).read_text()},
    }


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, (list, tuple)):
        return [s for v in value for s in _strings(v)]
    return [str(value)]


async def test_otel_spans(
    make_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
    sinks: tuple[InMemorySpanExporter, InMemoryMetricReader],
) -> None:
    exporter, reader = sinks
    entry = next(e for e in manifest if e["cls"] == "genuine")
    expected = json.loads((corpus / entry["expected_file"]).read_text())
    app = create_app(make_cfg(otel={"enabled": True}))
    async with client_for(app) as c:
        r = await c.post("/v1/verify?secret=abc&name=" + FILENAME, **_args(corpus, entry))
        await c.get("/healthz")
    assert r.status_code == 200
    spans = exporter.get_finished_spans()
    server = [s for s in spans if s.parent is None]
    assert len(server) == 1  # the health route is excluded
    srv = server[0]
    srv_attrs = dict(srv.attributes or {})
    children = [s for s in spans if s.parent is not None]
    assert {s.name for s in children} >= {"sealgate.check.intake", "sealgate.check.sandbox"}
    assert all(s.name.startswith("sealgate.check.") for s in children)
    assert all(s.parent.span_id == srv.context.span_id for s in children if s.parent)
    assert srv_attrs["sealgate.status"] == "PASS"
    assert srv_attrs["sealgate.token_id"] == "verifier"
    assert srv_attrs["sealgate.template_id"] == r.json()["templateId"]
    assert isinstance(srv_attrs["sealgate.finding_codes"], tuple)
    forbidden = [str(v) for v in expected.values() if isinstance(v, str) and len(v) > 2]
    for s in spans:
        attrs = dict(s.attributes or {})
        assert set(attrs) <= ALLOWED_KEYS, set(attrs) - ALLOWED_KEYS
        assert "url.query" not in attrs
        assert not s.events
        for key, value in attrs.items():
            for text in _strings(value):
                assert "?" not in text, key
                assert FILENAME not in text
                assert "secret" not in text
                assert text not in forbidden
    data = reader.get_metrics_data()
    assert data is not None
    names = {m.name for rm in data.resource_metrics for sm in rm.scope_metrics for m in sm.metrics}
    assert {
        "sealgate.verdicts",
        "sealgate.check.duration",
        "sealgate.http.requests",
        "sealgate.inflight",
    } <= names
    labels = [
        dict(getattr(p, "attributes", {}) or {})
        for rm in data.resource_metrics
        for sm in rm.scope_metrics
        for m in sm.metrics
        for p in m.data.data_points
        if m.name.startswith("sealgate.")
    ]
    for lab in labels:
        for v in lab.values():
            assert FILENAME not in str(v)
            assert "?" not in str(v)


async def test_otel_exception_text_never_recorded(
    make_cfg: Callable[..., ServerConfig], sinks: tuple[InMemorySpanExporter, InMemoryMetricReader]
) -> None:
    exporter, _ = sinks
    app = create_app(make_cfg(otel={"enabled": True}))

    @app.get("/boom")
    async def boom() -> None:
        raise ValueError("secret document text")

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        r = await c.get("/boom", headers=bearer("verifier"))
    assert r.status_code == 500
    spans = exporter.get_finished_spans()
    assert spans
    for s in spans:
        assert not s.events
        assert "secret" not in repr(s.status.description)


async def test_otel_env_overrides_config(
    make_cfg: Callable[..., ServerConfig],
    monkeypatch: pytest.MonkeyPatch,
    sinks: tuple[InMemorySpanExporter, InMemoryMetricReader],
) -> None:
    exporter, _ = sinks
    monkeypatch.setenv("OTEL_SERVICE_NAME", "from-env")
    app = create_app(make_cfg(otel={"enabled": True, "service_name": "from-config"}))
    async with client_for(app) as c:
        await c.get("/v1/info", headers=bearer("verifier"))
    spans = exporter.get_finished_spans()
    assert spans
    assert spans[0].resource.attributes["service.name"] == "from-env"


async def test_otel_config_service_name_used_without_env(
    make_cfg: Callable[..., ServerConfig],
    monkeypatch: pytest.MonkeyPatch,
    sinks: tuple[InMemorySpanExporter, InMemoryMetricReader],
) -> None:
    exporter, _ = sinks
    monkeypatch.delenv("OTEL_SERVICE_NAME", raising=False)
    app = create_app(make_cfg(otel={"enabled": True, "service_name": "from-config"}))
    async with client_for(app) as c:
        await c.get("/v1/info", headers=bearer("verifier"))
    assert exporter.get_finished_spans()[0].resource.attributes["service.name"] == "from-config"


def test_otel_disabled_returns_none(make_cfg: Callable[..., ServerConfig]) -> None:
    from fastapi import FastAPI  # noqa: PLC0415

    assert telemetry.setup_otel(make_cfg().otel, FastAPI()) is None


def test_missing_extra_names_the_extra(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    import builtins  # noqa: PLC0415

    from fastapi import FastAPI  # noqa: PLC0415

    real = builtins.__import__

    def fake(name: str, *a: Any, **k: Any) -> Any:
        if name.startswith("opentelemetry"):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake)
    with pytest.raises(telemetry.TelemetryError, match=r"sealgate-server\[otel\]"):
        telemetry.setup_otel(make_cfg(otel={"enabled": True}).otel, FastAPI())


@pytest.mark.parametrize("protocol", ["http/protobuf", "grpc"])
def test_otlp_exporters_build(make_cfg: Callable[..., ServerConfig], tmp_path: Path, protocol: str) -> None:
    from fastapi import FastAPI  # noqa: PLC0415

    headers = tmp_path / "headers"
    headers.write_text("# comment\nauthorization=Bearer not-logged\n")
    cfg = make_cfg(otel={"enabled": True, "protocol": protocol, "headers_file": str(headers)}).otel
    obs = telemetry.setup_otel(cfg, FastAPI())
    assert obs is not None
    obs.shutdown()
    assert telemetry._read_headers(headers) == {"authorization": "Bearer not-logged"}


async def test_otel_allow_list_catches_late_attributes(
    make_cfg: Callable[..., ServerConfig], sinks: tuple[InMemorySpanExporter, InMemoryMetricReader]
) -> None:
    from opentelemetry import trace  # noqa: PLC0415

    exporter, _ = sinks
    app = create_app(make_cfg(otel={"enabled": True}))

    @app.get("/late")
    async def late() -> dict[str, str]:
        span = trace.get_current_span()
        span.set_attribute("custom.value", "secret-field-value")
        span.set_attribute("url.query", "a=secret")
        span.set_attribute("http.url", "http://testserver/late?a=secret")
        span.add_event("note", {"v": "secret"})
        return {}

    async with client_for(app) as c:
        await c.get("/late?a=secret", headers=bearer("verifier"))
    spans = exporter.get_finished_spans()
    assert spans
    for s in spans:
        attrs = dict(s.attributes or {})
        assert set(attrs) <= ALLOWED_KEYS
        assert "secret" not in repr(attrs)
        assert not s.events


async def test_otel_new_semconv_mode_is_clean(
    make_cfg: Callable[..., ServerConfig],
    monkeypatch: pytest.MonkeyPatch,
    sinks: tuple[InMemorySpanExporter, InMemoryMetricReader],
) -> None:
    from opentelemetry.instrumentation._semconv import _OpenTelemetrySemanticConventionStability as Stab  # noqa: PLC0415

    monkeypatch.setenv("OTEL_SEMCONV_STABILITY_OPT_IN", "http")
    # _initialize mutates this class-level dict in place: give the test its own copy
    monkeypatch.setattr(Stab, "_OTEL_SEMCONV_STABILITY_SIGNAL_MAPPING", {})
    monkeypatch.setattr(Stab, "_initialized", False)
    exporter, _ = sinks
    app = create_app(make_cfg(otel={"enabled": True}))
    async with client_for(app) as c:
        await c.get("/v1/info?token=secret", headers=bearer("verifier"))
    spans = exporter.get_finished_spans()
    assert spans
    for s in spans:
        attrs = dict(s.attributes or {})
        assert set(attrs) <= ALLOWED_KEYS, set(attrs) - ALLOWED_KEYS
        assert "url.query" not in attrs
        assert "secret" not in repr(attrs)
    assert "http.request.method" in dict(spans[0].attributes or {}) or "url.path" in dict(
        spans[0].attributes or {}
    )


async def test_otel_default_mode_after_semconv_test(
    make_cfg: Callable[..., ServerConfig], sinks: tuple[InMemorySpanExporter, InMemoryMetricReader]
) -> None:
    """Guard: the semconv test must not leave new-convention mode behind for later tests."""

    exporter, _ = sinks
    app = create_app(make_cfg(otel={"enabled": True}))
    async with client_for(app) as c:
        await c.get("/v1/info", headers=bearer("verifier"))
    attrs = dict(exporter.get_finished_spans()[0].attributes or {})
    assert "http.method" in attrs
    assert "http.request.method" not in attrs
