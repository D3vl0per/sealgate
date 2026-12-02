# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Optional OpenTelemetry traces and metrics. Off by default; imported lazily.

Spans: one server span per request (FastAPI instrumentation) and one child span per check
(``sealgate.check.<name>``, built from the engine observer's start and end times).
Nothing document-derived is recorded: no field values, filenames, text, parser messages,
tokens, query strings or exception messages. Standard ``OTEL_*`` environment variables win
over the config file.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sealgate.types import Verdict

from sealgate_server import labels
from sealgate_server.config import OtelSection

if TYPE_CHECKING:
    from fastapi import FastAPI

ATTR_STATUS = "sealgate.status"
ATTR_TEMPLATE = "sealgate.template_id"
ATTR_CODES = "sealgate.finding_codes"
ATTR_TOKEN = "sealgate.token_id"  # noqa: S105 (an attribute name; the value is the token's id, never the token)


class TelemetryError(RuntimeError):
    """OpenTelemetry cannot start: the extra is missing or the configuration is unusable."""


def _read_headers(path: Path | None) -> dict[str, str] | None:
    """``name=value`` per line. Values are secrets: never logged."""
    if path is None or os.environ.get("OTEL_EXPORTER_OTLP_HEADERS"):
        return None
    try:
        text = path.read_text()
    except OSError as e:
        raise TelemetryError("otel.headers_file: cannot read") from e
    out: dict[str, str] = {}
    for line in text.splitlines():
        name, sep, value = line.partition("=")
        if sep and name.strip() and not line.lstrip().startswith("#"):
            out[name.strip()] = value.strip()
    return out or None


def _endpoint(cfg: OtelSection, signal: str) -> str | None:
    """The config endpoint unless an OTEL_EXPORTER_OTLP endpoint variable is set."""
    if os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT") or os.environ.get(
        f"OTEL_EXPORTER_OTLP_{signal.upper()}_ENDPOINT"
    ):
        return None
    if cfg.protocol == "grpc":
        return cfg.endpoint
    return f"{cfg.endpoint.rstrip('/')}/v1/{signal}"


ALLOWED_ATTRIBUTES = frozenset(
    {
        ATTR_STATUS, ATTR_TEMPLATE, ATTR_CODES, ATTR_TOKEN,
        "http.scheme", "http.host", "net.host.port", "http.flavor", "http.target", "http.url",
        "http.method", "http.server_name", "http.user_agent", "net.peer.ip", "net.peer.port",
        "http.route", "http.status_code", "user_agent.original", "http.request.method",
        "http.response.status_code", "url.scheme", "url.path", "url.full", "server.address",
        "server.port", "network.protocol.version", "client.address", "client.port",
        "network.peer.address", "network.peer.port",
    }
)  # fmt: skip
_URL_VALUED = frozenset({"http.url", "url.full", "http.target"})


def _clean_attributes(attrs: Any) -> dict[str, Any]:
    """Keep allow-listed keys only; cut query strings from URL values."""
    out: dict[str, Any] = {}
    for key, value in dict(attrs or {}).items():
        if key not in ALLOWED_ATTRIBUTES:
            continue
        cut = isinstance(value, str) and key in _URL_VALUED
        out[key] = value.split("?", 1)[0] if cut and isinstance(value, str) else value
    return out


def _sanitized_exporter(inner: Any) -> Any:
    """Wrap a span exporter so what leaves the process is rebuilt from an allow-list.

    Attributes outside the list, events, links and status descriptions are dropped, whatever
    code added them and whenever it did.
    """
    from opentelemetry.sdk.trace import ReadableSpan  # noqa: PLC0415
    from opentelemetry.sdk.trace.export import SpanExporter  # noqa: PLC0415
    from opentelemetry.trace.status import Status  # noqa: PLC0415

    class Sanitizing(SpanExporter):
        def export(self, spans: Any) -> Any:
            rebuilt = [
                ReadableSpan(
                    name=sp.name,
                    context=sp.context,
                    parent=sp.parent,
                    resource=sp.resource,
                    attributes=_clean_attributes(sp.attributes),
                    events=(),
                    links=(),
                    kind=sp.kind,
                    instrumentation_scope=sp.instrumentation_scope,
                    status=Status(sp.status.status_code),
                    start_time=sp.start_time,
                    end_time=sp.end_time,
                )
                for sp in spans
            ]
            return inner.export(rebuilt)

        def shutdown(self) -> None:
            inner.shutdown()

        def force_flush(self, timeout_millis: int = 30000) -> bool:
            return bool(inner.force_flush(timeout_millis))

    return Sanitizing()


class OtelObserver:
    """Engine observer, HTTP sink and meter instruments for one app."""

    def __init__(
        self, tracer: Any, meter: Any, inflight: Callable[[], int], queue_depth: Callable[[], int]
    ) -> None:
        from opentelemetry import trace  # noqa: PLC0415 (lazy: the extra is optional)

        self._trace = trace
        self._tracer = tracer
        self._providers: list[Any] = []
        self._m_verdicts = meter.create_counter("sealgate.verdicts", description="Verdicts by status.")
        self._m_findings = meter.create_counter(
            "sealgate.findings", description="Findings by code and severity."
        )
        self._m_signal = meter.create_counter("sealgate.signal", description="Attack signals by level.")
        self._m_check = meter.create_histogram(
            "sealgate.check.duration", unit="s", description="Check duration."
        )
        self._m_http = meter.create_counter(
            "sealgate.http.requests", description="HTTP requests by route and status."
        )
        self._m_sandbox = meter.create_counter(
            "sealgate.sandbox.errors", description="Sandbox failures by reason."
        )
        self._inflight = inflight
        self._queue = queue_depth
        self._observe_gauges(meter)

    def _observe_gauges(self, meter: Any) -> None:
        from opentelemetry.metrics import Observation  # noqa: PLC0415

        meter.create_observable_gauge(
            "sealgate.inflight",
            callbacks=[lambda _o: [Observation(self._inflight())]],
            description="Slots held.",
        )
        meter.create_observable_gauge(
            "sealgate.queue_depth",
            callbacks=[lambda _o: [Observation(self._queue())]],
            description="Waiting.",
        )

    def _current(self) -> Any | None:
        span = self._trace.get_current_span()
        return span if span.get_span_context().is_valid and span.is_recording() else None

    def check_done(self, check: str, start_ns: int, end_ns: int) -> None:
        name = labels.pick(check, labels.CHECKS)
        self._m_check.record(max(end_ns - start_ns, 0) / 1e9, {"check": name})
        if self._current() is not None and self._tracer is not None:
            span = self._tracer.start_span(f"sealgate.check.{name}", start_time=start_ns)
            span.end(end_time=end_ns)

    def verdict(self, v: Verdict) -> None:
        status = labels.pick(v["status"], labels.STATUSES)
        self._m_verdicts.add(1, {"status": status})
        self._m_signal.add(1, {"level": labels.pick(v["signal"]["level"], labels.LEVELS)})
        codes: set[str] = set()
        for f in v["findings"]:
            code = labels.pick(f["code"], labels.CODES)
            codes.add(code)
            self._m_findings.add(1, {"code": code, "severity": labels.pick(f["severity"], labels.SEVERITIES)})
            reason = labels.sandbox_error_reason(dict(f))
            if reason is not None:
                self._m_sandbox.add(1, {"reason": reason})
        span = self._current()
        if span is None:
            return
        span.set_attribute(ATTR_STATUS, status)
        span.set_attribute(ATTR_CODES, sorted(codes))
        if v["rulesSource"] == "inline":
            span.set_attribute(ATTR_TEMPLATE, "inline")
        elif v["templateId"]:
            span.set_attribute(ATTR_TEMPLATE, v["templateId"])  # a store id, never a document value

    def http_done(self, route: str, status: int, token_id: str | None) -> None:
        self._m_http.add(1, {"route": route, "code": labels.status_label(status)})
        span = self._current()
        if span is not None and token_id:
            span.set_attribute(ATTR_TOKEN, token_id)

    def shutdown(self) -> None:
        for p in self._providers:
            p.shutdown()


def setup_otel(
    cfg: OtelSection,
    app: FastAPI,
    *,
    span_exporter: Any = None,
    metric_reader: Any = None,
) -> OtelObserver | None:
    """Wire traces and metrics for ``app``. Returns the observer to give the engine.

    Args:
        cfg: The ``otel`` config section.
        app: The app to instrument; call before its first request.
        span_exporter: Replaces the OTLP span exporter (tests).
        metric_reader: Replaces the OTLP periodic metric reader (tests).

    Raises:
        TelemetryError: The ``otel`` extra is not installed, or headers cannot be read.
    """
    if not cfg.enabled:
        return None
    try:
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor  # noqa: PLC0415
        from opentelemetry.sdk.metrics import MeterProvider  # noqa: PLC0415
        from opentelemetry.sdk.resources import Resource  # noqa: PLC0415
        from opentelemetry.sdk.trace import TracerProvider  # noqa: PLC0415
        from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor  # noqa: PLC0415
        from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased  # noqa: PLC0415
    except ImportError as e:
        raise TelemetryError("OpenTelemetry is not installed; install sealgate-server[otel]") from e

    # Resource.create lets explicit attributes beat the environment, so leave service.name out
    # when OTEL_SERVICE_NAME is set.
    attrs = {} if os.environ.get("OTEL_SERVICE_NAME") else {"service.name": cfg.service_name}
    resource = Resource.create(attrs)
    headers = _read_headers(cfg.headers_file)
    state = getattr(app.state, "admission", None)
    inflight = (lambda: state.inflight) if state else (lambda: 0)
    queue = (lambda: state.waiting) if state else (lambda: 0)

    tracer = None
    providers: list[Any] = []
    if cfg.traces:
        sampler = (
            None
            if os.environ.get("OTEL_TRACES_SAMPLER")
            else ParentBased(TraceIdRatioBased(cfg.sample_ratio))
        )
        tp = (
            TracerProvider(resource=resource, sampler=sampler)
            if sampler
            else TracerProvider(resource=resource)
        )
        if span_exporter is not None:
            tp.add_span_processor(SimpleSpanProcessor(_sanitized_exporter(span_exporter)))
        else:
            tp.add_span_processor(BatchSpanProcessor(_sanitized_exporter(_otlp_span_exporter(cfg, headers))))
        providers.append(tp)
        tracer = tp.get_tracer("sealgate_server")
        # An isolated MeterProvider without readers keeps the instrumentation's own HTTP
        # metrics (which carry raw targets) out of the pipeline.
        FastAPIInstrumentor.instrument_app(
            app,
            tracer_provider=tp,
            meter_provider=MeterProvider(),
            excluded_urls="healthz,readyz",
            exclude_spans=["receive", "send"],
        )
    readers: list[Any] = []
    if cfg.metrics:
        if metric_reader is not None:
            readers.append(metric_reader)
        else:
            readers.append(_otlp_metric_reader(cfg, headers))
    mp = MeterProvider(resource=resource, metric_readers=readers)
    providers.append(mp)
    obs = OtelObserver(tracer, mp.get_meter("sealgate_server"), inflight, queue)
    obs._providers = providers
    return obs


def _otlp_span_exporter(cfg: OtelSection, headers: dict[str, str] | None) -> Any:
    if cfg.protocol == "grpc":
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter  # noqa: PLC0415
    else:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter  # type: ignore[no-redef]  # noqa: PLC0415
    return OTLPSpanExporter(endpoint=_endpoint(cfg, "traces"), headers=headers)


def _otlp_metric_reader(cfg: OtelSection, headers: dict[str, str] | None) -> Any:
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader  # noqa: PLC0415

    if cfg.protocol == "grpc":
        from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter  # noqa: PLC0415
    else:
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter  # type: ignore[no-redef]  # noqa: PLC0415
    return PeriodicExportingMetricReader(
        OTLPMetricExporter(endpoint=_endpoint(cfg, "metrics"), headers=headers)
    )
