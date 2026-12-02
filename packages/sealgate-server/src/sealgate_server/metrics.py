# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Prometheus metrics, served on a separate listener (never on the API port).

One ``CollectorRegistry`` per app. Every label comes from a closed set (see ``labels``).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, start_http_server
from sealgate.types import Verdict

from sealgate_server import labels
from sealgate_server.config import MetricsSection

log = logging.getLogger("sealgate_server.metrics")
BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30)


class PrometheusObserver:
    """Engine observer and HTTP sink feeding one registry."""

    def __init__(
        self,
        registry: CollectorRegistry,
        inflight: Callable[[], int] = lambda: 0,
        queue_depth: Callable[[], int] = lambda: 0,
    ) -> None:
        self.registry = registry
        self.verdicts = Counter(
            "sealgate_verdicts_total", "Verdicts by status.", ["status"], registry=registry
        )
        self.findings = Counter(
            "sealgate_findings_total",
            "Findings by code and severity.",
            ["code", "severity"],
            registry=registry,
        )
        self.signals = Counter(
            "sealgate_signal_total", "Attack signals by level.", ["level"], registry=registry
        )
        self.durations = Histogram(
            "sealgate_check_duration_seconds",
            "Duration of each check.",
            ["check"],
            buckets=BUCKETS,
            registry=registry,
        )
        self.http = Counter(
            "sealgate_http_requests_total",
            "HTTP requests by route template and status.",
            ["route", "code"],
            registry=registry,
        )
        self.sandbox_errors = Counter(
            "sealgate_sandbox_errors_total", "Sandbox failures by reason.", ["reason"], registry=registry
        )
        Gauge("sealgate_inflight", "Upload requests holding a slot.", registry=registry).set_function(
            inflight
        )
        Gauge("sealgate_queue_depth", "Upload requests waiting for a slot.", registry=registry).set_function(
            queue_depth
        )

    def check_done(self, check: str, start_ns: int, end_ns: int) -> None:
        self.durations.labels(labels.pick(check, labels.CHECKS)).observe(max(end_ns - start_ns, 0) / 1e9)

    def verdict(self, v: Verdict) -> None:
        self.verdicts.labels(labels.pick(v["status"], labels.STATUSES)).inc()
        self.signals.labels(labels.pick(v["signal"]["level"], labels.LEVELS)).inc()
        for f in v["findings"]:
            self.findings.labels(
                labels.pick(f["code"], labels.CODES), labels.pick(f["severity"], labels.SEVERITIES)
            ).inc()
            r = labels.sandbox_error_reason(dict(f))
            if r is not None:
                self.sandbox_errors.labels(r).inc()

    def http_done(self, route: str, status: int, token_id: str | None) -> None:
        self.http.labels(route, labels.status_label(status)).inc()


class MetricsListener:
    """The scrape endpoint on its own port; started and stopped with the app."""

    def __init__(self, cfg: MetricsSection, registry: CollectorRegistry) -> None:
        self.cfg = cfg
        self.registry = registry
        self._server: Any = None

    def start(self) -> None:
        host, _, port = self.cfg.listen.rpartition(":")
        host = host.strip("[]")
        self._server, _thread = start_http_server(int(port), addr=host, registry=self.registry)
        log.info("metrics listener on %s", self.cfg.listen)

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
