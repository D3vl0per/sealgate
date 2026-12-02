# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""The ASGI application: engine, readiness, health and info routes, and the middleware stack.

Middleware, outermost first: header size limit -> security headers -> access log ->
error guard (any exception becomes a 500 JSON response) -> response signing (only when
integrity is enabled) -> CORS (only when origins are configured) -> auth (headers only) ->
admission control and request timeout -> body size limit -> routes. All are pure ASGI, so
no body byte is read before auth and admission have passed. Signing sits outside auth,
admission and the body limit so their refusals are signed too.
"""

from __future__ import annotations

import contextlib
import logging
import re
import threading
import time
import uuid
from collections.abc import AsyncGenerator, Sequence
from importlib.metadata import version
from pathlib import Path
from typing import Any

import anyio
import anyio.to_thread
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from prometheus_client import CollectorRegistry
from sealgate.api import Engine
from sealgate.hardening import ProfileKeyError
from sealgate.integrity import SigningKey
from sealgate.matchers import MatcherError, load_library
from sealgate.observer import Observer
from sealgate.pipeline import SCHEMA_VERSION
from sealgate.sandbox import SandboxError, run_worker, sandbox_features
from sealgate.signals import SignalConfigError
from sealgate.templates import TemplateError, TemplateStore
from sealgate.tools.fixtures import minimal_pdf
from starlette.exceptions import HTTPException
from starlette.middleware.cors import CORSMiddleware

from sealgate_server import routes_templates, routes_verify
from sealgate_server.auth import AuthMiddleware, TokenEntry, TokenTable
from sealgate_server.config import ConfigError, ServerConfig
from sealgate_server.headers_limit import HeaderLimitMiddleware
from sealgate_server.labels import OTHER, HttpSink
from sealgate_server.limits import AdmissionMiddleware, AdmissionState, BodyLimitMiddleware, route_path
from sealgate_server.metrics import MetricsListener, PrometheusObserver
from sealgate_server.routes_verify import error
from sealgate_server.signing import SigningMiddleware
from sealgate_server.telemetry import OtelObserver, setup_otel

log = logging.getLogger("sealgate_server.app")
access_log = logging.getLogger("sealgate_server.access")

SERVER_VERSION = version("sealgate-server")
HSTS = b"max-age=31536000; includeSubDomains"
UI_DIR = Path(__file__).parent / "ui"
UI_CSP = (
    b"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'"
)
_HTTP_CODES = {404: "not_found", 405: "method_not_allowed"}
_SELF_TEST_PDF = minimal_pdf(
    [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] >>",
    ]
)


def _build_engine(cfg: ServerConfig, observers: Sequence[Observer] = ()) -> Engine | None:
    """The engine, or None (not ready) when templates, matchers, signals or the profile key fail."""
    settings = cfg.settings()
    if settings.templates_dir is None:
        log.error("engine.templates_dir is not set; not ready")
        return None
    try:
        store = TemplateStore(Path(settings.templates_dir), load_library(settings.matchers_path))
        return Engine(store, settings, observers)
    except (TemplateError, ProfileKeyError, MatcherError, SignalConfigError, OSError) as e:
        log.error("engine not loaded: %s; not ready", type(e).__name__)
        return None


SELF_TEST_RETRY_S = 5.0


class Readiness:
    """Sandbox self-test, run at startup or on the first probe. A success is kept; a failure
    is kept for ``SELF_TEST_RETRY_S``, so frequent probes do not start a worker each time."""

    def __init__(self, cfg: ServerConfig, engine: Engine | None) -> None:
        self.engine = engine
        self.limits = cfg.settings().sandbox
        self.sandbox_ok = False
        self.clock = time.monotonic
        self._failed_at: float | None = None
        self._lock = anyio.Lock()

    def _self_test(self) -> bool:
        try:
            return (
                run_worker(_SELF_TEST_PDF, {"fieldSets": {}}, self.limits, threading.Event()).get("ok")
                is True
            )
        except SandboxError as e:
            log.error("sandbox self-test failed: %s", e)
            return False

    async def checks(self) -> dict[str, bool]:
        async with self._lock:
            recent = self._failed_at is not None and self.clock() - self._failed_at < SELF_TEST_RETRY_S
            if not self.sandbox_ok and not recent:
                self.sandbox_ok = await anyio.to_thread.run_sync(self._self_test)
                self._failed_at = None if self.sandbox_ok else self.clock()
        loaded = self.engine is not None
        return {"templates": loaded, "profileKey": loaded, "sandbox": self.sandbox_ok}


class SecurityHeadersMiddleware:
    def __init__(self, app: Any, hsts: bool, ui_path: str | None = None) -> None:
        self.app = app
        self.hsts = hsts
        self.ui_path = ui_path

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        extra = [(b"x-content-type-options", b"nosniff"), (b"referrer-policy", b"no-referrer")]
        if route_path(scope).startswith("/v1"):
            extra.append((b"cache-control", b"no-store"))
        if self.hsts:
            extra.append((b"strict-transport-security", HSTS))
        path = route_path(scope)
        if self.ui_path is not None and (path == self.ui_path or path.startswith(self.ui_path + "/")):
            extra.append((b"content-security-policy", UI_CSP))

        async def add_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                names = {n for n, _ in extra}
                kept = [(n, v) for n, v in message.get("headers", []) if n.lower() not in names]
                message = {**message, "headers": [*kept, *extra]}
            await send(message)

        await self.app(scope, receive, add_headers)


_sink_reported: set[type] = set()


def _sink_failed(sink: object) -> None:
    """Log a failing sink once per type (type name only)."""
    if type(sink) not in _sink_reported:
        _sink_reported.add(type(sink))
        log.error("http sink %s failed; further failures are not logged", type(sink).__name__)


def _route_table(app: FastAPI, *routers: Any) -> list[tuple[re.Pattern[str], str]]:
    """Path patterns of every route (the app's own and the included routers'), matched on the path alone."""
    table: list[tuple[re.Pattern[str], str]] = []
    for route in [*app.router.routes, *(r for router in routers for r in router.routes)]:
        regex, path = getattr(route, "path_regex", None), getattr(route, "path", None)
        if regex is not None and isinstance(path, str):
            table.append((regex, path))
    return table


class AccessLogMiddleware:
    """One line per request: method, route template (never the raw path or query), status, token id."""

    def __init__(
        self,
        app: Any,
        router_app: FastAPI,
        enabled: bool,
        sinks: Sequence[HttpSink] = (),
        templates: Sequence[tuple[re.Pattern[str], str]] = (),
    ) -> None:
        self.templates = templates
        self.app = app
        self.router_app = router_app
        self.enabled = enabled
        self.sinks = sinks

    def _template(self, scope: dict[str, Any]) -> str:
        routed = scope.get("route")  # set by the router once a route matched
        path = getattr(routed, "path", None)
        if isinstance(path, str):
            return path
        # requests refused before routing (auth, admission, body limit) have no scope["route"]
        request_path = route_path(scope)
        for pattern, template in self.templates:
            if pattern.match(request_path):
                return template
        return "-"

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        rid = uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = rid
        status = 500
        started = time.perf_counter()
        reported = False

        def report() -> None:
            # Sinks run before the response leaves, while a tracing span is still open.
            nonlocal reported
            reported = True
            if not self.sinks:
                return
            token: TokenEntry | None = scope.get("state", {}).get("token")
            for sink in self.sinks:
                try:
                    template = self._template(scope)
                    sink.http_done(
                        template if template != "-" else OTHER, status, token.id if token else None
                    )
                except Exception:
                    _sink_failed(sink)

        async def record(message: dict[str, Any]) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                report()
                message = {
                    **message,
                    "headers": [*message.get("headers", []), (b"x-request-id", rid.encode())],
                }
            await send(message)

        try:
            await self.app(scope, receive, record)
        finally:
            token: TokenEntry | None = scope.get("state", {}).get("token")
            if not reported:
                report()
            if self.enabled:
                template = self._template(scope)
                duration = round((time.perf_counter() - started) * 1000, 1)
                token_id = token.id if token else "-"
                access_log.info(
                    "%s %s %d %.1fms token=%s rid=%s",
                    scope["method"],
                    template,
                    status,
                    duration,
                    token_id,
                    rid,
                    extra={
                        "method": scope["method"],
                        "route": template,
                        "status": status,
                        "durationMs": duration,
                        "token": token_id,
                        "requestId": rid,
                    },
                )


class ErrorGuardMiddleware:
    """Turns an exception from any inner layer into the app's own 500 JSON response.

    It sits inside the access log and the security headers, so the 500 carries
    ``x-request-id``, ``nosniff`` and the rest, and nothing reaches Starlette's
    ServerErrorMiddleware or uvicorn (both would log the exception message). Only the
    exception type is logged.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def track(message: dict[str, Any]) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, track)
        except Exception as e:
            log.error("unhandled error: %s", type(e).__name__)
            if not started:  # otherwise the connection is closed with the response unfinished
                await error(500, "internal_error", "internal error")(scope, receive, send)


def _add_routes(app: FastAPI, cfg: ServerConfig) -> None:
    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz(request: Request) -> JSONResponse:
        checks = await request.app.state.readiness.checks()
        ready = all(checks.values())
        body: dict[str, Any] = {"status": "ready" if ready else "not_ready"}
        token: TokenEntry | None = getattr(request.state, "token", None)
        if token is not None and "templates:read" in token.scopes:
            body |= {
                "checks": checks,
                "sandbox_features": sandbox_features(request.app.state.readiness.limits),
                "version": SERVER_VERSION,
            }
        return JSONResponse(body, status_code=200 if ready else 503)

    @app.get("/v1/info")
    async def info(request: Request) -> dict[str, Any]:
        token: TokenEntry = request.state.token
        h = cfg.http
        return {
            "version": SERVER_VERSION,
            "sealgateVersion": version("sealgate"),
            "schemaVersion": SCHEMA_VERSION,
            "limits": {
                "max_upload_bytes": h.max_upload_bytes,
                "max_template_bytes": h.max_template_bytes,
                "max_samples_per_request": h.max_samples_per_request,
                "max_concurrent": h.max_concurrent,
                "queue": h.queue,
            },
            "inlineRules": h.allow_inline_rules,
            "integrity": cfg.integrity.enabled,
            "token": {"id": token.id, "scopes": sorted(token.scopes)},
        }


def _add_ui(app: FastAPI, cfg: ServerConfig) -> None:
    """The static UI at ``ui.path`` and its public config document (no secrets, no token)."""
    base = cfg.ui.path
    api_base = "../" * (base.count("/"))
    config = {"authMode": cfg.auth.mode, "authHeader": cfg.auth.header, "apiBase": api_base}

    @app.get(base + "/config.json", include_in_schema=False)
    async def ui_config() -> dict[str, str]:
        return config

    app.mount(base, StaticFiles(directory=UI_DIR, html=True), name="ui")


def _add_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
        code = _HTTP_CODES.get(exc.status_code, "http_error")
        return error(exc.status_code, code, code.replace("_", " "), exc.headers)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        return error(400, "bad_request", "invalid request")

    @app.exception_handler(Exception)
    async def internal(request: Request, exc: Exception) -> JSONResponse:
        log.error("unhandled error: %s", type(exc).__name__)
        return error(500, "internal_error", "internal error")


def _observability(
    cfg: ServerConfig, app: FastAPI, admission: AdmissionState
) -> tuple[list[Observer], list[HttpSink], MetricsListener | None, OtelObserver | None]:
    """Optional metrics and tracing: engine observers, HTTP sinks, the scrape listener, OTel."""
    observers: list[Observer] = []
    sinks: list[HttpSink] = []
    listener: MetricsListener | None = None
    if cfg.metrics.enabled:
        registry = CollectorRegistry()
        prom = PrometheusObserver(registry, lambda: admission.inflight, lambda: admission.waiting)
        observers.append(prom)
        sinks.append(prom)
        listener = MetricsListener(cfg.metrics, registry)
        app.state.metrics_registry = registry
    otel = setup_otel(cfg.otel, app)
    if otel is not None:
        observers.append(otel)
        sinks.append(otel)
    return observers, sinks, listener, otel


def _signing_key(cfg: ServerConfig) -> SigningKey | None:
    ig = cfg.integrity
    if not ig.enabled:
        return None
    try:
        return SigningKey.from_file(ig.key_file, ig.algorithm, ig.key_id)
    except OSError as e:
        raise ConfigError(f"integrity.key_file: cannot read ({type(e).__name__})") from None
    except ValueError as e:  # fixed messages from sealgate.integrity, never key material
        raise ConfigError(f"integrity.key_file: {e}") from None


def _add_cors_and_signing(app: FastAPI, cfg: ServerConfig, signing_key: SigningKey | None) -> None:
    """CORS (only with origins) and, outside it, response signing (only with a key)."""
    signed_request = ["Content-Digest", "Sealgate-Nonce"] if signing_key is not None else []
    signed_response = (
        ["Content-Digest", "Signature", "Signature-Input", "Sealgate-Nonce", "Sealgate-Request-Digest"]
        if signing_key is not None
        else []
    )
    if cfg.http.cors_origins:  # outside auth, so preflights are answered without a token
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.http.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "DELETE"],
            allow_headers=[cfg.auth.header, "Content-Type", *signed_request],
            expose_headers=signed_response,
        )
    if signing_key is not None:  # outside auth, admission and limits: their refusals are signed
        app.add_middleware(
            SigningMiddleware,
            key=signing_key,
            cover=cfg.integrity.cover,
            max_template_bytes=cfg.http.max_template_bytes,
        )


def create_app(cfg: ServerConfig) -> FastAPI:
    """Build the application for ``cfg``.

    Raises:
        ConfigError: The tokens file or the signing key is missing or invalid.
    """
    signing_key = _signing_key(cfg)
    table = None
    if cfg.auth.mode == "token":
        if cfg.auth.tokens_file is None:  # config validation already refuses this
            raise ValueError("auth.tokens_file is required")
        table = TokenTable(cfg.auth.tokens_file, cfg.auth.reload_interval_s)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    admission = AdmissionState()
    app.state.admission = admission
    observers, sinks, listener, otel = _observability(cfg, app, admission)
    engine = _build_engine(cfg, observers)
    if engine is not None and routes_templates.store_read_only(engine.store):
        log.warning("templates directory is read-only; template writes return 409")
    readiness = Readiness(cfg, engine)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        checks = await readiness.checks()
        log.info("startup checks: %s", ", ".join(f"{k}={'ok' if v else 'failed'}" for k, v in checks.items()))
        if listener is not None:
            listener.start()
        try:
            yield
        finally:
            if listener is not None:
                listener.stop()
            if otel is not None:
                otel.shutdown()

    app.router.lifespan_context = lifespan
    app.state.cfg = cfg
    app.state.engine = engine
    app.state.readiness = readiness
    app.state.tokens = table
    app.state.template_lock = threading.Lock()
    app.state.signing_key = signing_key
    _add_routes(app, cfg)
    app.include_router(routes_verify.router)
    app.include_router(routes_templates.router)
    if cfg.ui.enabled:
        _add_ui(app, cfg)
    _add_error_handlers(app)
    # add_middleware wraps: the last one added is the outermost.
    app.add_middleware(
        BodyLimitMiddleware, max_bytes=cfg.http.max_upload_bytes, check_digest=signing_key is not None
    )
    app.add_middleware(
        AdmissionMiddleware,
        max_concurrent=cfg.http.max_concurrent,
        queue=cfg.http.queue,
        timeout_s=cfg.http.request_timeout_s,
        state=admission,
    )
    ui_path = cfg.ui.path if cfg.ui.enabled else None
    app.add_middleware(AuthMiddleware, table=table, header=cfg.auth.header, ui_path=ui_path)
    _add_cors_and_signing(app, cfg, signing_key)
    app.add_middleware(ErrorGuardMiddleware)
    app.add_middleware(
        AccessLogMiddleware,
        router_app=app,
        enabled=cfg.logging.access_log,
        sinks=sinks,
        templates=_route_table(app, routes_verify.router, routes_templates.router),
    )
    app.add_middleware(SecurityHeadersMiddleware, hsts=cfg.tls.enabled and cfg.http.hsts, ui_path=ui_path)
    app.add_middleware(HeaderLimitMiddleware, max_bytes=cfg.http.max_header_bytes)
    return app
