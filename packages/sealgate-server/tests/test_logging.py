# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Logging config: real server process, real stderr."""

from __future__ import annotations

import json
import logging
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from sealgate_server.app import create_app
from sealgate_server.config import LoggingSection, ServerConfig
from sealgate_server.logconfig import JsonFormatter, logging_config
from server_helpers import TOKENS, bearer, client_for, write_tokens

QUERY_VALUE = "QueryValueMustNotBeLogged"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _serve_and_collect(tmp_path: Path, logging_yaml: str) -> str:
    """Start sealgate-server, make two requests, stop it, return its stderr."""
    port = _free_port()
    (tmp_path / "templates").mkdir()
    tokens = write_tokens(tmp_path / "tokens")
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        f"server: {{host: 127.0.0.1, port: {port}}}\n"
        f"auth: {{tokens_file: {tokens}}}\n"
        f"engine: {{templates_dir: {tmp_path / 'templates'}}}\n"
        f"logging: {logging_yaml}\n"
    )
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "sealgate_server.run", "serve", "--config", str(cfg)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(150):
            try:
                httpx.get(base + "/healthz", timeout=1)
                break
            except httpx.TransportError:
                assert proc.poll() is None, "server exited"
                time.sleep(0.1)
        assert httpx.get(f"{base}/v1/info?q={QUERY_VALUE}", headers=bearer("verifier")).status_code == 200
        r = httpx.get(f"{base}/v1/templates/{QUERY_VALUE}", headers=bearer("reader"))
        assert r.status_code == 404
    finally:
        proc.terminate()
        _, err = proc.communicate(timeout=20)
    return err


def _no_secrets(err: str) -> None:
    assert QUERY_VALUE not in err
    for token, _ in TOKENS.values():
        assert token not in err


def test_json_access_log_on_stderr(tmp_path: Path) -> None:
    err = _serve_and_collect(tmp_path, "{format: json, level: info, access_log: true}")
    records = [json.loads(line) for line in err.splitlines() if line.startswith("{")]
    assert records, err
    access = [r for r in records if r["logger"] == "sealgate_server.access"]
    info = next(r for r in access if r["route"] == "/v1/info")
    assert (info["method"], info["status"], info["token"]) == ("GET", 200, "verifier")
    assert len(info["requestId"]) == 32
    tpl = next(r for r in access if r["status"] == 404)
    assert (tpl["route"], tpl["token"]) == ("/v1/templates/{tid}", "reader")
    assert any(r["logger"] == "sealgate_server.app" and r["level"] == "info" for r in records)
    _no_secrets(err)


def test_text_access_log_and_level(tmp_path: Path) -> None:
    err = _serve_and_collect(tmp_path, "{format: text, level: warning, access_log: true}")
    assert "GET /v1/info 200" in err
    assert "token=verifier" in err
    assert "startup checks" not in err  # info is below the configured level
    assert not any(line.startswith("{") for line in err.splitlines())
    _no_secrets(err)


def test_access_log_off(tmp_path: Path) -> None:
    err = _serve_and_collect(tmp_path, "{format: json, level: info, access_log: false}")
    records = [json.loads(line) for line in err.splitlines() if line.startswith("{")]
    assert records
    assert not [r for r in records if r["logger"] == "sealgate_server.access"]
    _no_secrets(err)


def test_json_formatter_never_includes_exception_text() -> None:
    try:
        raise ValueError("document text here")
    except ValueError:
        rec = logging.getLogger("x").makeRecord("x", logging.ERROR, "f", 1, "failed", (), sys.exc_info())
    out = JsonFormatter().format(rec)
    assert "document text here" not in out
    assert json.loads(out)["exception"] == "ValueError"


@pytest.mark.parametrize("section", [LoggingSection(format="json"), LoggingSection(format="text")])
def test_uvicorn_access_logger_stays_off(section: LoggingSection) -> None:
    cfg = logging_config(section)
    assert cfg["loggers"]["uvicorn.access"]["handlers"] == []
    assert cfg["loggers"]["uvicorn.access"]["propagate"] is False


def test_uvicorn_gets_log_config_and_no_server_header() -> None:
    from sealgate_server.config import ServerConfig  # noqa: PLC0415
    from sealgate_server.run import build_server  # noqa: PLC0415

    cfg = ServerConfig.model_validate({"logging": {"format": "text"}})
    server = build_server(cfg, object())
    assert server.config.server_header is False
    assert server.config.access_log is False
    assert server.config.log_config == logging_config(cfg.logging)


@pytest.mark.anyio
@pytest.mark.parametrize("path", ["/v1/boom", "/healthz-boom"])
async def test_unhandled_error_goes_through_the_app_stack(
    make_cfg: Callable[..., ServerConfig], path: str, caplog: pytest.LogCaptureFixture
) -> None:
    app = create_app(make_cfg())

    @app.get(path)
    async def boom() -> None:
        raise ValueError("secret document text")

    # raise_app_exceptions=True (the default): nothing may escape the application
    async with client_for(app) as c:
        r = await c.get(path, headers=bearer("verifier"))
    assert r.status_code == 500
    assert r.json() == {"error": {"code": "internal_error", "message": "internal error"}}
    assert r.headers["x-content-type-options"] == "nosniff"
    assert len(r.headers["x-request-id"]) == 32
    assert "ValueError" in caplog.text
    assert "secret document text" not in caplog.text


@pytest.mark.anyio
async def test_error_in_a_middleware_is_caught(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from sealgate_server.auth import AuthMiddleware  # noqa: PLC0415

    async def broken(self: Any, scope: Any, receive: Any, send: Any) -> None:
        raise KeyError("secret header value")

    monkeypatch.setattr(AuthMiddleware, "__call__", broken)
    async with client_for(create_app(make_cfg())) as c:
        r = await c.get("/v1/info", headers=bearer("verifier"))
    assert r.status_code == 500
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "x-request-id" in r.headers
    assert "secret header value" not in caplog.text
