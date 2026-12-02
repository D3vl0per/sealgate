# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""POST /v1/verify, health, info, security headers and the runner wiring."""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import yaml
from fastapi import FastAPI
from sealgate.api import Engine
from sealgate.canonical import sha256_json
from sealgate.matchers import load_library
from sealgate.templates import TemplateStore
from sealgate.types import Template
from sealgate_server import run
from sealgate_server.app import create_app
from sealgate_server.config import ServerConfig
from server_helpers import bearer, client_for

pytestmark = pytest.mark.anyio


def _entry(manifest: list[dict[str, Any]], cls: str) -> dict[str, Any]:
    return next(e for e in manifest if e["cls"] == cls)


def _parts(corpus: Path, entry: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    files = {"file": ("doc.pdf", (corpus / entry["id"]).read_bytes(), "application/pdf")}
    data = {}
    if entry["expected_file"]:
        data["expected"] = (corpus / entry["expected_file"]).read_text()
    return files, data


async def test_genuine_pass(
    make_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    templates_dir: Path,
    fixed_today: dt.date,
) -> None:
    files, data = _parts(corpus, _entry(manifest, "genuine"))
    async with client_for(create_app(make_cfg())) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), files=files, data=data)
    assert r.status_code == 200, r.text
    v = r.json()
    assert v["status"] == "PASS", [f["code"] for f in v["findings"]]
    assert v["rulesSource"] == "store"
    assert v["rulesDigest"] == sha256_json(TemplateStore(templates_dir, load_library()).list())
    assert v["schemaVersion"] == 1
    assert v["requestId"] == json.loads(data["expected"])["requestId"]
    assert r.headers["cache-control"] == "no-store"


async def test_attack_quarantine(
    make_cfg: Callable[..., ServerConfig], corpus: Path, manifest: list[dict[str, Any]], fixed_today: dt.date
) -> None:
    entry = _entry(manifest, "embedded_file")
    assert entry["expect_status"] == "QUARANTINE"
    files, data = _parts(corpus, entry)
    async with client_for(create_app(make_cfg())) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), files=files, data=data)
    assert r.status_code == 200
    assert r.json()["status"] == "QUARANTINE"
    assert r.json()["signal"]["level"] != "none"


async def test_template_id_part(
    make_cfg: Callable[..., ServerConfig], corpus: Path, manifest: list[dict[str, Any]], fixed_today: dt.date
) -> None:
    files, data = _parts(corpus, _entry(manifest, "genuine"))
    async with client_for(create_app(make_cfg())) as c:
        ok = await c.post(
            "/v1/verify",
            headers=bearer("verifier"),
            files=files,
            data={**data, "template_id": "inspection-report"},
        )
        bad = await c.post(
            "/v1/verify", headers=bearer("verifier"), files=files, data={"template_id": "../x"}
        )
    assert ok.status_code == 200 and ok.json()["status"] == "PASS"
    assert bad.status_code == 400
    assert bad.json()["error"]["code"] == "bad_request"


async def test_inline_rules_disabled_403(
    make_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    golden_template: Template,
) -> None:
    files, _ = _parts(corpus, _entry(manifest, "genuine"))
    rules = yaml.safe_dump(golden_template)
    async with client_for(create_app(make_cfg())) as c:
        r = await c.post("/v1/verify", headers=bearer("admin"), files=files, data={"rules": rules})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "inline_rules_disabled"


async def test_inline_rules_without_scope_403(
    make_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    golden_template: Template,
) -> None:
    files, _ = _parts(corpus, _entry(manifest, "genuine"))
    rules = yaml.safe_dump(golden_template)
    async with client_for(create_app(make_cfg(http={"allow_inline_rules": True}))) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), files=files, data={"rules": rules})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"


async def test_inline_rules_marked_in_verdict(
    make_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    golden_template: Template,
    fixed_today: dt.date,
) -> None:
    files, data = _parts(corpus, _entry(manifest, "genuine"))
    app = create_app(make_cfg(http={"allow_inline_rules": True}))
    async with client_for(app) as c:
        as_yaml = await c.post(
            "/v1/verify",
            headers=bearer("inline"),
            files=files,
            data={**data, "rules": yaml.safe_dump(golden_template)},
        )
        as_json_list = await c.post(
            "/v1/verify",
            headers=bearer("inline"),
            files=files,
            data={**data, "rules": json.dumps([golden_template])},
        )
    for r in (as_yaml, as_json_list):
        assert r.status_code == 200, r.text
        v = r.json()
        assert v["rulesSource"] == "inline"
        assert v["rulesDigest"] == sha256_json([golden_template])
        assert v["status"] == "PASS"


@pytest.mark.parametrize(
    "rules",
    [
        "id: Not_A_Valid_Id\n",
        "- 1\n- 2\n",
        "just a string",
        "id: laughs\n"
        + "".join(  # alias expansion bomb: 10**8 nodes from a few hundred bytes
            f"l{i}: &l{i} [{', '.join([f'*l{i - 1}' if i else 'x'] * 10)}]\n" for i in range(9)
        ),
        "[" * 5000,
        ": : :\n",
    ],
)
async def test_inline_rules_invalid_400(
    make_cfg: Callable[..., ServerConfig], corpus: Path, manifest: list[dict[str, Any]], rules: str
) -> None:
    files, _ = _parts(corpus, _entry(manifest, "genuine"))
    async with client_for(create_app(make_cfg(http={"allow_inline_rules": True}))) as c:
        r = await c.post("/v1/verify", headers=bearer("inline"), files=files, data={"rules": rules})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_rules"


@pytest.mark.parametrize(
    ("files", "data", "code"),
    [
        (None, {"expected": "{}"}, "bad_request"),
        ({"file": ("d.pdf", b"%PDF-1.4")}, {"expected": "not json"}, "bad_request"),
        ({"file": ("d.pdf", b"%PDF-1.4")}, {"expected": "[1]"}, "bad_request"),
        ({"file": ("d.pdf", b"%PDF-1.4")}, {"expected": '{"fields": {"a": 1}}'}, "bad_request"),
        ({"file": ("d.pdf", b"%PDF-1.4")}, {"expected": '{"other": 1}'}, "bad_request"),
        ({"file": ("d.pdf", b"%PDF-1.4")}, {"surprise": "x"}, "bad_request"),
        ({"file": ("d.pdf", b"%PDF-1.4"), "expected": ("e.json", b"\xff\xfe")}, {}, "bad_request"),
    ],
)
async def test_bad_request_400(
    make_cfg: Callable[..., ServerConfig], files: Any, data: dict[str, str], code: str
) -> None:
    async with client_for(create_app(make_cfg())) as c:
        if files is None:
            r = await c.post("/v1/verify", headers=bearer("verifier"), data=data, files={"x": ("", b"")})
        else:
            r = await c.post("/v1/verify", headers=bearer("verifier"), files=files, data=data)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == code


async def test_duplicate_part_400(make_cfg: Callable[..., ServerConfig]) -> None:
    files = [("file", ("a.pdf", b"%PDF-1.4")), ("file", ("b.pdf", b"%PDF-1.4"))]
    async with client_for(create_app(make_cfg())) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), files=files)
    assert r.status_code == 400


async def test_truncated_multipart_400(make_cfg: Callable[..., ServerConfig]) -> None:
    body = b'--b\r\nContent-Disposition: form-data; name="file"\r\n\r\n%PDF-1.4 no end'
    headers = {**bearer("verifier"), "Content-Type": "multipart/form-data; boundary=b"}
    async with client_for(create_app(make_cfg())) as c:
        r = await c.post("/v1/verify", headers=headers, content=body)
        no_boundary = await c.post(
            "/v1/verify", headers={**bearer("verifier"), "Content-Type": "multipart/form-data"}, content=body
        )
    assert r.status_code == 400
    assert no_boundary.status_code == 400


async def test_not_multipart_415(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), content=b"%PDF-1.4")
        js = await c.post("/v1/verify", headers=bearer("verifier"), json={"file": "x"})
    assert r.status_code == 415
    assert js.status_code == 415
    assert r.json()["error"]["code"] == "unsupported_media_type"


async def test_engine_exception_is_500_never_pass(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def boom(self: Engine, data: bytes, **kw: Any) -> None:
        raise RuntimeError("document value Jane Example")

    monkeypatch.setattr(Engine, "verify", boom)
    async with client_for(create_app(make_cfg())) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), files={"file": ("d.pdf", b"%PDF-1.4")})
    assert r.status_code == 500
    assert r.json() == {"error": {"code": "internal_error", "message": "internal error"}}
    assert "Jane" not in caplog.text


async def test_unknown_route_uses_error_shape(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        missing = await c.get("/v1/nothing", headers=bearer("verifier"))
        method = await c.get("/v1/verify", headers=bearer("verifier"))
        docs = await c.get("/docs", headers=bearer("verifier"))
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"
    assert method.status_code == 405
    assert method.json()["error"]["code"] == "method_not_allowed"
    assert docs.status_code == 404


async def test_healthz_minimal(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        r = await c.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert "cache-control" not in r.headers
    assert "strict-transport-security" not in r.headers


async def test_hsts_when_tls(make_cfg: Callable[..., ServerConfig], tmp_path: Path) -> None:
    crt, key = tmp_path / "s.crt", tmp_path / "s.key"
    crt.write_text("x")
    key.write_text("x")
    cfg = make_cfg(tls={"enabled": True, "cert_file": str(crt), "key_file": str(key)})
    async with client_for(create_app(cfg)) as c:
        r = await c.get("/healthz")
    assert r.headers["strict-transport-security"].startswith("max-age=")


async def test_header_limit_431_through_create_app(make_cfg: Callable[..., ServerConfig]) -> None:
    app = create_app(make_cfg(http={"max_header_bytes": 1024}))
    async with client_for(app) as c:
        r = await c.get("/healthz", headers={"X-Big": "a" * 2048})
    assert r.status_code == 431


async def test_not_ready_fails_closed(make_cfg: Callable[..., ServerConfig], tmp_path: Path) -> None:
    bad = tmp_path / "templates"
    bad.mkdir()
    (bad / "broken.yaml").write_text("id: other-id\n")
    app = create_app(make_cfg(engine={"templates_dir": str(bad)}))
    async with client_for(app) as c:
        ready = await c.get("/readyz")
        verify = await c.post(
            "/v1/verify", headers=bearer("verifier"), files={"file": ("d.pdf", b"%PDF-1.4")}
        )
        health = await c.get("/healthz")
    assert ready.status_code == 503
    assert ready.json() == {"status": "not_ready"}
    assert verify.status_code == 503
    assert verify.json()["error"]["code"] == "not_ready"
    assert health.status_code == 200


async def test_readyz_sandbox_self_test_failure(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    from sealgate.sandbox import SandboxError  # noqa: PLC0415

    def fail(*a: Any, **kw: Any) -> dict[str, Any]:
        raise SandboxError("spawn_failed")

    monkeypatch.setattr("sealgate_server.app.run_worker", fail)
    async with client_for(create_app(make_cfg())) as c:
        r = await c.get("/readyz", headers=bearer("reader"))
    assert r.status_code == 503
    assert r.json()["status"] == "not_ready"
    assert r.json()["checks"]["sandbox"] is False


async def test_readyz_caches_a_failed_self_test_for_5s(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    from sealgate.sandbox import SandboxError  # noqa: PLC0415

    calls: list[int] = []
    now = [1000.0]

    def fail(*a: Any, **kw: Any) -> dict[str, Any]:
        calls.append(1)
        raise SandboxError("spawn_failed")

    monkeypatch.setattr("sealgate_server.app.run_worker", fail)
    app = create_app(make_cfg())
    app.state.readiness.clock = lambda: now[0]
    async with client_for(app) as c:
        for _ in range(5):
            assert (await c.get("/readyz")).status_code == 503
        assert len(calls) == 1
        now[0] += 4.9
        assert (await c.get("/readyz")).status_code == 503
        assert len(calls) == 1
        now[0] += 0.2
        assert (await c.get("/readyz")).status_code == 503
        assert len(calls) == 2
        monkeypatch.setattr("sealgate_server.app.run_worker", lambda *a, **kw: {"ok": True})
        now[0] += 5.1
        assert (await c.get("/readyz")).status_code == 200


def test_run_main_serves_create_app(
    make_cfg: Callable[..., ServerConfig], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(make_cfg().model_dump(mode="json")))
    seen: dict[str, Any] = {}

    def fake_run(self: uvicorn.Server, sockets: Any = None) -> None:
        seen["config"] = self.config

    monkeypatch.setattr(uvicorn.Server, "run", fake_run)
    assert run.main(["--config", str(cfg_path)]) == 0
    assert run.main(["serve", "--config", str(cfg_path)]) == 0
    config = seen["config"]
    assert config.host == "127.0.0.1"
    assert isinstance(config.app, FastAPI)


def test_run_main_config_error_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "config.yaml"
    bad.write_text("nope: 1\n")
    assert run.main(["--config", str(bad)]) == 2
    assert run.main([]) == 2
    assert "unknown key" in capsys.readouterr().err


def test_run_main_token_subcommands(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import io  # noqa: PLC0415

    assert run.main(["gen-token", "--id", "svc", "--scopes", "verify"]) == 0
    token, line = capsys.readouterr().out.strip().splitlines()
    assert line.startswith("svc verify sha256:")
    monkeypatch.setattr("sys.stdin", io.StringIO(token + "\n"))
    assert run.main(["hash-token", "--id", "svc", "--scopes", "verify"]) == 0
    assert capsys.readouterr().out.strip() == line


async def test_rules_parse_does_not_block_event_loop(
    make_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading  # noqa: PLC0415

    import anyio  # noqa: PLC0415
    from sealgate_server import routes_verify  # noqa: PLC0415

    entered, release = threading.Event(), threading.Event()
    real = routes_verify.parse_rules

    def slow_parse(raw: bytes) -> list[Template]:
        entered.set()
        release.wait(10)
        return real(raw)

    monkeypatch.setattr(routes_verify, "parse_rules", slow_parse)
    safety = threading.Timer(10, release.set)
    safety.start()
    app = create_app(make_cfg(http={"allow_inline_rules": True}))
    try:
        async with client_for(app) as c, anyio.create_task_group() as tg:

            async def call() -> None:
                await c.post(
                    "/v1/verify",
                    headers=bearer("inline"),
                    files={"file": ("d.pdf", b"%PDF-1.4\n%%EOF\n")},
                    data={"rules": "id: x-y\n"},
                )

            tg.start_soon(call)
            with anyio.fail_after(10):
                while not entered.is_set():
                    await anyio.sleep(0.01)
            health = await c.get("/healthz")
            answered_while_parsing = not release.is_set()
            release.set()
    finally:
        safety.cancel()
    assert health.status_code == 200
    assert answered_while_parsing


def test_parse_rules_large_input_is_fast() -> None:
    import time  # noqa: PLC0415

    from sealgate_server.routes_verify import parse_rules  # noqa: PLC0415

    text = "id: big-one\nfields:\n" + "".join(
        f"  - {{name: f{i}, rect: [1, 2, 3, 4]}}\n" for i in range(25000)
    )
    assert len(text) > 900_000
    t0 = time.monotonic()
    assert parse_rules(text.encode())[0]["id"] == "big-one"
    assert time.monotonic() - t0 < 10


async def test_cors_preflight_allowed_origin(make_cfg: Callable[..., ServerConfig]) -> None:
    app = create_app(make_cfg(http={"cors_origins": ["https://app.example"]}))
    headers = {
        "Origin": "https://app.example",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization, content-type",
    }
    async with client_for(app) as c:
        pre = await c.options("/v1/verify", headers=headers)
        other = await c.options("/v1/verify", headers={**headers, "Origin": "https://evil.example"})
        real = await c.get("/v1/info", headers={**bearer("verifier"), "Origin": "https://app.example"})
    assert pre.status_code == 200
    assert pre.headers["access-control-allow-origin"] == "https://app.example"
    assert "POST" in pre.headers["access-control-allow-methods"]
    assert "authorization" in pre.headers["access-control-allow-headers"].lower()
    assert "access-control-allow-credentials" not in pre.headers
    assert other.status_code == 400
    assert real.headers["access-control-allow-origin"] == "https://app.example"


async def test_no_cors_headers_by_default(make_cfg: Callable[..., ServerConfig]) -> None:
    headers = {"Origin": "https://app.example", "Access-Control-Request-Method": "POST"}
    async with client_for(create_app(make_cfg())) as c:
        pre = await c.options("/v1/verify", headers=headers)
        real = await c.get("/v1/info", headers={**bearer("verifier"), "Origin": "https://app.example"})
    assert not any(h.startswith("access-control-") for h in pre.headers)
    assert not any(h.startswith("access-control-") for h in real.headers)
