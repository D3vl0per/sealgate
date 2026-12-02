# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Token auth: header forms, scopes, reload, query-string tokens and log hygiene."""

from __future__ import annotations

import io
import logging
import os
from collections.abc import Callable
from pathlib import Path

import pytest
from sealgate_server import auth
from sealgate_server.app import create_app
from sealgate_server.config import ServerConfig
from server_helpers import TOKENS, bearer, client_for, token_line, write_tokens

pytestmark = pytest.mark.anyio


async def test_bearer_ok(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        r = await c.get("/v1/info", headers=bearer("verifier"))
    assert r.status_code == 200
    body = r.json()
    assert body["token"] == {"id": "verifier", "scopes": ["verify"]}
    assert body["schemaVersion"] == 1
    assert body["limits"]["max_upload_bytes"] == 20971520
    assert body["integrity"] is False
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"


async def test_custom_header_ok(make_cfg: Callable[..., ServerConfig]) -> None:
    app = create_app(make_cfg(auth={"header": "X-API-Key"}))
    async with client_for(app) as c:
        ok = await c.get("/v1/info", headers={"X-API-Key": TOKENS["reader"][0]})
        missing = await c.get("/v1/info")
        bearer_form = await c.get("/v1/info", headers=bearer("reader"))
    assert ok.status_code == 200 and ok.json()["token"]["id"] == "reader"
    assert missing.status_code == 401
    assert "www-authenticate" not in missing.headers
    assert bearer_form.status_code == 401


async def test_missing_token_401_has_challenge(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        r = await c.get("/v1/info")
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"
    assert r.json()["error"]["code"] == "unauthorized"


async def test_wrong_scheme_401(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        r = await c.get("/v1/info", headers={"Authorization": f"Basic {TOKENS['admin'][0]}"})
    assert r.status_code == 401


async def test_unknown_token_401(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        r = await c.get("/v1/info", headers={"Authorization": "Bearer " + "x" * 43})
    assert r.status_code == 401


async def test_scope_missing_403(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        put = await c.put("/v1/templates/x", headers=bearer("verifier"), content=b"id: x\n")
        read = await c.get("/v1/templates", headers=bearer("verifier"))
        verify = await c.post("/v1/verify", headers=bearer("reader"), content=b"")
    assert put.status_code == 403
    assert put.json()["error"]["code"] == "forbidden"
    assert read.status_code == 403
    assert verify.status_code == 403


@pytest.mark.parametrize(
    ("method", "path", "scope"),
    [
        ("POST", "/v1/verify", "verify"),
        ("GET", "/v1/templates", "templates:read"),
        ("GET", "/v1/templates/x/versions", "templates:read"),
        ("PUT", "/v1/templates/x", "templates:write"),
        ("DELETE", "/v1/templates/x", "templates:write"),
        ("POST", "/v1/templates/x/induce", "templates:write"),
        ("POST", "/v1/templates/x/learn", "templates:write"),
        ("POST", "/v1/templates/x/versions/c1/approve", "templates:approve"),
        ("POST", "/v1/templates/x/other", "templates:write"),
        ("GET", "/v1/info", None),
        ("GET", "/elsewhere", None),
    ],
)
def test_route_scopes(method: str, path: str, scope: str | None) -> None:
    assert auth.required_scope(method, path) == scope
    assert auth.is_public(path, "/ui") is False


def test_public_routes() -> None:
    for path in ("/healthz", "/readyz", "/ui", "/ui/app.js"):
        assert auth.is_public(path, "/ui")
    assert not auth.is_public("/uix", "/ui")
    assert not auth.is_public("/ui/app.js", None)
    assert auth.is_public("/healthz", None)


async def test_ui_disabled_prefix_needs_token(make_cfg: Callable[..., ServerConfig]) -> None:
    on = create_app(make_cfg())
    off = create_app(make_cfg(ui={"enabled": False}))
    async with client_for(on) as c:
        assert (await c.get("/ui/x")).status_code == 404
    async with client_for(off) as c:
        assert (await c.get("/ui/x")).status_code == 401


def test_ui_path_overlapping_api_rejected(make_cfg: Callable[..., ServerConfig]) -> None:
    from pydantic import ValidationError  # noqa: PLC0415

    for bad in ("/", "/v1"):
        with pytest.raises(ValidationError):
            make_cfg(ui={"path": bad})


async def test_token_in_query_400_and_not_logged(
    make_cfg: Callable[..., ServerConfig], caplog: pytest.LogCaptureFixture
) -> None:
    token = TOKENS["admin"][0]
    caplog.set_level(logging.DEBUG)
    async with client_for(create_app(make_cfg())) as c:
        by_name = await c.get("/v1/info", params={"access_token": "anything"})
        by_value = await c.get("/v1/info", params={"q": token}, headers=bearer("admin"))
        public = await c.get("/healthz", params={"token": token})
    for r in (by_name, by_value, public):
        assert r.status_code == 400
        assert r.json()["error"]["code"] == "token_in_query"
        assert token not in r.text
    server_logs = [r.getMessage() for r in caplog.records if not r.name.startswith(("httpx", "httpcore"))]
    assert server_logs, "the access log records the requests"
    assert not any(token in m or "access_token" in m or "?" in m for m in server_logs)


async def test_reload_revokes_token(make_cfg: Callable[..., ServerConfig], tokens_file: Path) -> None:
    app = create_app(make_cfg(auth={"reload_interval_s": 0.001}))
    async with client_for(app) as c:
        assert (await c.get("/v1/info", headers=bearer("verifier"))).status_code == 200
        kept = {k: v for k, v in TOKENS.items() if k != "verifier"}
        write_tokens(tokens_file, kept)
        st = tokens_file.stat()
        os.utime(tokens_file, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        app.state.tokens.next_check = 0.0
        assert (await c.get("/v1/info", headers=bearer("verifier"))).status_code == 401
        assert (await c.get("/v1/info", headers=bearer("reader"))).status_code == 200


async def test_bad_tokens_file_keeps_previous_table(
    make_cfg: Callable[..., ServerConfig], tokens_file: Path, caplog: pytest.LogCaptureFixture
) -> None:
    app = create_app(make_cfg(auth={"reload_interval_s": 0.001}))
    secret_line = "broken-line-with-secret-material " + "s" * 40
    tokens_file.write_text(token_line("ok", "o" * 43, ["verify"]) + secret_line + "\n")
    st = tokens_file.stat()
    os.utime(tokens_file, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
    app.state.tokens.next_check = 0.0
    caplog.set_level(logging.DEBUG)
    async with client_for(app) as c:
        r = await c.get("/v1/info", headers=bearer("verifier"))
    assert r.status_code == 200
    errors = [rec.getMessage() for rec in caplog.records if rec.levelno >= logging.ERROR]
    assert any("line 2" in m for m in errors)
    assert not any("secret" in rec.getMessage() for rec in caplog.records)


def test_token_table_parse_rules(tmp_path: Path) -> None:
    good = token_line("a.b-c_1", "t" * 43, ["verify", "templates:read"])
    table = auth.TokenTable(write_tokens(tmp_path / "t", {}), reload_interval_s=10)
    assert table.lookup("t" * 43) is None
    for bad in (
        "only-two fields\n",
        "id unknown-scope sha256:" + "0" * 64 + "\n",
        "id verify sha256:XYZ\n",
        "bad/id verify sha256:" + "0" * 64 + "\n",
        good + good,  # duplicate id
    ):
        with pytest.raises(auth.TokenFileError):
            auth.parse_tokens(bad)
    entries = auth.parse_tokens(good)
    assert [e.id for e in entries.values()] == ["a.b-c_1"]


def test_missing_tokens_file_fails_startup(make_cfg: Callable[..., ServerConfig], tmp_path: Path) -> None:
    from sealgate_server.config import ConfigError  # noqa: PLC0415

    with pytest.raises(ConfigError, match=r"auth\.tokens_file"):
        create_app(make_cfg(auth={"tokens_file": str(tmp_path / "nope")}))


async def test_readyz_bare_without_token(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        bare = await c.get("/readyz")
        bad = await c.get("/readyz", headers={"Authorization": "Bearer " + "x" * 43})
        wrong_scope = await c.get("/readyz", headers=bearer("verifier"))
        full = await c.get("/readyz", headers=bearer("reader"))
    assert bare.status_code == 200
    assert bare.json() == {"status": "ready"}
    assert bad.json() == {"status": "ready"}
    assert wrong_scope.json() == {"status": "ready"}
    body = full.json()
    assert body["status"] == "ready"
    assert set(body["sandbox_features"]) == {"prlimit", "networkNamespace", "stdinInput"}
    assert body["version"]


async def test_auth_mode_none_grants_all(make_cfg: Callable[..., ServerConfig]) -> None:
    app = create_app(make_cfg(auth={"mode": "none"}))
    async with client_for(app) as c:
        r = await c.get("/v1/info")
    assert r.status_code == 200
    assert r.json()["token"]["id"] == "anonymous"
    assert "templates:approve" in r.json()["token"]["scopes"]


def test_gen_token_line_round_trips(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert auth.gen_token_cli("svc-1", "verify,templates:read") == 0
    token, line = capsys.readouterr().out.strip().splitlines()
    assert len(token) >= 43
    table = auth.TokenTable(tmp_path / "t", reload_interval_s=10, text=line + "\n")
    entry = table.lookup(token)
    assert entry is not None and entry.id == "svc-1"
    assert entry.scopes == frozenset({"verify", "templates:read"})


def test_gen_token_rejects_bad_scope(capsys: pytest.CaptureFixture[str]) -> None:
    assert auth.gen_token_cli("svc-1", "verify,root") == 2
    assert auth.gen_token_cli("bad id", "verify") == 2
    assert "root" not in capsys.readouterr().out


def test_hash_token_rejects_short(capsys: pytest.CaptureFixture[str]) -> None:
    assert auth.hash_token_cli(io.StringIO("short-token\n"), "svc", "verify") == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert "short-token" not in out.err


def test_hash_token_prints_line(capsys: pytest.CaptureFixture[str]) -> None:
    token = "h" * 40
    assert auth.hash_token_cli(io.StringIO(token + "\n"), "svc", "verify") == 0
    out = capsys.readouterr().out
    assert out == token_line("svc", token, ["verify"])
    assert token not in out


async def test_token_never_in_logs(
    make_cfg: Callable[..., ServerConfig], caplog: pytest.LogCaptureFixture, corpus: Path
) -> None:
    caplog.set_level(logging.DEBUG)
    app = create_app(make_cfg())
    pdf = next(corpus.glob("genuine/*.pdf")).read_bytes()
    async with client_for(app) as c:
        for tid in TOKENS:
            await c.get("/v1/info", headers=bearer(tid))
            await c.get("/readyz", headers=bearer(tid))
        await c.post("/v1/verify", headers=bearer("verifier"), files={"file": ("d.pdf", pdf)})
        await c.post("/v1/verify", headers=bearer("reader"), files={"file": ("d.pdf", pdf)})
        await c.get("/v1/info", headers={"Authorization": "Bearer " + TOKENS["admin"][0] + "x"})
    text = "\n".join(r.getMessage() + str(r.__dict__) for r in caplog.records)
    assert "token=verifier" in text or "verifier" in text
    for token, _ in TOKENS.values():
        assert token not in text
        assert token[:20] not in text
