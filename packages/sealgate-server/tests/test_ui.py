# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""The static web UI: files, CSP, the public config document and the disabled case."""

from __future__ import annotations

import re
from collections.abc import Callable

import pytest
from sealgate_server.app import create_app
from sealgate_server.config import ServerConfig
from server_helpers import TOKENS, client_for

pytestmark = pytest.mark.anyio

CSP = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'"


async def test_ui_served_with_csp(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        for name, kind in (("", "text/html"), ("app.js", "javascript"), ("app.css", "text/css")):
            r = await c.get(f"/ui/{name}")  # no token: the UI is public
            assert r.status_code == 200, name
            assert kind in r.headers["content-type"]
            assert r.headers["content-security-policy"] == CSP
            assert r.headers["x-content-type-options"] == "nosniff"
        html = (await c.get("/ui/")).text
        for tab in ("Samples", "Templates", "Test file"):
            assert tab in html
        assert not re.search(r"<script(?![^>]*\bsrc=)", html)  # no inline script
        assert "style=" not in html and "<style" not in html
        for ident in ("smp-form", "smp-files", "smp-report", "smp-sketch", "smp-save"):
            assert f'id="{ident}"' in html
        for ident in (
            "tst-form",
            "tst-file",
            "tst-badge",
            "tst-findings",
            "tst-durations",
            "tst-raw",
            "tst-copy",
        ):
            assert f'id="{ident}"' in html
        assert "Test file evaluation: coming" not in html
        assert "style=" not in (await c.get("/ui/app.js")).text
        assert "innerHTML" not in (await c.get("/ui/app.js")).text
        assert "content-security-policy" not in (await c.get("/healthz")).headers


async def test_ui_redirect_without_slash(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        r = await c.get("/ui")
        assert r.status_code in (301, 307)
        assert r.headers["location"].endswith("/ui/")


async def test_ui_config_has_no_secrets(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(
        create_app(make_cfg(auth={"header": "X-Sealgate-Token"}, ui={"path": "/a/b"}))
    ) as c:
        r = await c.get("/a/b/config.json")
        assert r.status_code == 200
        assert r.json() == {"authMode": "token", "authHeader": "X-Sealgate-Token", "apiBase": "../../"}
        assert r.headers["content-security-policy"] == CSP
        for _, (token, _s) in TOKENS.items():
            assert token not in r.text


async def test_ui_config_default_header(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg())) as c:
        assert (await c.get("/ui/config.json")).json()["authHeader"] == "Authorization"


async def test_ui_disabled_404(make_cfg: Callable[..., ServerConfig]) -> None:
    async with client_for(create_app(make_cfg(ui={"enabled": False}))) as c:
        for path in ("/ui/", "/ui/app.js", "/ui/config.json"):
            r = await c.get(path)
            assert r.status_code == 401  # not public, so a token is needed first
        r = await c.get("/ui/", headers={"Authorization": f"Bearer {TOKENS['admin'][0]}"})
        assert r.status_code == 404
        assert "content-security-policy" not in r.headers
