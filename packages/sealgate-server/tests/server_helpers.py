# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Importable test helpers (test modules must not import conftest: the core package has one too)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import httpx

# id -> (token, scopes). Tokens are fixed test values, 43 base64url characters each.
TOKENS: dict[str, tuple[str, list[str]]] = {
    "verifier": ("v" * 11 + "Tok3nForVerifyOnly_0123456789abc", ["verify"]),
    "inline": ("i" * 11 + "Tok3nForInlineRules_0123456789ab", ["verify", "verify:inline-rules"]),
    "reader": ("r" * 11 + "Tok3nForTemplateRead_0123456789a", ["templates:read"]),
    "writer": ("w" * 11 + "Tok3nForTemplateWrite_0123456789", ["templates:read", "templates:write"]),
    "admin": (
        "a" * 11 + "Tok3nForEverything_0123456789abc",
        ["verify", "verify:inline-rules", "templates:read", "templates:write", "templates:approve"],
    ),
}


def token_line(tid: str, token: str, scopes: list[str]) -> str:
    return f"{tid} {','.join(scopes)} sha256:{hashlib.sha256(token.encode()).hexdigest()}\n"


def write_tokens(path: Path, tokens: dict[str, tuple[str, list[str]]] = TOKENS) -> Path:
    path.write_text("# test tokens\n\n" + "".join(token_line(k, t, s) for k, (t, s) in tokens.items()))
    return path


def bearer(tid: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKENS[tid][0]}"}


def client_for(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")
