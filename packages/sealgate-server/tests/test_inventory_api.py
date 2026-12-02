# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""POST /v1/verify with inventory=true: the verdict plus a CycloneDX inventory."""

from __future__ import annotations

import base64
import datetime as dt
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sealgate.canonical import sha256_json
from sealgate_server.app import create_app
from sealgate_server.config import ServerConfig
from server_helpers import bearer, client_for

pytestmark = pytest.mark.anyio


def _files(corpus: Path, manifest: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, str]]:
    e = next(e for e in manifest if e["cls"] == "genuine")
    files = {"file": ("doc.pdf", (corpus / e["id"]).read_bytes(), "application/pdf")}
    return files, {"expected": (corpus / e["expected_file"]).read_text()}


async def test_inventory_flag(
    make_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
) -> None:
    files, data = _files(corpus, manifest)
    async with client_for(create_app(make_cfg())) as c:
        r = await c.post(
            "/v1/verify", headers=bearer("verifier"), files=files, data={**data, "inventory": "true"}
        )
        plain = await c.post(
            "/v1/verify", headers=bearer("verifier"), files=files, data={**data, "inventory": "false"}
        )
        bad = await c.post(
            "/v1/verify", headers=bearer("verifier"), files=files, data={**data, "inventory": "yes"}
        )
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {"verdict", "inventory"}
    assert body["inventory"]["bomFormat"] == "CycloneDX"
    assert body["inventory"]["metadata"]["component"]["hashes"][0]["content"] == body["verdict"]["sha256"]
    assert "status" in plain.json()  # off: the plain verdict, as before
    assert bad.status_code == 400


async def test_inventory_with_attestation(
    make_cfg: Callable[..., ServerConfig],
    tmp_path: Path,
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
) -> None:
    pem = tmp_path / "signing.pem"
    pem.write_bytes(
        ed25519.Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    cfg = make_cfg(integrity={"enabled": True, "key_file": str(pem), "key_id": "k1"})
    files, data = _files(corpus, manifest)
    async with client_for(create_app(cfg)) as c:
        r = await c.post(
            "/v1/verify",
            headers=bearer("verifier"),
            files=files,
            data={**data, "inventory": "true", "attest": "true"},
        )
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {"verdict", "inventory", "attestation"}
    pred = json.loads(base64.b64decode(body["attestation"]["payload"]))["predicate"]
    assert pred["inventoryDigest"] == sha256_json(body["inventory"])
