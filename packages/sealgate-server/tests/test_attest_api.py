# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""POST /v1/verify with attest=true: the verdict plus a DSSE attestation, signed with Ed25519."""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import shutil
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sealgate import pipeline
from sealgate.api import VerifyResult
from sealgate.attest import PREDICATE_TYPE, AttestationError, verify_envelope
from sealgate.integrity import VerifyKey, content_digest, verify_response
from sealgate_server.app import create_app
from sealgate_server.config import ConfigError, ServerConfig, load_config
from server_helpers import bearer, client_for

pytestmark = pytest.mark.anyio

KID = "sealgate-test-1"


@pytest.fixture
def key_files(tmp_path: Path) -> tuple[Path, VerifyKey]:
    priv = ed25519.Ed25519PrivateKey.generate()
    path = tmp_path / "signing.pem"
    path.write_bytes(
        priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    pub = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return path, VerifyKey.ed25519_pem(KID, pub)


@pytest.fixture
def attest_cfg(
    make_cfg: Callable[..., ServerConfig], key_files: tuple[Path, VerifyKey]
) -> Callable[..., Any]:
    def build(
        http: dict[str, Any] | None = None, engine: dict[str, Any] | None = None, **integrity: Any
    ) -> ServerConfig:
        base = {"enabled": True, "key_file": str(key_files[0]), "key_id": KID}
        return make_cfg(integrity={**base, **integrity}, http=http or {}, engine=engine or {})

    return build


def _entry(manifest: list[dict[str, Any]], cls: str) -> dict[str, Any]:
    return next(e for e in manifest if e["cls"] == cls)


def _parts(corpus: Path, entry: dict[str, Any], **extra: str) -> tuple[dict[str, Any], dict[str, str], bytes]:
    pdf = (corpus / entry["id"]).read_bytes()
    files = {"file": ("upload-name.pdf", pdf, "application/pdf")}
    data = dict(extra)
    if entry["expected_file"]:
        data["expected"] = (corpus / entry["expected_file"]).read_text()
    return files, data, pdf


async def test_attest_flag_returns_envelope(
    attest_cfg: Callable[..., ServerConfig],
    key_files: tuple[Path, VerifyKey],
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
) -> None:
    files, data, pdf = _parts(corpus, _entry(manifest, "genuine"), attest="true")
    vk = key_files[1]
    async with client_for(create_app(attest_cfg())) as c:
        req = c.build_request("POST", "/v1/verify", headers=bearer("verifier"), files=files, data=data)
        sent = req.read()
        req.headers["Content-Digest"] = content_digest(sent)
        r = await c.send(req)
        plain = await c.post(
            "/v1/verify", headers=bearer("verifier"), files=files, data={**data, "attest": "false"}
        )
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {"verdict", "attestation"}
    verdict = body["verdict"]
    assert verdict["status"] == "PASS"
    st = verify_envelope(body["attestation"], {KID: vk}, pdf_sha256=hashlib.sha256(pdf).hexdigest())
    assert st["predicateType"] == PREDICATE_TYPE
    assert st["subject"][0]["name"] == "document.pdf"
    assert "upload-name" not in r.text.split('"attestation"')[1]
    p = st["predicate"]
    assert p["templateVersion"] == verdict["templateVersion"]
    assert p["approvalDigest"]
    assert p["rulesSource"] == "store"
    # the response signature still covers the whole body, attestation included
    signed = verify_response(
        status=r.status_code,
        headers=r.headers,
        body=r.content,
        sent_method="POST",
        sent_path="/v1/verify",
        sent_body=sent,
        keys={KID: vk},
        received_at=int(time.time()),
    )
    assert signed.request_digest
    # without the flag the response is the plain verdict, as before
    assert plain.status_code == 200
    assert "attestation" not in plain.json()
    assert plain.json()["status"] == "PASS"
    with pytest.raises(AttestationError):
        verify_envelope(body["attestation"], {KID: vk}, pdf_sha256="0" * 64)


async def test_attest_config_always_attests(
    attest_cfg: Callable[..., ServerConfig],
    key_files: tuple[Path, VerifyKey],
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
) -> None:
    files, data, pdf = _parts(corpus, _entry(manifest, "embedded_file"))
    async with client_for(create_app(attest_cfg(attest=True))) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), files=files, data=data)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"]["status"] == "QUARANTINE"
    st = verify_envelope(body["attestation"], {KID: key_files[1]}, pdf_sha256=hashlib.sha256(pdf).hexdigest())
    assert st["predicate"]["status"] == "QUARANTINE"
    assert st["predicate"]["approvalDigest"] is None
    assert st["predicate"]["templateId"] is None


@pytest.mark.parametrize(("flag", "config_attest"), [("true", False), (None, True)])
async def test_attest_refuses_inline_rules(  # noqa: PLR0913, PLR0917
    attest_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    templates_dir: Path,
    fixed_today: dt.date,
    flag: str | None,
    config_attest: bool,
) -> None:
    rules = next(templates_dir.glob("*.yaml")).read_text()
    extra = {"attest": flag} if flag else {}
    files, data, _ = _parts(corpus, _entry(manifest, "genuine"), rules=rules, **extra)
    cfg = attest_cfg(http={"allow_inline_rules": True}, attest=config_attest)
    async with client_for(create_app(cfg)) as c:
        r = await c.post("/v1/verify", headers=bearer("inline"), files=files, data=data)
        assert r.status_code == 400, r.text
        assert r.json()["error"]["code"] == "inline_rules_not_attestable"
        if not config_attest:  # the same inline request without attest still runs
            _, plain, _ = _parts(corpus, _entry(manifest, "genuine"), rules=rules)
            r = await c.post("/v1/verify", headers=bearer("inline"), files=files, data=plain)
            assert r.status_code == 200, r.text
            assert r.json()["rulesSource"] == "inline"


async def test_attest_with_hmac_400(
    make_cfg: Callable[..., ServerConfig],
    tmp_path: Path,
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
) -> None:
    secret = tmp_path / "hmac.key"
    secret.write_bytes(b"s" * 32)
    cfg = make_cfg(integrity={"enabled": True, "algorithm": "hmac-sha256", "key_file": str(secret)})
    files, data, _ = _parts(corpus, _entry(manifest, "genuine"), attest="true")
    async with client_for(create_app(cfg)) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), files=files, data=data)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "attestation_unavailable"
    # no signing key at all: the same refusal
    async with client_for(create_app(make_cfg())) as c:
        unsigned = await c.post("/v1/verify", headers=bearer("verifier"), files=files, data=data)
    assert unsigned.status_code == 400
    assert unsigned.json()["error"]["code"] == "attestation_unavailable"


async def test_attest_flag_values(
    attest_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
) -> None:
    files, data, _ = _parts(corpus, _entry(manifest, "genuine"), attest="yes")
    async with client_for(create_app(attest_cfg())) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), files=files, data=data)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "bad_request"


def test_attest_config_requires_enabled(tmp_path: Path, templates_dir: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        f"auth: {{mode: none}}\nengine: {{templates_dir: {templates_dir}}}\nintegrity: {{attest: true}}\n"
    )
    with pytest.raises(ConfigError, match=r"integrity\.attest"):
        load_config(cfg)


async def test_attest_uses_the_run_snapshot(  # noqa: PLR0913, PLR0917
    attest_cfg: Callable[..., ServerConfig],
    key_files: tuple[Path, VerifyKey],
    corpus: Path,
    manifest: list[dict[str, Any]],
    templates_dir: Path,
    tmp_path: Path,
    fixed_today: dt.date,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A template change while the run is in progress must not change the signed approval digest."""
    own = tmp_path / "templates"
    shutil.copytree(templates_dir, own)
    app = create_app(attest_cfg(engine={"templates_dir": str(own)}))
    store = app.state.engine.store
    original = store.list()[0]
    stripped = {**copy.deepcopy(original), "versions": []}
    real_rawscan = pipeline.rawscan

    def swap_then_scan(data: bytes, allowed: set[str], **kw: Any) -> Any:
        store.put(stripped)  # a concurrent PUT while the run is in progress
        return real_rawscan(data, allowed, **kw)

    monkeypatch.setattr(pipeline, "rawscan", swap_then_scan)
    files, data, pdf = _parts(corpus, _entry(manifest, "genuine"), attest="true")
    async with client_for(app) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), files=files, data=data)
    assert r.status_code == 200, r.text
    verdict = r.json()["verdict"]
    assert verdict["status"] == "PASS"
    assert store.list()[0]["versions"] == []  # the swap happened
    used = next(v for v in original["versions"] if v["id"] == verdict["templateVersion"])
    st = verify_envelope(
        r.json()["attestation"], {KID: key_files[1]}, pdf_sha256=hashlib.sha256(pdf).hexdigest()
    )
    assert st["predicate"]["approvalDigest"] == used["approval"]["digest"]
    assert st["predicate"]["rulesDigest"] == verdict["rulesDigest"]


async def test_attest_inconsistent_snapshot_is_500(
    attest_cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fail closed: no attestation (and no verdict) when the snapshot does not match rulesDigest."""
    app = create_app(attest_cfg())
    real = app.state.engine.verify_detailed

    def tampered(*a: Any, **k: Any) -> VerifyResult:
        res = real(*a, **k)
        return VerifyResult(verdict=res.verdict, template=res.template, rules=[])

    monkeypatch.setattr(app.state.engine, "verify_detailed", tampered)
    files, data, _ = _parts(corpus, _entry(manifest, "genuine"), attest="true")
    async with client_for(app) as c:
        r = await c.post("/v1/verify", headers=bearer("verifier"), files=files, data=data)
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "internal_error"
