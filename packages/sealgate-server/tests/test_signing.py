# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Signed responses (RFC 9421): the middleware signs, a consumer verifies with the public key."""

from __future__ import annotations

import datetime as dt
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sealgate.integrity import IntegrityError, VerifiedSignature, VerifyKey, content_digest, verify_response
from sealgate_server.app import create_app
from sealgate_server.config import ServerConfig
from server_helpers import bearer, client_for

pytestmark = pytest.mark.anyio

KID = "sealgate-test-1"
NONCE = "nonce_0123456789-abcdef"
BOUNDARY = "sealgate-test-boundary"
TID = "inspection-report"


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
def signed_cfg(
    make_cfg: Callable[..., ServerConfig], key_files: tuple[Path, VerifyKey]
) -> Callable[..., Any]:
    def build(**sections: dict[str, Any]) -> ServerConfig:
        integrity = {"enabled": True, "key_file": str(key_files[0]), "key_id": KID}
        return make_cfg(integrity={**integrity, **sections.pop("integrity", {})}, **sections)

    return build


def multipart(parts: dict[str, bytes]) -> tuple[bytes, str]:
    body = b""
    for name, data in parts.items():
        body += f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'.encode()
        body += data + b"\r\n"
    return body + f"--{BOUNDARY}--\r\n".encode(), f"multipart/form-data; boundary={BOUNDARY}"


def _genuine(corpus: Path, manifest: list[dict[str, Any]]) -> bytes:
    entry = next(e for e in manifest if e["cls"] == "genuine")
    parts = {"file": (corpus / entry["id"]).read_bytes()}
    if entry["expected_file"]:
        parts["expected"] = (corpus / entry["expected_file"]).read_bytes()
    return multipart(parts)[0]


async def _post(
    c: httpx.AsyncClient,
    body: bytes,
    *,
    nonce: str | None = NONCE,
    digest: str | None = None,
    who: str | None = "verifier",
) -> httpx.Response:
    headers = {"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"}
    headers["Content-Digest"] = digest if digest is not None else content_digest(body)
    if nonce is not None:
        headers["Sealgate-Nonce"] = nonce
    if who is not None:
        headers |= bearer(who)
    return await c.post("/v1/verify", headers=headers, content=body)


def _check(  # noqa: PLR0913 (mirrors verify_response)
    r: httpx.Response,
    vk: VerifyKey,
    *,
    sent: bytes | None,
    nonce: str | None = NONCE,
    method: str = "POST",
    path: str = "/v1/verify",
) -> VerifiedSignature:
    return verify_response(
        status=r.status_code,
        headers=r.headers,
        body=r.content,
        sent_method=method,
        sent_path=path,
        sent_body=sent,
        keys={KID: vk},
        received_at=int(time.time()),
        expected_nonce=nonce,
    )


async def test_signed_verify_response_verifies(
    signed_cfg: Callable[..., ServerConfig],
    key_files: tuple[Path, VerifyKey],
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
) -> None:
    body = _genuine(corpus, manifest)
    async with client_for(create_app(signed_cfg())) as c:
        r = await _post(c, body)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "PASS"
    v = _check(r, key_files[1], sent=body)
    assert v.request_digest and v.nonce == NONCE and v.kid == KID
    assert r.headers["content-digest"] == content_digest(r.content)
    # A different request body, or a tampered verdict, does not verify.
    with pytest.raises(IntegrityError) as e:
        _check(r, key_files[1], sent=body + b" ")
    assert e.value.code == "request_mismatch"
    tampered = httpx.Response(200, headers=r.headers, content=r.content.replace(b"PASS", b"FAIL"))
    with pytest.raises(IntegrityError) as e:
        _check(tampered, key_files[1], sent=body)
    assert e.value.code == "digest_mismatch"


async def test_request_content_digest_checked_400(
    signed_cfg: Callable[..., ServerConfig],
    key_files: tuple[Path, VerifyKey],
    corpus: Path,
    manifest: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = _genuine(corpus, manifest)
    app = create_app(signed_cfg())
    calls: list[int] = []
    monkeypatch.setattr(app.state.engine, "verify", lambda *a, **k: calls.append(1))
    async with client_for(app) as c:
        r = await _post(c, body, digest=content_digest(body + b"x"))
        sha512 = await _post(c, body, digest="sha-512=:AAAA:")
    assert r.status_code == 400 and r.json()["error"]["code"] == "request_digest_mismatch"
    assert sha512.status_code == 400 and sha512.json()["error"]["code"] == "request_digest_mismatch"
    assert calls == [], "verification never started"
    v = _check(r, key_files[1], sent=body)
    assert not v.request_digest  # the mismatching digest is not bound


async def test_bad_nonce_400(
    signed_cfg: Callable[..., ServerConfig], key_files: tuple[Path, VerifyKey]
) -> None:
    body = multipart({"file": b"%PDF-1.7"})[0]
    async with client_for(create_app(signed_cfg())) as c:
        short = await _post(c, body, nonce="short")
        bad = await _post(c, body, nonce="x" * 16 + "!")
        noauth = await _post(c, body, nonce="bad nonce value!!", who=None)
    for r in (short, bad, noauth):
        assert r.status_code == 400 and r.json()["error"]["code"] == "bad_nonce"
        _check(r, key_files[1], sent=body, nonce=None)


async def test_signed_401_and_503_with_nonce(
    signed_cfg: Callable[..., ServerConfig], key_files: tuple[Path, VerifyKey]
) -> None:
    body = multipart({"file": b"%PDF-1.7"})[0]
    app = create_app(signed_cfg())
    async with client_for(app) as c:
        unauth = await _post(c, body, who=None)
        forbidden = await _post(c, body, who="reader")
        app.state.engine = None
        not_ready = await _post(c, body)
    assert unauth.status_code == 401 and forbidden.status_code == 403 and not_ready.status_code == 503
    for r in (unauth, forbidden, not_ready):
        v = _check(r, key_files[1], sent=body)
        assert v.nonce == NONCE and not v.request_digest
        with pytest.raises(IntegrityError) as e:
            _check(r, key_files[1], sent=body, nonce="another_nonce_0123456")
        assert e.value.code == "nonce_mismatch"


async def test_signed_413(signed_cfg: Callable[..., ServerConfig], key_files: tuple[Path, VerifyKey]) -> None:
    body = multipart({"file": b"%PDF-1.7" + b"x" * 4096})[0]
    async with client_for(create_app(signed_cfg(http={"max_upload_bytes": 1024}))) as c:
        r = await _post(c, body)
    assert r.status_code == 413
    _check(r, key_files[1], sent=body)


async def test_yaml_template_response_signed(
    signed_cfg: Callable[..., ServerConfig], key_files: tuple[Path, VerifyKey]
) -> None:
    async with client_for(create_app(signed_cfg())) as c:
        r = await c.get(
            f"/v1/templates/{TID}",
            headers={**bearer("reader"), "Accept": "application/yaml", "Sealgate-Nonce": NONCE},
        )
        listing = await c.get("/v1/templates", headers=bearer("reader"))
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/yaml")
    v = _check(r, key_files[1], sent=None, method="GET", path=f"/v1/templates/{TID}")
    assert v.nonce == NONCE
    _check(listing, key_files[1], sent=None, nonce=None, method="GET", path="/v1/templates")


async def test_unsigned_when_disabled(
    make_cfg: Callable[..., ServerConfig], signed_cfg: Callable[..., ServerConfig]
) -> None:
    async with client_for(create_app(make_cfg())) as c:
        r = await c.get("/v1/templates", headers={**bearer("reader"), "Sealgate-Nonce": "bad"})
    assert r.status_code == 200
    assert "signature" not in r.headers and "content-digest" not in r.headers
    async with client_for(create_app(signed_cfg(integrity={"cover": ["verify"]}))) as c:
        templates = await c.get("/v1/templates", headers=bearer("reader"))
        info = await c.get("/v1/info", headers=bearer("reader"))
    assert "signature" not in templates.headers, "templates group not covered"
    assert "signature" not in info.headers
    assert info.json()["integrity"] is True


async def test_signing_failure_is_500(
    signed_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(**kwargs: Any) -> dict[str, str]:
        raise RuntimeError("signer down")

    monkeypatch.setattr("sealgate_server.signing.sign_response", broken)
    async with client_for(create_app(signed_cfg())) as c:
        r = await c.get("/v1/templates", headers=bearer("reader"))
    assert r.status_code == 500 and r.json()["error"]["code"] == "signing_failed"
    assert "signature" not in r.headers


async def test_oversized_response_is_500(
    signed_cfg: Callable[..., ServerConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sealgate_server.signing.MIN_BUFFER_BYTES", 16)
    async with client_for(create_app(signed_cfg(http={"max_template_bytes": 16}))) as c:
        r = await c.get("/v1/templates", headers=bearer("reader"))
    assert r.status_code == 500 and r.json()["error"]["code"] == "signing_failed"
    assert "signature" not in r.headers


async def test_unhandled_route_error_is_signed_500(
    signed_cfg: Callable[..., ServerConfig],
    key_files: tuple[Path, VerifyKey],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*a: Any, **k: Any) -> Any:
        raise RuntimeError("store broken")

    app = create_app(signed_cfg())
    monkeypatch.setattr(app.state.engine.store, "list", boom)
    async with client_for(app) as c:
        r = await c.get("/v1/templates", headers=bearer("reader"))
    assert r.status_code == 500
    _check(r, key_files[1], sent=None, nonce=None, method="GET", path="/v1/templates")


async def test_delete_204_signed(
    signed_cfg: Callable[..., ServerConfig],
    key_files: tuple[Path, VerifyKey],
    tmp_path: Path,
    templates_dir: Path,
) -> None:
    store = tmp_path / "store"
    store.mkdir()
    for p in templates_dir.iterdir():
        (store / p.name).write_bytes(p.read_bytes())
    app = create_app(signed_cfg(engine={"templates_dir": str(store)}))
    async with client_for(app) as c:
        r = await c.delete(f"/v1/templates/{TID}", headers=bearer("admin"))
    assert r.status_code == 204
    _check(r, key_files[1], sent=None, nonce=None, method="DELETE", path=f"/v1/templates/{TID}")


def test_bad_signing_key_is_config_error(signed_cfg: Callable[..., ServerConfig], tmp_path: Path) -> None:
    from sealgate_server.config import ConfigError  # noqa: PLC0415

    bad = tmp_path / "bad.pem"
    bad.write_bytes(b"not a key")
    with pytest.raises(ConfigError, match=r"integrity\.key_file"):
        create_app(signed_cfg(integrity={"key_file": str(bad)}))
