# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Verdict attestations: in-toto Statement v1 in a DSSE envelope, signed with Ed25519."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sealgate import pipeline
from sealgate.api import Engine, VerifyResult
from sealgate.attest import (
    PAYLOAD_TYPE,
    PREDICATE_TYPE,
    STATEMENT_TYPE,
    AttestationError,
    attest,
    build_statement,
    pae,
    sign_envelope,
    verify_envelope,
)
from sealgate.canonical import sha256_json
from sealgate.cli import main
from sealgate.integrity import SigningKey, VerifyKey
from sealgate.matchers import load_library
from sealgate.settings import Settings
from sealgate.templates import TemplateStore
from sealgate.types import Expected, Template, Verdict

KID = "sealgate-test-1"
NOW = dt.datetime(2026, 12, 1, 10, 0, 0, tzinfo=dt.UTC)
TODAY = "2026-12-01"
COSIGN = shutil.which("cosign") or (
    str(Path.home() / ".local/bin/cosign") if (Path.home() / ".local/bin/cosign").is_file() else None
)


def _manifest(corpus: Path) -> list[dict[str, Any]]:
    return json.loads((corpus / "manifest.json").read_text())["fixtures"]


def _entry(corpus: Path, cls: str) -> dict[str, Any]:
    return next(e for e in _manifest(corpus) if e["cls"] == cls)


def _case(corpus: Path, cls: str) -> tuple[bytes, Expected | None]:
    e = _entry(corpus, cls)
    exp = json.loads((corpus / e["expected_file"]).read_text()) if e["expected_file"] else None
    return (corpus / e["id"]).read_bytes(), exp


@pytest.fixture(scope="module")
def pair() -> tuple[SigningKey, VerifyKey, bytes]:
    priv = ed25519.Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    pub = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return SigningKey.ed25519_pem(KID, pem), VerifyKey.ed25519_pem(KID, pub), pub


@pytest.fixture(scope="module")
def genuine(corpus: Path, golden_engine: Engine, corpus_today: dt.date) -> tuple[bytes, Verdict]:
    data, exp = _case(corpus, "genuine")
    verdict = golden_engine.verify(data, expected=exp, today=corpus_today)
    assert verdict["status"] == "PASS"
    return data, verdict


def _statement(verdict: Verdict, template: Template | None) -> dict[str, Any]:
    return build_statement(verdict, template, now=NOW)


def _resign(statement: dict[str, Any], key: SigningKey, payload_type: str = PAYLOAD_TYPE) -> dict[str, Any]:
    body = json.dumps(statement).encode()
    sig = base64.b64encode(key.sign(pae(payload_type, body))).decode()
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(body).decode(),
        "signatures": [{"keyid": key.kid, "sig": sig}],
    }


# ------------------------------------------------------------------------------- core


def test_roundtrip(
    genuine: tuple[bytes, Verdict], golden_template: Template, pair: tuple[SigningKey, VerifyKey, bytes]
) -> None:
    data, verdict = genuine
    sk, vk, _ = pair
    statement = _statement(verdict, golden_template)
    env = sign_envelope(statement, sk)
    assert set(env) == {"payloadType", "payload", "signatures"}
    assert env["payloadType"] == "application/vnd.in-toto+json"
    assert env["signatures"][0]["keyid"] == KID
    got = verify_envelope(env, {KID: vk}, pdf_sha256=hashlib.sha256(data).hexdigest())
    assert got == statement
    assert got["_type"] == STATEMENT_TYPE == "https://in-toto.io/Statement/v1"
    assert (
        got["predicateType"]
        == PREDICATE_TYPE
        == "https://github.com/D3vl0per/sealgate/attestation/verification/v1"
    )
    assert got["subject"] == [{"name": "document.pdf", "digest": {"sha256": verdict["sha256"]}}]
    p = got["predicate"]
    version = next(v for v in golden_template["versions"] if v["id"] == verdict["templateVersion"])
    assert p["approvalDigest"] == version["approval"]["digest"]
    assert p["status"] == "PASS"
    assert p["templateId"] == verdict["templateId"]
    assert p["verifier"] == {"id": "sealgate", "version": verdict["sealgateVersion"]}
    assert p["timeVerified"] == "2026-12-01T10:00:00Z"
    assert p["rulesSource"] == "store"
    assert p["rulesDigest"] == verdict["rulesDigest"]
    assert p["skeletonSha256"] == verdict["skeletonSha256"]
    assert p["signal"] == verdict["signal"]
    # without a PDF the subject is not checked
    assert verify_envelope(env, {KID: vk}) == statement


def test_statement_key_set(genuine: tuple[bytes, Verdict], golden_template: Template) -> None:
    p = _statement(genuine[1], golden_template)["predicate"]
    assert set(p) == {
        "status",
        "signal",
        "findings",
        "templateId",
        "templateVersion",
        "approvalDigest",
        "rulesSource",
        "rulesDigest",
        "skeletonSha256",
        "tlshDistance",
        "verifier",
        "timeVerified",
    }


def test_no_template_means_no_approval_digest(genuine: tuple[bytes, Verdict]) -> None:
    assert _statement(genuine[1], None)["predicate"]["approvalDigest"] is None
    other: Template = {"id": "other", "versions": []}
    assert _statement(genuine[1], other)["predicate"]["approvalDigest"] is None


def test_dsse_pae_vector() -> None:
    """The example from the DSSE protocol (secure-systems-lab/dsse, protocol.md)."""
    assert pae("http://example.com/HelloWorld", b"hello world") == (
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    )
    assert pae("", b"") == b"DSSEv1 0  0 "
    # lengths are byte lengths, not character counts
    assert pae("t", "é".encode()) == b"DSSEv1 1 t 2 \xc3\xa9"


def test_tampered_payload_fails(
    genuine: tuple[bytes, Verdict], golden_template: Template, pair: tuple[SigningKey, VerifyKey, bytes]
) -> None:
    sk, vk, _ = pair
    statement = _statement(genuine[1], golden_template)
    env = sign_envelope(statement, sk)
    forged = copy.deepcopy(statement)
    forged["predicate"]["status"] = "PASS" if statement["predicate"]["status"] != "PASS" else "REJECT"
    bad = {**env, "payload": base64.b64encode(json.dumps(forged).encode()).decode()}
    with pytest.raises(AttestationError) as e:
        verify_envelope(bad, {KID: vk})
    assert e.value.code == "bad_signature"
    # the payload type is covered by the signature too
    with pytest.raises(AttestationError) as e:
        verify_envelope({**env, "payloadType": "application/json"}, {KID: vk})
    assert e.value.code == "bad_signature"
    # a signature by another key under the same kid
    other = SigningKey("x", "ed25519", ed25519.Ed25519PrivateKey.generate())
    env2 = sign_envelope(statement, SigningKey(KID, "ed25519", other._key))
    with pytest.raises(AttestationError) as e:
        verify_envelope(env2, {KID: vk})
    assert e.value.code == "bad_signature"


def test_unknown_key(
    genuine: tuple[bytes, Verdict], golden_template: Template, pair: tuple[SigningKey, VerifyKey, bytes]
) -> None:
    sk, vk, _ = pair
    env = sign_envelope(_statement(genuine[1], golden_template), sk)
    with pytest.raises(AttestationError) as e:
        verify_envelope(env, {"another-kid": vk})
    assert e.value.code == "unknown_key"
    hmac_key = VerifyKey.hmac(KID, b"k" * 32)
    with pytest.raises(AttestationError) as e:
        verify_envelope(env, {KID: hmac_key})
    assert e.value.code == "unknown_key"


def test_payload_and_predicate_type(
    genuine: tuple[bytes, Verdict], golden_template: Template, pair: tuple[SigningKey, VerifyKey, bytes]
) -> None:
    sk, vk, _ = pair
    statement = _statement(genuine[1], golden_template)
    with pytest.raises(AttestationError) as e:
        verify_envelope(_resign(statement, sk, "application/json"), {KID: vk})
    assert e.value.code == "payload_type"
    with pytest.raises(AttestationError) as e:
        verify_envelope(
            _resign({**statement, "predicateType": "https://slsa.dev/provenance/v1"}, sk), {KID: vk}
        )
    assert e.value.code == "predicate_type"
    with pytest.raises(AttestationError) as e:
        verify_envelope(_resign({**statement, "_type": "https://in-toto.io/Statement/v0.1"}, sk), {KID: vk})
    assert e.value.code == "predicate_type"


@pytest.mark.parametrize(
    "env",
    [
        None,
        {},
        {"payloadType": PAYLOAD_TYPE, "payload": "!!", "signatures": [{"keyid": KID, "sig": "AA=="}]},
        {"payloadType": PAYLOAD_TYPE, "payload": "e30=", "signatures": []},
        {"payloadType": PAYLOAD_TYPE, "payload": "e30=", "signatures": [{"keyid": KID, "sig": 1}]},
        {"payloadType": 1, "payload": "e30=", "signatures": [{"keyid": KID, "sig": "AA=="}]},
    ],
)
def test_malformed_envelope(env: Any, pair: tuple[SigningKey, VerifyKey, bytes]) -> None:
    with pytest.raises(AttestationError) as e:
        verify_envelope(env, {KID: pair[1]})
    assert e.value.code == "malformed"


def test_signed_non_json_payload_is_malformed(pair: tuple[SigningKey, VerifyKey, bytes]) -> None:
    sk, vk, _ = pair
    body = b"not json"
    env = {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(body).decode(),
        "signatures": [{"keyid": KID, "sig": base64.b64encode(sk.sign(pae(PAYLOAD_TYPE, body))).decode()}],
    }
    with pytest.raises(AttestationError) as e:
        verify_envelope(env, {KID: vk})
    assert e.value.code == "malformed"


def test_url_safe_unpadded_payload_accepted(
    genuine: tuple[bytes, Verdict], golden_template: Template, pair: tuple[SigningKey, VerifyKey, bytes]
) -> None:
    sk, vk, _ = pair
    env = sign_envelope(_statement(genuine[1], golden_template), sk)
    raw = base64.b64decode(env["payload"])
    alt = {**env, "payload": base64.urlsafe_b64encode(raw).decode().rstrip("=")}
    assert verify_envelope(alt, {KID: vk})["subject"][0]["name"] == "document.pdf"


def test_hmac_key_cannot_sign(genuine: tuple[bytes, Verdict]) -> None:
    with pytest.raises(ValueError, match="ed25519"):
        sign_envelope(_statement(genuine[1], None), SigningKey.hmac(KID, b"k" * 32))


def test_subject_mismatch_with_other_pdf(
    corpus: Path,
    genuine: tuple[bytes, Verdict],
    golden_template: Template,
    pair: tuple[SigningKey, VerifyKey, bytes],
) -> None:
    sk, vk, _ = pair
    env = sign_envelope(_statement(genuine[1], golden_template), sk)
    other, _ = _case(corpus, "trailing_junk")
    with pytest.raises(AttestationError) as e:
        verify_envelope(env, {KID: vk}, pdf_sha256=hashlib.sha256(other).hexdigest())
    assert e.value.code == "subject_mismatch"
    upper = hashlib.sha256(genuine[0]).hexdigest().upper()
    assert verify_envelope(env, {KID: vk}, pdf_sha256=upper)


@pytest.mark.parametrize("cls", ["expected_mismatch", "status_unseen", "genuine"])
def test_predicate_has_no_values_or_details(  # noqa: PLR0913, PLR0917
    corpus: Path,
    golden_engine: Engine,
    golden_template: Template,
    corpus_today: dt.date,
    pair: tuple[SigningKey, VerifyKey, bytes],
    cls: str,
) -> None:
    data, exp = _case(corpus, cls)
    assert exp is not None
    exp = cast(Expected, {**exp, "requestId": "req-attest-0001"})
    verdict = golden_engine.verify(data, expected=exp, today=corpus_today)
    assert any(f["detail"] for f in verdict["findings"]) or cls == "genuine"
    env = sign_envelope(_statement(verdict, golden_template), pair[0])
    payload = base64.b64decode(env["payload"]).decode()
    statement = json.loads(payload)
    for value in exp.get("fields", {}).values():
        assert value not in payload
    assert "detail" not in payload
    for f in verdict["findings"]:
        if " " in f["detail"]:  # a bare field name such as "status" may equal a predicate key
            assert f["detail"] not in payload
    assert statement["predicate"]["findings"] == [
        {"code": f["code"], "severity": f["severity"], "check": f["check"]} for f in verdict["findings"]
    ]
    for banned in ("req-attest-0001", verdict["verdictId"], "durationsMs", "requestId", "verdictId"):
        assert banned not in payload
    assert Path(_entry(corpus, cls)["id"]).name not in payload
    for v in golden_template["versions"]:  # the approver is a person: never in the statement
        if "approval" in v:
            assert v["approval"]["by"] not in payload


def test_inline_rules_visible_in_predicate(
    genuine: tuple[bytes, Verdict],
    corpus: Path,
    golden_engine: Engine,
    golden_template: Template,
    corpus_today: dt.date,
) -> None:
    data, exp = _case(corpus, "genuine")
    verdict = golden_engine.verify(data, expected=exp, templates=[golden_template], today=corpus_today)
    p = _statement(verdict, golden_template)["predicate"]
    assert p["rulesSource"] == "inline"
    assert p["rulesDigest"] == verdict["rulesDigest"]
    assert p["rulesDigest"] == sha256_json([golden_template])
    assert _statement(genuine[1], golden_template)["predicate"]["rulesSource"] == "store"


def _stripped(template: Template) -> Template:
    """The same template with every version removed (as if edited while a run is in progress)."""
    out = copy.deepcopy(template)
    out["versions"] = []
    return out


def test_store_change_during_run_keeps_snapshot(  # noqa: PLR0913, PLR0917
    tmp_path: Path,
    corpus: Path,
    golden_template: Template,
    golden_key_file: Path,
    corpus_today: dt.date,
    pair: tuple[SigningKey, VerifyKey, bytes],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = TemplateStore(tmp_path / "templates", load_library())
    store.put(golden_template)
    engine = Engine(store, Settings(profile_key_path=golden_key_file))
    real_rawscan = pipeline.rawscan

    def swap_then_scan(data: bytes, allowed: set[str], **kw: Any) -> Any:
        store.put(_stripped(golden_template))  # a concurrent PUT while the run is in progress
        return real_rawscan(data, allowed, **kw)

    monkeypatch.setattr(pipeline, "rawscan", swap_then_scan)
    data, exp = _case(corpus, "genuine")
    result = engine.verify_detailed(data, expected=exp, today=corpus_today)
    verdict = result.verdict
    assert verdict["status"] == "PASS"
    assert store.list()[0]["versions"] == []  # the swap happened
    used = next(v for v in golden_template["versions"] if v["id"] == verdict["templateVersion"])
    assert result.template is not None
    assert result.template["versions"] == golden_template["versions"]
    assert sha256_json(result.rules) == verdict["rulesDigest"]
    st = verify_envelope(attest(result, pair[0], now=NOW), {KID: pair[1]}, pdf_sha256=verdict["sha256"])
    assert st["predicate"]["approvalDigest"] == used["approval"]["digest"]
    # reading the store again after the run would have named no version at all
    after = next(t for t in store.list() if t["id"] == verdict["templateId"])
    assert build_statement(verdict, after, now=NOW)["predicate"]["approvalDigest"] is None


def test_attest_fails_closed_on_inconsistent_result(
    genuine: tuple[bytes, Verdict], golden_template: Template, pair: tuple[SigningKey, VerifyKey, bytes]
) -> None:
    verdict = genuine[1]
    ok = VerifyResult(verdict=verdict, template=golden_template, rules=[golden_template])
    assert sha256_json(ok.rules) == verdict["rulesDigest"]
    assert attest(ok, pair[0])["payloadType"] == PAYLOAD_TYPE
    other = _stripped(golden_template)
    with pytest.raises(ValueError, match="rulesDigest"):
        attest(VerifyResult(verdict=verdict, template=other, rules=[other]), pair[0])
    with pytest.raises(ValueError, match="snapshot"):
        attest(VerifyResult(verdict=verdict, template=other, rules=[golden_template]), pair[0])
    assert attest(VerifyResult(verdict=verdict, template=None, rules=[golden_template]), pair[0])


# -------------------------------------------------------------------------------- CLI


def _keyfiles(tmp_path: Path, pair: tuple[SigningKey, VerifyKey, bytes]) -> tuple[Path, Path]:
    priv = tmp_path / "attest.pem"
    priv.write_bytes(
        pair[0]._key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    pub = tmp_path / "attest.pem.pub"
    pub.write_bytes(pair[2])
    return priv, pub


def _cli_attest(
    tmp_path: Path, corpus: Path, golden_store: TemplateStore, golden_key_file: Path, priv: Path, *extra: str
) -> tuple[int, Path, Path]:
    e = _entry(corpus, "genuine")
    pdf = corpus / e["id"]
    out = tmp_path / "out.intoto.json"
    code = main(
        [
            "verify",
            str(pdf),
            "--templates",
            str(golden_store.root),
            "--profile-key",
            str(golden_key_file),
            "--today",
            TODAY,
            "--expected",
            str(corpus / e["expected_file"]),
            "--attest-key",
            str(priv),
            "--attest-out",
            str(out),
            *extra,
        ]
    )
    return code, pdf, out


def test_cli_attest_and_verify_attestation(  # noqa: PLR0913, PLR0917
    tmp_path: Path,
    corpus: Path,
    golden_store: TemplateStore,
    golden_key_file: Path,
    pair: tuple[SigningKey, VerifyKey, bytes],
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv, pub = _keyfiles(tmp_path, pair)
    code, pdf, out = _cli_attest(tmp_path, corpus, golden_store, golden_key_file, priv, "--attest-kid", KID)
    assert code == 0
    verdict = json.loads(capsys.readouterr().out)
    env = json.loads(out.read_text())
    assert env["signatures"][0]["keyid"] == KID
    st = verify_envelope(env, {KID: pair[1]}, pdf_sha256=verdict["sha256"])
    assert st["predicate"]["approvalDigest"]
    assert main(["verify-attestation", str(out), "--pubkey", str(pub), "--file", str(pdf)]) == 0
    assert "valid" in capsys.readouterr().out
    assert main(["verify-attestation", str(out), "--pubkey", str(pub)]) == 0
    capsys.readouterr()
    other = corpus / _entry(corpus, "trailing_junk")["id"]
    assert main(["verify-attestation", str(out), "--pubkey", str(pub), "--file", str(other)]) == 1
    assert capsys.readouterr().out.strip() == "subject_mismatch"
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps({**env, "payload": base64.b64encode(b"{}").decode()}))
    assert main(["verify-attestation", str(tampered), "--pubkey", str(pub)]) == 1
    assert capsys.readouterr().out.strip() == "bad_signature"
    notjson = tmp_path / "bad.json"
    notjson.write_text("nope")
    assert main(["verify-attestation", str(notjson), "--pubkey", str(pub)]) == 1
    assert capsys.readouterr().out.strip() == "malformed"


def test_cli_attest_default_kid_and_no_overwrite(  # noqa: PLR0913, PLR0917
    tmp_path: Path,
    corpus: Path,
    golden_store: TemplateStore,
    golden_key_file: Path,
    pair: tuple[SigningKey, VerifyKey, bytes],
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv, pub = _keyfiles(tmp_path, pair)
    code, _, out = _cli_attest(tmp_path, corpus, golden_store, golden_key_file, priv)
    assert code == 0
    assert json.loads(out.read_text())["signatures"][0]["keyid"] == "sealgate-2026-1"
    assert main(["verify-attestation", str(out), "--pubkey", str(pub)]) == 0
    capsys.readouterr()
    code, _, _ = _cli_attest(tmp_path, corpus, golden_store, golden_key_file, priv)
    assert code == 2
    assert "already exists" in capsys.readouterr().err


def test_cli_attest_flags_go_together(
    tmp_path: Path, corpus: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pdf = corpus / _entry(corpus, "genuine")["id"]
    assert main(["verify", str(pdf), "--templates", str(tmp_path), "--attest-out", "x.json"]) == 2
    assert "--attest-key" in capsys.readouterr().err
    bad = tmp_path / "bad.pem"
    bad.write_bytes(b"k" * 32)
    assert main(["verify-attestation", str(bad), "--pubkey", str(bad)]) == 2
    assert "--pubkey" in capsys.readouterr().err


# ----------------------------------------------------------------------------- cosign


def _offline() -> list[str]:
    """``unshare -rn``: run in a namespace without network. Skips the test when it cannot."""
    unshare = shutil.which("unshare")
    if unshare is None:
        pytest.skip("no network namespace available (unshare missing)")
    probe = subprocess.run([unshare, "-rn", "true"], capture_output=True, check=False)  # noqa: S603
    if probe.returncode != 0:
        pytest.skip("no network namespace available")
    return [unshare, "-rn"]


@pytest.mark.slow
@pytest.mark.skipif(COSIGN is None, reason="cosign not installed")
def test_cosign_verifies_envelope(
    tmp_path: Path,
    genuine: tuple[bytes, Verdict],
    golden_template: Template,
    pair: tuple[SigningKey, VerifyKey, bytes],
) -> None:
    """cosign verifies offline: --insecure-ignore-tlog, no network, nothing signed or uploaded."""
    data, verdict = genuine
    sk, _, pub = pair
    (tmp_path / "doc.pdf").write_bytes(data)
    (tmp_path / "pub.pem").write_bytes(pub)
    env = sign_envelope(_statement(verdict, golden_template), sk)
    (tmp_path / "env.json").write_text(json.dumps(env))
    cmd = [*_offline(), str(COSIGN), "verify-blob-attestation", "--key", "pub.pem", "--type", PREDICATE_TYPE]
    cmd += ["--insecure-ignore-tlog", "--signature", "env.json", "doc.pdf"]
    run_env = {k: v for k, v in os.environ.items() if k != "COSIGN_EXPERIMENTAL"}
    run_env |= {"HOME": str(tmp_path), "TUF_ROOT": str(tmp_path / "tuf"), "SIGSTORE_NO_CACHE": "1"}
    r = subprocess.run(  # noqa: S603 (fixed argv)
        cmd, cwd=tmp_path, env=run_env, capture_output=True, text=True, timeout=60, check=False
    )
    assert r.returncode == 0, r.stderr
    # and a different document fails
    (tmp_path / "other.pdf").write_bytes(data + b"\n%")
    cmd[-1] = "other.pdf"
    r = subprocess.run(  # noqa: S603 (fixed argv)
        cmd, cwd=tmp_path, env=run_env, capture_output=True, text=True, timeout=60, check=False
    )
    assert r.returncode != 0
    assert "no matching subject digest" in r.stderr, r.stderr


def _signed_statement(
    tmp_path: Path, pair: tuple[SigningKey, VerifyKey, bytes], name: str, **pred: Any
) -> Path:
    predicate = {
        "status": "PASS",
        "rulesSource": "store",
        "templateId": "sample-doc",
        "templateVersion": "layout-1",
        "approvalDigest": "ab" * 32,
        **pred,
    }
    statement = {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": "document.pdf", "digest": {"sha256": "00" * 32}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }
    out = tmp_path / name
    out.write_text(json.dumps(sign_envelope(statement, pair[0])))
    return out


def test_verify_attestation_prints_what_a_relying_party_checks(
    tmp_path: Path, pair: tuple[SigningKey, VerifyKey, bytes], capsys: pytest.CaptureFixture[str]
) -> None:
    _, pub = _keyfiles(tmp_path, pair)
    env = _signed_statement(tmp_path, pair, "q.json", status="QUARANTINE", rulesSource="inline")
    assert main(["verify-attestation", str(env), "--pubkey", str(pub)]) == 0  # signature valid only
    out = capsys.readouterr().out
    for part in (
        "valid",
        "status=QUARANTINE",
        "rulesSource=inline",
        "templateId=sample-doc",
        "templateVersion=layout-1",
        f"approvalDigest={'ab' * 32}",
    ):
        assert part in out


@pytest.mark.parametrize(
    ("pred", "flags", "code"),
    [
        ({}, ["--require-pass", "--require-store", "--approval-digest", "ab" * 32], 0),
        ({"status": "QUARANTINE"}, ["--require-pass"], 1),
        ({"status": "REJECT"}, ["--require-pass"], 1),
        ({"status": "QUARANTINE"}, ["--require-store"], 0),
        ({"rulesSource": "inline"}, ["--require-store"], 1),
        ({"rulesSource": "inline"}, ["--require-pass"], 0),
        ({"approvalDigest": None}, ["--approval-digest", "ab" * 32], 1),
        ({}, ["--approval-digest", "cd" * 32], 1),
        ({}, ["--approval-digest", ("ab" * 32).upper()], 1),
    ],
)
def test_verify_attestation_requirements(  # noqa: PLR0913, PLR0917
    tmp_path: Path,
    pair: tuple[SigningKey, VerifyKey, bytes],
    capsys: pytest.CaptureFixture[str],
    pred: dict[str, Any],
    flags: list[str],
    code: int,
) -> None:
    _, pub = _keyfiles(tmp_path, pair)
    env = _signed_statement(tmp_path, pair, "e.json", **pred)
    assert main(["verify-attestation", str(env), "--pubkey", str(pub), *flags]) == code
    out = capsys.readouterr().out
    assert ("not accepted" in out) == (code == 1)
