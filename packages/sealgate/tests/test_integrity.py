# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""RFC 9421 response signatures: RFC test vectors, the pinned profile, and verification failures."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sealgate.integrity import (
    IntegrityError,
    MessageParts,
    SignatureParams,
    SigningKey,
    VerifiedSignature,
    VerifyKey,
    content_digest,
    echo_headers,
    profile_components,
    sign_response,
    signature_base,
    signature_input,
    verify_response,
)

DATA = Path(__file__).parent / "data"
RFC = DATA / "rfc9421"
NOTE = "NOTE: '\\' line wrapping per RFC 8792"
NOW = 1796083200
NONCE = "client-nonce-0123456789"
VERDICT = b'{"status": "PASS", "templateId": "inspection-report"}'
SENT = b"--b\r\nContent-Disposition: form-data; name=file\r\n\r\n%PDF-1.7 sample\r\n--b--\r\n"


def unfold(text: str) -> str:
    """Undo RFC 8792 single backslash folding and drop the NOTE header."""
    lines = text.splitlines()
    if lines and lines[0] == NOTE:
        lines = lines[2:]
    return re.sub(r"\\\n[ ]*", "", "\n".join(lines)).strip("\n")


def rfc(name: str) -> str:
    return unfold((RFC / name).read_text())


def pem_block(kind: str) -> bytes:
    text = (RFC / "test-key-ed25519.pem").read_text()
    m = re.search(rf"-----BEGIN {kind}-----\n.*?\n-----END {kind}-----\n", text, re.S)
    assert m is not None
    return m.group(0).encode()


def header_lines(text: str) -> dict[str, str]:
    return dict(line.split(": ", 1) for line in text.splitlines())


def rfc_request() -> MessageParts:
    head, _, _body = rfc("test-request.txt").partition("\n\n")
    request_line, *fields = head.splitlines()
    method, target, _ = request_line.split(" ")
    headers = header_lines("\n".join(fields))
    return MessageParts(headers=headers, method=method, path=target.split("?")[0], authority=headers["Host"])


def test_rfc9421_b25_hmac_vector() -> None:
    components = [("date", False), ("@authority", False), ("content-type", False)]
    params = SignatureParams(created=1618884473, keyid="test-shared-secret")
    base = signature_base(components, params, rfc_request(), None)
    assert base == rfc("b25-signature-base.txt").encode()
    key = SigningKey.hmac("test-shared-secret", base64.b64decode(rfc("test-shared-secret.txt")))
    sig = key.sign(base)
    expected = header_lines(rfc("b25-signature-headers.txt"))
    assert f"sig-b25={signature_input(components, params)}" == expected["Signature-Input"]
    assert f"sig-b25=:{base64.b64encode(sig).decode()}:" == expected["Signature"]
    assert key.verify_key().verify(base, sig)


def test_rfc9421_b26_ed25519_vector() -> None:
    components = [
        ("date", False),
        ("@method", False),
        ("@path", False),
        ("@authority", False),
        ("content-type", False),
        ("content-length", False),
    ]
    params = SignatureParams(created=1618884473, keyid="test-key-ed25519")
    base = signature_base(components, params, rfc_request(), None)
    assert base == rfc("b26-signature-base.txt").encode()
    key = SigningKey.ed25519_pem("test-key-ed25519", pem_block("PRIVATE KEY"))
    sig = key.sign(base)
    expected = header_lines(rfc("b26-signature-headers.txt"))
    assert f"sig-b26={signature_input(components, params)}" == expected["Signature-Input"]
    assert f"sig-b26=:{base64.b64encode(sig).decode()}:" == expected["Signature"]
    assert VerifyKey.ed25519_pem("test-key-ed25519", pem_block("PUBLIC KEY")).verify(base, sig)


def test_content_digest_rfc9530_example() -> None:
    head, _, body = unfold((DATA / "rfc9530" / "b1-response.txt").read_text()).partition("\n\n")
    fields = header_lines("\n".join(head.splitlines()[1:]))
    # RFC 9530 Appendix A: the content is {"hello": "world"} followed by an LF.
    assert content_digest(body.encode() + b"\n") == fields["Content-Digest"]
    assert fields["Content-Digest"] == "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:"


# ----------------------------------------------------------------------------- profile


def _b64sha(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


GOLDEN_BASE = (
    '"@status": 200\n'
    '"content-type": application/json\n'
    f'"content-digest": sha-256=:{_b64sha(VERDICT)}:\n'
    '"@method";req: POST\n'
    '"@path";req: /v1/verify\n'
    f'"content-digest";req: sha-256=:{_b64sha(SENT)}:\n'
    f'"sealgate-nonce";req: {NONCE}\n'
    '"@signature-params": ("@status" "content-type" "content-digest" "@method";req "@path";req'
    ' "content-digest";req "sealgate-nonce";req);created=1796083200;keyid="sealgate-test";alg="ed25519"'
)


@pytest.fixture(scope="module")
def ed_key() -> SigningKey:
    pem = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return SigningKey.ed25519_pem("sealgate-test", pem)


@pytest.fixture(scope="module")
def hmac_key() -> SigningKey:
    return SigningKey.hmac("sealgate-hmac", bytes(range(32)))


def _response(  # noqa: PLR0913 (one argument per profile input)
    key: SigningKey,
    *,
    body: bytes = VERDICT,
    sent: bytes | None = SENT,
    nonce: str | None = None,
    status: int = 200,
    created: int = NOW,
) -> dict[str, str]:
    """What the server sends: response headers plus signature and echo headers."""
    headers = {"Content-Type": "application/json", "Content-Digest": content_digest(body)}
    request: dict[str, str] = {}
    if sent is not None:
        request["Content-Digest"] = content_digest(sent)
    if nonce is not None:
        request["Sealgate-Nonce"] = nonce
    sig = sign_response(
        status=status,
        headers=headers,
        request_headers=request,
        method="POST",
        path="/v1/verify",
        key=key,
        created=created,
    )
    return {**headers, **sig, **echo_headers(request)}


def _verify(key: SigningKey, headers: dict[str, str], **kw: Any) -> VerifiedSignature:
    args: dict[str, Any] = {
        "status": 200,
        "headers": headers,
        "body": VERDICT,
        "sent_method": "POST",
        "sent_path": "/v1/verify",
        "sent_body": SENT,
        "keys": {key.kid: key.verify_key()},
        "received_at": NOW + 2,
    }
    args.update(kw)
    return verify_response(**args)


def _code(key: SigningKey, headers: dict[str, str], **kw: Any) -> str:
    with pytest.raises(IntegrityError) as e:
        _verify(key, headers, **kw)
    return e.value.code


def test_profile_golden_base(ed_key: SigningKey) -> None:
    params = SignatureParams(created=NOW, keyid="sealgate-test", alg="ed25519")
    response = MessageParts(
        headers={"Content-Type": "application/json", "Content-Digest": content_digest(VERDICT)}, status=200
    )
    request = MessageParts(
        headers={"content-digest": content_digest(SENT), "sealgate-nonce": NONCE},
        method="POST",
        path="/v1/verify",
    )
    components = profile_components(request_digest=True, nonce=True)
    base = signature_base(components, params, response, request)
    assert base.decode() == GOLDEN_BASE
    headers = _response(ed_key, nonce=NONCE)
    assert headers["Signature-Input"] == "sealgate=" + GOLDEN_BASE.split('"@signature-params": ')[1]
    sig = base64.b64decode(headers["Signature"].removeprefix("sealgate=:").removesuffix(":"))
    assert ed_key.verify_key().verify(base, sig)


def test_roundtrip_ed25519(ed_key: SigningKey) -> None:
    v = _verify(ed_key, _response(ed_key, nonce=NONCE), expected_nonce=NONCE)
    assert v.kid == "sealgate-test" and v.alg == "ed25519" and v.created == NOW
    assert v.nonce == NONCE and v.request_digest


def test_roundtrip_hmac(hmac_key: SigningKey) -> None:
    v = _verify(hmac_key, _response(hmac_key))
    assert v.alg == "hmac-sha256" and v.nonce is None


def test_roundtrip_get_without_body(ed_key: SigningKey) -> None:
    headers = _response(ed_key, sent=None)
    v = _verify(ed_key, headers, sent_body=None)
    assert not v.request_digest
    assert _code(ed_key, headers) == "profile_mismatch"  # consumer did send a body


def test_tampered_body_digest_mismatch(ed_key: SigningKey) -> None:
    assert _code(ed_key, _response(ed_key), body=VERDICT.replace(b"PASS", b"FAIL")) == "digest_mismatch"


def test_tampered_digest_header_bad_signature(ed_key: SigningKey) -> None:
    other = VERDICT.replace(b"PASS", b"FAIL")
    headers = {**_response(ed_key), "Content-Digest": content_digest(other)}
    assert _code(ed_key, headers, body=other) == "bad_signature"


def test_swapped_status_bad_signature(ed_key: SigningKey) -> None:
    assert _code(ed_key, _response(ed_key), status=201) == "bad_signature"
    assert _code(ed_key, _response(ed_key), status=500) == "bad_signature"


def test_request_digest_mismatch(ed_key: SigningKey) -> None:
    headers = _response(ed_key)
    assert _code(ed_key, headers, sent_body=SENT + b"x") == "request_mismatch"
    # The echo header is diagnostics only: without it the signature still fails.
    del headers["Sealgate-Request-Digest"]
    assert _code(ed_key, headers, sent_body=SENT + b"x") == "bad_signature"


def test_request_method_or_path_mismatch(ed_key: SigningKey) -> None:
    assert _code(ed_key, _response(ed_key), sent_path="/v1/other") == "bad_signature"
    assert _code(ed_key, _response(ed_key), sent_method="PUT") == "bad_signature"


def test_subset_profile_rejected(ed_key: SigningKey) -> None:
    # A verify response (2xx) signed without "content-digest";req is not accepted.
    headers = _response(ed_key, sent=None)
    assert _code(ed_key, headers) == "profile_mismatch"


def test_error_response_without_request_digest_accepted(ed_key: SigningKey) -> None:
    # Requests refused before the body is read carry no verdict and no request digest.
    headers = _response(ed_key, sent=None, status=401, nonce=NONCE)
    v = _verify(ed_key, headers, status=401, expected_nonce=NONCE)
    assert not v.request_digest


def test_extra_component_rejected(ed_key: SigningKey) -> None:
    headers = _response(ed_key, nonce=NONCE)
    assert _code(ed_key, headers) == "profile_mismatch"  # consumer sent no nonce


@pytest.mark.parametrize(
    "mutate",
    [
        lambda s: s.replace('"@status" ', ""),
        lambda s: s.replace('"content-type" "content-digest"', '"content-digest" "content-type"'),
        lambda s: s.replace(";alg=", ';nonce="x";alg='),
        lambda s: s.replace(";created=", ";expires=1;created="),
        lambda s: s.replace(';alg="ed25519"', ""),
        lambda s: s.replace('"@path";req', '"@path";req;bs'),
        lambda s: s.replace("created=1796083200", "created=1796083200.5"),
        lambda s: s + ", ",
        lambda s: s.replace("(", "( ", 1).replace("sealgate=", "sealgate=x"),
        lambda s: s.replace('keyid="sealgate-test"', "keyid=sealgate-test"),
    ],
)
def test_malformed_signature_input_rejected(ed_key: SigningKey, mutate: Callable[[str], str]) -> None:
    headers = _response(ed_key)
    headers["Signature-Input"] = mutate(headers["Signature-Input"])
    assert _code(ed_key, headers) == "profile_mismatch"


def test_missing_signature(ed_key: SigningKey) -> None:
    headers = _response(ed_key)
    del headers["Signature"]
    assert _code(ed_key, headers) == "missing"
    other = _response(ed_key)
    other["Signature"] = other["Signature"].replace("sealgate=", "proxy=")
    assert _code(ed_key, other) == "missing"


def test_other_labels_ignored(ed_key: SigningKey) -> None:
    headers = _response(ed_key)
    headers["Signature-Input"] = 'proxy=("@status");created=1, ' + headers["Signature-Input"]
    headers["Signature"] = "proxy=:AAAA:, " + headers["Signature"]
    _verify(ed_key, headers)


def test_stale_at_receipt(ed_key: SigningKey) -> None:
    assert _code(ed_key, _response(ed_key), received_at=NOW + 61) == "stale"
    assert _code(ed_key, _response(ed_key), received_at=NOW - 61) == "stale"
    _verify(ed_key, _response(ed_key), received_at=NOW + 300, max_skew_s=300)


def test_stored_response_verifies_with_recorded_receipt_time(ed_key: SigningKey) -> None:
    stored = _response(ed_key, created=NOW - 86400 * 365)
    _verify(ed_key, stored, received_at=NOW - 86400 * 365 + 1)


def test_unknown_kid(ed_key: SigningKey) -> None:
    assert _code(ed_key, _response(ed_key), keys={"other": ed_key.verify_key()}) == "unknown_key"


def test_nonce_missing_when_expected(ed_key: SigningKey) -> None:
    assert _code(ed_key, _response(ed_key), expected_nonce=NONCE) == "nonce_missing"


def test_nonce_mismatch(ed_key: SigningKey) -> None:
    headers = _response(ed_key, nonce=NONCE)
    assert _code(ed_key, headers, expected_nonce="another-nonce-01234567") == "nonce_mismatch"
    del headers["Sealgate-Nonce"]
    assert _code(ed_key, headers, expected_nonce="another-nonce-01234567") == "bad_signature"


def test_alg_confusion_rejected(ed_key: SigningKey) -> None:
    public = ed25519.Ed25519PrivateKey.generate()
    pub_pem = public.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    raw = public.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    keys = {"sealgate-test": VerifyKey.ed25519_pem("sealgate-test", pub_pem)}
    forger = SigningKey.hmac("sealgate-test", raw)  # anyone holding the public key could do this
    forged = _response(forger)
    assert "hmac-sha256" in forged["Signature-Input"]
    assert _code(ed_key, forged, keys=keys) == "alg_mismatch"
    # Claiming alg=ed25519 does not help: the key's own algorithm is used.
    relabelled = {**forged, "Signature-Input": forged["Signature-Input"].replace("hmac-sha256", "ed25519")}
    assert _code(ed_key, relabelled, keys=keys) == "bad_signature"


def test_keys_from_files(tmp_path: Path, ed_key: SigningKey) -> None:
    priv = ed25519.Ed25519PrivateKey.generate()
    (tmp_path / "k.pem").write_bytes(
        priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    (tmp_path / "k.pub").write_bytes(
        priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    sk = SigningKey.from_file(tmp_path / "k.pem", "ed25519", "kid-1")
    vk = VerifyKey.from_file(tmp_path / "k.pub", "ed25519", "kid-1")
    assert vk.verify(b"x", sk.sign(b"x"))
    (tmp_path / "s").write_bytes(b"s" * 32)
    hk = SigningKey.from_file(tmp_path / "s", "hmac-sha256", "kid-2")
    assert VerifyKey.from_file(tmp_path / "s", "hmac-sha256", "kid-2").verify(b"x", hk.sign(b"x"))
    (tmp_path / "short").write_bytes(b"s" * 31)
    with pytest.raises(ValueError, match="at least 32"):
        SigningKey.from_file(tmp_path / "short", "hmac-sha256", "kid-2")
    with pytest.raises(ValueError, match="Ed25519"):
        SigningKey.from_file(tmp_path / "s", "ed25519", "kid-2")
    assert "s" * 32 not in repr(hk) and "kid-2" in repr(hk)


def test_core_does_not_import_cryptography() -> None:
    code = (
        "import sys, sealgate, sealgate.integrity, sealgate.cli\n"
        "bad = [m for m in sys.modules if m.split('.')[0] == 'cryptography']\n"
        "print(bad)\n"
        "sys.exit(1 if bad else 0)\n"
    )
    r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=False)  # noqa: S603
    assert r.returncode == 0, r.stdout


# ---------------------------------------------------------------------------------- CLI


def test_cli_keygen_signing_and_verify_response(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from sealgate.cli import main  # noqa: PLC0415

    key = tmp_path / "signing.pem"
    assert main(["keygen", "--signing", "ed25519", str(key)]) == 0
    assert key.stat().st_mode & 0o777 == 0o600
    assert main(["keygen", "--signing", "ed25519", str(key)]) == 2, "never overwrites"
    sk = SigningKey.from_file(key, "ed25519", "kid-cli")
    assert VerifyKey.from_file(Path(f"{key}.pub"), "ed25519", "kid-cli").verify(b"x", sk.sign(b"x"))

    headers = _response(sk, nonce=NONCE)
    (tmp_path / "headers.txt").write_text(
        "HTTP/1.1 200 OK\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    )
    (tmp_path / "body").write_bytes(VERDICT)
    (tmp_path / "sent").write_bytes(SENT)
    args = [
        "verify-response",
        "--pubkey", f"{key}.pub",
        "--status", "200",
        "--headers", str(tmp_path / "headers.txt"),
        "--body", str(tmp_path / "body"),
        "--sent-body", str(tmp_path / "sent"),
        "--method", "POST",
        "--path", "/v1/verify",
        "--at", str(NOW + 1),
        "--nonce", NONCE,
    ]  # fmt: skip
    capsys.readouterr()
    assert main(args) == 0
    assert "kid-cli" in capsys.readouterr().out
    assert main([*args[:-2], "--nonce", "another-nonce-01234567"]) == 1
    assert capsys.readouterr().out.strip() == "nonce_mismatch"
    assert main([*args[:-4], "--at", str(NOW + 1000), *args[-2:]]) == 1
    assert capsys.readouterr().out.strip() == "stale"
    assert main(args[:-2]) == 1
    assert capsys.readouterr().out.strip() == "profile_mismatch", "nonce covered but not given"
    (tmp_path / "headers.json").write_text(json.dumps(headers))
    json_args = [*args]
    json_args[json_args.index("--headers") + 1] = str(tmp_path / "headers.json")
    assert main([*json_args, "--kid", "other"]) == 1
    assert capsys.readouterr().out.strip() == "unknown_key"
    assert main([*args[:2], str(tmp_path / "missing.pub"), *args[3:]]) == 2


def test_cli_keygen_hmac(tmp_path: Path) -> None:
    from sealgate.cli import main  # noqa: PLC0415

    key = tmp_path / "secret"
    assert main(["keygen", "--signing", "hmac-sha256", str(key)]) == 0
    assert len(key.read_bytes()) == 32 and key.stat().st_mode & 0o777 == 0o600
    assert not Path(f"{key}.pub").exists()


@pytest.mark.parametrize("lead", [b"", b"\n", b"  \r\n"])
def test_hmac_secret_refuses_pem_content(tmp_path: Path, lead: bytes) -> None:
    pem = lead + b"-----BEGIN PRIVATE KEY-----\n" + b"A" * 64 + b"\n-----END PRIVATE KEY-----\n"
    (tmp_path / "k.pem").write_bytes(pem)
    for cls in (SigningKey, VerifyKey):
        with pytest.raises(ValueError, match="PEM"):
            cls.from_file(tmp_path / "k.pem", "hmac-sha256", "kid-1")
    with pytest.raises(ValueError, match="PEM"):
        SigningKey.hmac("kid-1", pem)
