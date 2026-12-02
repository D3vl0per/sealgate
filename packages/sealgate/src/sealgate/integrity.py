# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Signed responses: one fixed RFC 9421 (HTTP Message Signatures) profile with RFC 9530 digests.

The server signs, the consumer verifies with ``verify_response`` from what it sent and
received itself. Covered components, in order::

    "@status" "content-type" "content-digest" "@method";req "@path";req
    ["content-digest";req] ["sealgate-nonce";req]

with parameters ``created``, ``keyid`` and ``alg`` (no ``expires``: stored responses stay
verifiable; freshness is checked at receipt time). ``"content-digest";req`` is covered when
the request body was read and matched the client's ``Content-Digest``;
``"sealgate-nonce";req`` when the client sent a ``Sealgate-Nonce``.

Structured fields (RFC 8941) are handled for the subset this profile needs only, and the
parser is strict: anything else is ``profile_mismatch``. ``cryptography`` is imported
lazily (``sealgate[integrity]``). Key material never appears in ``repr`` or errors.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

Alg = Literal["ed25519", "hmac-sha256"]
Component = tuple[str, bool]  # (name, req)

LABEL = "sealgate"
MIN_HMAC_BYTES = 32
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
NONCE_HEADER = "sealgate-nonce"
REQUEST_DIGEST_ECHO = "sealgate-request-digest"
_BASE: tuple[Component, ...] = (
    ("@status", False),
    ("content-type", False),
    ("content-digest", False),
    ("@method", True),
    ("@path", True),
)
_REQUEST_DIGEST: Component = ("content-digest", True)
_NONCE: Component = (NONCE_HEADER, True)
_PARAM_ORDER = ("created", "keyid", "alg")
_KEY_RE = re.compile(r"[a-z*][a-z0-9_.*-]*")
_INT_RE = re.compile(r"-?[0-9]{1,15}")
_B64_RE = re.compile(r"[A-Za-z0-9+/=]*")
_ERROR_STATUS = 400


class IntegrityError(Exception):
    """Verification failed. ``code`` is one of the fixed codes listed in ``verify_response``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _crypto() -> tuple[Any, Any]:
    try:
        from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: PLC0415
    except ImportError:
        raise ImportError(
            "response signatures need the 'cryptography' package: install sealgate[integrity]"
        ) from None
    return ed25519, serialization


# ------------------------------------------------------------------------------- keys


def _check_kid(kid: str) -> str:
    if not kid or not all(" " <= c <= "~" for c in kid):
        raise ValueError("key id must be printable ASCII")
    return kid


def _hmac_secret(secret: bytes) -> bytes:
    if bytes(secret).lstrip().startswith(b"-----BEGIN"):
        # a PEM file given with hmac-sha256 would be a public or guessable "secret"
        raise ValueError("hmac secret looks like a PEM key; use ed25519 or a raw random secret")
    if len(secret) < MIN_HMAC_BYTES:
        raise ValueError(f"hmac secret must be at least {MIN_HMAC_BYTES} bytes")
    return bytes(secret)


class SigningKey:
    """A private Ed25519 key or an HMAC secret, with its ``kid`` and ``alg``."""

    def __init__(self, kid: str, alg: Alg, key: Any) -> None:
        self.kid, self.alg, self._key = _check_kid(kid), alg, key

    @classmethod
    def hmac(cls, kid: str, secret: bytes) -> SigningKey:
        return cls(kid, "hmac-sha256", _hmac_secret(secret))

    @classmethod
    def ed25519_pem(cls, kid: str, pem: bytes) -> SigningKey:
        ed25519, serialization = _crypto()
        try:
            key = serialization.load_pem_private_key(pem, password=None)
        except (ValueError, TypeError):
            raise ValueError("not an unencrypted PKCS#8 PEM Ed25519 private key") from None
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise ValueError("not an Ed25519 private key")
        return cls(kid, "ed25519", key)

    @classmethod
    def from_file(cls, path: Path | str, alg: Alg, kid: str) -> SigningKey:
        """Ed25519: PKCS#8 PEM. HMAC: the raw secret bytes (at least 32)."""
        data = Path(path).read_bytes()
        return cls.hmac(kid, data) if alg == "hmac-sha256" else cls.ed25519_pem(kid, data)

    def sign(self, data: bytes) -> bytes:
        if self.alg == "hmac-sha256":
            return hmac.new(self._key, data, hashlib.sha256).digest()
        return cast(bytes, self._key.sign(data))

    def verify_key(self) -> VerifyKey:
        if self.alg == "hmac-sha256":
            return VerifyKey(self.kid, self.alg, self._key)
        return VerifyKey(self.kid, self.alg, self._key.public_key())

    def __repr__(self) -> str:
        return f"SigningKey(kid={self.kid!r}, alg={self.alg!r})"


class VerifyKey:
    """A public Ed25519 key or an HMAC secret, with its ``kid`` and ``alg``."""

    def __init__(self, kid: str, alg: Alg, key: Any) -> None:
        self.kid, self.alg, self._key = _check_kid(kid), alg, key

    @classmethod
    def hmac(cls, kid: str, secret: bytes) -> VerifyKey:
        return cls(kid, "hmac-sha256", _hmac_secret(secret))

    @classmethod
    def ed25519_pem(cls, kid: str, pem: bytes) -> VerifyKey:
        ed25519, serialization = _crypto()
        try:
            key = serialization.load_pem_public_key(pem)
        except (ValueError, TypeError):
            raise ValueError("not a PEM Ed25519 public key") from None
        if not isinstance(key, ed25519.Ed25519PublicKey):
            raise ValueError("not an Ed25519 public key")
        return cls(kid, "ed25519", key)

    @classmethod
    def from_file(cls, path: Path | str, alg: Alg, kid: str) -> VerifyKey:
        """Ed25519: PEM public key. HMAC: the raw secret bytes (at least 32)."""
        data = Path(path).read_bytes()
        return cls.hmac(kid, data) if alg == "hmac-sha256" else cls.ed25519_pem(kid, data)

    def verify(self, data: bytes, signature: bytes) -> bool:
        if self.alg == "hmac-sha256":
            return hmac.compare_digest(hmac.new(self._key, data, hashlib.sha256).digest(), signature)
        try:
            self._key.verify(signature, data)
        except Exception:  # cryptography's InvalidSignature
            return False
        return True

    def __repr__(self) -> str:
        return f"VerifyKey(kid={self.kid!r}, alg={self.alg!r})"


# --------------------------------------------------------------------- signature base


@dataclass(frozen=True)
class SignatureParams:
    created: int | None = None
    keyid: str | None = None
    alg: str | None = None


@dataclass(frozen=True)
class MessageParts:
    """One HTTP message: header fields plus the derived components the profile and vectors use."""

    headers: Mapping[str, str] = field(default_factory=dict)
    method: str | None = None
    path: str | None = None
    authority: str | None = None
    status: int | None = None


@dataclass(frozen=True)
class VerifiedSignature:
    kid: str
    alg: str
    created: int
    components: tuple[Component, ...]
    nonce: str | None
    request_digest: bool


def content_digest(body: bytes) -> str:
    """RFC 9530 ``Content-Digest`` value with sha-256."""
    return f"sha-256=:{base64.b64encode(hashlib.sha256(body).digest()).decode()}:"


def _sf_string(value: str) -> str:
    if not all(" " <= c <= "~" for c in value):
        raise ValueError("structured string must be printable ASCII")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def signature_input(components: Sequence[Component], params: SignatureParams) -> str:
    """The serialized inner list with parameters (``@signature-params`` and ``Signature-Input``)."""
    items = " ".join(_sf_string(name) + (";req" if req else "") for name, req in components)
    out = f"({items})"
    for key in _PARAM_ORDER:
        value = getattr(params, key)
        if value is not None:
            out += f";{key}={value}" if isinstance(value, int) else f";{key}={_sf_string(value)}"
    return out


def _lower(headers: Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in headers.items():
        key = name.lower()
        out[key] = f"{out[key]}, {value}" if key in out else value
    return out


def _value(name: str, msg: MessageParts) -> str:
    derived = {"@method": msg.method, "@authority": msg.authority and msg.authority.lower()}
    derived["@path"] = (msg.path or "/") if msg.path is not None else None
    derived["@status"] = f"{msg.status:03d}" if msg.status is not None else None
    if name.startswith("@"):
        value = derived.get(name)
    else:
        value = _lower(msg.headers).get(name)
        value = value.strip(" \t") if value is not None else None
    if value is None:
        raise ValueError(f"component {name} is not available")
    if any(c in value for c in "\r\n"):
        raise ValueError(f"component {name} has a line break")
    return value


def signature_base(
    components: Sequence[Component],
    params: SignatureParams,
    response: MessageParts,
    request: MessageParts | None,
) -> bytes:
    """The RFC 9421 signature base. ``response`` is the signed message; ``;req`` reads ``request``.

    Raises:
        ValueError: A component is missing, unsupported, repeated or not ASCII.
    """
    if len(set(components)) != len(components):
        raise ValueError("repeated component")
    lines = []
    for name, req in components:
        if req and request is None:
            raise ValueError(f"component {name};req needs the request")
        if name == "@status" and req:
            raise ValueError("@status is a response component")
        value = _value(name, request if req and request is not None else response)
        lines.append(f"{_sf_string(name)}{';req' if req else ''}: {value}")
    lines.append(f'"@signature-params": {signature_input(components, params)}')
    return "\n".join(lines).encode("ascii")


# ------------------------------------------------------------------------------ signing


def profile_components(*, request_digest: bool, nonce: bool) -> list[Component]:
    """The covered components of the sealgate profile."""
    return [*_BASE, *([_REQUEST_DIGEST] if request_digest else []), *([_NONCE] if nonce else [])]


def sign_response(  # noqa: PLR0913 (keyword-only parts of one exchange)
    *,
    status: int,
    headers: Mapping[str, str],
    request_headers: Mapping[str, str],
    method: str,
    path: str,
    key: SigningKey,
    created: int,
) -> dict[str, str]:
    """``Signature-Input`` and ``Signature`` under label ``sealgate``.

    ``headers`` must hold ``Content-Type`` and ``Content-Digest``. ``request_headers`` holds
    only what the profile binds: ``Content-Digest`` (when the body was read and matched) and
    ``Sealgate-Nonce`` (when valid).
    """
    req = _lower(request_headers)
    components = profile_components(request_digest="content-digest" in req, nonce=NONCE_HEADER in req)
    params = SignatureParams(created=created, keyid=key.kid, alg=key.alg)
    base = signature_base(
        components,
        params,
        MessageParts(headers=headers, status=status),
        MessageParts(headers=req, method=method, path=path),
    )
    sig = base64.b64encode(key.sign(base)).decode()
    return {
        "Signature-Input": f"{LABEL}={signature_input(components, params)}",
        "Signature": f"{LABEL}=:{sig}:",
    }


def echo_headers(request_headers: Mapping[str, str]) -> dict[str, str]:
    """Unsigned echo of the bound request values. Diagnostics only: it lets a consumer tell
    ``nonce_mismatch`` and ``request_mismatch`` from ``bad_signature``; it is never trusted."""
    req = _lower(request_headers)
    out = {"Sealgate-Nonce": req[NONCE_HEADER]} if NONCE_HEADER in req else {}
    if "content-digest" in req:
        out["Sealgate-Request-Digest"] = req["content-digest"]
    return out


# ------------------------------------------------------------------ strict SF parsing


class _Parser:
    def __init__(self, text: str) -> None:
        self.s, self.i = text, 0

    def fail(self) -> IntegrityError:
        return IntegrityError("profile_mismatch")

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def eat(self, ch: str) -> None:
        if self.peek() != ch:
            raise self.fail()
        self.i += 1

    def match(self, pattern: re.Pattern[str]) -> str:
        m = pattern.match(self.s, self.i)
        if m is None or not m.group(0):
            raise self.fail()
        self.i = m.end()
        return m.group(0)

    def ows(self) -> None:
        while self.peek() in (" ", "\t") and self.peek():
            self.i += 1

    def string(self) -> str:
        self.eat('"')
        out = []
        while True:
            c = self.peek()
            self.i += 1
            if c == "\\" and self.peek() in ('"', "\\") and self.peek():
                out.append(self.peek())
                self.i += 1
            elif c == '"':
                return "".join(out)
            elif not c or not " " <= c <= "~" or c == "\\":
                raise self.fail()
            else:
                out.append(c)

    def params(self) -> list[tuple[str, int | str | bool]]:
        out: list[tuple[str, int | str | bool]] = []
        while self.peek() == ";":
            self.i += 1
            key = self.match(_KEY_RE)
            value: int | str | bool = True
            if self.peek() == "=":
                self.i += 1
                value = self.string() if self.peek() == '"' else int(self.match(_INT_RE))
                if self.peek() == ".":
                    raise self.fail()
            if key in (k for k, _ in out):
                raise self.fail()
            out.append((key, value))
        return out

    def inner_list(self) -> tuple[list[Component], list[tuple[str, int | str | bool]]]:
        self.eat("(")
        items: list[Component] = []
        while True:
            while self.peek() == " ":
                self.i += 1
            if self.peek() == ")":
                self.i += 1
                return items, self.params()
            name = self.string()
            item_params = self.params()
            if item_params not in ([], [("req", True)]):
                raise self.fail()
            items.append((name, bool(item_params)))
            if self.peek() not in (" ", ")"):
                raise self.fail()

    def dictionary(self, kind: Literal["input", "signature"]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        self.ows()
        while True:
            key = self.match(_KEY_RE)
            self.eat("=")
            if kind == "input":
                value: Any = self.inner_list()
            else:
                self.eat(":")
                raw = self.match(_B64_RE) if self.peek() != ":" else ""
                self.eat(":")
                try:
                    value = base64.b64decode(raw, validate=True)
                except binascii.Error:
                    raise self.fail() from None
                if self.params():
                    raise self.fail()
            if key in out:
                raise self.fail()
            out[key] = value
            self.ows()
            if not self.peek():
                return out
            self.eat(",")
            self.ows()


def _parse(text: str, kind: Literal["input", "signature"]) -> dict[str, Any]:
    return _Parser(text).dictionary(kind)


def signed_keyid(headers: Mapping[str, str]) -> str | None:
    """The ``keyid`` of the ``sealgate`` signature, or None (for tools that pick the key by id)."""
    try:
        member = _parse(_lower(headers).get("signature-input", ""), "input").get(LABEL)
    except IntegrityError:
        return None
    if member is None:
        return None
    keyid = dict(member[1]).get("keyid")
    return keyid if isinstance(keyid, str) else None


# ---------------------------------------------------------------------- verification


def _check_profile(
    member: tuple[list[Component], list[tuple[str, Any]]], status: int, sent_body: bool, nonce: bool
) -> dict[str, Any]:
    """Check the covered components and parameters against the profile; return the parameters."""
    covered, raw_params = member
    if nonce and _NONCE not in covered:
        raise IntegrityError("nonce_missing")
    has_digest = _REQUEST_DIGEST in covered
    if has_digest != sent_body and not (sent_body and status >= _ERROR_STATUS):
        raise IntegrityError("profile_mismatch")  # a body was sent: only errors may lack its digest
    if covered != profile_components(request_digest=has_digest, nonce=nonce):
        raise IntegrityError("profile_mismatch")
    params = dict(raw_params)
    if [k for k, _ in raw_params] != list(_PARAM_ORDER) or not (
        type(params["created"]) is int and isinstance(params["keyid"], str) and isinstance(params["alg"], str)
    ):
        raise IntegrityError("profile_mismatch")
    return params


def verify_response(  # noqa: PLR0913 (keyword-only, what the consumer sent and received)
    *,
    status: int,
    headers: Mapping[str, str],
    body: bytes,
    sent_method: str,
    sent_path: str,
    sent_body: bytes | None,
    keys: Mapping[str, VerifyKey],
    received_at: int,
    max_skew_s: int = 60,
    expected_nonce: str | None = None,
) -> VerifiedSignature:
    """Verify the ``sealgate`` signature of a response against what the consumer sent and received.

    ``received_at`` is the time of receipt (for a stored response, the recorded receipt time).
    ``sent_body`` is None when the request had no body. Error responses (4xx, 5xx) may lack
    ``"content-digest";req`` (the request was refused before its body was read); a 2xx may not.

    Raises:
        IntegrityError: ``missing``, ``profile_mismatch``, ``digest_mismatch``,
            ``request_mismatch``, ``bad_signature``, ``unknown_key``, ``alg_mismatch``,
            ``stale``, ``nonce_missing`` or ``nonce_mismatch``.
    """
    h = _lower(headers)
    if "signature-input" not in h or "signature" not in h:
        raise IntegrityError("missing")
    inputs, sigs = _parse(h["signature-input"], "input"), _parse(h["signature"], "signature")
    if LABEL not in inputs or LABEL not in sigs:
        raise IntegrityError("missing")
    params = _check_profile(inputs[LABEL], status, sent_body is not None, expected_nonce is not None)
    covered: list[Component] = inputs[LABEL][0]
    key = keys.get(params["keyid"])
    if key is None:
        raise IntegrityError("unknown_key")
    if params["alg"] != key.alg:
        raise IntegrityError("alg_mismatch")
    if h.get("content-digest", "").strip(" \t") != content_digest(body):
        raise IntegrityError("digest_mismatch")
    if expected_nonce is not None and h.get(NONCE_HEADER, expected_nonce) != expected_nonce:
        raise IntegrityError("nonce_mismatch")
    request_digest = _REQUEST_DIGEST in covered
    req_headers: dict[str, str] = {}
    if request_digest and sent_body is not None:
        req_headers["content-digest"] = content_digest(sent_body)
        if h.get(REQUEST_DIGEST_ECHO, req_headers["content-digest"]) != req_headers["content-digest"]:
            raise IntegrityError("request_mismatch")
    if expected_nonce is not None:
        req_headers[NONCE_HEADER] = expected_nonce
    sp = SignatureParams(created=params["created"], keyid=params["keyid"], alg=params["alg"])
    try:
        base = signature_base(
            covered,
            sp,
            MessageParts(headers=h, status=status),
            MessageParts(headers=req_headers, method=sent_method, path=sent_path),
        )
    except ValueError:
        raise IntegrityError("profile_mismatch") from None
    if not key.verify(base, sigs[LABEL]):
        raise IntegrityError("bad_signature")
    if abs(received_at - params["created"]) > max_skew_s:
        raise IntegrityError("stale")
    return VerifiedSignature(
        kid=key.kid,
        alg=key.alg,
        created=params["created"],
        components=tuple(covered),
        nonce=expected_nonce,
        request_digest=request_digest,
    )
