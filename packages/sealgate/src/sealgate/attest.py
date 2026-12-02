# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Verdict attestations: an in-toto Statement v1 in a DSSE envelope, signed with Ed25519.

An attestation says "this exact PDF (by sha256) was checked against this approved template
by this sealgate version, with this outcome". It is portable: it can be stored and passed on
without trusting the transport, and checked with standard tooling (cosign, in-toto).

The predicate carries the verdict without ``durationsMs``, ``verdictId``, ``requestId``, finding
``detail`` and the approver: codes, severities, hashes, ids and versions only. The subject name
is fixed (``document.pdf``), never the upload filename. Signing uses the same key and ``kid``
as response signing (``sealgate.integrity``); HMAC is refused, since third parties could not
verify it. ``cryptography`` is imported lazily (``sealgate[integrity]``).
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import json
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from sealgate.canonical import dumps, sha256_json
from sealgate.integrity import SigningKey, VerifyKey
from sealgate.types import Template, Verdict

if TYPE_CHECKING:
    from sealgate.api import VerifyResult

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://github.com/D3vl0per/sealgate/attestation/verification/v1"
SUBJECT_NAME = "document.pdf"
VERIFIER_ID = "sealgate"
_B64_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=")


class AttestationError(Exception):
    """Verification failed. ``code`` is ``malformed``, ``bad_signature``, ``unknown_key``,
    ``payload_type``, ``predicate_type`` or ``subject_mismatch``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def pae(payload_type: str, body: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding: ``DSSEv1 SP LEN(type) SP type SP LEN(body) SP body``.

    Lengths are byte counts as ASCII decimal.
    """
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def _approval_digest(verdict: Verdict, template: Template | None) -> str | None:
    if template is None or template.get("id") != verdict.get("templateId"):
        return None
    for version in template.get("versions", []):
        if version.get("id") == verdict.get("templateVersion") and version.get("status") == "approved":
            approval = version.get("approval")
            return approval["digest"] if approval else None
    return None


def build_statement(
    verdict: Verdict,
    template: Template | None,
    *,
    now: dt.datetime | None = None,
    inventory_digest: str | None = None,
) -> dict:
    """The in-toto Statement for a verdict.

    Args:
        verdict: The verdict.
        template: The template the verdict matched (store or inline), for its approval digest.
            None, or another template, gives ``approvalDigest: null``.
        now: Time of verification (default: now, UTC). Written as RFC 3339 UTC, seconds.
        inventory_digest: sha256 of the canonical JSON of the document inventory. Adds
            ``predicate.inventoryDigest``, so the inventory can be stored apart and still be checked.
    """
    when = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).replace(microsecond=0)
    predicate: dict[str, Any] = {
        "status": verdict["status"],
        "signal": verdict["signal"],
        "findings": [
            {"code": f["code"], "severity": f["severity"], "check": f["check"]} for f in verdict["findings"]
        ],
        "templateId": verdict["templateId"],
        "templateVersion": verdict["templateVersion"],
        "approvalDigest": _approval_digest(verdict, template),
        "rulesSource": verdict["rulesSource"],
        "rulesDigest": verdict["rulesDigest"],
        "skeletonSha256": verdict["skeletonSha256"],
        "tlshDistance": verdict["tlshDistance"],
        "verifier": {"id": VERIFIER_ID, "version": verdict["sealgateVersion"]},
        "timeVerified": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if inventory_digest is not None:
        predicate["inventoryDigest"] = inventory_digest
    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": SUBJECT_NAME, "digest": {"sha256": verdict["sha256"]}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def attest(
    result: VerifyResult,
    key: SigningKey,
    *,
    now: dt.datetime | None = None,
    inventory: dict | None = None,
) -> dict:
    """Sign the statement for an ``Engine.verify_detailed`` result.

    The approval digest comes from the template the run matched, never from a later read of
    the store. With ``inventory`` the predicate carries its digest (``sha256_json``); the
    inventory itself is not signed in. Fails closed when the rules snapshot does not match the
    verdict's digest.

    Raises:
        ValueError: The rules do not match ``rulesDigest``, the matched template is not one of
            them, or the key is not Ed25519.
    """
    verdict, template = result.verdict, result.template
    if sha256_json(result.rules) != verdict["rulesDigest"]:
        raise ValueError("rules snapshot does not match the verdict's rulesDigest")
    if template is not None and (template not in result.rules or template.get("id") != verdict["templateId"]):
        raise ValueError("matched template is not part of the rules snapshot")
    digest = sha256_json(inventory) if inventory is not None else None
    return sign_envelope(build_statement(verdict, template, now=now, inventory_digest=digest), key)


def sign_envelope(statement: dict, key: SigningKey) -> dict:
    """A DSSE envelope over the statement (canonical JSON), signed with an Ed25519 key.

    Raises:
        ValueError: The key is not Ed25519.
    """
    if key.alg != "ed25519":
        raise ValueError("attestations need an ed25519 key")
    body = dumps(statement).encode("utf-8")
    sig = key.sign(pae(PAYLOAD_TYPE, body))
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(body).decode("ascii"),
        "signatures": [{"keyid": key.kid, "sig": base64.b64encode(sig).decode("ascii")}],
    }


def _b64(text: Any) -> bytes:
    """Standard or URL-safe base64, with or without padding (as the DSSE spec allows)."""
    if not isinstance(text, str) or not set(text) <= _B64_ALPHABET:
        raise AttestationError("malformed")
    std = text.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(std + "=" * (-len(std) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise AttestationError("malformed") from None


def _parse(envelope: Any) -> tuple[str, bytes, list[tuple[str, bytes]]]:
    if not isinstance(envelope, dict):
        raise AttestationError("malformed")
    ptype, sigs = envelope.get("payloadType"), envelope.get("signatures")
    if not isinstance(ptype, str) or not isinstance(sigs, list) or not sigs:
        raise AttestationError("malformed")
    body = _b64(envelope.get("payload"))
    out: list[tuple[str, bytes]] = []
    for s in sigs:
        if not isinstance(s, dict) or not isinstance(s.get("keyid", ""), str):
            raise AttestationError("malformed")
        out.append((s.get("keyid", ""), _b64(s.get("sig"))))
    return ptype, body, out


def _check_subject(statement: dict, pdf_sha256: str) -> None:
    subject = statement.get("subject")
    want = pdf_sha256.lower()
    ok = (
        isinstance(subject, list)
        and len(subject) == 1
        and isinstance(subject[0], dict)
        and isinstance(subject[0].get("digest"), dict)
        and subject[0]["digest"].get("sha256") == want
    )
    if not ok:
        raise AttestationError("subject_mismatch")


def verify_envelope(envelope: dict, keys: Mapping[str, VerifyKey], *, pdf_sha256: str | None = None) -> dict:
    """Verify a DSSE envelope and return its statement.

    The signature over the PAE is checked first, by a key picked by ``keyid`` (Ed25519 keys
    only); then the payload type, statement and predicate type; then, with ``pdf_sha256``,
    that the single subject is that document.

    Raises:
        AttestationError: ``malformed``, ``unknown_key``, ``bad_signature``, ``payload_type``,
            ``predicate_type`` or ``subject_mismatch``.
    """
    ptype, body, sigs = _parse(envelope)
    message = pae(ptype, body)
    known = [(keys[kid], sig) for kid, sig in sigs if kid in keys and keys[kid].alg == "ed25519"]
    if not known:
        raise AttestationError("unknown_key")
    if not any(key.verify(message, sig) for key, sig in known):
        raise AttestationError("bad_signature")
    if ptype != PAYLOAD_TYPE:
        raise AttestationError("payload_type")
    try:
        statement = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise AttestationError("malformed") from None
    if not isinstance(statement, dict):
        raise AttestationError("malformed")
    if statement.get("_type") != STATEMENT_TYPE or statement.get("predicateType") != PREDICATE_TYPE:
        raise AttestationError("predicate_type")
    if pdf_sha256 is not None:
        _check_subject(statement, pdf_sha256)
    return statement
