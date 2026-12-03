# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Template management: list, get, put, delete, induce, learn and approve.

Approval only happens through ``/approve``, which needs the ``templates:approve`` scope and
records the approver's name and the approving token's id. ``PUT`` refuses (422) a body that
adds or changes an approved version, or changes the policy of a template whose approved
versions it keeps, compared with the stored file. The approval digest does not cover the
template id and anyone can compute it, so this comparison is what stops a write token from
approving its own rules.

Every store mutation runs in a worker thread under one lock, so a read-modify-write
(approve, learn, the PUT guard) never interleaves with another write.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import re
import threading
from collections.abc import Awaitable, Callable
from typing import Any, cast

import anyio.to_thread
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from python_multipart.multipart import parse_options_header
from sealgate.api import Engine
from sealgate.canonical import dumps
from sealgate.hardening.profile import profile_status, profile_version
from sealgate.templates import (
    POLICY_KEYS,
    LearnError,
    TemplateError,
    TemplateStore,
    approval_digest,
    approve,
    learn,
)
from sealgate.templates.approval import check_refresh, refresh_summary
from sealgate.templates.induce import LARGEST_GROUP_HINT, InduceError, induce
from sealgate.templates.store import check_id, dump
from sealgate.types import Template, Version
from starlette.requests import ClientDisconnect

from sealgate_server.config import ServerConfig
from sealgate_server.routes_verify import (
    MAX_ID_BYTES,
    FormError,
    error,
    load_yaml_bounded,
    read_form_lists,
    text_part,
)

router = APIRouter()

SAMPLES = "samples[]"
YAML_TYPES = frozenset({b"application/yaml", b"application/x-yaml", b"text/yaml"})
JSON_TYPE = b"application/json"
VERSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_APPROVER_CHARS = 128
_BOOLS = {"true": True, "1": True, "false": False, "0": False}
_DENIED = frozenset({errno.EACCES, errno.EPERM, errno.EROFS})
_CLIENT_CLOSED = 499
log = logging.getLogger("sealgate_server.templates")


# --------------------------------------------------------------------------- helpers


def store_read_only(store: TemplateStore) -> bool:
    """True when the templates directory cannot be written (for example a read-only mount)."""
    return not os.access(store.root, os.W_OK)


def _engine(request: Request) -> tuple[Engine, ServerConfig]:
    engine = cast(Engine | None, request.app.state.engine)
    if engine is None:
        raise FormError(503, "not_ready", "templates or profile key not loaded")
    return engine, cast(ServerConfig, request.app.state.cfg)


def _lock(request: Request) -> threading.Lock:
    return cast(threading.Lock, request.app.state.template_lock)


def _writable(store: TemplateStore) -> None:
    if store_read_only(store):
        raise FormError(409, "store_read_only", "the templates directory is read-only")


def _denied(e: BaseException) -> bool:
    cause = e if isinstance(e, OSError) else e.__cause__
    return isinstance(cause, OSError) and (isinstance(cause, PermissionError) or cause.errno in _DENIED)


def _put(store: TemplateStore, tpl: Template) -> None:
    try:
        store.put(tpl)
    except TemplateError as e:
        if _denied(e):
            raise FormError(409, "store_read_only", "the templates directory is read-only") from None
        if isinstance(e.__cause__, OSError):
            raise
        raise FormError(422, "invalid_template", str(e)) from None


def _known_id(tid: str) -> str:
    try:
        return check_id(tid)
    except TemplateError:
        raise FormError(404, "not_found", "no such template") from None


def _get(store: TemplateStore, tid: str) -> Template:
    try:
        return store.get(tid)
    except TemplateError:
        raise FormError(404, "not_found", "no such template") from None


def _refresh(store: TemplateStore, tid: str) -> bool:
    """Re-read ``tid`` from disk into the cache (call it under the template lock).

    Out-of-band edits (an approval revoked on disk) are then seen by the guard, approve and
    learn instead of being overwritten from a stale cache. Returns False when the file does
    not validate; the store has then dropped it from the cache.
    """
    try:
        store.refresh(tid)
    except TemplateError:
        return False
    return True


def _fresh(store: TemplateStore, tid: str) -> Template:
    """The template as it is on disk now; 404 when missing, 409 when the file is invalid."""
    if not _refresh(store, tid):
        raise FormError(409, "template_invalid", "the stored template file is invalid; fix it on disk")
    return _get(store, tid)


async def _read_body(request: Request, cap: int) -> bytes:
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > cap:
        raise FormError(413, "too_large", "request body too large")
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > cap:
            raise FormError(413, "too_large", "request body too large")
    return bytes(buf)


async def _run(handler: Callable[[], Awaitable[Response]]) -> Response:
    """Map FormError to its response, a client disconnect to 499 and anything else to 500."""
    try:
        return await handler()
    except FormError as e:
        return e.response
    except ClientDisconnect:
        return error(_CLIENT_CLOSED, "client_closed", "client closed the request")
    except Exception as e:  # the type name only: messages can quote template or sample data
        log.error("template route failed: %s", type(e).__name__)
        return error(500, "internal_error", "internal error")


def _canon(obj: object) -> str:
    try:
        return dumps(obj)
    except (TypeError, ValueError):
        raise FormError(422, "invalid_template", "values must be plain JSON types") from None


def _policy(tpl: dict[str, Any]) -> str:
    return _canon({k: tpl[k] for k in POLICY_KEYS if k in tpl})


def guard_approval(stored: Template | None, body: dict[str, Any]) -> None:
    """Refuse a PUT body that would approve anything.

    Every approved version in ``body`` must equal (canonical JSON) an approved version of the
    stored template, and then the policy must be unchanged too. A body without approved
    versions always passes this check.

    Raises:
        FormError: 422 ``approval_not_allowed``.
    """
    versions = body.get("versions")
    if not isinstance(versions, list):
        return  # validation reports a malformed list
    kept = [v for v in versions if isinstance(v, dict) and v.get("status") == "approved"]
    if not kept:
        return
    refused = FormError(
        422, "approval_not_allowed", "approved versions can only be added or changed through /approve"
    )
    if stored is None:
        raise refused
    approved = {_canon(v) for v in stored.get("versions", []) if v.get("status") == "approved"}
    if any(_canon(v) not in approved for v in kept) or _policy(body) != _policy(cast(dict[str, Any], stored)):
        raise refused


# --------------------------------------------------------------------------- reading


def _profile_summary(v: Version) -> dict[str, Any]:
    """profileVersion and profile status ("ok", "learn again", "upgrade sealgate", "none")."""
    prof = v.get("hardening")
    return {
        "profileVersion": profile_version(prof) if prof else None,
        "profile": profile_status(prof),
    }


@router.get("/v1/templates")
async def list_templates(request: Request) -> Response:
    async def handle() -> Response:
        engine, _ = _engine(request)

        def work() -> list[dict[str, Any]]:
            return [
                {
                    "id": t["id"],
                    "description": t.get("description"),
                    "versions": [
                        {
                            "id": v["id"],
                            "status": v["status"],
                            "digest": approval_digest(t, v),
                            **_profile_summary(v),
                        }
                        for v in t.get("versions", [])
                    ],
                }
                for t in engine.store.list()
            ]

        return JSONResponse({"templates": await anyio.to_thread.run_sync(work)})

    return await _run(handle)


@router.get("/v1/templates/{tid}")
async def get_template(tid: str, request: Request) -> Response:
    async def handle() -> Response:
        engine, _ = _engine(request)
        tpl = _get(engine.store, _known_id(tid))
        accept = request.headers.get("accept", "").lower()
        if any(t.decode() in accept for t in YAML_TYPES):
            text = await anyio.to_thread.run_sync(dump, tpl)
            return Response(text, media_type="application/yaml")
        return JSONResponse(tpl)

    return await _run(handle)


@router.get("/v1/templates/{tid}/versions/{vid}")
async def get_version(tid: str, vid: str, request: Request) -> Response:
    """What an approval digest covers: the version body and the template policy, plus the digest.

    An approver reviews this and sends the digest back with ``/approve``, which refuses
    (409 ``digest_mismatch``) when the candidate or the policy changed in between.
    """

    async def handle() -> Response:
        engine, _ = _engine(request)
        tpl = _get(engine.store, _known_id(tid))
        version = next((v for v in tpl.get("versions", []) if v["id"] == vid), None)
        if version is None:
            raise FormError(404, "not_found", "no such version")
        raw = cast(dict[str, Any], tpl)
        policy = {k: raw[k] for k in POLICY_KEYS if k in raw}
        digest = await anyio.to_thread.run_sync(approval_digest, tpl, version)
        body: dict[str, Any] = {"version": version, "policy": policy, "digest": digest}
        summary = await anyio.to_thread.run_sync(refresh_summary, tpl, vid)
        if summary is not None:
            body["refresh"] = summary  # what approving this refresh changes, loosenings listed
        return JSONResponse(body)

    return await _run(handle)


# --------------------------------------------------------------------------- writing


def _parse_template_body(raw: bytes, tid: str) -> dict[str, Any]:
    try:
        data = load_yaml_bounded(text_part(raw, "body"))
    except ValueError:
        raise FormError(400, "bad_request", "body must be a YAML or JSON template") from None
    if not isinstance(data, dict):
        raise FormError(400, "bad_request", "body must be a YAML or JSON template")
    if data.get("id") != tid:
        raise FormError(400, "id_mismatch", "template id in the body must equal the path id")
    return data


@router.put("/v1/templates/{tid}")
async def put_template(tid: str, request: Request) -> Response:
    async def handle() -> Response:
        engine, cfg = _engine(request)
        try:
            check_id(tid)
        except TemplateError:
            raise FormError(400, "bad_request", "invalid template id") from None
        kind, _ = parse_options_header(request.headers.get("content-type"))
        if kind not in YAML_TYPES and kind != JSON_TYPE:
            raise FormError(415, "unsupported_media_type", "expected application/yaml or application/json")
        store, lock = engine.store, _lock(request)
        _writable(store)
        raw = await _read_body(request, cfg.http.max_template_bytes)

        def work() -> tuple[int, dict[str, Any]]:
            body = _parse_template_body(raw, tid)
            with lock:
                stored: Template | None = None
                if _refresh(store, tid):  # an invalid file on disk counts as absent
                    try:
                        stored = store.get(tid)
                    except TemplateError:
                        stored = None
                guard_approval(stored, body)
                _put(store, cast(Template, body))
            return (201 if stored is None else 200), body

        status, body = await anyio.to_thread.run_sync(work)
        return JSONResponse(body, status_code=status)

    return await _run(handle)


@router.delete("/v1/templates/{tid}")
async def delete_template(tid: str, request: Request) -> Response:
    async def handle() -> Response:
        engine, _ = _engine(request)
        store, lock = engine.store, _lock(request)
        _known_id(tid)
        _writable(store)

        def work() -> None:
            with lock:
                try:
                    store.delete(tid)
                except TemplateError:
                    raise FormError(404, "not_found", "no such template") from None
                except OSError as e:
                    if _denied(e):
                        raise FormError(
                            409, "store_read_only", "the templates directory is read-only"
                        ) from None
                    raise

        await anyio.to_thread.run_sync(work)
        return Response(status_code=204)

    return await _run(handle)


# ---------------------------------------------------------------------- induce, learn


async def _samples(
    request: Request, cfg: ServerConfig, caps: dict[str, int]
) -> tuple[dict[str, bytes], list[bytes]]:
    parts, lists = await read_form_lists(
        request, {SAMPLES: cfg.http.max_upload_bytes, **caps}, {SAMPLES: cfg.http.max_samples_per_request}
    )
    samples = lists.get(SAMPLES, [])
    if not samples:
        raise FormError(400, "bad_request", f"at least one {SAMPLES} part is required")
    return parts, samples


@router.post("/v1/templates/induce")
async def induce_template(request: Request) -> Response:
    async def handle() -> Response:
        engine, cfg = _engine(request)
        parts, samples = await _samples(request, cfg, {"id": MAX_ID_BYTES, "largest_group": 8})
        if "id" not in parts:
            raise FormError(400, "bad_request", "id part is required")
        try:
            tid = check_id(text_part(parts["id"], "id"))
        except TemplateError:
            raise FormError(400, "bad_request", "invalid template id") from None
        largest = _BOOLS.get(text_part(parts.get("largest_group", b"false"), "largest_group").lower())
        if largest is None:
            raise FormError(400, "bad_request", "largest_group must be true or false")

        def work() -> dict[str, Any]:
            try:
                res = induce(
                    samples,
                    template_id=tid,
                    lib=engine.store.lib,
                    limits=engine.settings.sandbox,
                    largest_group=largest,
                )
            except InduceError as e:  # messages hold counts only
                message = str(e).replace(LARGEST_GROUP_HINT, "largest_group=true")
                raise FormError(422, e.code, message) from None
            return {"template": res["template"], "report": res["report"], "groups": res["groups"]}

        return JSONResponse(await anyio.to_thread.run_sync(work))

    return await _run(handle)


@router.post("/v1/templates/{tid}/learn")
async def learn_template(tid: str, request: Request) -> Response:
    async def handle() -> Response:
        engine, cfg = _engine(request)
        store, lock = engine.store, _lock(request)
        _get(store, _known_id(tid))
        _writable(store)
        parts, samples = await _samples(request, cfg, {"refresh": 8, "pinSignerCerts": 8})
        refresh = _BOOLS.get(text_part(parts.get("refresh", b"false"), "refresh").lower())
        if refresh is None:
            raise FormError(400, "bad_request", "refresh must be true or false")
        pin_certs = None
        if "pinSignerCerts" in parts:
            pin_certs = _BOOLS.get(text_part(parts["pinSignerCerts"], "pinSignerCerts").lower())
            if pin_certs is None:
                raise FormError(400, "bad_request", "pinSignerCerts must be true or false")
        settings = engine.settings

        def work() -> dict[str, Any]:
            with lock:
                snapshot = _fresh(store, tid)
            try:
                res = learn(
                    samples,
                    template=snapshot,
                    template_id=tid,
                    settings=settings,
                    harden=settings.profile_key_path is not None,
                    refresh=refresh,
                    pin_signer_certs=pin_certs,
                )
            except LearnError as e:
                raise FormError(422, "learn_failed", str(e)) from None
            if res["added_candidates"]:
                with lock:
                    try:
                        current: Template | None = _fresh(store, tid)
                    except FormError:
                        current = None
                    if current is None or dumps(current) != dumps(snapshot):
                        raise FormError(409, "template_changed", "the template changed while learning; retry")
                    _put(store, res["template"])
            return {
                "added": res["added_candidates"],
                "skipped": res["skipped"],
                "warnings": res.get("warnings", []),
            }

        return JSONResponse(await anyio.to_thread.run_sync(work))

    return await _run(handle)


# --------------------------------------------------------------------------- approve


def _approval_request(raw: bytes) -> tuple[str, str, str, bool]:
    bad = FormError(
        400,
        "bad_request",
        'body must be {"as": version id, "by": approver name, "digest": hex[, "acceptLoosening": bool]}',
    )
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise bad from None
    if not isinstance(data, dict) or not {"as", "by"} <= set(data) <= {
        "as",
        "by",
        "digest",
        "acceptLoosening",
    }:
        raise bad
    accept = data.get("acceptLoosening", False)
    if not isinstance(accept, bool):
        raise bad
    new_id, by = data["as"], data["by"]
    if not isinstance(new_id, str) or not VERSION_ID_RE.fullmatch(new_id):
        raise bad
    if not isinstance(by, str) or not by.strip() or len(by) > MAX_APPROVER_CHARS:
        raise bad
    digest = data.get("digest")
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise FormError(
            422,
            "digest_required",
            "digest is required: the candidate's digest from GET /v1/templates/{id}/versions/{cand}",
        )
    return new_id, by, digest, accept


@router.post("/v1/templates/{tid}/versions/{cand}/approve")
async def approve_version(tid: str, cand: str, request: Request) -> Response:
    async def handle() -> Response:
        engine, cfg = _engine(request)
        store, lock = engine.store, _lock(request)
        _known_id(tid)
        _writable(store)
        kind, _ = parse_options_header(request.headers.get("content-type"))
        if kind != JSON_TYPE:
            raise FormError(415, "unsupported_media_type", "expected application/json")
        new_id, by, digest, accept = _approval_request(await _read_body(request, cfg.http.max_template_bytes))
        has_key = engine.settings.profile_key_path is not None
        token_id: str = request.state.token.id

        def work() -> Version:
            with lock:
                tpl = _fresh(store, tid)
                versions = tpl.get("versions", [])
                found = next((v for v in versions if v["id"] == cand), None)
                if found is None:
                    raise FormError(404, "not_found", "no such candidate")
                if found["status"] != "pending":
                    raise FormError(409, "not_pending", "only pending candidates can be approved")
                old = found.get("supersedes")  # a refresh may keep the id of the version it replaces
                if any(v["id"] == new_id for v in versions if v["id"] != old):
                    raise FormError(409, "version_id_in_use", "version id already in use")
                if old is not None:
                    try:
                        check_refresh(versions, found)
                    except TemplateError as e:
                        raise FormError(409, "refresh_invalid", str(e)) from None
                    summary = refresh_summary(tpl, cand) or {}
                    if summary.get("loosens") and not accept:
                        n = summary["loosens"]
                        msg = f"the refresh loosens {n} budget(s): review it, then send acceptLoosening"
                        err = FormError(409, "refresh_loosens", msg)
                        err.response = JSONResponse(
                            {"error": {"code": "refresh_loosens", "message": msg}, "refresh": summary},
                            status_code=409,
                        )
                        raise err
                if approval_digest(tpl, found) != digest:
                    raise FormError(
                        409, "digest_mismatch", "the candidate or the policy changed since review"
                    )
                if found.get("hardening") and not has_key:
                    # the engine refuses to start with approved hardening profiles and no key
                    raise FormError(
                        409,
                        "profile_key_missing",
                        "approving a hardening profile needs a configured profile key",
                    )
                version = approve(tpl, cand, new_id, by, token_id=token_id, accept_loosening=accept)
                _put(store, tpl)
                return version

        return JSONResponse(await anyio.to_thread.run_sync(work))

    return await _run(handle)
