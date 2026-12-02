# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""POST /v1/verify: bounded multipart parsing, inline rules and cancellable verification.

Parts are held in memory only (no temporary files) and each part has its own cap. The
engine runs in a worker thread; if the client disconnects or the request is cancelled, a
cancel event stops the sandbox worker. Any engine exception is a 500, never a verdict.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import threading
from collections.abc import Callable, Mapping
from typing import Any, cast

import anyio
import anyio.lowlevel
import anyio.to_thread
import yaml
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from python_multipart import MultipartParser
from python_multipart.exceptions import FormParserError
from python_multipart.multipart import parse_options_header
from sealgate.api import Engine
from sealgate.attest import attest
from sealgate.integrity import SigningKey
from sealgate.templates import TemplateError
from sealgate.templates.store import check_id
from sealgate.types import Expected, Template, Verdict
from starlette.requests import ClientDisconnect

from sealgate_server.config import ServerConfig

log = logging.getLogger("sealgate_server.verify")
router = APIRouter()

MAX_ID_BYTES = 64
MAX_FLAG_BYTES = 8
_EXPECTED_KEYS = frozenset({"requestId", "fields"})
_CLIENT_CLOSED = 499


def today() -> dt.date:
    """The date that anchors date rules (patched by tests)."""
    return dt.date.today()


def error(status: int, code: str, message: str, headers: Mapping[str, str] | None = None) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status, headers=headers)


class FormError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.response = error(status, code, message)


# --------------------------------------------------------------------------- multipart


class _FormCollector:
    """MultipartParser callbacks that keep named parts in memory, each under its own cap."""

    def __init__(self, caps: Mapping[str, int], repeatable: Mapping[str, int] | None = None) -> None:
        self.caps = caps
        self.repeatable = repeatable or {}
        self.parts: dict[str, bytes] = {}
        self.lists: dict[str, list[bytes]] = {}
        self.ended = False
        self._field = bytearray()
        self._value = bytearray()
        self._headers: dict[bytes, bytes] = {}
        self._name: str | None = None
        self._data = bytearray()

    def callbacks(self) -> Any:
        return {
            "on_part_begin": self._begin,
            "on_header_field": lambda d, s, e: self._field.extend(d[s:e]),
            "on_header_value": lambda d, s, e: self._value.extend(d[s:e]),
            "on_header_end": self._header_end,
            "on_headers_finished": self._headers_done,
            "on_part_data": self._part_data,
            "on_part_end": self._part_end,
            "on_end": self._end,
        }

    def _begin(self) -> None:
        self._headers, self._name, self._data = {}, None, bytearray()

    def _header_end(self) -> None:
        self._headers[bytes(self._field).lower()] = bytes(self._value)
        self._field, self._value = bytearray(), bytearray()

    def _headers_done(self) -> None:
        kind, params = parse_options_header(self._headers.get(b"content-disposition"))
        name = params.get(b"name", b"").decode("utf-8", "replace")
        if kind != b"form-data" or name not in self.caps:
            raise FormError(400, "bad_request", "unexpected form part")
        if name in self.repeatable:
            if len(self.lists.get(name, [])) >= self.repeatable[name]:
                raise FormError(413, "too_many_samples", f"at most {self.repeatable[name]} {name} parts")
        elif name in self.parts:
            raise FormError(400, "bad_request", "repeated form part")
        self._name = name

    def _part_data(self, data: bytes, start: int, end: int) -> None:
        name = cast(str, self._name)
        self._data.extend(data[start:end])
        if len(self._data) > self.caps[name]:
            raise FormError(413, "too_large", f"form part {name} too large")

    def _part_end(self) -> None:
        if self._name is None:
            return
        if self._name in self.repeatable:
            self.lists.setdefault(self._name, []).append(bytes(self._data))
        else:
            self.parts[self._name] = bytes(self._data)

    def _end(self) -> None:
        self.ended = True


async def read_form(request: Request, caps: Mapping[str, int]) -> dict[str, bytes]:
    """Parse a multipart/form-data body into ``{part name: bytes}``.

    Raises:
        FormError: 415 for another media type; 400 for a malformed body, unknown or repeated
            parts; 413 for a part over its cap.
    """
    parts, _ = await read_form_lists(request, caps, {})
    return parts


async def read_form_lists(
    request: Request, caps: Mapping[str, int], repeatable: Mapping[str, int]
) -> tuple[dict[str, bytes], dict[str, list[bytes]]]:
    """Like ``read_form``; parts named in ``repeatable`` (name -> max count) may repeat.

    Returns ``(single parts, {repeatable name: [bytes, ...]})``. Every name, repeatable or
    not, needs a per-part cap in ``caps``.

    Raises:
        FormError: As ``read_form``; 413 ``too_many_samples`` past a repeatable part's count.
    """
    kind, params = parse_options_header(request.headers.get("content-type"))
    if kind != b"multipart/form-data":
        raise FormError(415, "unsupported_media_type", "expected multipart/form-data")
    boundary = params.get(b"boundary")
    if not boundary:
        raise FormError(400, "bad_request", "multipart boundary missing")
    form = _FormCollector(caps, repeatable)
    parser = MultipartParser(boundary, form.callbacks())
    try:
        async for chunk in request.stream():
            parser.write(chunk)
        parser.finalize()
    except FormParserError:
        raise FormError(400, "bad_request", "malformed multipart body") from None
    if not form.ended:
        raise FormError(400, "bad_request", "incomplete multipart body")
    return form.parts, form.lists


# ------------------------------------------------------------------------- part checks


def text_part(raw: bytes, part: str) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FormError(400, "bad_request", f"{part} must be UTF-8 text") from None


def parse_expected(raw: bytes) -> Expected:
    try:
        data = json.loads(text_part(raw, "expected"))
    except (ValueError, RecursionError):
        raise FormError(400, "bad_request", "expected must be JSON") from None
    ok = isinstance(data, dict) and set(data) <= _EXPECTED_KEYS
    if ok and data.get("requestId") is not None:
        ok = isinstance(data["requestId"], str)
    if ok and "fields" in data:
        fields = data["fields"]
        ok = isinstance(fields, dict) and all(isinstance(v, str) for v in fields.values())
    if not ok:
        raise FormError(400, "bad_request", "expected must be {requestId, fields: {name: text}}")
    return cast(Expected, data)


def _expanded_nodes_within(node: yaml.Node | None, budget: int) -> bool:
    """Count nodes with aliases expanded (an alias is the same node object reached again)."""
    stack = [node] if node is not None else []
    seen = 0
    while stack:
        n = stack.pop()
        seen += 1
        if seen > budget:
            return False
        if isinstance(n, yaml.SequenceNode):
            stack.extend(n.value)
        elif isinstance(n, yaml.MappingNode):
            stack.extend(x for pair in n.value for x in pair)
    return True


_YAML_LOADER: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def load_yaml_bounded(text: str) -> Any:
    """Safe-load one YAML (or JSON) document. CPU-bound: call it off the event loop.

    The document is composed once. Aliases are allowed (PyYAML emits them for shared
    objects) but the alias-expanded size is bounded before the node graph is constructed,
    so an expansion bomb is refused before it is built or hashed.

    Raises:
        ValueError: Invalid YAML, too deep, or over the expansion budget.
    """
    try:
        loader = _YAML_LOADER(text)
        try:
            node = loader.get_single_node()
            if not _expanded_nodes_within(node, 4 * len(text) + 1000):
                raise ValueError("document too large after alias expansion")
            return loader.construct_document(node) if node is not None else None
        finally:
            loader.dispose()
    except (yaml.YAMLError, RecursionError):
        raise ValueError("invalid YAML") from None


def parse_rules(raw: bytes) -> list[Template]:
    """YAML or JSON: one template or a list. CPU-bound: call it off the event loop."""
    bad = FormError(400, "invalid_rules", "rules must be a template or a list of templates")
    try:
        data = load_yaml_bounded(text_part(raw, "rules"))
    except (ValueError, FormError):
        raise bad from None
    items = data if isinstance(data, list) else [data]
    if not items or not all(isinstance(t, dict) for t in items):
        raise bad
    return cast(list[Template], items)


# ---------------------------------------------------------------------------- running


async def run_cancellable[T](call: Callable[[threading.Event], T], receive: Any) -> tuple[T | None, bool]:
    """Run ``call(cancel)`` in a thread. Returns (result, disconnected).

    A watcher waits for ``http.disconnect``; it sets ``cancel`` on disconnect and also when
    this task is cancelled. The thread is not abandoned, so the sandbox child is always
    killed and reaped before this returns or the cancellation propagates.
    """
    cancel = threading.Event()
    result: list[T] = []
    failed: list[Exception] = []
    disconnected = False

    async def watch() -> None:
        nonlocal disconnected
        try:
            while (await receive())["type"] != "http.disconnect":
                pass
            disconnected = True
        finally:
            cancel.set()

    async with anyio.create_task_group() as tg:
        tg.start_soon(watch)
        try:
            result.append(await anyio.to_thread.run_sync(call, cancel))
        except Exception as e:
            failed.append(e)  # re-raised below, outside the task group (no ExceptionGroup)
        finally:
            tg.cancel_scope.cancel()
    # A cancellation that arrived while the (shielded) thread ran is raised here, so a
    # verdict produced after a timeout or disconnect is never sent.
    await anyio.lowlevel.checkpoint()
    if failed:
        raise failed[0]
    return (result[0] if result else None), disconnected


@router.post("/v1/verify")
async def verify(request: Request) -> Response:  # noqa: PLR0911 (one return per HTTP outcome)
    engine = cast(Engine | None, request.app.state.engine)
    cfg = cast(ServerConfig, request.app.state.cfg)
    if engine is None:
        return error(503, "not_ready", "templates or profile key not loaded")
    caps = {
        "file": cfg.http.max_upload_bytes,
        "expected": cfg.http.max_template_bytes,
        "template_id": MAX_ID_BYTES,
        "rules": cfg.http.max_template_bytes,
        "attest": MAX_FLAG_BYTES,
        "inventory": MAX_FLAG_BYTES,
    }
    try:
        parts = await read_form(request, caps)
        call = _prepare(request, cfg, engine, parts)
    except FormError as e:
        return e.response
    except ClientDisconnect:
        return error(_CLIENT_CLOSED, "client_closed", "client closed the request")
    try:
        result, disconnected = await run_cancellable(call, request.receive)
    except FormError as e:
        return e.response
    except TemplateError:
        if "rules" in parts:
            return error(400, "invalid_rules", "rules are not valid templates")
        log.error("verify failed: TemplateError")
        return error(500, "internal_error", "internal error")
    except Exception as e:
        log.error("verify failed: %s", type(e).__name__)
        return error(500, "internal_error", "internal error")
    if disconnected or result is None:
        return error(_CLIENT_CLOSED, "client_closed", "client closed the request")
    return JSONResponse(result)


def _attest_key(request: Request, cfg: ServerConfig, parts: dict[str, bytes]) -> SigningKey | None:
    """The Ed25519 key when this request gets an attestation (``attest=true`` or config)."""
    flag = parts.get("attest")
    if flag not in (None, b"true", b"false"):
        raise FormError(400, "bad_request", "attest must be true or false")
    if flag != b"true" and not cfg.integrity.attest:
        return None
    key = cast(SigningKey | None, getattr(request.app.state, "signing_key", None))
    if key is None or key.alg != "ed25519":
        raise FormError(400, "attestation_unavailable", "attestations need an ed25519 signing key")
    return key


def _inventory_flag(engine: Engine, parts: dict[str, bytes]) -> bool:
    """True when this request asks for the document inventory (``inventory=true``, off by default)."""
    flag = parts.get("inventory")
    if flag not in (None, b"true", b"false"):
        raise FormError(400, "bad_request", "inventory must be true or false")
    if flag != b"true":
        return False
    if not engine.can_inventory:
        raise FormError(400, "inventory_unavailable", "inventories need a profile key")
    return True


def _prepare(
    request: Request, cfg: ServerConfig, engine: Engine, parts: dict[str, bytes]
) -> Callable[[threading.Event], Verdict | dict[str, Any]]:
    """Check the parts and the caller's rights; return the engine call."""
    if "file" not in parts:
        raise FormError(400, "bad_request", "file part is required")
    attest_key = _attest_key(request, cfg, parts)
    want_inventory = _inventory_flag(engine, parts)
    rules: bytes | None = None
    if "rules" in parts:
        if not cfg.http.allow_inline_rules:
            raise FormError(403, "inline_rules_disabled", "inline rules are disabled on this server")
        token = getattr(request.state, "token", None)
        if token is None or "verify:inline-rules" not in token.scopes:
            raise FormError(403, "forbidden", "token lacks scope verify:inline-rules")
        if attest_key is not None:  # an attestation vouches for approved store rules only
            raise FormError(400, "inline_rules_not_attestable", "inline rules cannot be attested")
        rules = parts["rules"]
    template_id: str | None = None
    if "template_id" in parts:
        try:
            template_id = check_id(text_part(parts["template_id"], "template_id"))
        except TemplateError:
            raise FormError(400, "bad_request", "invalid template_id") from None
    expected = parse_expected(parts["expected"]) if "expected" in parts else None
    data, day = parts["file"], today()

    def call(cancel: threading.Event) -> Verdict | dict[str, Any]:
        templates = parse_rules(rules) if rules is not None else None  # in the worker thread
        options: dict[str, Any] = {"templates": templates, "today": day, "cancel": cancel}
        if attest_key is None and not want_inventory:
            return engine.verify(data, expected=expected, template_id=template_id, **options)
        # the matched template comes from the run's own snapshot, never from a later store read
        result = engine.verify_detailed(data, expected=expected, template_id=template_id, **options)
        body: dict[str, Any] = {"verdict": result.verdict}
        inventory = engine.build_inventory(result) if want_inventory else None
        if inventory is not None:
            body["inventory"] = inventory
        if attest_key is not None:
            body["attestation"] = attest(result, attest_key, inventory=inventory)
        return body

    return call
