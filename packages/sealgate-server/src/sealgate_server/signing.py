# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Pure-ASGI response signing (RFC 9421, the profile in ``sealgate.integrity``).

The middleware sits outside auth, admission and the body limit, so 401, 403, 413, 503 and
504 responses of a covered route group are signed too. It checks ``Sealgate-Nonce`` first
(400 ``bad_nonce``), buffers the whole response (bounded), adds ``Content-Digest`` and signs.
The request's ``Content-Digest`` is checked by the body limiter once the last body byte has
arrived; only a matching digest is bound with ``"content-digest";req``.

It fails closed: an oversized response or a failing signer gives an unsigned 500
``signing_failed``, never an unsigned success. An exception from inside becomes a signed 500.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Collection
from typing import Any

from sealgate.integrity import NONCE_RE, SigningKey, content_digest, echo_headers, sign_response

from sealgate_server.limits import route_path, send_error

log = logging.getLogger("sealgate_server.signing")

MIN_BUFFER_BYTES = 1024 * 1024
VERDICT_MAX_BYTES = 1024 * 1024
DEFAULT_CONTENT_TYPE = "application/octet-stream"
_REPLACED = frozenset(
    {b"content-digest", b"signature", b"signature-input", b"sealgate-nonce", b"sealgate-request-digest"}
)

Response = tuple[int, list[tuple[bytes, bytes]], bytes]


def route_group(path: str) -> str | None:
    """The covered route group of a path: ``verify``, ``templates`` or None."""
    if path == "/v1/verify":
        return "verify"
    if path == "/v1/templates" or path.startswith("/v1/templates/"):
        return "templates"
    return None


def _error(status: int, code: str, message: str) -> Response:
    body = json.dumps({"error": {"code": code, "message": message}}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    return status, headers, body


def _wire_path(scope: dict[str, Any]) -> str:
    """The path as the client sent it (``@path``): raw bytes when the server gives them."""
    raw = scope.get("raw_path")
    if isinstance(raw, bytes) and raw:
        return raw.split(b"?", 1)[0].decode("latin-1")
    return str(scope.get("path", "/"))


class SigningMiddleware:
    """Sign every response of the ``cover`` route groups with ``key``."""

    def __init__(
        self,
        app: Any,
        key: SigningKey,
        cover: Collection[str],
        max_template_bytes: int,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.app = app
        self.key = key
        self.cover = frozenset(cover)
        self.clock = clock
        self.max_template_bytes = max_template_bytes

    def _limit(self, group: str) -> int:
        if group == "verify":
            return VERDICT_MAX_BYTES
        return max(self.max_template_bytes, MIN_BUFFER_BYTES)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        group = route_group(route_path(scope)) if scope["type"] == "http" else None
        if group is None or group not in self.cover:
            await self.app(scope, receive, send)
            return
        values = [v for n, v in scope.get("headers", []) if n.lower() == b"sealgate-nonce"]
        nonce = values[0].decode("latin-1") if len(values) == 1 else None
        if values and (nonce is None or not NONCE_RE.fullmatch(nonce)):
            await self._send(scope, send, _error(400, "bad_nonce", "Sealgate-Nonce is invalid"), None)
            return
        limit = self._limit(group)
        start: dict[str, Any] | None = None
        chunks: list[bytes] = []
        size = 0
        overflow = False

        async def buffer(message: dict[str, Any]) -> None:
            nonlocal start, size, overflow
            if message["type"] == "http.response.start":
                start = message
            elif message["type"] == "http.response.body" and not overflow:
                chunk = message.get("body", b"")
                size += len(chunk)
                overflow = size > limit
                chunks.append(chunk)

        try:
            await self.app(scope, receive, buffer)
        except Exception as e:
            log.error("unhandled error: %s", type(e).__name__)
            start, overflow = None, False
        if overflow:
            log.error("response over the %d byte signing buffer; not sent", limit)
            await send_error(send, 500, "signing_failed", "response could not be signed")
            return
        if start is None:
            response = _error(500, "internal_error", "internal error")
        else:
            response = (start["status"], list(start.get("headers", [])), b"".join(chunks))
        await self._send(scope, send, response, nonce)

    async def _send(self, scope: dict[str, Any], send: Any, response: Response, nonce: str | None) -> None:
        status, raw_headers, body = response
        headers = [(n, v) for n, v in raw_headers if n.lower() not in _REPLACED]
        ctype = next((v.decode("latin-1") for n, v in headers if n.lower() == b"content-type"), None)
        if ctype is None:  # the profile covers content-type, so every signed response has one
            ctype = DEFAULT_CONTENT_TYPE
            headers.append((b"content-type", ctype.encode()))
        digest = content_digest(body)
        request: dict[str, str] = {}
        bound_digest = scope.get("state", {}).get("request_digest")
        if isinstance(bound_digest, str):
            request["content-digest"] = bound_digest
        if nonce is not None:
            request["sealgate-nonce"] = nonce
        try:
            signature = sign_response(
                status=status,
                headers={"content-type": ctype, "content-digest": digest},
                request_headers=request,
                method=scope["method"],
                path=_wire_path(scope),
                key=self.key,
                created=int(self.clock()),
            )
        except Exception as e:
            log.error("response signing failed: %s", type(e).__name__)
            await send_error(send, 500, "signing_failed", "response could not be signed")
            return
        extra = {"Content-Digest": digest, **signature, **echo_headers(request)}
        headers += [(n.lower().encode("latin-1"), v.encode("latin-1")) for n, v in extra.items()]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})
