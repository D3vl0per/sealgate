# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Pure-ASGI middleware that caps the total size of the request head.

The h11 limit only applies to a head that arrives incomplete, so a complete oversized head
would pass. This check counts the request line and every header on the parsed scope.
"""

from __future__ import annotations

import json
from typing import Any

_BODY = json.dumps({"error": {"code": "headers_too_large", "message": "request headers too large"}}).encode()


def head_size(scope: dict[str, Any]) -> int:
    """Approximate wire size of the request line plus headers (name + value + ': ' + CRLF)."""
    raw_path = scope.get("raw_path")
    path = raw_path if isinstance(raw_path, bytes) else str(scope.get("path", "")).encode()
    query = scope.get("query_string", b"")
    line = len(scope.get("method", "")) + len(path) + len(query) + (1 if query else 0)
    line += len("HTTP/") + len(str(scope.get("http_version", "1.1"))) + 4  # spaces and CRLF
    return line + sum(len(n) + len(v) + 4 for n, v in scope.get("headers", []))


class HeaderLimitMiddleware:
    """Return 431 when the request head exceeds ``max_bytes``."""

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http" and head_size(scope) > self.max_bytes:
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(_BODY)).encode()),
                (b"connection", b"close"),
            ]
            await send({"type": "http.response.start", "status": 431, "headers": headers})
            await send({"type": "http.response.body", "body": _BODY})
            return
        await self.app(scope, receive, send)
