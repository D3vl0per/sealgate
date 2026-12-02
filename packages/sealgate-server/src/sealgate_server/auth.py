# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Token auth: the token table, route scopes, the auth middleware and the token CLI helpers.

The table stores only SHA-256 digests. Tokens are never logged; the token ``id`` is what
the access log and spans see. Lookup is a dict lookup on the SHA-256 of the presented
token followed by ``hmac.compare_digest`` on the digests: the key being looked up is a hash
of an unknown secret, so hash-table timing reveals nothing usable about stored tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any
from urllib.parse import parse_qsl

from sealgate_server.config import ConfigError
from sealgate_server.limits import route_path, send_error

log = logging.getLogger("sealgate_server.auth")

SCOPES = frozenset(
    {"verify", "verify:inline-rules", "templates:read", "templates:write", "templates:approve"}
)
ANONYMOUS_ID = "anonymous"
MIN_TOKEN_CHARS = 32
_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_HASH_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
_QUERY_NAMES = frozenset(
    {"token", "access_token", "api_key", "apikey", "api-key", "key", "auth", "authorization"}
)
_FIELDS_PER_LINE = 3


class TokenFileError(ValueError):
    """Invalid tokens file. Carries the line number only, never the line."""

    def __init__(self, lineno: int) -> None:
        super().__init__(f"invalid entry at line {lineno}")
        self.lineno = lineno


@dataclass(frozen=True)
class TokenEntry:
    id: str
    scopes: frozenset[str]
    digest: bytes


def digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


def parse_tokens(text: str) -> dict[bytes, TokenEntry]:
    """Parse ``<id> <scope,scope> sha256:<hex>`` lines; ``#`` comments and blank lines are skipped."""
    out: dict[bytes, TokenEntry] = {}
    ids: set[str] = set()
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != _FIELDS_PER_LINE:
            raise TokenFileError(lineno)
        tid, scope_text, hash_text = parts
        scopes = frozenset(scope_text.split(","))
        m = _HASH_RE.fullmatch(hash_text)
        if not _ID_RE.fullmatch(tid) or tid in ids or not scopes or not scopes <= SCOPES or m is None:
            raise TokenFileError(lineno)
        d = bytes.fromhex(m.group(1))
        if d in out:
            raise TokenFileError(lineno)
        ids.add(tid)
        out[d] = TokenEntry(tid, scopes, d)
    return out


class TokenTable:
    """Tokens from ``auth.tokens_file``, re-read when its mtime changes.

    The file is checked at most every ``reload_interval_s`` seconds, lazily on lookup. A file
    that cannot be read or parsed keeps the previous table and logs the line number only.
    """

    def __init__(
        self,
        path: Path,
        reload_interval_s: float,
        *,
        text: str | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Load the table. ``text`` parses the given content instead of reading ``path``.

        Raises:
            ConfigError: The file is unreadable or invalid at startup.
        """
        self.path = Path(path)
        self.interval = reload_interval_s
        self.clock = clock
        self.next_check = clock() + reload_interval_s
        self._stamp: tuple[int, int, int] | None = None
        try:
            if text is None:
                text, self._stamp = self._read()
            self._entries = parse_tokens(text)
        except (OSError, UnicodeDecodeError) as e:
            raise ConfigError(f"auth.tokens_file: cannot read ({type(e).__name__})") from None
        except TokenFileError as e:
            raise ConfigError(f"auth.tokens_file: {e}") from None

    def _read(self) -> tuple[str, tuple[int, int, int]]:
        with open(self.path, "rb") as f:
            st = os.fstat(f.fileno())
            return f.read().decode("utf-8"), (st.st_mtime_ns, st.st_size, st.st_ino)

    def maybe_reload(self) -> None:
        now = self.clock()
        if now < self.next_check:
            return
        self.next_check = now + self.interval
        try:
            st = self.path.stat()
            if (st.st_mtime_ns, st.st_size, st.st_ino) == self._stamp:
                return
            text, stamp = self._read()
        except (OSError, UnicodeDecodeError) as e:
            log.error("tokens file: cannot read (%s); keeping the previous table", type(e).__name__)
            return
        self._stamp = stamp  # a bad file is reported once, not on every check
        try:
            entries = parse_tokens(text)
        except TokenFileError as e:
            log.error("tokens file: invalid entry at line %d; keeping the previous table", e.lineno)
            return
        self._entries = entries
        log.info("tokens file reloaded: %d tokens", len(entries))

    def lookup(self, token: str) -> TokenEntry | None:
        self.maybe_reload()
        d = digest(token)
        entry = self._entries.get(d)
        if entry is None or not hmac.compare_digest(entry.digest, d):
            return None
        return entry

    def knows(self, value: str) -> bool:
        return digest(value) in self._entries


# ------------------------------------------------------------------------------ routes


def is_public(path: str, ui_path: str | None) -> bool:
    """Routes that need no token: health probes, and the static UI when it is enabled (``ui_path``)."""
    if path in ("/healthz", "/readyz"):
        return True
    return ui_path is not None and (path == ui_path or path.startswith(ui_path + "/"))


def required_scope(method: str, path: str) -> str | None:
    """The scope a route needs; None means any valid token. Unlisted routes still need a token."""
    if method == "POST" and path == "/v1/verify":
        return "verify"
    if path == "/v1/templates" or path.startswith("/v1/templates/"):
        if method in ("GET", "HEAD"):
            return "templates:read"
        if method == "POST" and path.endswith("/approve"):
            return "templates:approve"
        return "templates:write"
    return None


def _first(headers: Iterable[tuple[bytes, bytes]], name: bytes) -> list[bytes]:
    return [v for n, v in headers if n.lower() == name]


class AuthMiddleware:
    """Pure-ASGI auth from headers only: it never calls ``receive``.

    The caller's token entry goes to ``scope["state"]["token"]`` for the routes and the access log.
    """

    def __init__(self, app: Any, table: TokenTable | None, header: str, ui_path: str | None) -> None:
        self.app = app
        self.table = table
        self.header = header.lower().encode("latin-1")
        self.bearer = self.header == b"authorization"
        self.ui_path = ui_path

    def _query_has_token(self, scope: dict[str, Any]) -> bool:
        qs = scope.get("query_string", b"").decode("latin-1")
        names = _QUERY_NAMES | {self.header.decode("latin-1")}
        for name, value in parse_qsl(qs, keep_blank_values=True):
            if name.lower() in names:
                return True
            if self.table is not None and (self.table.knows(value) or self.table.knows(name)):
                return True
        return False

    def _identify(self, scope: dict[str, Any]) -> TokenEntry | None:
        if self.table is None:
            return TokenEntry(ANONYMOUS_ID, SCOPES, b"")
        values = _first(scope.get("headers", []), self.header)
        if len(values) != 1:
            return None
        raw = values[0].decode("latin-1").strip()
        if self.bearer:
            scheme, _, raw = raw.partition(" ")
            if scheme.lower() != "bearer":
                return None
            raw = raw.strip()
        return self.table.lookup(raw) if raw else None

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        state = scope.setdefault("state", {})
        if self._query_has_token(scope):
            await send_error(send, 400, "token_in_query", "tokens are not accepted in the query string")
            return
        path = route_path(scope)
        entry = self._identify(scope)
        state["token"] = entry
        if not is_public(path, self.ui_path):
            if entry is None:
                challenge = [(b"www-authenticate", b"Bearer")] if self.bearer else []
                await send_error(send, 401, "unauthorized", "missing or invalid token", challenge)
                return
            scope_needed = required_scope(scope["method"], path)
            if scope_needed is not None and scope_needed not in entry.scopes:
                await send_error(send, 403, "forbidden", f"token lacks scope {scope_needed}")
                return
        await self.app(scope, receive, send)


# --------------------------------------------------------------------------------- CLI


def table_line(tid: str, scopes: list[str], token: str) -> str:
    return f"{tid} {','.join(scopes)} sha256:{digest(token).hex()}"


def _check_entry(tid: str, scopes_text: str) -> list[str] | None:
    scopes = [s for s in scopes_text.split(",") if s]
    if not _ID_RE.fullmatch(tid):
        print("sealgate-server: --id must match [A-Za-z0-9_.-]{1,64}", file=sys.stderr)
        return None
    if not scopes or not set(scopes) <= SCOPES:
        print(f"sealgate-server: --scopes must be from: {', '.join(sorted(SCOPES))}", file=sys.stderr)
        return None
    return scopes


def gen_token_cli(tid: str, scopes_text: str) -> int:
    """Print a new random token (shown once) and its table line."""
    scopes = _check_entry(tid, scopes_text)
    if scopes is None:
        return 2
    token = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    print(token)
    print(table_line(tid, scopes, token))
    return 0


def hash_token_cli(stdin: IO[str], tid: str, scopes_text: str) -> int:
    """Read a token on stdin and print its table line."""
    scopes = _check_entry(tid, scopes_text)
    if scopes is None:
        return 2
    token = stdin.readline().strip()
    if len(token) < MIN_TOKEN_CHARS:
        print(f"sealgate-server: token must be at least {MIN_TOKEN_CHARS} characters", file=sys.stderr)
        return 2
    print(table_line(tid, scopes, token))
    return 0
