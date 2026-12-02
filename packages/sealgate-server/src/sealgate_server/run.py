# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Server runner: TLS context, uvicorn wiring and the ``sealgate-server`` entry point."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import logging.config
import math
import ssl
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import uvicorn

from sealgate_server import auth
from sealgate_server.config import ConfigError, ServerConfig, TlsSection, load_config
from sealgate_server.logconfig import logging_config

log = logging.getLogger("sealgate_server.run")

_VERSIONS = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}


def build_ssl_context(tls: TlsSection) -> ssl.SSLContext:
    """Build the server-side TLS context once from the ``tls`` config section.

    Ciphers apply to TLS 1.2 only (TLS 1.3 suites are fixed by OpenSSL).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = _VERSIONS[tls.min_version]
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.set_ciphers(tls.ciphers)
    password: str | None = None
    if tls.key_password_file is not None:
        password = tls.key_password_file.read_text(encoding="utf-8").rstrip("\r\n")
    ctx.load_cert_chain(tls.cert_file, tls.key_file, password=password)
    if tls.client_ca_file is not None:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=tls.client_ca_file)
    return ctx


class _TlsConfig(uvicorn.Config):
    """uvicorn.Config that injects a prebuilt SSL context after the normal load."""

    def __init__(self, *args: Any, ssl_context: ssl.SSLContext | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._ssl_context = ssl_context

    def load(self) -> None:
        super().load()
        if self._ssl_context is not None:
            self.ssl = self._ssl_context


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def build_server(cfg: ServerConfig, app: Any) -> uvicorn.Server:
    """Create the uvicorn server for ``app``. Nothing is bound until ``run``."""
    ssl_context = build_ssl_context(cfg.tls) if cfg.tls.enabled else None
    if ssl_context is None and not _is_loopback(cfg.server.host):
        log.warning("listening on %s with TLS is off; traffic is not encrypted", cfg.server.host)
    # No limit_concurrency: it counts every connection, so health probes would get 503
    # under load. Admission control lives in limits.py.
    config = _TlsConfig(
        app,
        host=cfg.server.host,
        port=cfg.server.port,
        root_path=cfg.server.root_path,
        proxy_headers=cfg.server.proxy_headers,
        forwarded_allow_ips=",".join(cfg.server.forwarded_allow_ips) or None,
        timeout_keep_alive=max(1, math.ceil(cfg.http.keepalive_timeout_s)),
        h11_max_incomplete_event_size=cfg.http.max_header_bytes,
        access_log=False,  # sealgate's own access log (route templates only) replaces it
        log_config=logging_config(cfg.logging),
        server_header=False,
        # h11 only: httptools ignores h11_max_incomplete_event_size. That limit covers
        # incomplete heads only; complete heads are capped by HeaderLimitMiddleware.
        http="h11",
        ssl_context=ssl_context,
    )
    return uvicorn.Server(config)


_COMMANDS = ("serve", "gen-token", "hash-token")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sealgate-server")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="run the HTTP server (the default command)")
    serve.add_argument("--config", type=Path, required=True, help="path to config.yaml")
    gen = sub.add_parser("gen-token", help="print a new random token and its tokens-file line")
    gen.add_argument("--id", required=True, help="token id, shown in logs")
    gen.add_argument("--scopes", required=True, help="comma-separated scopes")
    hsh = sub.add_parser("hash-token", help="read a token on stdin, print its tokens-file line")
    hsh.add_argument("--id", default="token", help="token id, shown in logs")
    hsh.add_argument("--scopes", default="verify", help="comma-separated scopes")
    return parser


def _serve(config_path: Path) -> int:
    try:
        cfg = load_config(config_path)
        logging.config.dictConfig(logging_config(cfg.logging))  # before the app logs anything
        from sealgate_server.app import create_app  # noqa: PLC0415 (keeps the token CLI light)

        server = build_server(cfg, create_app(cfg))
    except (ConfigError, OSError, ssl.SSLError) as exc:
        print(f"sealgate-server: {exc}", file=sys.stderr)
        return 2
    server.run()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """``sealgate-server [serve] --config PATH``, ``gen-token`` or ``hash-token``."""
    args_in = list(sys.argv[1:] if argv is None else argv)
    if not args_in or args_in[0] not in (*_COMMANDS, "-h", "--help"):
        args_in = ["serve", *args_in]
    try:
        args = _parser().parse_args(args_in)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    if args.command == "gen-token":
        return auth.gen_token_cli(args.id, args.scopes)
    if args.command == "hash-token":
        return auth.hash_token_cli(sys.stdin, args.id, args.scopes)
    return _serve(args.config)


if __name__ == "__main__":
    raise SystemExit(main())
