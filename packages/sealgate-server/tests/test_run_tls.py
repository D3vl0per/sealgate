# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Runner tests: a real uvicorn server in a thread with a throwaway certificate."""

from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sealgate_server.config import ServerConfig
from sealgate_server.headers_limit import HeaderLimitMiddleware
from sealgate_server.run import build_server, build_ssl_context

pytestmark = pytest.mark.slow


def _make_cert(directory: Path, name: str) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    crt_path = directory / f"{name}.crt"
    key_path = directory / f"{name}.key"
    crt_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return crt_path, key_path


async def _app(scope, receive, send) -> None:
    if scope["type"] != "http":
        return
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"ok"})


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def _running(cfg: ServerConfig) -> Generator[None]:
    with _running_server(build_server(cfg, _app)):
        yield


@contextmanager
def _running_server(server: uvicorn.Server) -> Generator[None]:
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started, "server did not start"
    try:
        yield
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive(), "server thread did not stop"


def _cfg(tmp_path: Path, port: int, **tls: object) -> tuple[ServerConfig, Path]:
    crt, key = _make_cert(tmp_path, "server")
    data = {
        "server": {"host": "127.0.0.1", "port": port},
        "tls": {"enabled": True, "cert_file": str(crt), "key_file": str(key), **tls},
    }
    return ServerConfig.model_validate(data), crt


def _client_ctx(ca: Path, max_version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(ca)
    if max_version is not None:
        ctx.maximum_version = max_version
    return ctx


def _get(port: int, ctx: ssl.SSLContext) -> tuple[str, bytes]:
    with (
        socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
        ctx.wrap_socket(raw, server_hostname="localhost") as tls,
    ):
        tls.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        data = b""
        while chunk := tls.recv(4096):
            data += chunk
        return str(tls.version()), data


def test_tls13_client_connects(tmp_path: Path) -> None:
    port = _free_port()
    cfg, crt = _cfg(tmp_path, port, min_version="1.3")
    with _running(cfg):
        version, data = _get(port, _client_ctx(crt))
    assert version == "TLSv1.3"
    assert data.startswith(b"HTTP/1.1 200")


def test_tls12_client_fails_when_min_is_13(tmp_path: Path) -> None:
    port = _free_port()
    cfg, crt = _cfg(tmp_path, port, min_version="1.3")
    with _running(cfg), pytest.raises(ssl.SSLError):
        _get(port, _client_ctx(crt, ssl.TLSVersion.TLSv1_2))


def test_tls12_client_connects_when_min_is_12(tmp_path: Path) -> None:
    port = _free_port()
    cfg, crt = _cfg(tmp_path, port, min_version="1.2")
    with _running(cfg):
        version, _ = _get(port, _client_ctx(crt, ssl.TLSVersion.TLSv1_2))
    assert version == "TLSv1.2"


def test_mtls_refuses_client_without_cert(tmp_path: Path) -> None:
    port = _free_port()
    client_crt, client_key = _make_cert(tmp_path, "client")
    cfg, crt = _cfg(tmp_path, port, client_ca_file=str(client_crt))
    with _running(cfg):
        # TLS 1.3 reports the rejection after the handshake, on first I/O.
        with pytest.raises((ssl.SSLError, ConnectionError)):
            _get(port, _client_ctx(crt))
        ctx = _client_ctx(crt)
        ctx.load_cert_chain(client_crt, client_key)
        _, data = _get(port, ctx)
    assert data.startswith(b"HTTP/1.1 200")


def _tls12_client(crt: Path, ciphers: str) -> ssl.SSLContext:
    ctx = _client_ctx(crt, ssl.TLSVersion.TLSv1_2)
    ctx.set_ciphers(ciphers)
    return ctx


def test_ciphers_applied_on_tls12(tmp_path: Path) -> None:
    port = _free_port()
    cfg, crt = _cfg(tmp_path, port, min_version="1.2", ciphers="ECDHE+AESGCM")
    with _running(cfg):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            ctx = _tls12_client(crt, "ECDHE+AESGCM")
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                cipher = tls.cipher()
        assert cipher is not None
        assert "AES" in cipher[0]
        with pytest.raises(ssl.SSLError):
            _get(port, _tls12_client(crt, "ECDHE+CHACHA20"))


def test_header_limit_enforced(tmp_path: Path) -> None:
    """An oversized head is never served. The parser may answer 400 instead of 431."""
    port = _free_port()
    cfg, crt = _cfg(tmp_path, port)
    cfg.http.max_header_bytes = 2048
    served: list[bytes] = []

    async def app(scope, receive, send) -> None:
        if scope["type"] == "http":
            served.append(dict(scope["headers"]).get(b"x-pad", b""))
        await _app(scope, receive, send)

    server = build_server(cfg, HeaderLimitMiddleware(app, cfg.http.max_header_bytes))
    with _running_server(server):
        ctx = _client_ctx(crt)

        def send(header_len: int) -> bytes:
            req = b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: " + b"a" * header_len
            req += b"\r\nConnection: close\r\n\r\n"
            with (
                socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
                ctx.wrap_socket(raw, server_hostname="localhost") as tls,
            ):
                tls.sendall(req)
                data = b""
                while chunk := tls.recv(4096):
                    data += chunk
                return data

        assert send(100).startswith(b"HTTP/1.1 200")
        assert send(1500).startswith(b"HTTP/1.1 200")
        assert len(served) == 2
        big = send(20000)
        assert not big.startswith(b"HTTP/1.1 200")
        assert big.startswith((b"HTTP/1.1 400", b"HTTP/1.1 431"))
        assert all(len(v) < 2000 for v in served)  # the oversized request never reached the app
        assert send(100).startswith(b"HTTP/1.1 200")  # the server is still alive


def _http_scope(headers: list[tuple[bytes, bytes]]) -> dict[str, Any]:
    return {
        "type": "http",
        "method": "GET",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "http_version": "1.1",
        "headers": headers,
    }


async def _run_middleware(
    max_bytes: int, headers: list[tuple[bytes, bytes]]
) -> tuple[list[dict[str, Any]], bool]:
    called = False

    async def inner(scope, receive, send) -> None:
        nonlocal called
        called = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await HeaderLimitMiddleware(inner, max_bytes)(_http_scope(headers), receive, send)
    return sent, called


def test_middleware_rejects_oversized_head_with_431() -> None:
    sent, called = asyncio.run(_run_middleware(2048, [(b"host", b"localhost"), (b"x-pad", b"a" * 20000)]))
    assert not called
    assert sent[0]["status"] == 431
    assert b"headers_too_large" in sent[1]["body"]


def test_middleware_passes_normal_head() -> None:
    sent, called = asyncio.run(_run_middleware(2048, [(b"host", b"localhost"), (b"x-pad", b"a" * 1500)]))
    assert called
    assert sent[0]["status"] == 200


def test_context_settings(tmp_path: Path) -> None:
    cfg, _ = _cfg(tmp_path, 1, min_version="1.3", client_ca_file=None)
    ctx = build_ssl_context(cfg.tls)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_NONE
    assert ctx.options & ssl.OP_NO_COMPRESSION


def test_encrypted_key_uses_password_file(tmp_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw-for-test"),
    )
    crt, _ = _make_cert(tmp_path, "other")
    # Build a matching cert for the encrypted key.
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path = tmp_path / "enc.key"
    key_path.write_bytes(pem)
    pw = tmp_path / "pw.txt"
    pw.write_text("pw-for-test\n")
    cfg = ServerConfig.model_validate(
        {
            "tls": {
                "enabled": True,
                "cert_file": str(crt),
                "key_file": str(key_path),
                "key_password_file": str(pw),
            }
        }
    )
    assert isinstance(build_ssl_context(cfg.tls), ssl.SSLContext)


def test_server_config_mapping() -> None:
    cfg = ServerConfig.model_validate({"http": {"max_header_bytes": 4096}})
    server = build_server(cfg, _app)
    assert server.config.limit_concurrency is None
    assert server.config.access_log is False
    assert server.config.h11_max_incomplete_event_size == 4096


def test_warns_on_public_bind_without_tls(caplog: pytest.LogCaptureFixture) -> None:
    cfg = ServerConfig.model_validate({"server": {"host": "0.0.0.0"}})  # noqa: S104
    with caplog.at_level("WARNING"):
        build_server(cfg, _app)
    assert any("TLS is off" in r.getMessage() for r in caplog.records)
