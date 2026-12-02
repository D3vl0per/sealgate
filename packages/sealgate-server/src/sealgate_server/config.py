# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Server configuration: schema, env overrides and cross-field checks.

Secrets are never inline. Keys ending in ``_file`` name a file; the file content is read
later by the component that needs it. Error messages carry key paths, never values.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import os
import re
from pathlib import Path
from typing import Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from sealgate.settings import Settings, SettingsError, settings_from_mapping

ENV_PREFIX = "SEALGATE__"
_HMAC_MIN_BYTES = 32
_MAX_PORT = 65535
_SECTIONS = ("tls.", "auth.", "otel.", "integrity.", "engine.")
_UI_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+")
_RESERVED_PATHS = ("/v1", "/healthz", "/readyz", "/metrics")


class ConfigError(ValueError):
    """Bad configuration. The message names the key path, never a value."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ServerSection(_Model):
    host: str = "127.0.0.1"
    port: int = Field(8080, ge=1, le=65535)
    root_path: str = ""
    proxy_headers: bool = False
    forwarded_allow_ips: list[str] = []


class TlsSection(_Model):
    enabled: bool = False
    cert_file: Path = Path("/etc/sealgate/tls/server.crt")
    key_file: Path = Path("/etc/sealgate/tls/server.key")
    key_password_file: Path | None = None
    min_version: Literal["1.2", "1.3"] = "1.2"
    ciphers: str = "ECDHE+AESGCM:ECDHE+CHACHA20"
    client_ca_file: Path | None = None

    @field_validator("min_version", mode="before")
    @classmethod
    def _version_text(cls, v: object) -> object:
        return str(v) if isinstance(v, float) else v


class HttpSection(_Model):
    max_upload_bytes: int = Field(20971520, gt=0)
    max_template_bytes: int = Field(1048576, gt=0)
    max_samples_per_request: int = Field(50, gt=0)
    request_timeout_s: float = Field(60, gt=0)
    keepalive_timeout_s: float = Field(5, gt=0)
    max_concurrent: int = Field(4, gt=0)
    queue: int = Field(32, ge=0)
    max_header_bytes: int = Field(16384, gt=0)
    allow_inline_rules: bool = False
    cors_origins: list[str] = []
    hsts: bool = True


class AuthSection(_Model):
    mode: Literal["token", "none"] = "token"
    header: str = Field("Authorization", min_length=1)
    tokens_file: Path | None = Path("/run/secrets/sealgate_tokens")
    reload_interval_s: float = Field(10, gt=0)


class MetricsSection(_Model):
    enabled: bool = False
    listen: str = "127.0.0.1:9464"

    @field_validator("listen")
    @classmethod
    def _host_port(cls, v: str) -> str:
        host, sep, port = v.rpartition(":")
        if not sep or not host or not port.isdigit() or not 1 <= int(port) <= _MAX_PORT:
            raise ValueError("must be host:port")
        return v


class OtelSection(_Model):
    enabled: bool = False
    endpoint: str = "http://localhost:4318"
    protocol: Literal["http/protobuf", "grpc"] = "http/protobuf"
    headers_file: Path | None = None
    service_name: str = Field("sealgate", min_length=1)
    traces: bool = True
    metrics: bool = True
    sample_ratio: float = Field(1.0, ge=0, le=1)


class IntegritySection(_Model):
    enabled: bool = False
    algorithm: Literal["ed25519", "hmac-sha256"] = "ed25519"
    key_id: str = Field("sealgate-2026-1", min_length=1)
    key_file: Path = Path("/run/secrets/sealgate_signing_key")
    cover: list[Literal["verify", "templates"]] = ["verify", "templates"]
    attest: bool = False


class UiSection(_Model):
    enabled: bool = True
    path: str = "/ui"

    @field_validator("path")
    @classmethod
    def _slash(cls, v: str) -> str:
        """A plain prefix that cannot overlap the API, health or metrics routes (it is public)."""
        if not v.startswith("/"):
            raise ValueError("must start with /")
        path = v.rstrip("/")
        segments = path.split("/")[1:]
        if not path or not all(_UI_SEGMENT.fullmatch(s) and s not in (".", "..") for s in segments):
            raise ValueError("must be a plain path like /ui")
        for reserved in _RESERVED_PATHS:
            if path == reserved or path.startswith(reserved + "/") or reserved.startswith(path + "/"):
                raise ValueError(f"must not overlap {reserved}")
        return path


class LoggingSection(_Model):
    level: Literal["debug", "info", "warning", "error", "critical"] = "info"
    format: Literal["json", "text"] = "json"
    access_log: bool = True


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


class ServerConfig(_Model):
    """The whole config file. ``engine`` is validated by the core loader's rules."""

    server: ServerSection = ServerSection()
    tls: TlsSection = TlsSection()
    http: HttpSection = HttpSection()
    auth: AuthSection = AuthSection()
    metrics: MetricsSection = MetricsSection()
    otel: OtelSection = OtelSection()
    integrity: IntegritySection = IntegritySection()
    engine: dict[str, Any] = {}
    ui: UiSection = UiSection()
    logging: LoggingSection = LoggingSection()

    @field_validator("engine")
    @classmethod
    def _engine(cls, v: dict[str, Any]) -> dict[str, Any]:
        try:
            settings_from_mapping({"engine": v})
        except SettingsError as e:
            raise ValueError(str(e)) from None
        return v

    def settings(self) -> Settings:
        """Engine settings: the ``engine:`` section plus ``http.max_upload_bytes``."""
        return settings_from_mapping(
            {"engine": self.engine, "http": {"max_upload_bytes": self.http.max_upload_bytes}}
        )

    @model_validator(mode="after")
    def _cross_checks(self) -> Self:
        errors: list[str] = []
        if self.tls.enabled:
            files = {"cert_file": self.tls.cert_file, "key_file": self.tls.key_file}
            files |= {k: v for k in ("key_password_file", "client_ca_file") if (v := getattr(self.tls, k))}
            errors += [f"tls.{k}: file not found" for k, p in files.items() if not p.is_file()]
        if self.auth.mode == "token" and self.auth.tokens_file is None:
            errors.append("auth.tokens_file: required when auth.mode is token")
        mtls = self.tls.enabled and self.tls.client_ca_file is not None
        if self.auth.mode == "none" and not _is_loopback(self.server.host) and not mtls:
            errors.append("auth.mode: none needs a loopback bind, or tls.enabled with tls.client_ca_file set")
        if self.otel.enabled and importlib.util.find_spec("opentelemetry.sdk") is None:
            errors.append("otel.enabled: OpenTelemetry is not installed; install sealgate-server[otel]")
        ig = self.integrity
        if ig.attest and (ig.algorithm != "ed25519" or not ig.enabled):
            errors.append("integrity.attest: requires integrity.enabled with algorithm ed25519")
        if ig.algorithm == "hmac-sha256" and ig.key_file.is_file():
            try:
                size = ig.key_file.stat().st_size
            except OSError:
                size = _HMAC_MIN_BYTES
            if size < _HMAC_MIN_BYTES:
                errors.append(f"integrity.key_file: hmac secret must be at least {_HMAC_MIN_BYTES} bytes")
        if errors:
            raise ValueError("; ".join(errors))
        return self


def _apply_env(data: dict[str, Any], environ: os._Environ[str] | dict[str, str]) -> None:
    for name in sorted(environ):
        if not name.upper().startswith(ENV_PREFIX):
            continue
        parts = [p.lower() for p in name[len(ENV_PREFIX) :].split("__")]
        dotted = ".".join(parts)
        if len(parts) < 2 or not all(parts):  # noqa: PLR2004
            raise ConfigError(f"{dotted or name}: env override must be SEALGATE__<SECTION>__<KEY>")
        try:
            value = yaml.safe_load(environ[name])
        except yaml.YAMLError:
            raise ConfigError(f"{dotted}: env value is not a valid YAML scalar") from None
        if isinstance(value, (dict, list)):
            raise ConfigError(f"{dotted}: env override takes a scalar only")
        node = data
        for part in parts[:-1]:
            nxt = node.get(part)
            if nxt is None:
                nxt = node[part] = {}
            if not isinstance(nxt, dict):
                raise ConfigError(f"{dotted}: {part} is not a section")
            node = nxt
        node[parts[-1]] = value


def _format(e: ValidationError) -> str:
    out: list[str] = []
    for err in e.errors(include_input=False, include_url=False):
        path = ".".join(str(p) for p in err["loc"])
        msg = err["msg"].removeprefix("Value error, ")
        if err["type"] == "extra_forbidden":
            out.append(f"unknown key: {path}")
        elif not path or msg.startswith(path) or msg.startswith(_SECTIONS):
            out.append(msg)
        else:
            out.append(f"{path}: {msg}")
    return "; ".join(out)


def load_config(path: Path) -> ServerConfig:
    """Read, override from the environment, and validate the config file.

    Raises:
        ConfigError: unreadable or invalid file, unknown key, or failed cross-check.
    """
    try:
        data: Any = yaml.safe_load(Path(path).read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"cannot read config: {type(e).__name__}") from None
    except yaml.YAMLError:
        raise ConfigError("config is not valid YAML") from None
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError("config: must be a mapping")
    _apply_env(data, os.environ)
    try:
        return ServerConfig.model_validate(data)
    except ValidationError as e:
        raise ConfigError(_format(e)) from None
