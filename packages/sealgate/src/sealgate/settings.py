# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Configuration dataclasses shared by the engine and the sandbox."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast

import yaml


@dataclass(frozen=True)
class SandboxLimits:
    """Resource limits for the parse worker.

    ``network_isolation``: ``auto`` uses a network namespace when the host allows it,
    ``off`` never does, ``required`` fails with ``SandboxError("isolation_unavailable")``
    when it cannot be had.

    Attributes:
        timeout_s: Wall-clock limit for one parse, in seconds.
        mem_bytes: Address-space limit of the worker process.
        cpu_s: CPU-time limit of the worker process, in seconds.
        max_output_bytes: Cap on the worker's output; more is a sandbox error.
        network_isolation: ``auto``, ``off`` or ``required``.
    """

    timeout_s: float = 15.0
    mem_bytes: int = 768 << 20
    cpu_s: int = 10
    max_output_bytes: int = 32 << 20
    network_isolation: Literal["auto", "off", "required"] = "auto"


@dataclass(frozen=True)
class Settings:
    """Engine settings. Paths left as None use the packaged defaults (no profile key).

    Attributes:
        max_bytes: Largest accepted file; a bigger one is rejected as TOO_LARGE.
        sandbox: Limits for the parse worker.
        profile_key_path: File with the hex profile key. Needed to learn or check hardening profiles.
        matchers_path: Matcher library file, replacing the packaged one.
        signals_path: Signal policy file, replacing the packaged one.
        templates_dir: Template directory, used by the CLI when ``--templates`` is absent.
    """

    max_bytes: int = 20 << 20
    sandbox: SandboxLimits = SandboxLimits()
    profile_key_path: Path | None = None
    matchers_path: Path | None = None
    signals_path: Path | None = None
    templates_dir: Path | None = None


class SettingsError(ValueError):
    """Bad config file. The message names the key path, never a value."""


_ENGINE_KEYS = ("templates_dir", "profile_key_file", "matchers_file", "signals_file", "sandbox")
_SANDBOX_KEYS = ("timeout_s", "mem_bytes", "cpu_s", "network_isolation")
_ISOLATION = ("auto", "off", "required")


def _mapping(value: object, path: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise SettingsError(f"{path}: must be a mapping")
    return cast("dict[str, Any]", value)


def _unknown(section: dict[str, Any], allowed: tuple[str, ...], prefix: str) -> None:
    for key in section:
        if key not in allowed:
            raise SettingsError(f"unknown key: {prefix}.{key}")


def _number(value: object, path: str, *, integer: bool) -> float:
    ok = isinstance(value, int) if integer else isinstance(value, (int, float))
    if isinstance(value, bool) or not ok or value <= 0:
        raise SettingsError(f"{path}: must be a positive {'integer' if integer else 'number'}")
    return cast("float", value)


def _path(value: object, path: str) -> Path:
    if not isinstance(value, str) or not value:
        raise SettingsError(f"{path}: must be a path string")
    return Path(value)


def _sandbox(section: dict[str, Any]) -> SandboxLimits:
    _unknown(section, _SANDBOX_KEYS, "engine.sandbox")
    kw: dict[str, Any] = {}
    if "timeout_s" in section:
        kw["timeout_s"] = float(_number(section["timeout_s"], "engine.sandbox.timeout_s", integer=False))
    for key in ("mem_bytes", "cpu_s"):
        if key in section:
            kw[key] = int(_number(section[key], f"engine.sandbox.{key}", integer=True))
    if "network_isolation" in section:
        if section["network_isolation"] not in _ISOLATION:
            raise SettingsError(f"engine.sandbox.network_isolation: must be one of {', '.join(_ISOLATION)}")
        kw["network_isolation"] = section["network_isolation"]
    return SandboxLimits(**kw)


def load_settings(path: Path | str) -> Settings:
    """Read the ``engine:`` section of the server's config file into Settings.

    ``http.max_upload_bytes`` sets ``max_bytes`` when present. Other top-level sections are
    ignored (the server validates them). Unknown keys inside ``engine:`` raise SettingsError
    naming the key path.
    """
    try:
        data: Any = yaml.safe_load(Path(path).read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        raise SettingsError(f"cannot read config: {type(e).__name__}") from None
    except yaml.YAMLError:
        raise SettingsError("config is not valid YAML") from None
    return settings_from_mapping(data)


def settings_from_mapping(data: Any) -> Settings:
    """Build Settings from an already parsed config mapping (same rules as ``load_settings``)."""
    top = _mapping(data, "config")
    engine = _mapping(top.get("engine"), "engine")
    _unknown(engine, _ENGINE_KEYS, "engine")
    kw: dict[str, Any] = {}
    for key, field_name in (
        ("templates_dir", "templates_dir"),
        ("profile_key_file", "profile_key_path"),
        ("matchers_file", "matchers_path"),
        ("signals_file", "signals_path"),
    ):
        if engine.get(key) is not None:
            kw[field_name] = _path(engine[key], f"engine.{key}")
    if engine.get("sandbox") is not None:
        kw["sandbox"] = _sandbox(_mapping(engine["sandbox"], "engine.sandbox"))
    http = _mapping(top.get("http"), "http")
    if http.get("max_upload_bytes") is not None:
        kw["max_bytes"] = int(_number(http["max_upload_bytes"], "http.max_upload_bytes", integer=True))
    return Settings(**kw)
