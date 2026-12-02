# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from sealgate.settings import load_settings
from sealgate_server import config as config_mod
from sealgate_server.config import ConfigError, ServerConfig, load_config

EXAMPLE = Path(__file__).resolve().parents[3] / "examples" / "config.yaml"


def _base() -> dict:
    return yaml.safe_load(EXAMPLE.read_text())


def _write(tmp_path: Path, data: dict) -> Path:
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump(data))
    return p


def test_example_config_loads():
    cfg = load_config(EXAMPLE)
    assert isinstance(cfg, ServerConfig)
    assert cfg.server.host == "127.0.0.1"
    assert cfg.server.port == 8080
    assert cfg.tls.min_version == "1.2"
    assert cfg.http.max_upload_bytes == 20971520
    assert cfg.auth.mode == "token"
    assert cfg.integrity.cover == ["verify", "templates"]
    assert cfg.ui.path == "/ui"


def test_example_engine_matches_core_settings():
    assert load_config(EXAMPLE).settings() == load_settings(EXAMPLE)


def test_unknown_key_fails(tmp_path):
    data = _base()
    data["http"]["max_uplod_bytes"] = 1
    with pytest.raises(ConfigError, match=r"http\.max_uplod_bytes"):
        load_config(_write(tmp_path, data))


def test_unknown_engine_key_fails(tmp_path):
    data = _base()
    data["engine"]["sandbox"]["bogus"] = 1
    with pytest.raises(ConfigError, match=r"engine\.sandbox\.bogus"):
        load_config(_write(tmp_path, data))


def test_env_override_port(tmp_path, monkeypatch):
    monkeypatch.setenv("SEALGATE__SERVER__PORT", "9090")
    monkeypatch.setenv("SEALGATE__ENGINE__SANDBOX__TIMEOUT_S", "7")
    monkeypatch.setenv("SEALGATE__TLS__MIN_VERSION", "1.3")
    cfg = load_config(EXAMPLE)
    assert cfg.server.port == 9090
    assert cfg.settings().sandbox.timeout_s == 7
    assert cfg.tls.min_version == "1.3"


def test_env_override_unknown_key_and_non_scalar(tmp_path, monkeypatch):
    monkeypatch.setenv("SEALGATE__SERVER__PORTT", "1")
    with pytest.raises(ConfigError, match=r"server\.portt"):
        load_config(EXAMPLE)
    monkeypatch.delenv("SEALGATE__SERVER__PORTT")
    monkeypatch.setenv("SEALGATE__HTTP__CORS_ORIGINS", "[a, b]")
    with pytest.raises(ConfigError, match=r"http\.cors_origins.*scalar"):
        load_config(EXAMPLE)


def test_tls_enabled_requires_files(tmp_path):
    data = _base()
    data["tls"]["enabled"] = True
    with pytest.raises(ConfigError, match=r"tls\.cert_file"):
        load_config(_write(tmp_path, data))
    cert, key = tmp_path / "c.crt", tmp_path / "k.key"
    cert.write_text("x")
    data["tls"]["cert_file"], data["tls"]["key_file"] = str(cert), str(key)
    with pytest.raises(ConfigError, match=r"tls\.key_file"):
        load_config(_write(tmp_path, data))
    key.write_text("x")
    assert load_config(_write(tmp_path, data)).tls.enabled


@pytest.mark.parametrize("host", ["0.0.0.0", "10.1.2.3", "example.org", "::"])  # noqa: S104
def test_auth_none_refused_on_public_bind_without_mtls(tmp_path, host):
    data = _base()
    data["auth"]["mode"] = "none"
    data["server"]["host"] = host
    with pytest.raises(ConfigError, match=r"auth\.mode"):
        load_config(_write(tmp_path, data))


@pytest.mark.parametrize("host", ["127.0.0.1", "127.5.5.5", "::1", "localhost"])
def test_auth_none_allowed_on_loopback(tmp_path, host):
    data = _base()
    data["auth"]["mode"] = "none"
    data["server"]["host"] = host
    assert load_config(_write(tmp_path, data)).auth.mode == "none"


def _tls_files(tmp_path: Path, data: dict) -> None:
    for name in ("c.crt", "k.key", "ca.pem"):
        (tmp_path / name).write_text("x")
    data["tls"].update(
        cert_file=str(tmp_path / "c.crt"),
        key_file=str(tmp_path / "k.key"),
        client_ca_file=str(tmp_path / "ca.pem"),
    )


def _public_none(tmp_path: Path, *, tls: bool) -> dict:
    data = _base()
    _tls_files(tmp_path, data)
    data["tls"]["enabled"] = tls
    data["auth"]["mode"] = "none"
    data["server"]["host"] = "0.0.0.0"  # noqa: S104
    return data


def test_auth_none_allowed_with_mtls(tmp_path):
    assert load_config(_write(tmp_path, _public_none(tmp_path, tls=True))).auth.mode == "none"


def test_auth_none_refused_with_client_ca_but_tls_disabled(tmp_path):
    with pytest.raises(ConfigError, match=r"auth\.mode"):
        load_config(_write(tmp_path, _public_none(tmp_path, tls=False)))


def test_auth_none_mtls_ca_file_must_exist(tmp_path):
    data = _public_none(tmp_path, tls=True)
    (tmp_path / "ca.pem").unlink()
    with pytest.raises(ConfigError, match=r"tls\.client_ca_file"):
        load_config(_write(tmp_path, data))


def test_token_mode_needs_tokens_file(tmp_path):
    data = _base()
    data["auth"]["tokens_file"] = None
    with pytest.raises(ConfigError, match=r"auth\.tokens_file"):
        load_config(_write(tmp_path, data))


def test_otel_enabled_without_extra_fails_with_install_hint(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod.importlib.util, "find_spec", lambda _name: None)
    data = _base()
    data["otel"]["enabled"] = True
    with pytest.raises(ConfigError, match=r"sealgate-server\[otel\]"):
        load_config(_write(tmp_path, data))


def test_otel_enabled_with_extra_ok(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod.importlib.util, "find_spec", lambda _name: object())
    data = _base()
    data["otel"]["enabled"] = True
    assert load_config(_write(tmp_path, data)).otel.enabled


def test_integrity_hmac_key_too_short_fails(tmp_path):
    data = _base()
    key = tmp_path / "hmac.key"
    key.write_bytes(b"short-secret-value")
    data["integrity"].update(enabled=True, algorithm="hmac-sha256", key_file=str(key))
    with pytest.raises(ConfigError, match=r"integrity\.key_file") as e:
        load_config(_write(tmp_path, data))
    assert "short-secret-value" not in str(e.value)
    key.write_bytes(b"k" * 32)
    assert load_config(_write(tmp_path, data)).integrity.algorithm == "hmac-sha256"


def test_attest_requires_ed25519(tmp_path):
    data = _base()
    data["integrity"].update(enabled=True, algorithm="hmac-sha256", attest=True)
    with pytest.raises(ConfigError, match=r"integrity\.attest"):
        load_config(_write(tmp_path, data))


@pytest.mark.parametrize(
    ("section", "key", "value"),
    [
        ("server", "port", 70000),
        ("http", "max_concurrent", 0),
        ("tls", "min_version", "1.1"),
        ("metrics", "listen", "nonsense"),
        ("otel", "sample_ratio", 2),
        ("ui", "path", "ui"),
        ("logging", "level", "loud"),
    ],
)
def test_invalid_values_name_key_path(tmp_path, section, key, value):
    data = _base()
    data[section][key] = value
    with pytest.raises(ConfigError, match=rf"{section}\.{key}"):
        load_config(_write(tmp_path, data))


def test_bad_files(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [")
    with pytest.raises(ConfigError, match="not valid YAML"):
        load_config(bad)
    bad.write_text("- 1")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(bad)


def test_empty_file_gives_defaults(tmp_path):
    p = tmp_path / "e.yaml"
    p.write_text("")
    assert load_config(p).server.port == 8080


def test_error_never_echoes_value(tmp_path):
    data = _base()
    data["server"]["port"] = "hunter2-secret"
    with pytest.raises(ConfigError) as e:
        load_config(_write(tmp_path, data))
    assert "hunter2" not in str(e.value)


@pytest.mark.parametrize(
    "path",
    ["/", "//", "/v1", "/v1/", "/v1/ui", "/healthz", "/readyz/x", "/metrics", "/ui/../v1", "/a//b", "/ui?x"],
)
def test_ui_path_cannot_shadow_api_routes(tmp_path, path):
    data = _base()
    data["ui"]["path"] = path
    with pytest.raises(ConfigError, match=r"ui\.path"):
        load_config(_write(tmp_path, data))


@pytest.mark.parametrize("path", ["/ui", "/ui/", "/console", "/v", "/v1x", "/static/ui"])
def test_ui_path_accepted(tmp_path, path):
    data = _base()
    data["ui"]["path"] = path
    assert load_config(_write(tmp_path, data)).ui.path == path.rstrip("/")
