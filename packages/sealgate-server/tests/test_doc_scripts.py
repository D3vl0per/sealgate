# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Tests for the scripts that keep docs/openapi.json and the config reference in sync."""

from __future__ import annotations

import importlib.util
import json
import tempfile
from pathlib import Path
from types import ModuleType

import pytest
import yaml
from sealgate_server.config import ServerConfig

ROOT = Path(__file__).resolve().parents[3]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


openapi = _load("export_openapi")
cfgdoc = _load("gen_config_doc")


# ------------------------------------------------------------------------------ openapi


def test_openapi_is_current() -> None:
    assert (ROOT / "docs" / "openapi.json").read_text(encoding="utf-8") == openapi.render()


def test_openapi_lists_every_route_and_no_secrets() -> None:
    spec = json.loads(openapi.render())
    paths = spec["paths"]
    assert set(paths["/v1/verify"]) == {"post"}
    assert set(paths["/v1/templates/{tid}"]) == {"get", "put", "delete"}
    assert "/v1/templates/{tid}/versions/{cand}/approve" in paths
    assert {"/healthz", "/readyz", "/v1/info", "/v1/templates/induce"} <= set(paths)
    assert spec["info"]["title"] == "sealgate-server"
    text = openapi.render()
    assert tempfile.gettempdir() not in text
    assert "sha256:" not in text


def test_openapi_is_deterministic() -> None:
    assert openapi.render() == openapi.render()


def test_openapi_check_mode_detects_drift(tmp_path: Path) -> None:
    out = tmp_path / "openapi.json"
    assert openapi.main(["--check", "--out", str(out)]) == 1  # a missing file is drift
    assert openapi.main(["--out", str(out)]) == 0
    assert openapi.main(["--check", "--out", str(out)]) == 0
    out.write_text(out.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert openapi.main(["--check", "--out", str(out)]) == 1


# ------------------------------------------------------------------------ config reference


def _model_keys() -> set[str]:
    keys: set[str] = set()
    cfg = ServerConfig()
    for name in ServerConfig.model_fields:
        if name != "engine":
            keys |= {f"{name}.{k}" for k in type(getattr(cfg, name)).model_fields}
    return keys


def test_config_reference_covers_every_model_key() -> None:
    keys = {r.key for r in cfgdoc.rows()}
    assert _model_keys() <= keys
    assert {"engine.templates_dir", "engine.profile_key_file", "engine.sandbox.timeout_s"} <= keys
    assert set(cfgdoc.MEANINGS) == keys


def test_config_reference_defaults_come_from_the_model() -> None:
    by_key = {r.key: r for r in cfgdoc.rows()}
    assert by_key["server.port"].default == "8080"
    assert by_key["http.max_upload_bytes"].default == "20971520"
    assert by_key["http.request_timeout_s"].default == "60"
    assert by_key["auth.mode"].type == "token | none"
    assert by_key["tls.client_ca_file"].default == "null"
    assert by_key["integrity.cover"].default == "[verify, templates]"
    assert by_key["engine.sandbox.mem_bytes"].default == str(768 << 20)


def test_config_reference_example_uses_only_known_keys() -> None:
    data = yaml.safe_load((ROOT / "examples" / "config.yaml").read_text(encoding="utf-8"))
    known = {r.key for r in cfgdoc.rows()}
    seen = {f"{s}.{k}" for s, body in data.items() for k in body}
    seen |= {f"engine.sandbox.{k}" for k in data["engine"]["sandbox"]} - {"engine.sandbox.sandbox"}
    seen.discard("engine.sandbox")
    assert seen <= known
    assert known <= seen  # the example shows every key


def test_missing_or_stale_meaning_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(cfgdoc.MEANINGS, "server.port", "")
    with pytest.raises(cfgdoc.MissingMeaningError):
        cfgdoc.render_block()
    monkeypatch.delitem(cfgdoc.MEANINGS, "server.port")
    with pytest.raises(cfgdoc.MissingMeaningError):
        cfgdoc.render_block()
    monkeypatch.setitem(cfgdoc.MEANINGS, "server.port", "x")
    monkeypatch.setitem(cfgdoc.MEANINGS, "server.nope", "stale")
    with pytest.raises(cfgdoc.MissingMeaningError):
        cfgdoc.render_block()


def test_operations_doc_is_current() -> None:
    assert cfgdoc.main(["--check"]) == 0


def test_config_doc_write_and_check(tmp_path: Path) -> None:
    doc = tmp_path / "operations.md"
    doc.write_text(f"# Ops\n\n{cfgdoc.START}\nold\n{cfgdoc.END}\n\nafter\n", encoding="utf-8")
    assert cfgdoc.main(["--check", "--doc", str(doc)]) == 1
    assert cfgdoc.main(["--doc", str(doc)]) == 0
    assert cfgdoc.main(["--check", "--doc", str(doc)]) == 0
    text = doc.read_text(encoding="utf-8")
    assert text.startswith("# Ops") and text.endswith("after\n")
    assert "| `server.port` | int | `8080` |" in text
    doc.write_text(text.replace("`8080`", "`9090`"), encoding="utf-8")
    assert cfgdoc.main(["--check", "--doc", str(doc)]) == 1


def test_config_doc_without_markers_fails(tmp_path: Path) -> None:
    doc = tmp_path / "operations.md"
    doc.write_text("# Ops\n", encoding="utf-8")
    assert cfgdoc.main(["--check", "--doc", str(doc)]) == 1
    assert cfgdoc.main(["--doc", str(doc)]) == 1
