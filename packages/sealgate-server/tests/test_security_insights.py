# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Tests for scripts/check_security_insights.py and the repository's security-insights.yml."""

from __future__ import annotations

import copy
import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_security_insights", ROOT / "scripts" / "check_security_insights.py"
    )
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


si = _load()


def _doc() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "security-insights.yml").read_text(encoding="utf-8"))


def test_repository_file_is_valid() -> None:
    assert si.check(ROOT) == []


def test_repository_file_uses_schema_2_2_0_and_has_no_real_email() -> None:
    text = (ROOT / "security-insights.yml").read_text(encoding="utf-8")
    assert _doc()["header"]["schema-version"] == "2.2.0"
    assert "@" not in text.replace("@refs/", "")


def test_strict_mode_reports_placeholders(tmp_path: Path) -> None:
    assert si.check(ROOT, strict=True) == []
    (tmp_path / "scripts" / "data").mkdir(parents=True)
    for f in (ROOT / "scripts" / "data").glob("security-insights-*.json"):
        (tmp_path / "scripts" / "data" / f.name).write_bytes(f.read_bytes())
    text = (ROOT / "security-insights.yml").read_text(encoding="utf-8").replace("D3vl0per", "<owner>")
    (tmp_path / "security-insights.yml").write_text(text, encoding="utf-8")
    strict = [p for p in si.check(tmp_path, strict=True) if "placeholder" in p]
    assert strict
    text = (ROOT / "security-insights.yml").read_text(encoding="utf-8") + "# placeholder name\n"
    (tmp_path / "security-insights.yml").write_text(text, encoding="utf-8")
    assert any("the word" in p for p in si.check(tmp_path, strict=True))


@pytest.mark.parametrize(
    ("mutate", "needle"),
    [
        (lambda d: d["header"].pop("schema-version"), "schema-version"),
        (lambda d: d["header"].update({"extra": 1}), "extra"),
        (lambda d: d["repository"].update({"status": "dormant"}), "status"),
        (lambda d: d["repository"].update({"url": "ftp://example.com"}), "url"),
        (lambda d: d["project"].update({"administrators": []}), "administrators"),
        (lambda d: d["project"]["administrators"][0].update({"email": "not-an-email"}), "email"),
        (lambda d: d["header"].update({"last-updated": "01/02/2026"}), "last-updated"),
    ],
)
def test_schema_rejects_bad_documents(mutate: Any, needle: str) -> None:
    doc = copy.deepcopy(_doc())
    mutate(doc)
    problems = si.validate(doc)
    assert problems
    assert any(needle in p for p in problems)


def test_unquoted_yaml_dates_are_accepted() -> None:
    doc = yaml.safe_load("header: {last-updated: 2026-12-02}")
    assert not any("last-updated" in p for p in si.validate(doc))


def test_missing_local_path_is_reported(tmp_path: Path) -> None:
    (tmp_path / "scripts" / "data").mkdir(parents=True)
    for f in (ROOT / "scripts" / "data").glob("security-insights-*.json"):
        (tmp_path / "scripts" / "data" / f.name).write_bytes(f.read_bytes())
    (tmp_path / "security-insights.yml").write_bytes((ROOT / "security-insights.yml").read_bytes())
    problems = si.check(tmp_path)
    assert any("SECURITY.md" in p and "missing" in p for p in problems)


def test_main_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    assert si.main([]) == 0
    assert si.main(["--strict"]) == 0
    assert capsys.readouterr().err == ""
