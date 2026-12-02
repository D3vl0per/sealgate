# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Pipeline and Engine API: contract, fail-closed behaviour, inline rules and hardening glue."""

import copy
import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest
import sealgate
from sealgate import pipeline
from sealgate.api import Engine
from sealgate.canonical import sha256_json
from sealgate.hardening import ProfileKeyError
from sealgate.hardening import profile as hprofile
from sealgate.matchers import load_library
from sealgate.sandbox import SandboxError
from sealgate.settings import Settings
from sealgate.templates import TemplateError, TemplateStore
from sealgate.types import Expected, Template, Verdict

CONTRACT_KEYS = {
    "verdictId",
    "requestId",
    "status",
    "templateId",
    "templateVersion",
    "sha256",
    "size",
    "skeletonSha256",
    "tlshDistance",
    "findings",
    "signal",
    "rulesSource",
    "rulesDigest",
    "durationsMs",
    "sealgateVersion",
    "schemaVersion",
}


@pytest.fixture(scope="module")
def entry(corpus: Path) -> dict[str, Any]:
    manifest = json.loads((corpus / "manifest.json").read_text())
    # a held-out genuine file (the golden templates learn from the first ten per layout)
    return next(e for e in manifest["fixtures"] if e["id"] == "genuine/v1_g12.pdf")


@pytest.fixture(scope="module")
def base(corpus: Path, entry: dict[str, Any]) -> bytes:
    return (corpus / entry["id"]).read_bytes()


@pytest.fixture(scope="module")
def expected(corpus: Path, entry: dict[str, Any]) -> Expected:
    return json.loads((corpus / entry["expected_file"]).read_text())


def codes(v: Verdict) -> set[str]:
    return {f["code"] for f in v["findings"] if f["severity"] != "INFO"}


def test_schema_version_is_1(
    golden_engine: Engine, base: bytes, expected: Expected, corpus_today: dt.date
) -> None:
    v = golden_engine.verify(base, expected=expected, today=corpus_today)
    assert v["schemaVersion"] == 1
    assert set(v) == CONTRACT_KEYS
    assert v["status"] == "PASS", codes(v)
    assert v["rulesSource"] == "store"
    assert v["sealgateVersion"] == sealgate.__version__
    assert v["requestId"] == expected["requestId"]
    assert v["size"] == len(base)
    assert isinstance(v["tlshDistance"], int)
    assert v["durationsMs"]["total"] >= 0


def test_rejected_at_intake_still_has_full_contract(golden_engine: Engine) -> None:
    v = golden_engine.verify(b"")
    assert set(v) == CONTRACT_KEYS
    assert v["status"] == "REJECT"
    assert codes(v) == {"EMPTY"}
    assert v["rulesDigest"] == sha256_json(golden_engine.store.list())


def test_internal_error_never_passes(
    golden_engine: Engine,
    base: bytes,
    expected: Expected,
    corpus_today: dt.date,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*a: object, **k: object) -> Any:
        raise ZeroDivisionError

    monkeypatch.setattr(pipeline.fields, "check_fields", boom)
    v = golden_engine.verify(base, expected=expected, today=corpus_today)
    assert v["status"] == "QUARANTINE"
    errs = [f for f in v["findings"] if f["code"] == "CHECK_ERROR"]
    assert errs == [
        {
            "code": "CHECK_ERROR",
            "severity": "QUARANTINE",
            "check": "pipeline",
            "detail": "internal error: ZeroDivisionError",
        }
    ]
    assert v["signal"]["level"] != "none"


def test_hardening_error_fails_closed(
    golden_engine: Engine,
    base: bytes,
    expected: Expected,
    corpus_today: dt.date,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(hprofile, "check", lambda *a, **k: 1 / 0)
    v = golden_engine.verify(base, expected=expected, today=corpus_today)
    assert v["status"] == "QUARANTINE"
    assert "CHECK_ERROR" in codes(v)


def test_sandbox_error_is_check_error(
    golden_engine: Engine, base: bytes, expected: Expected, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*a: object, **k: object) -> Any:
        raise SandboxError("timeout")

    monkeypatch.setattr(pipeline, "run_worker", fail)
    v = golden_engine.verify(base, expected=expected)
    assert v["status"] == "QUARANTINE"
    assert {"code": "CHECK_ERROR", "severity": "QUARANTINE", "check": "structure", "detail": "timeout"} in v[
        "findings"
    ]
    assert v["skeletonSha256"] is None
    assert v["templateId"] is None


def test_verify_with_hardening_tail_mismatch(
    golden_engine: Engine, base: bytes, expected: Expected, corpus_today: dt.date
) -> None:
    v = golden_engine.verify(base + b"AB", expected=expected, today=corpus_today)
    assert v["status"] == "QUARANTINE"
    assert "TAIL_MISMATCH" in codes(v)


def test_wrong_profile_key_is_hardening_error(
    golden_store: TemplateStore,
    tmp_path: Path,
    base: bytes,
    expected: Expected,
    corpus_today: dt.date,
) -> None:
    key = tmp_path / "other.key"
    key.write_text("ab" * 32)
    v = Engine(golden_store, Settings(profile_key_path=key)).verify(
        base, expected=expected, today=corpus_today
    )
    assert v["status"] == "QUARANTINE"
    assert "HARDENING_ERROR" in codes(v)


def test_missing_key_for_hardened_store_fails_at_construction(golden_store: TemplateStore) -> None:
    with pytest.raises(ProfileKeyError):
        Engine(golden_store)


def test_unreadable_key_fails_at_construction(golden_store: TemplateStore, tmp_path: Path) -> None:
    with pytest.raises(ProfileKeyError):
        Engine(golden_store, Settings(profile_key_path=tmp_path / "missing.key"))


def test_inline_hardened_template_without_key_fails_closed(
    tmp_path: Path, golden_template: Template, base: bytes, expected: Expected, corpus_today: dt.date
) -> None:
    engine = Engine(TemplateStore(tmp_path, load_library()))
    v = engine.verify(base, expected=expected, templates=[golden_template], today=corpus_today)
    assert v["status"] == "QUARANTINE"
    assert "HARDENING_ERROR" in codes(v)


def test_field_areas_are_per_template(
    golden_engine: Engine,
    golden_template: Template,
    base: bytes,
    expected: Expected,
    corpus_today: dt.date,
) -> None:
    """A second template with the same field names elsewhere must not change the extraction
    for the template that matched."""
    other = copy.deepcopy(golden_template)
    other["id"] = "other-template"
    other["versions"] = []
    for f in other["fields"]:
        f["rect"] = [0, 0, 10, 10]
    v = golden_engine.verify(base, expected=expected, templates=[golden_template, other], today=corpus_today)
    assert v["status"] == "PASS", codes(v)
    assert v["templateId"] == golden_template["id"]


def test_inline_templates_override_store(
    golden_engine: Engine,
    golden_template: Template,
    base: bytes,
    expected: Expected,
    corpus_today: dt.date,
) -> None:
    stored = golden_engine.verify(base, expected=expected, today=corpus_today)
    inline_tpl = copy.deepcopy(golden_template)
    inline_tpl["id"] = "inline-only"
    inline_tpl["versions"] = []
    v = golden_engine.verify(base, expected=expected, templates=[inline_tpl], today=corpus_today)
    assert v["rulesSource"] == "inline"
    assert stored["rulesSource"] == "store"
    assert v["rulesDigest"] == sha256_json([inline_tpl])
    assert v["rulesDigest"] != stored["rulesDigest"]
    # the stored approved versions are not consulted: the layout is unknown to the inline rules
    assert v["status"] == "QUARANTINE"
    assert "UNKNOWN_TEMPLATE" in codes(v)
    assert v["templateId"] is None


def test_inline_templates_are_validated(golden_engine: Engine, base: bytes) -> None:
    with pytest.raises(TemplateError):
        golden_engine.verify(base, templates=[{"id": "Bad Id", "fields": []}])


def test_template_id_filter(
    golden_engine: Engine, base: bytes, expected: Expected, corpus_today: dt.date
) -> None:
    ok = golden_engine.verify(base, expected=expected, template_id="inspection-report", today=corpus_today)
    assert ok["status"] == "PASS"
    v = golden_engine.verify(base, expected=expected, template_id="no-such-template", today=corpus_today)
    assert {"UNKNOWN_TEMPLATE", "NO_POLICY"} <= codes(v)
    assert v["rulesDigest"] == sha256_json([])


def test_unknown_layout_gets_template_hint(golden_engine: Engine, corpus: Path) -> None:
    v = golden_engine.verify((corpus / "attacks" / "unknown_layout_00.pdf").read_bytes())
    hints = [f for f in v["findings"] if f["code"] == "TEMPLATE_HINT"]
    assert len(hints) == 1
    assert hints[0]["severity"] == "INFO"
    assert hints[0]["detail"].startswith("nearest=inspection-report/layout-")
    assert isinstance(v["tlshDistance"], int)


def test_expected_fields_are_mandatory(
    golden_engine: Engine, base: bytes, expected: Expected, corpus_today: dt.date
) -> None:
    partial: Expected = {"requestId": "r1", "fields": {"inspector": expected["fields"]["inspector"]}}
    v = golden_engine.verify(base, expected=partial, today=corpus_today)
    missing = [f for f in v["findings"] if f["code"] == "EXPECTED_MISSING"]
    assert [f["detail"] for f in missing] == ["report_no,site_code"]


def test_convenience_verify(
    golden_store: TemplateStore, golden_key_file: Path, base: bytes, expected: Expected, corpus_today: dt.date
) -> None:
    v = sealgate.verify(
        base,
        golden_store.root,
        settings=Settings(profile_key_path=golden_key_file),
        expected=expected,
        today=corpus_today,
    )
    assert v["status"] == "PASS", codes(v)


def test_convenience_verify_needs_existing_dir(tmp_path: Path) -> None:
    with pytest.raises(TemplateError):
        sealgate.verify(b"%PDF-1.7\n%%EOF\n", tmp_path / "missing")
