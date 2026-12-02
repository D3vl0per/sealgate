# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Golden run over the synthetic corpus: every manifest expectation must hold."""

import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest
from sealgate.api import Engine
from sealgate.checks.fields import collapse
from sealgate.sandbox import run_worker
from sealgate.settings import SandboxLimits
from sealgate.tools import fixtures
from sealgate.types import Template, Verdict

GENUINE_COUNT = 60
ATTACK_CLASSES = [
    "orphan_js_after_eof",
    "openaction",
    "embedded_file",
    "status_unseen",
    "date_old",
    "boilerplate_altered",
    "polyglot",
    "trailing_junk",
    "deep_nesting",
    "flate_bomb",
    "truncated",
    "unknown_layout",
    "expected_mismatch",
    "field_missing",
    "field_pattern",
]


def _manifest(corpus: Path) -> list[dict[str, Any]]:
    return json.loads((corpus / "manifest.json").read_text())["fixtures"]


def _expected(corpus: Path, entry: dict[str, Any]) -> Any:
    if not entry["expected_file"]:
        return None
    return json.loads((corpus / entry["expected_file"]).read_text())


@pytest.fixture(scope="session")
def golden_verdicts(corpus: Path, corpus_today: dt.date, golden_engine: Engine) -> dict[str, Verdict]:
    """Every corpus file verified once, with the caller expectations from the corpus."""
    out: dict[str, Verdict] = {}
    for entry in _manifest(corpus):
        data = (corpus / entry["id"]).read_bytes()
        out[entry["id"]] = golden_engine.verify(data, expected=_expected(corpus, entry), today=corpus_today)
    return out


def _codes(v: Verdict) -> set[str]:
    return {f["code"] for f in v["findings"]}


def test_manifest_classes_are_all_covered(corpus: Path) -> None:
    classes = {e["cls"] for e in _manifest(corpus)}
    assert classes == {"genuine", *ATTACK_CLASSES}


def test_genuine_corpus_all_pass(corpus: Path, golden_verdicts: dict[str, Verdict]) -> None:
    genuine = [e for e in _manifest(corpus) if e["cls"] == "genuine"]
    assert len(genuine) == GENUINE_COUNT
    bad = {
        e["id"]: sorted(_codes(golden_verdicts[e["id"]]))
        for e in genuine
        if golden_verdicts[e["id"]]["status"] != "PASS"
    }
    assert not bad
    for e in genuine:
        v = golden_verdicts[e["id"]]
        assert v["templateId"] == "inspection-report"
        assert v["templateVersion"] in {"layout-1", "layout-2"}
        assert v["signal"]["level"] == "none"


@pytest.mark.parametrize("cls", ATTACK_CLASSES)
def test_each_attack_class_expected_status_and_codes(
    corpus: Path, golden_verdicts: dict[str, Verdict], cls: str
) -> None:
    entries = [e for e in _manifest(corpus) if e["cls"] == cls]
    assert len(entries) == fixtures.CLASS_COUNT
    for e in entries:
        v = golden_verdicts[e["id"]]
        assert v["status"] == e["expect_status"], (e["id"], sorted(_codes(v)))
        assert set(e["expect_codes"]) <= _codes(v), (e["id"], sorted(_codes(v)))
        assert v["signal"]["level"] != "none"


FIELD_FINDING_CLASSES = {
    "expected_mismatch",
    "field_pattern",
    "date_old",
    "field_missing",
    "status_unseen",
    "boilerplate_altered",
}
# Values shorter than this are not substring-checked: the verdict holds hex hashes, ids and
# counts, so a two- or three-character value could match by chance. The test asserts that
# no corpus value is that short, so the skip never hides a real field.
MIN_VALUE_LEN = 4
# Classes whose bytes no parser reads: the verdict is an intake REJECT, no field check runs.
UNPARSABLE = {"truncated"}
# Fields left empty by the class (their value is absent from the document on purpose).
EMPTY_FIELDS = {"field_missing": 1}


def _document_values(data: bytes, template: Template) -> list[str]:
    """The field values the document really carries (read by the worker with the template rects).

    A polyglot's PDF starts after the junk prefix; it is read from there.
    """
    start = data.find(b"%PDF-")
    rects = [{"name": f["name"], "rect": f["rect"]} for f in template["fields"]]
    facts = run_worker(data[max(start, 0) :], {"fields": rects}, SandboxLimits())
    assert facts["ok"] is True
    return [collapse(v) for v in facts["fieldTexts"].values() if collapse(v)]


def test_verdict_has_no_field_values(
    corpus: Path, golden_verdicts: dict[str, Verdict], golden_template: Template
) -> None:
    """Neither the caller's values nor the document's own values appear in any verdict,
    including verdicts whose field findings name the offending field."""
    n_fields = len(golden_template["fields"])
    extracted: dict[str, int] = {}
    with_field_findings = 0
    for e in _manifest(corpus):
        if not e["expected_file"]:
            continue
        data = (corpus / e["id"]).read_bytes()
        v = golden_verdicts[e["id"]]
        values = {str(x) for x in _expected(corpus, e)["fields"].values()}
        if e["cls"] in UNPARSABLE:
            assert v["status"] == "REJECT"
            assert {f["check"] for f in v["findings"]} == {"intake"}
        else:
            doc = _document_values(data, golden_template)
            assert len(doc) == n_fields - EMPTY_FIELDS.get(e["cls"], 0), e["id"]
            extracted[e["cls"]] = extracted.get(e["cls"], 0) + len(doc)
            values |= set(doc)
        assert all(len(x) >= MIN_VALUE_LEN for x in values), e["id"]
        text = json.dumps(v, ensure_ascii=False).casefold()
        leaked = sorted(x for x in values if len(x) >= MIN_VALUE_LEN and x.casefold() in text)
        assert not leaked, (e["id"], leaked)
        if any(f["check"] == "fields" for f in v["findings"]):
            with_field_findings += 1
    assert set(extracted) >= FIELD_FINDING_CLASSES
    for cls, count in extracted.items():
        per_doc = n_fields - EMPTY_FIELDS.get(cls, 0)
        entries = GENUINE_COUNT if cls == "genuine" else fixtures.CLASS_COUNT
        assert count == per_doc * entries, cls
    assert with_field_findings >= len(FIELD_FINDING_CLASSES) * fixtures.CLASS_COUNT
