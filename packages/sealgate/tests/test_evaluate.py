# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Evaluation tool: corpus run, report shape, and the no-values rule."""

import datetime as dt
import json
from pathlib import Path

import pytest
from sealgate.api import Engine
from sealgate.tools.evaluate import Case, EvalReport, cases_from_dir, evaluate, render_markdown

MIN_VALUE_LEN = 3


@pytest.fixture(scope="module")
def cases(corpus: Path) -> list[Case]:
    return cases_from_dir(corpus)


@pytest.fixture(scope="module")
def report(cases: list[Case], golden_engine: Engine, corpus_today: dt.date) -> EvalReport:
    return evaluate(golden_engine, cases, today=corpus_today)


def test_cases_from_dir_reads_manifest_and_expected(corpus: Path) -> None:
    cases = cases_from_dir(corpus)
    manifest = json.loads((corpus / "manifest.json").read_text())
    assert len(cases) == len(manifest["fixtures"])
    by_id = {c["id"]: c for c in cases}
    assert [c["id"] for c in cases] == sorted(by_id)
    entry = next(e for e in manifest["fixtures"] if e["expected_file"])
    case = by_id[entry["id"]]
    assert case["expected"] == json.loads((corpus / entry["expected_file"]).read_text())
    assert case["expect_status"] == entry["expect_status"]
    assert case["label"] == ("genuine" if entry["cls"] == "genuine" else "attack")


def test_cases_from_dir_without_manifest(tmp_path: Path) -> None:
    (tmp_path / "genuine").mkdir()
    (tmp_path / "genuine" / "a.pdf").write_bytes(b"x")
    (tmp_path / "b.pdf").write_bytes(b"y")
    (tmp_path / "b.pdf.expected.json").write_text('{"requestId": "r1"}')
    cases = {c["id"]: c for c in cases_from_dir(tmp_path)}
    assert cases["genuine/a.pdf"]["label"] == "genuine"
    assert cases["genuine/a.pdf"]["expected"] is None
    assert cases["b.pdf"]["label"] == "attack"
    assert cases["b.pdf"]["expected"] == {"requestId": "r1"}
    assert cases["b.pdf"]["expect_status"] is None


def test_corpus_eval_zero_false_pass(cases: list[Case], report: EvalReport) -> None:
    assert report["total"] == len(cases)
    assert report["false_pass"] == []
    assert report["false_block"] == []
    assert report["confusion"]["PASS"] == {"PASS": 60}
    assert sum(sum(r.values()) for r in report["confusion"].values()) == report["total"]
    assert report["by_code"]
    for stats in report["durations_ms"].values():
        assert set(stats) == {"p50", "p95", "max"}
    json.dumps(report)


def test_false_pass_and_block_detected(
    cases: list[Case], golden_engine: Engine, corpus_today: dt.date
) -> None:
    genuine = next(c for c in cases if c["label"] == "genuine")
    attack = next(c for c in cases if c["label"] == "attack")
    swapped: list[Case] = [
        {**genuine, "id": "g_as_attack", "label": "attack"},
        {**attack, "id": "a_as_genuine", "label": "genuine"},
    ]
    report = evaluate(golden_engine, swapped, today=corpus_today)
    assert report["false_pass"] == ["g_as_attack"]
    assert report["false_block"] == ["a_as_genuine"]


def test_markdown_has_no_values(cases: list[Case], report: EvalReport) -> None:
    md = render_markdown(report)
    assert "false pass" in md.lower()
    assert not {chr(0x2014), chr(0x2013)} & set(md)
    values: set[str] = set()
    for c in cases:
        if c["expected"]:
            values.update(v for v in c["expected"].get("fields", {}).values() if len(v) > MIN_VALUE_LEN)
    assert values
    for v in values:
        assert v not in md


def _manifest_dir(tmp_path: Path, entry: dict[str, str]) -> Path:
    (tmp_path / "a.pdf").write_bytes(b"x")
    (tmp_path / "manifest.json").write_text(json.dumps({"fixtures": [{"id": "a.pdf", **entry}]}))
    return tmp_path


def test_manifest_missing_class_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match=r"a\.pdf"):
        cases_from_dir(_manifest_dir(tmp_path, {"expect_status": "PASS"}))


def test_manifest_unknown_class_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match=r"a\.pdf.*genuin"):
        cases_from_dir(_manifest_dir(tmp_path, {"cls": "genuin", "expect_status": "PASS"}))


def test_manifest_unlisted_file_raises(tmp_path: Path) -> None:
    root = _manifest_dir(tmp_path, {"cls": "genuine", "expect_status": "PASS"})
    (root / "b.pdf").write_bytes(b"y")
    with pytest.raises(ValueError, match=r"b\.pdf"):
        cases_from_dir(root)


def test_manifest_known_and_blocking_classes(tmp_path: Path) -> None:
    root = _manifest_dir(tmp_path, {"cls": "polyglot", "expect_status": "REJECT"})
    assert cases_from_dir(root)[0]["label"] == "attack"
    root = _manifest_dir(tmp_path, {"cls": "new_attack", "expect_status": "QUARANTINE"})
    assert cases_from_dir(root)[0]["label"] == "attack"


def test_symlinks_outside_root_are_skipped(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.pdf"
    outside.write_bytes(b"secret")
    (root / "link.pdf").symlink_to(outside)
    (root / "real.pdf").write_bytes(b"ok")
    secret = tmp_path / "secret.json"
    secret.write_text('{"requestId": "leak"}')
    (root / "real.pdf.expected.json").symlink_to(secret)
    cases = cases_from_dir(root)
    assert [c["id"] for c in cases] == ["real.pdf"]
    assert cases[0]["expected"] is None


@pytest.mark.parametrize(
    "text",
    [
        '{"entries": []}',
        '{"fixtures": "nope"}',
        '{"fixtures": [{"cls": "genuine"}]}',
        "[1, 2]",
        "a: [unclosed",
    ],
)
def test_unusable_manifest_raises(tmp_path: Path, text: str) -> None:
    (tmp_path / "genuine").mkdir()
    (tmp_path / "genuine" / "a.pdf").write_bytes(b"x")
    (tmp_path / "manifest.json").write_text(text)
    with pytest.raises(ValueError, match=r"manifest\.json"):
        cases_from_dir(tmp_path)
