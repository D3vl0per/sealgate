# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
# ruff: noqa: S603
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import pikepdf
import pytest
from pdfminer.high_level import extract_text
from sealgate.tools import fixtures

ATTACK_CLASSES = {
    "openaction",
    "embedded_file",
    "orphan_js_after_eof",
    "polyglot",
    "trailing_junk",
    "truncated",
    "flate_bomb",
    "deep_nesting",
    "field_pattern",
    "field_missing",
    "expected_mismatch",
    "boilerplate_altered",
    "date_old",
    "status_unseen",
    "unknown_layout",
}
TEXT_CLASSES = {
    "genuine",
    "boilerplate_altered",
    "date_old",
    "status_unseen",
    "unknown_layout",
    "field_pattern",
    "field_missing",
    "expected_mismatch",
}


def _digests(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _manifest(root: Path) -> fixtures.Manifest:
    return json.loads((root / "manifest.json").read_text())


def test_corpus_is_deterministic(corpus: Path, corpus_today: dt.date, tmp_path: Path) -> None:
    again = tmp_path / "again"
    fixtures.build_corpus(again, today=corpus_today)
    assert _digests(corpus) == _digests(again)


def test_corpus_has_all_classes(corpus: Path) -> None:
    entries = _manifest(corpus)["fixtures"]
    counts: dict[str, int] = {}
    for e in entries:
        counts[e["cls"]] = counts.get(e["cls"], 0) + 1
        assert (corpus / e["id"]).is_file()
        assert e["expect_status"] in {"PASS", "QUARANTINE", "REJECT"}
        assert e["layout"]
        if e["expected_file"]:
            assert (corpus / e["expected_file"]).is_file()
    assert {c for c in counts if c != "genuine"} == ATTACK_CLASSES
    assert all(counts[c] == 5 for c in ATTACK_CLASSES)
    assert counts["genuine"] >= 60


def test_genuine_pdfs_open_and_layouts_differ(corpus: Path) -> None:
    v1 = (corpus / "genuine" / "v1_g00.pdf").read_bytes()
    v2 = (corpus / "genuine" / "v2_g00.pdf").read_bytes()
    assert b"/ObjStm" not in v1
    assert b"/ObjStm" in v2
    for name in ("v1_g00", "v2_g00"):
        with pikepdf.open(corpus / "genuine" / f"{name}.pdf") as pdf:
            assert len(pdf.pages) == 1


def test_fixture_text_uses_generator_words(corpus: Path) -> None:
    allowed = fixtures.allowed_words()
    seen = 0
    for e in _manifest(corpus)["fixtures"]:
        if e["cls"] not in TEXT_CLASSES:
            continue
        text = extract_text(str(corpus / e["id"]))
        text = re.sub(r"\bIR[A-Z0-9]{10}\b", " ", text)  # random report numbers
        words = re.findall(r"[^\W\d_]+", text)
        assert words
        stray = {w.lower() for w in words} - allowed
        assert not stray, (e["id"], stray)
        seen += 1
    assert seen > 60


def test_flate_bomb_is_modest(corpus: Path) -> None:
    for p in (corpus / "attacks").glob("flate_bomb_*.pdf"):
        assert p.stat().st_size < 1_000_000
        with pikepdf.open(p) as pdf:
            assert len(pdf.pages[0].Contents.read_bytes()) >= 10 << 20


def test_cli_builds_corpus(tmp_path: Path) -> None:
    out = tmp_path / "cli"
    r = subprocess.run(
        [sys.executable, "-m", "sealgate.tools.fixtures", str(out), "--genuine-per-layout", "2"],
        capture_output=True,
        check=False,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    assert (out / "manifest.json").is_file()


def test_import_without_reportlab() -> None:
    code = "import sys; sys.modules['reportlab'] = None; import sealgate.tools.fixtures"
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0


def test_seed_changes_output(corpus: Path, corpus_today: dt.date, tmp_path: Path) -> None:
    fixtures.build_corpus(tmp_path, seed=1, genuine_per_layout=1, today=corpus_today)
    other = _digests(tmp_path)
    assert other["genuine/v1_g00.pdf"] != _digests(corpus)["genuine/v1_g00.pdf"]


def test_layout_is_a4_with_two_columns(corpus: Path) -> None:
    for name in ("v1_g00", "v2_g00"):
        with pikepdf.open(corpus / "genuine" / f"{name}.pdf") as pdf:
            assert [float(v) for v in pdf.pages[0].MediaBox] == [0, 0, 595, 842]
    assert [f[0] for f in fixtures.FIELDS] == [
        "report_no",
        "inspection_date",
        "site_code",
        "asset_tag",
        "inspector",
        "result",
    ]
    columns = {x for _, _, x, _ in fixtures.FIELDS}
    assert len(columns) == 2
    rows = {y for _, _, _, y in fixtures.FIELDS}
    assert len(rows) == 3
    assert all(0 < x < 595 and 0 < y < 842 for _, _, x, y in fixtures.FIELDS)


def test_attack_pages_share_the_page_size(corpus: Path) -> None:
    for cls in ("deep_nesting", "flate_bomb"):
        assert b"/MediaBox [0 0 595 842]" in (corpus / "attacks" / f"{cls}_00.pdf").read_bytes()


@pytest.mark.parametrize("layout", ["v1", "v2"])
def test_genuine_count_per_layout(corpus: Path, layout: str) -> None:
    n = [e for e in _manifest(corpus)["fixtures"] if e["cls"] == "genuine" and e["layout"] == layout]
    assert len(n) == 30
