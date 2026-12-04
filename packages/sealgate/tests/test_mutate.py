# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Mutation tool: every attack mutation must be detected against a learned template."""

import datetime as dt
import io
import json
import re
from pathlib import Path
from typing import Any

import pikepdf
import pytest
from fontTools.ttLib import TTFont
from fontTools.ttLib.tables import ttProgram
from sealgate.api import Engine
from sealgate.tools import fixtures
from sealgate.tools.mutate import (
    MUTATIONS,
    MutationNotApplicable,
    font_streams,
    mutate,
    page_contents,
    rewrite_stream,
    run_mutations,
    save,
)

CONTROL = "control_resave"


@pytest.fixture(scope="module")
def held_out_entry(corpus: Path) -> dict[str, Any]:
    """A v1 genuine file the golden template was not trained on."""
    manifest = json.loads((corpus / "manifest.json").read_text())
    return [e for e in manifest["fixtures"] if e["cls"] == "genuine" and e["layout"] == "v1"][-1]


@pytest.fixture(scope="module")
def held_out(corpus: Path, held_out_entry: dict[str, Any]) -> bytes:
    return (corpus / held_out_entry["id"]).read_bytes()


@pytest.fixture(scope="module")
def expected(corpus: Path, held_out_entry: dict[str, Any]) -> Any:
    """The caller's requested data for the base file (mandatory cross-check)."""
    return json.loads((corpus / held_out_entry["expected_file"]).read_text())


@pytest.fixture(scope="module")
def mutated(held_out: bytes) -> dict[str, bytes]:
    return dict(mutate(held_out))


def test_registry_shape() -> None:
    assert CONTROL in MUTATIONS
    for name, m in MUTATIONS.items():
        assert m.name == name
        assert m.description
        assert name.replace("_", "").isalnum()
        assert name == name.lower()


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_every_mutation_is_detected(
    name: str, mutated: dict[str, bytes], golden_engine: Engine, corpus_today: dt.date, expected: Any
) -> None:
    """Each mutation gives its own status and finding codes; the control (a resave with the
    producer's comments put back) gives only the separator spelling finding of the rewrite."""
    m = MUTATIONS[name]
    v = golden_engine.verify(mutated[name], expected=expected, today=corpus_today)
    got = {f["code"] for f in v["findings"] if f["severity"] != "INFO"}
    assert v["status"] == m.status, (name, v["status"], got)
    assert set(m.codes) <= got, (name, got)
    if m.status == "QUARANTINE":
        assert v["signal"]["level"] == "critical", name
    if name == CONTROL:
        assert got == {"GAP_BYTES"}, got


def test_baseline_is_genuine(
    held_out: bytes, golden_engine: Engine, corpus_today: dt.date, expected: Any
) -> None:
    assert golden_engine.verify(held_out, expected=expected, today=corpus_today)["status"] == "PASS"


def test_mutations_are_deterministic(held_out: bytes) -> None:
    first = {n: b for n, b in mutate(held_out)}
    second = {n: b for n, b in mutate(held_out)}
    assert first == second


def test_mutations_change_bytes(held_out: bytes, mutated: dict[str, bytes]) -> None:
    for name, data in mutated.items():
        if name != CONTROL:
            assert data != held_out, name


def test_names_filter_and_unknown(held_out: bytes) -> None:
    got = [n for n, _ in mutate(held_out, ["truncated", CONTROL])]
    assert got == ["truncated", CONTROL]
    with pytest.raises(KeyError) as exc:
        list(mutate(held_out, ["nope"]))
    assert "truncated" in str(exc.value)


# ---------------------------------------------------------------- mutations that do not apply
def _dehinted(base: bytes) -> bytes:
    """The same document with every TrueType glyph program removed (no hinted glyph left)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        for fs in font_streams(pdf):
            tt = TTFont(io.BytesIO(fs.read_bytes()))
            for name in tt.getGlyphOrder():
                g = tt["glyf"][name]
                if getattr(g, "program", None) is not None:
                    g.program = ttProgram.Program()
                    g.program.fromBytecode(b"")
            out = io.BytesIO()
            tt.save(out)
            rewrite_stream(fs, out.getvalue())
        return save(pdf)


def test_inapplicable_mutation_is_skipped_and_reported(held_out: bytes) -> None:
    base = _dehinted(held_out)
    run = run_mutations(base, ["font_glyph_program", CONTROL])
    assert [n for n, _ in run.variants] == [CONTROL]
    assert [s.name for s in run.skipped] == ["font_glyph_program"]
    assert run.skipped[0].reason == "no hinted glyph"
    with pytest.raises(MutationNotApplicable):
        list(mutate(base, ["font_glyph_program"]))


def test_every_mutation_applies_or_is_skipped_on_a_bare_file() -> None:
    """A file without text, fonts or ToUnicode maps: font and content mutations are skipped,
    the others still produce a variant."""
    bare = fixtures.minimal_pdf(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
        ]
    )
    run = run_mutations(bare)
    names = {n for n, _ in run.variants} | {s.name for s in run.skipped}
    assert names == set(MUTATIONS)
    assert {"font_glyph_program", "stealth_numeric_operand", "tounicode_remap"} <= {
        s.name for s in run.skipped
    }
    assert all(s.reason for s in run.skipped)
    assert {"trailing_junk", "control_resave"} <= {n for n, _ in run.variants}


def test_numeric_operand_accepts_decimal_positions(held_out: bytes) -> None:
    with pikepdf.open(io.BytesIO(held_out)) as pdf:
        cs = page_contents(pdf)
        data = re.sub(rb"(\d+) (\d+) Tm", rb"\1.5 \2.25 Tm", cs.read_bytes())
        rewrite_stream(cs, data)
        base = save(pdf)
    run = run_mutations(base, ["stealth_numeric_operand"])
    assert not run.skipped
    assert run.variants[0][1] != base


def test_numeric_operand_looks_past_a_stream_without_text(held_out: bytes) -> None:
    with pikepdf.open(io.BytesIO(held_out)) as pdf:
        page = pdf.pages[0].obj
        first = pdf.make_stream(b"q 1 0 0 1 0 0 cm Q")
        page.Contents = pikepdf.Array([first, page_contents(pdf)])
        base = save(pdf)
    run = run_mutations(base, ["stealth_numeric_operand"])
    assert not run.skipped
    with pikepdf.open(io.BytesIO(run.variants[0][1])) as pdf:
        streams = list(pdf.pages[0].obj.Contents)
        assert streams[0].read_bytes() == b"q 1 0 0 1 0 0 cm Q"
        assert b".000137" in streams[1].read_bytes()


def test_unreadable_input_is_refused() -> None:
    with pytest.raises(ValueError, match="readable PDF"):
        run_mutations(b"not a pdf")
