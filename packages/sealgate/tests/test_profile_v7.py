# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Profile version 7: variable forms, glyphs without a reference font, ToUnicode blocks, sfnt
tables, escaped key names, variable strings, optional keys, field widths, font descriptors."""

from __future__ import annotations

import io
import random
from typing import Any, cast

import pikepdf
import pytest
from fontTools.ttLib import TTFont
from sealgate.hardening import facts as hf
from sealgate.hardening import gaps
from sealgate.hardening import profile as hp
from sealgate.signals import classify
from sealgate.tools import fixtures
from sealgate.types import finding

KEY = b"k" * 32


def _rng(seed: int) -> random.Random:
    return random.Random(seed)  # noqa: S311 (test data)


def _save(pdf: Any) -> bytes:
    out = io.BytesIO()
    pdf.save(out, deterministic_id=True)
    return out.getvalue()


def _facts(data: bytes) -> tuple[bytes, dict[str, Any]]:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        return data, hf.collect(pdf, pikepdf, data)


def _codes(data: bytes, prof: dict[str, Any]) -> list[tuple[str, str]]:
    d, f = _facts(data)
    return [(x["code"], x["detail"]) for x in hp.check(d, f, prof, KEY)]


# ---------------------------------------------------------------- variable forms
def _qr(rng: random.Random, n: int) -> bytes:
    """A stamp drawn like a QR code: one filled square per dark module, a varying count."""
    cells = [(x, y) for x in range(21) for y in range(21) if rng.random() < 0.5][:n]
    body = b"".join(b"%d %d 2 2 re\n" % (x * 2, y * 2) for x, y in cells)
    return b"q\n0 0 0 rg\n" + body + b"f\nQ\n"


def _form_doc(stamp: bytes, info: dict[str, str] | None = None) -> bytes:
    pdf = pikepdf.new()
    pdf.add_blank_page()
    form = pdf.make_stream(stamp, Type=pikepdf.Name.XObject, Subtype=pikepdf.Name.Form, BBox=[0, 0, 42, 42])
    page = pdf.pages[0]
    page.Resources = pikepdf.Dictionary(XObject=pikepdf.Dictionary(Fm0=form))
    page.Contents = pdf.make_stream(b"q 1 0 0 1 500 60 cm /Fm0 Do Q\n")
    for k, v in (info or {}).items():
        pdf.docinfo[k] = v
    return _save(pdf)


@pytest.fixture(scope="module")
def form_profile() -> dict[str, Any]:
    rng = _rng(7)
    return hp.learn([_facts(_form_doc(_qr(rng, 180 + 7 * i))) for i in range(5)], None, KEY)


def test_a_variable_stamp_passes(form_profile: dict[str, Any]) -> None:
    """Another count of squares is the stamp's data, not a finding."""
    assert form_profile["formSequences"] == []
    assert "re" in form_profile["formOps"]
    rng = _rng(99)
    assert _codes(_form_doc(_qr(rng, 205)), form_profile) == []


@pytest.mark.parametrize(
    "payload",
    [b"%" + b"A" * 63 + b"\n", b"1 0 0 1 0 0 cm\n" + b"0.12345678901234567890123456789 0 0 rg\n"],
    ids=["comment", "operand_digits"],
)
def test_data_in_a_variable_form_is_critical(form_profile: dict[str, Any], payload: bytes) -> None:
    rng = _rng(99)
    stamp = _qr(rng, 190)
    found = _codes(_form_doc(payload + stamp), form_profile)
    assert any(c == "RESOURCE_UNKNOWN" and d.startswith("form obj") for c, d in found), found
    assert classify([finding("RESOURCE_UNKNOWN", "QUARANTINE", "hardening")])["level"] == "critical"


def test_an_operator_the_stamp_never_used_is_critical(form_profile: dict[str, Any]) -> None:
    rng = _rng(99)
    found = _codes(_form_doc(_qr(rng, 190) + b"BT ET\n"), form_profile)
    assert any("operator BT" in d for _, d in found), found


# ---------------------------------------------------------------- glyphs
def test_glyph_outline_hash_survives_stripped_hinting() -> None:
    raw = fixtures.find_font().read_bytes()
    tt: Any = TTFont(io.BytesIO(raw))
    full, ref = hf.glyph_hashes(tt), hf.glyph_hashes(tt, outline=True, reference=True)
    doc = hf.glyph_hashes(tt, outline=True)
    progs = [getattr(tt["glyf"][n], "program", None) for n in tt.getGlyphOrder()]
    hinted = [i for i, p in enumerate(progs) if p is not None and p.getBytecode()]
    assert hinted and all(doc[i] == "" for i in hinted)  # a hinted glyph must match in full
    for p in progs:
        if p is not None:
            p.fromBytecode(b"")
    stripped = TTFont(io.BytesIO(_ttf_bytes(tt)))
    i = hinted[0]
    assert hf.glyph_hashes(stripped)[i] != full[i]
    assert hf.glyph_hashes(stripped, outline=True)[i] == ref[i]


def _ttf_bytes(tt: Any) -> bytes:
    out = io.BytesIO()
    tt.save(out)
    return out.getvalue()


def _glyph_case(ref_has: list[str], doc: list[str], **kw: Any) -> tuple[int, int]:
    ft = {
        "family": "/F",
        "glyphs": doc,
        "outlines": kw.pop("outlines", [""] * len(doc)),
        "components": [],
        "unused": kw.pop("unused", []),
    }
    ref = {"glyphs": ref_has, "outlines": [], "reference": kw.pop("reference", False)}
    spoofed, mapped, _, _ = hp._unknown_glyphs(ft, ref, kw.pop("bindings", []), kw.pop("learned", {}))
    return spoofed, len(mapped)


def test_unknown_glyphs_without_a_reference() -> None:
    learned = {"ga": "A"}
    # a new glyph for a new character: unverified
    assert _glyph_case(["ga"], ["ga", "gz"], bindings=[["gz", "Z"]], learned=learned) == (0, 1)
    # the same glyph when no text draws it: spoofed (its outline is only data)
    assert _glyph_case(["ga"], ["ga", "gz"], bindings=[["gz", "Z"]], learned=learned, unused=[1]) == (1, 0)
    # a new glyph for a character the samples showed with another glyph: spoofed
    assert _glyph_case(["ga"], ["gx"], bindings=[["gx", "A"]], learned=learned) == (1, 0)
    # a new glyph no code maps (and no composite draws): spoofed
    assert _glyph_case(["ga"], ["gx"], learned=learned) == (1, 0)
    # with a reference font every unknown glyph is spoofed
    assert _glyph_case(["ga"], ["gz"], bindings=[["gz", "Z"]], learned=learned, reference=True) == (1, 0)
    # a glyph whose hinting a subsetter stripped matches the reference outline
    ft = {"family": "/F", "glyphs": ["gq"], "outlines": ["oq"], "components": []}
    assert hp._unknown_glyphs(ft, {"glyphs": ["oq"], "reference": True}, [], {})[0] == 0


def test_a_known_glyph_shown_for_another_character_is_caught() -> None:
    ft = {"family": "/F", "glyphs": ["g9", "g0"], "outlines": ["o9", "o0"], "components": []}
    ref = {"glyphs": [], "byChar": {"30": ["g0", "o0"], "39": ["g9", "o9"]}, "reference": True}
    assert hp.char_mismatch(ft, ref, [["g0", "0"], ["g9", "9"]], {}) == 0
    # the '9' glyph drawn where the text says '0'
    assert hp.char_mismatch(ft, ref, [["g9", "0"]], {}) == 1
    # a hinting-stripped copy of the right glyph matches by its outline
    ft2 = {"family": "/F", "glyphs": ["gs"], "outlines": ["o0"], "components": []}
    assert hp.char_mismatch(ft2, ref, [["gs", "0"]], {}) == 0
    # without a reference: the glyph the samples showed for the character
    assert hp.char_mismatch(ft, {}, [["g9", "0"]], {"g0": "0"}) == 1


def test_glyph_findings_rank() -> None:
    assert classify([finding("FONT_GLYPH", "QUARANTINE", "hardening")])["level"] == "critical"
    info = finding("FONT_GLYPH_UNVERIFIED", "INFO", "hardening")
    assert classify([info])["level"] == "none"


def test_profile_names_subset_fonts_without_reference() -> None:
    prof = {"fonts": {"/A": {"subset": True, "reference": False}, "/B": {"subset": True, "reference": True}}}
    assert hp.unverified_fonts(prof) == ["/A"]


# ---------------------------------------------------------------- ToUnicode blocks
_CMAP = (
    b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n"
    b"1 begincodespacerange\n<00> <FF>\nendcodespacerange\n"
    b"%d beginbfchar\n%sendbfchar\nendcmap\nend\nend\n"
)


def _cmap_doc(codes: list[int], extra: bytes = b"") -> bytes:
    pairs = b"".join(b"<%02X> <%04X>\n" % (c, c) for c in codes)
    pdf = pikepdf.new()
    pdf.add_blank_page()
    font = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Font,
            Subtype=pikepdf.Name.Type1,
            BaseFont=pikepdf.Name.Helvetica,
            ToUnicode=pdf.make_stream(_CMAP.replace(b"endcmap", extra + b"endcmap") % (len(codes), pairs)),
        )
    )
    pdf.pages[0].Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
    pdf.pages[0].Contents = pdf.make_stream(b"BT /F1 12 Tf 10 10 Td (A) Tj ET\n")
    return _save(pdf)


def test_a_notdef_block_in_tounicode_is_critical() -> None:
    prof = hp.learn([_facts(_cmap_doc([65 + i, 70 + i])) for i in range(4)], None, KEY)
    assert prof["cmapMeta"]["blocks"] == ["bfchar", "cmap", "codespacerange"]
    assert _codes(_cmap_doc([66, 72]), prof) == []
    hidden = b"1 beginnotdefchar\n<00> <00>\n(" + b"A" * 800 + b")\nendnotdefchar\n"
    found = _codes(_cmap_doc([66, 72], hidden), prof)
    assert any("blocks notdefchar" in d for _, d in found), found


# ---------------------------------------------------------------- sfnt tables
def _table(raw: bytes, tag: str) -> bytes:
    return cast(Any, TTFont(io.BytesIO(raw)).reader)[tag]


def test_sfnt_tables_are_consumed_exactly() -> None:
    raw = fixtures.find_font().read_bytes()
    n = TTFont(io.BytesIO(raw))["maxp"].numGlyphs
    for tag in ("cmap", "post", "head", "hhea", "maxp", "OS/2"):
        assert hf.table_unused(tag, _table(raw, tag), n) == 0, tag
    assert hf.table_unused("cmap", _table(raw, "cmap") + b"X" * 132, n) == 132
    post = _table(raw, "post")
    assert hf.table_unused("post", post + b"X" * 16, n) == 16
    assert hf.table_unused("post", post[:32] + (n + 1).to_bytes(2, "big") + post[34:], n) == -1
    assert hf.table_unused("glyf", b"", n) is None  # bounded by the glyph checks instead


# ---------------------------------------------------------------- key names
def test_an_escaped_id_key_is_read_and_counted() -> None:
    data = b"trailer\n<< /Size 3 /I#44 [(" + b"x" * 35 + b")(" + b"y" * 35 + b")] >>\n"
    assert hf.id_forms(data) == ["lit"]
    assert gaps.name_excess(b"/I#44") == 2
    assert "nameEscapes" in hp.GAP_KEYS


# ---------------------------------------------------------------- variable strings and roles
def test_string_bound() -> None:
    assert hp.string_bound(8) == 40  # longest + 32
    assert hp.string_bound(60) == 120  # twice the longest
    assert hp.string_bound(200) == 256  # capped
    assert hp.string_bound(300) == 300  # never below a sample


@pytest.fixture(scope="module")
def info_profile() -> dict[str, Any]:
    stamp = _qr(_rng(1), 50)
    infos = [
        {"/Producer": "P", "/CreationDate": "D:20260101", "/Title": f"Inv 100{i}", "/Author": a}
        for i, a in enumerate(["Alice", "Bob", "Carol"])
    ]
    infos += [{"/Producer": "P", "/CreationDate": "D:20260102"}] * 2  # the optional keys left out
    return hp.learn([_facts(_form_doc(stamp, info)) for info in infos], None, KEY)


def test_longer_info_strings_and_fewer_optional_keys_pass(info_profile: dict[str, Any]) -> None:
    stamp = _qr(_rng(1), 50)
    longer = {
        "/Producer": "P",
        "/CreationDate": "D:20260101",
        "/Title": "Inv 1007 - Quarterly Audit",
        "/Author": "Dr. Maximilian von Humboldt",
    }
    assert _codes(_form_doc(stamp, longer), info_profile) == []
    fewer = {"/Producer": "P", "/CreationDate": "D:20260101", "/Title": "Inv 1008"}
    assert _codes(_form_doc(stamp, fewer), info_profile) == []


def test_a_string_of_another_charset_is_a_finding(info_profile: dict[str, Any]) -> None:
    stamp = _qr(_rng(1), 50)
    odd = {"/Producer": "P", "/CreationDate": "D:20260101", "/Title": "Inv \x01\x02", "/Author": "A"}
    found = _codes(_form_doc(stamp, odd), info_profile)
    assert any("/Title#str charset" in d for _, d in found), found


def test_alike_key_sets() -> None:
    assert hp._alike({"/P", "/C"}, {"/P", "/C", "/T", "/A"}) == 1.0
    assert hp._alike({"/P"}, {"/P", "/C", "/T", "/A"}) < hp.ROLE_MATCH


# ---------------------------------------------------------------- field width
def test_field_budget_follows_the_box_width() -> None:
    assert hp.field_budget([["h", 20, 100.0], ["h", 24, 100.0]]) == 300  # 3 bytes per point
    assert hp.field_budget([["h", 200, 30.0]]) == 664  # three times the longest plus 64
    assert hp.field_budget([["h", 20, True]]) == 124  # an older fact without the width


# ---------------------------------------------------------------- font descriptors
def test_a_descriptor_without_type_is_still_a_font() -> None:
    pdf = pikepdf.new()
    pdf.add_blank_page()
    desc = pdf.make_indirect(
        pikepdf.Dictionary(
            FontName=pikepdf.Name("/ABCDEF+Bad"), Flags=4, FontFile2=pdf.make_stream(b"\x00" * 64)
        )
    )
    font = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Font,
            Subtype=pikepdf.Name.TrueType,
            BaseFont=pikepdf.Name("/ABCDEF+Bad"),
            FirstChar=65,
            LastChar=65,
            Widths=[500],
            FontDescriptor=desc,
        )
    )
    pdf.pages[0].Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
    data = _save(pdf)
    _, f = _facts(data)
    assert [x.get("error") is not None for x in f["fonts"]] == [True]
    assert f["fontProgramErrors"] >= 1
    assert any(r["kind"] == "font" for r in f["resources"])


# ---------------------------------------------------------------- number spelling
def _num_doc(*nums: bytes) -> bytes:
    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.pages[0].Contents = pdf.make_stream(b"q Q\n")
    pdf.Root.Box = pdf.make_indirect(pikepdf.Object.parse(b"<< /Box [" + b" ".join(nums) + b"] >>"))
    return _save(pdf)


def test_a_trailing_zero_the_samples_never_wrote_is_a_finding() -> None:
    prof = hp.learn([_facts(_num_doc(b"%d.457" % (1700 + i), b"-12.125")) for i in range(4)], None, KEY)
    assert _codes(_num_doc(b"1793.457", b"-12.125"), prof) == []
    found = _codes(_num_doc(b"1793.4570", b"-12.125"), prof)
    assert any("digits" in d for c, d in found if c == "OBJECT_BUDGET"), found
    found = _codes(_num_doc(b"1793.4571", b"-12.125"), prof)  # more places than the samples
    assert any("digits" in d for c, d in found if c == "OBJECT_BUDGET"), found
    # every sample wrote 3 places: a zero that fills the places is fine (a fixed format),
    # and so are fewer places without a trailing zero (a stripping producer); fewer places
    # ending in a zero are neither (profile version 10)
    assert _codes(_num_doc(b"1793.450", b"-12.125"), prof) == []
    assert _codes(_num_doc(b"1793.45", b"-12.125"), prof) == []
    found = _codes(_num_doc(b"1793.40", b"-12.125"), prof)
    assert any("digits" in d for c, d in found if c == "OBJECT_BUDGET"), found


def test_a_producer_that_strips_zeros_writes_fewer_places() -> None:
    vals = [b"1.25", b"1.5", b"1.75", b"1.3"]
    prof = hp.learn([_facts(_num_doc(v, b"-12.125")) for v in vals], None, KEY)
    assert _codes(_num_doc(b"1.4", b"-12.125"), prof) == []
    assert _codes(_num_doc(b"1.45", b"-12.125"), prof) == []
    found = _codes(_num_doc(b"1.40", b"-12.125"), prof)  # a zero this producer never writes
    assert any("digits" in d for c, d in found if c == "OBJECT_BUDGET"), found
