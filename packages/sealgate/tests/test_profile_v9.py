# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Profile version 9: inline images, sfnt header fields, tables that recompile byte for byte,
glyph names, cmap reachability, glyph order, undrawn glyphs, ligature bindings, glyph boxes,
simple font encodings, the font in the graphics state, harmless metadata keys, and genuine
documents from producers other than ReportLab."""

from __future__ import annotations

import collections
import datetime as dt
import io
import random
import struct
import zlib
from typing import Any, cast

import genuine_gen as gg
import pikepdf
import pytest
from fontTools.ttLib import TTFont
from fontTools.ttLib.tables._c_m_a_p import cmap_format_4
from fontTools.ttLib.tables.DefaultTable import DefaultTable
from reportlab import rl_config
from sealgate.api import Engine
from sealgate.hardening import facts as hf
from sealgate.hardening import gaps
from sealgate.hardening import profile as hp
from sealgate.signals import CATEGORY
from sealgate.tools import fixtures
from sealgate.types import Expected, Verdict

KEY = b"k" * 32
DEVIATION = CATEGORY["profile_deviation"]


def _facts(data: bytes) -> tuple[bytes, dict[str, Any]]:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        return data, hf.collect(pdf, pikepdf, data)


def _critical(data: bytes, prof: dict[str, Any]) -> list[tuple[str, str]]:
    d, f = _facts(data)
    return [
        (x["code"], x["detail"])
        for x in hp.check(d, f, prof, KEY)
        if x["severity"] == "QUARANTINE" and x["code"] not in DEVIATION
    ]


def _codes(data: bytes, prof: dict[str, Any]) -> list[tuple[str, str]]:
    d, f = _facts(data)
    return [(x["code"], x["detail"]) for x in hp.check(d, f, prof, KEY)]


@pytest.fixture(scope="module")
def references() -> dict[str, Any]:
    return {"/DejaVuSans": hf.reference_glyphs(gg.REGULAR), "/DejaVuSans-Bold": hf.reference_glyphs(gg.BOLD)}


# ---------------------------------------------------------------- genuine producers
@pytest.mark.parametrize("name", sorted(gg.GENERATORS))
@pytest.mark.parametrize("with_reference", [False, True])
@pytest.mark.parametrize("n", [2, 3, 5])
def test_genuine_producers_pass(name: str, with_reference: bool, n: int, references: dict[str, Any]) -> None:
    """Learn on n documents of a producer, check five held-out ones: no critical finding."""
    gen = gg.GENERATORS[name]
    docs = [_facts(gen(seed)) for seed in (*range(n), *range(10, 15))]
    prof = hp.learn(docs[:n], references if with_reference else None, KEY)
    bad = [c for d, _ in docs[n:] for c in _critical(d, prof)]
    assert bad == []


GLYPH_CHECKS = ("FONT_GLYPH", "GLYPH_MAPPING", "FONT_TABLES")
CAPACITY = (" size", "glyphs")  # size and count rows, learned from two very different chunks


@pytest.mark.parametrize("font", ["regular", "bold"])
def test_every_glyph_of_the_reference_font_passes_its_glyph_checks(
    font: str, references: dict[str, Any]
) -> None:
    """Every character of DejaVuSans and DejaVuSans-Bold, 400 to a document, each through a
    fontTools subset, against the font itself as reference: no glyph check fires (glyph
    boxes the font stores apart from their points, shared shapes, ligature closures)."""
    path = gg.REGULAR if font == "regular" else gg.BOLD
    docs = [_facts(d) for d in gg.glyph_scan_docs(path)]
    prof = hp.learn(docs[:2], references, KEY)
    bad = [
        (k, c, d)
        for k, (data, _) in enumerate(docs)
        for c, d in _critical(data, prof)
        if c in GLYPH_CHECKS and not d.endswith(CAPACITY)
    ]
    assert bad == []


# ---------------------------------------------------------------- the generic round trip
def _junk_after(tag: str) -> Any:
    def edit(tt: Any) -> None:
        saved: Any = TTFont(io.BytesIO(gg._bytes(tt)))
        data = saved.reader[tag]
        t = DefaultTable(tag)
        t.data = data + b"\x13\x37" * 8
        tt[tag] = t

    return edit


@pytest.mark.parametrize("tag", ["GSUB", "post", "name", "OS/2"])
def test_a_table_that_no_longer_recompiles_is_critical(tag: str) -> None:
    """A fontTools producer's tables come back byte for byte: bytes after a table's fields
    are critical whatever the table."""
    prof = hp.learn([_facts(gg.type0_doc(s)) for s in range(3)], None, KEY)
    found = _critical(gg.type0_doc(7, edit=_junk_after(tag)), prof)
    assert any("do not recompile" in d or "size" in d or "does not fit" in d for _, d in found), found


def test_reportlab_tables_that_do_not_recompile_are_not_in_the_trait() -> None:
    vals = [fixtures.genuine_values(random.Random(i), dt.date(2026, 1, 1)) for i in range(3)]  # noqa: S311
    prof = hp.learn([_facts(fixtures.draw_template(v)) for v in vals], None, KEY)
    trait = set(prof["fonts"]["/DejaVuSans"]["roundTrip"])
    assert {"OS/2", "hmtx"} <= trait
    assert "glyf" not in trait  # ReportLab copies glyph bytes: bound by the glyph checks


# ---------------------------------------------------------------- header fields
def test_head_dates_are_read_from_the_bytes() -> None:
    tt: Any = gg.subset_font(gg.REGULAR, "abc")
    raw = gg._bytes(tt)
    t: Any = TTFont(io.BytesIO(raw))
    off = t.reader.tables["head"].offset
    b = bytearray(raw)
    b[off + 20] ^= 1  # the top byte of created: fontTools drops it when reading
    f = hf.sfnt_structure(bytes(b), TTFont(io.BytesIO(bytes(b))))
    assert f["headDates"][0] >= 1 << 56


def test_head_flags_bit_1_follows_the_glyphs() -> None:
    tt: Any = gg.subset_font(gg.REGULAR, "abc")
    raw = gg._bytes(tt)
    fields = hf.header_fields(TTFont(io.BytesIO(raw)))
    derived = hf.header_derived(raw)
    assert fields["head.flags.lsb"] == derived["head.flags.lsb"]
    assert "head.flags.lsb" in hf.HEADER_DERIVED


def test_cmap_version_other_than_zero_is_unused() -> None:
    tt: Any = gg.subset_font(gg.REGULAR, "abc")
    t: Any = TTFont(io.BytesIO(gg._bytes(tt)))
    cm = bytearray(t.reader["cmap"])
    assert hf._cmap_unused(bytes(cm)) == 0
    cm[1] = 1
    assert hf._cmap_unused(bytes(cm)) == -1


# ---------------------------------------------------------------- cmap reachability
def test_a_gap_before_a_format_4_glyph_index_array_is_unused() -> None:
    sub = cmap_format_4(4)
    sub.platformID, sub.platEncID, sub.language = 3, 1, 0
    sub.cmap = {0x41: "B", 0x42: "A", 0x43: "D", 0x44: "C"}  # not a run: glyphIdArray
    tt: Any = TTFont()
    tt.setGlyphOrder([".notdef", "A", "B", "C", "D"])
    data = sub.compile(tt)
    seg2 = struct.unpack(">H", data[6:8])[0]
    ranges = 16 + 3 * seg2
    arrays_end = 16 + 4 * seg2
    gap = b"\x13\x37" * 4
    out = bytearray(data[:arrays_end] + gap + data[arrays_end:])
    for i in range(seg2 // 2):
        at = ranges + 2 * i
        ro = struct.unpack(">H", out[at : at + 2])[0]
        if ro:
            out[at : at + 2] = struct.pack(">H", ro + len(gap))
    out[2:4] = struct.pack(">H", len(out))
    table = struct.pack(">HHHHI", 0, 1, 3, 1, 12)
    assert hf._cmap_unused(table + data) == 0
    assert hf._cmap_unused(table + bytes(out)) == len(gap)


# ---------------------------------------------------------------- glyph names
def test_post_names_that_are_not_glyph_names_are_counted() -> None:
    tt: Any = TTFont(io.BytesIO(gg._bytes(gg.subset_font(gg.REGULAR, "aā"))))  # amacron: a stored name
    raw = bytearray(tt.reader["post"])
    last = next(i for i in range(len(raw) - 1, 0, -1) if raw[i] == len(raw) - i - 1)
    raw[last + 1] = ord("9")  # the last name now starts with a digit
    t = DefaultTable("post")
    t.data = bytes(raw)
    tt["post"] = t
    again: Any = TTFont(io.BytesIO(gg._bytes(tt)))
    names = hf.post_names(again)
    assert names is not None
    assert names[1] == 1


def test_standard_names_hold_no_free_text() -> None:
    t: Any = TTFont(io.BytesIO(gg._bytes(gg.subset_font(gg.REGULAR, "office Łódź"))))
    assert hf.nonstandard_names(t) == []


# ---------------------------------------------------------------- bindings and order
def _ft(**kw: Any) -> dict[str, Any]:
    return {"family": "/F", "glyphs": ["g1", "g2"], "outlines": ["o1", "o2"], "tables": [], **kw}


def test_a_glyph_shown_for_several_characters_needs_a_ligature() -> None:
    ft = _ft()
    assert hp.char_mismatch(ft, {}, [["g1", "66"]], {}) == 1
    assert hp.char_mismatch(ft, {}, [["g1", "66"]], {"g1": "66"}) == 0
    assert hp.char_mismatch(ft, {"byChar": {"36-36": ["g1", "o1"]}}, [["g1", "66"]], {}) == 0
    assert hp.char_mismatch(ft, {"byChar": {"36-36": ["g2", "o2"]}}, [["g1", "66"]], {}) == 1


def test_reference_ligatures_are_listed_by_their_characters(references: dict[str, Any]) -> None:
    by_char = references["/DejaVuSans"][2]
    assert "66-69" in by_char  # "fi"


def test_glyph_order_traits() -> None:
    assert hp._order_holds(_ft(orderByCode=True), None) == {"code"}
    ref = ["o0", "o1", "o2"]
    assert hp._order_holds(_ft(keys=["o1", "o2"]), ref) == {"reference"}
    assert hp._order_holds(_ft(keys=["o2", "o1"]), ref) == set()
    prof = {"glyphOrder": ["reference"], "refOrder": ref}
    found = hp._check_glyph_tables(_ft(keys=["o2", "o1"]), prof)
    assert any("another order" in f["detail"] for f in found)


def test_undrawn_glyphs_must_be_ones_the_samples_had() -> None:
    ref: dict[str, Any] = {"reference": True, "sampleGlyphs": ["g1"]}
    assert hp._check_glyph_tables(_ft(unused=[0]), ref) == []
    found = hp._check_glyph_tables(_ft(unused=[1]), ref)
    assert [f["code"] for f in found] == ["FONT_GLYPH"]
    assert hp._check_glyph_tables(_ft(unused=[1], closure=[1]), ref) == []  # a GSUB closure glyph
    assert hp._check_glyph_tables(_ft(unused=[0, 0, 0]), ref) == []  # how many is free
    # a sample glyph stripped of its hinting (an outline entry, the sample's shape) is no new glyph
    ref["sampleOutlines"] = ["k2"]
    assert hp._check_glyph_tables(_ft(unused=[1], keys=["k1", "k2"]), ref) == []
    hinted = _ft(unused=[1], keys=["k1", "k2"], outlines=["o1", ""])  # a program the samples lack
    assert [f["code"] for f in hp._check_glyph_tables(hinted, ref)] == ["FONT_GLYPH"]


def test_glyph_tables_and_names_against_the_reference() -> None:
    ref = {"reference": True, "tableValues": ["v1"], "refNames": ["A", "B"], "refOrder": ["k1", "k2"]}
    assert hp._check_glyph_tables(_ft(keys=["k1", "k2"], tableValues=["v1"], postNames=["A", "B"]), ref) == []
    found = hp._check_glyph_tables(_ft(keys=["k1", "k2"], tableValues=["v2"], postNames=["A", "X"]), ref)
    assert sorted(f["detail"] for f in found) == [
        "/F 1 glyph names differ from the approved ones",
        "/F 1 glyph table values differ from the reference font",
    ]
    found = hp._check_glyph_tables(_ft(roundTripBad=["kern"]), {})
    assert [f["code"] for f in found] == ["FONT_TABLES"]


def test_a_kern_table_with_bytes_no_field_holds() -> None:
    tt: Any = TTFont(str(gg.REGULAR))
    keys = hf.glyph_details(tt)["keys"]
    assert hf.glyph_table_values(tt, keys)[1] == []
    data = tt["kern"].compile(tt) + b"\x13\x37" * 16
    t = DefaultTable("kern")
    t.data = data
    tt["kern"] = t
    t2: Any = TTFont(io.BytesIO(gg._bytes(tt)))
    assert hf.glyph_table_values(t2, keys)[1] == ["kern"]


def test_reencoded_glyph_bytes() -> None:
    ft = _ft(raw=["r1", "rX"], nonCanonical=[1])
    allowed = {"g1", "g2"}
    assert hp.reencoded(ft, {"raw": ["r1", "r2"], "canonical": False}, allowed) == 1
    assert hp.reencoded(ft, {"raw": ["r1", "r2"], "canonical": True}, allowed) == 1
    assert hp.reencoded(_ft(raw=["r1", "rX"]), {"raw": ["r1"], "canonical": True}, allowed) == 0


def test_a_stored_glyph_box_is_bound_apart_from_the_glyph() -> None:
    tt: Any = TTFont(str(gg.REGULAR))
    name = tt.getBestCmap()[0x220]  # stores a box other than its points'
    det = hf.glyph_details(tt, reference=True)
    i = tt.getGlyphID(name)
    tt.recalcBBoxes = True  # a writer that stores the points' box
    after = hf.glyph_details(TTFont(io.BytesIO(gg._bytes(tt))), reference=True)
    assert det["keys"][i] == after["keys"][i]  # the same glyph
    assert det["boxes"]
    assert after["boxes"] == []  # every box is now its points'


# ---------------------------------------------------------------- simple fonts and graphics state
def test_win_ansi_euro_and_symbol_codes_reach_their_glyphs() -> None:
    _, f = _facts(gg.winansi_doc(1))
    _, g = _facts(gg.symbol_doc(1))
    for facts in (f, g):
        (ft,) = facts["fonts"]
        assert set(ft.get("unused") or []) <= set(ft.get("closure") or [])  # ligatures only
        assert facts["glyphBindings"]


def test_the_font_is_restored_by_q_and_Q() -> None:
    _, f = _facts(gg.multifont_doc(1))
    for ft in f["fonts"]:
        assert set(ft.get("unused") or []) <= set(ft.get("closure") or [])


# ---------------------------------------------------------------- inline images
def test_inline_image_delimiter_and_comments() -> None:
    _, f = _facts(gg.inline_doc(3))
    (img,) = f["content"]["inlineImages"]
    assert img["exact"] is True
    body = b"BI /W 1 /H 1 /BPC 8 /CS /G ID %\xff\nEI\n"
    assert gaps.syntax_gaps(body, content=True)["commentBytes"] == 0
    assert gaps.syntax_gaps(body)["commentBytes"] > 0


def test_bytes_after_inline_zlib_data_are_critical() -> None:
    prof = hp.learn([_facts(gg.inline_doc(s)) for s in range(3)], None, KEY)
    data = gg.inline_doc(9)
    z = zlib.compress(bytes(64), 6)
    marker = b" ID "
    at = data.find(marker)
    assert at < 0  # the content stream is compressed: rebuild it with trailing bytes instead
    pdf = pikepdf.open(io.BytesIO(data))
    c = pdf.pages[0].Contents.read_bytes()
    start = c.index(marker) + len(marker)
    end = c.index(b"\nEI")
    pdf.pages[0].Contents.write(c[:start] + z + b"\x00\x01\x02" + c[end:])
    out = io.BytesIO()
    pdf.save(out, deterministic_id=True, compress_streams=True)
    found = _critical(out.getvalue(), prof)
    assert any(c == "FLATE_TRAILING" for c, _ in found), found


# ---------------------------------------------------------------- harmless metadata keys
def _meta_doc(seed: int, root: dict[str, Any] | None = None, info: dict[str, Any] | None = None) -> bytes:
    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.pages[0].Contents = pdf.make_stream(b"q Q\n")
    pdf.docinfo["/Producer"] = pikepdf.String("p")
    pdf.docinfo["/CreationDate"] = pikepdf.String(f"D:2026010{seed}")
    for k, v in (info or {}).items():
        pdf.docinfo[k] = v
    for k, v in (root or {}).items():
        pdf.Root[k] = v
    out = io.BytesIO()
    pdf.save(out, deterministic_id=True)
    return out.getvalue()


VIEWER = pikepdf.Dictionary(HideToolbar=True, Direction=pikepdf.Name.L2R, PrintPageRange=[1, 1])
LABELS = pikepdf.Dictionary(Nums=[0, pikepdf.Dictionary(S=pikepdf.Name.D, P=pikepdf.String("A-"), St=1)])


@pytest.mark.parametrize(
    ("root", "info"),
    [
        ({"/Lang": pikepdf.String("en-US")}, None),
        (None, {"/Keywords": pikepdf.String("inspection, report")}),
        (None, {"/Trapped": pikepdf.Name("/False")}),
        ({"/ViewerPreferences": VIEWER}, None),
        ({"/PageLabels": LABELS}, None),
        ({"/MarkInfo": pikepdf.Dictionary(Marked=True)}, None),
        (None, {"/Title": pikepdf.String("x" * 256)}),
    ],
)
def test_an_unseen_harmless_metadata_key_is_a_warning(root: Any, info: Any) -> None:
    prof = hp.learn([_facts(_meta_doc(i)) for i in range(4)], None, KEY)
    found = _codes(_meta_doc(5, root, info), prof)
    assert [c for c, _ in found] == ["UNSEEN_METADATA_KEY"], found
    prof["allowUnseenMetadataKeys"] = False
    assert any(c == "OBJECT_BUDGET" for c, _ in _codes(_meta_doc(5, root, info), prof))


@pytest.mark.parametrize(
    ("root", "info"),
    [
        (None, {"/Keywords": pikepdf.String(b"\x00\x01\x02binary")}),
        (None, {"/Keywords": pikepdf.String("x" * 257)}),
        ({"/Lang": pikepdf.String("en-" + "a" * 297)}, None),
        ({"/Lang": pikepdf.String("en US")}, None),
        (None, {"/Trapped": pikepdf.Name("/Maybe")}),
        ({"/OpenAction": pikepdf.Array([0, pikepdf.Name.Fit])}, None),
        ({"/ViewerPreferences": pikepdf.Dictionary(Foo=True)}, None),
        ({"/ViewerPreferences": pikepdf.Dictionary(PrintPageRange=list(range(18)))}, None),
        ({"/MarkInfo": pikepdf.Dictionary(Marked=1)}, None),
        ({"/PageLabels": pikepdf.Dictionary(Nums=[0, pikepdf.Dictionary(S=pikepdf.Name("/X"))])}, None),
    ],
)
def test_a_metadata_key_outside_its_rule_stays_critical(root: Any, info: Any) -> None:
    prof = hp.learn([_facts(_meta_doc(i)) for i in range(4)], None, KEY)
    found = _codes(_meta_doc(5, root, info), prof)
    assert "UNSEEN_METADATA_KEY" not in [c for c, _ in found]
    assert any(c == "OBJECT_BUDGET" for c, _ in found), found


def test_an_indirect_metadata_value_stays_critical() -> None:
    prof = hp.learn([_facts(_meta_doc(i)) for i in range(4)], None, KEY)
    pdf = pikepdf.open(io.BytesIO(_meta_doc(5)))
    pdf.Root.MarkInfo = pdf.make_indirect(pikepdf.Dictionary(Marked=True))
    out = io.BytesIO()
    pdf.save(out, deterministic_id=True)
    found = _codes(out.getvalue(), prof)
    assert "UNSEEN_METADATA_KEY" not in [c for c, _ in found]


@pytest.mark.parametrize("lang", ["en-GB", "de"])
def test_a_genuine_document_with_an_unseen_metadata_key_is_a_warning(
    corpus_today: dt.date, golden_engine: Engine, monkeypatch: pytest.MonkeyPatch, lang: str
) -> None:
    """The producer starts writing /Lang: QUARANTINE with a warning, not critical. (ReportLab
    always writes the Info keys, empty: for it a new /Keywords value is a changed pinned
    value, which stays critical; an unseen /Keywords is tested at the profile level.)"""
    values = fixtures.genuine_values(random.Random(4242), corpus_today)  # noqa: S311
    monkeypatch.setattr(rl_config, "documentLang", lang)
    data = fixtures.draw_template(values)
    v: Verdict = golden_engine.verify(
        data, expected=cast(Expected, fixtures.requested(values)), today=corpus_today
    )
    codes = collections.Counter(f["code"] for f in v["findings"])
    assert codes["UNSEEN_METADATA_KEY"] == 1, v["findings"]
    assert v["status"] == "QUARANTINE"
    assert v["signal"]["level"] == "warning", v["findings"]


def test_head_dates_of_stamping_samples_pin_created_only() -> None:
    """Samples that share created and differ in modified were stamped on save: created is
    pinned, modified may be any time from their earliest to now."""
    learned = hp._head_stamp({(100, 200), (100, 300)}, 3)
    assert learned == {"headCreated": 100, "headModifiedMin": 200}
    assert hp._head_stamp({(100, 200), (101, 300)}, 3) == {}
    assert hp._head_stamp({(100, 200), (100, 300)}, 2) == {}
    prof = {"fontStructure": learned}
    assert hp._head_dates_check(prof, "/F", [100, 250]) is None
    assert hp._head_dates_check(prof, "/F", [100, 199]) == "bad"
    assert hp._head_dates_check(prof, "/F", [101, 250]) == "bad"
    assert hp._head_dates_check(prof, "/F", [100, 1 << 40]) == "bad"


def test_a_later_modified_time_of_identical_samples_passes_only_for_a_fonttools_head() -> None:
    pinned = {"fontStructure": {"headDates": [[100, 200]]}}
    assert hp._head_dates_check(pinned, "/F", [100, 200]) is None
    assert hp._head_dates_check(pinned, "/F", [100, 201]) == "bad"
    pinned["fonts"] = {"/F": {"roundTrip": ["head"]}}
    assert hp._head_dates_check(pinned, "/F", [100, 201]) is None
    assert hp._head_dates_check(pinned, "/F", [100, 199]) == "bad"
    assert hp._head_dates_check(pinned, "/F", [99, 201]) == "bad"
    assert hp._head_dates_check({"fontStructure": {"headDates": []}}, "/F", [1, 2]) is None


def test_a_varying_instruction_outside_fields_over_its_size() -> None:
    """Over the samples' largest plus 64 bytes: critical for drawing or image instructions,
    a warning for text the template does not mark as a field (visible)."""
    cp = {"ops": ["Tj", "cm"], "sequences": ["s"], "templates": {"s": [{"max": 10}, {"max": 10}]}}

    def codes(cm: int, tj: int) -> list[str]:
        c = {
            "pages": [],
            "ops": ["Tj", "cm"],
            "sequence": "s",
            "instructions": [["h", cm, False, "cm"], ["h", tj, False, "Tj"]],
        }
        return [f["code"] for f in hp._check_content(c, cp)]

    assert codes(10, 10) == []
    assert codes(11, 10) == ["CONTENT_OPS"]
    assert codes(10, 11) == ["CONTENT_OPERANDS"]
