# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Profile version 10: every byte accounting table has a checker, instruction operands in
field blocks and forms, OS/2 and name, canonical glyph names, the exact end of every inline
filter, decimal places, layout tables, the new glyph budget, dates against the verify date,
ToUnicode entries, FontDescriptor values, xref streams and signed attributes."""

from __future__ import annotations

import base64
import datetime as dt
import io
import re
import zlib
from typing import Any

import genuine_gen as gg
import pikepdf
import pytest
from fontTools.ttLib import TTFont
from PIL import Image
from sealgate.hardening import facts as hf
from sealgate.hardening import profile as hp
from sealgate.signals import CATEGORY
from test_hidden_data import _lzw_encode

KEY = b"k" * 32
DEVIATION = CATEGORY["profile_deviation"]


def _facts(data: bytes) -> tuple[bytes, dict[str, Any]]:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        return data, hf.collect(pdf, pikepdf, data)


def _codes(data: bytes, prof: dict[str, Any], today: dt.date | None = None) -> list[tuple[str, str]]:
    d, f = _facts(data)
    return [(x["code"], x["detail"]) for x in hp.check(d, f, prof, KEY, today)]


def _critical(data: bytes, prof: dict[str, Any]) -> list[tuple[str, str]]:
    return [(c, x) for c, x in _codes(data, prof) if c not in DEVIATION]


# ---------------------------------------------------------------- tables with a checker
_VHEA = (
    '<vhea><tableVersion value="0x00011000"/><ascent value="500"/><descent value="-500"/>'
    '<lineGap value="0"/><advanceHeightMax value="1000"/><minTopSideBearing value="0"/>'
    '<minBottomSideBearing value="0"/><yMaxExtent value="1000"/><caretSlopeRise value="0"/>'
    '<caretSlopeRun value="1"/><caretOffset value="0"/><reserved1 value="0"/><reserved2 value="0"/>'
    '<reserved3 value="0"/><reserved4 value="0"/><metricDataFormat value="0"/>'
    '<numberOfVMetrics value="3"/></vhea>'
)


def _table_xml(tag: str, order: list[str], v: int) -> str:
    return {
        "hdmx": "<hdmx><hdmxData>\nppem: 12;\n"
        + "".join(f"{g}: {v};\n" for g in order)
        + "</hdmxData></hdmx>",
        "LTSH": '<LTSH><version value="0"/>'
        + "".join(f'<yPel name="{g}" value="{v}"/>' for g in order)
        + "</LTSH>",
        "vmtx": _VHEA
        + "<vmtx>"
        + "".join(f'<mtx name="{g}" height="1000" tsb="{v}"/>' for g in order)
        + "</vmtx>",
        "kern": '<kern><version value="0"/><kernsubtable coverage="1" format="0">'
        f'<pair l="A" r="B" v="-{v}"/></kernsubtable></kern>',
        "VDMX": '<VDMX><version value="1"/><ratRanges><ratRange bCharSet="1" xRatio="1" yStartRatio="1" '
        'yEndRatio="1" groupIndex="0"/></ratRanges><groups><group index="0">'
        f'<record yPelHeight="8" yMax="{v}" yMin="-2"/></group></groups></VDMX>',
    }[tag]


def _with_table(tag: str, v: int) -> Any:
    tt = gg.subset_font(gg.REGULAR, "AB")
    tt.importXML(
        io.StringIO('<?xml version="1.0"?><ttFont>' + _table_xml(tag, tt.getGlyphOrder(), v) + "</ttFont>")
    )
    b = io.BytesIO()
    tt.save(b)
    return TTFont(io.BytesIO(b.getvalue()))


@pytest.mark.parametrize("tag", hf.EXTRA_GLYPH_TABLES)
def test_every_byte_accounting_table_has_a_checker(tag: str) -> None:
    """Each table the byte accounting lists as hashed per value: a changed value changes
    what the profile compares (VDMX included)."""
    seen = []
    for v in (7, 9):
        tt = _with_table(tag, v)
        keys = hf.glyph_details(tt)["keys"]
        seen.append(sorted(hf.glyph_table_values(tt, keys)[0]))
    assert seen[0] and seen[0] != seen[1]


# ---------------------------------------------------------------- instruction frames
def _rename_font(data: bytes, old: bytes, new: bytes) -> bytes:
    pdf = pikepdf.open(io.BytesIO(data))
    page = pdf.pages[0]
    body = b"".join(
        s.read_bytes()
        for s in ([page.Contents] if isinstance(page.Contents, pikepdf.Stream) else page.Contents)
    )
    page.Contents = pdf.make_stream(body.replace(old, new))
    out = io.BytesIO()
    pdf.save(out)
    return out.getvalue()


def _page_body(data: bytes) -> bytes:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        c = pdf.pages[0].Contents
        return b"".join(x.read_bytes() for x in ([c] if isinstance(c, pikepdf.Stream) else c))


def test_a_font_name_operand_must_be_the_samples_resource() -> None:
    prof = hp.learn([_facts(gg.winansi_doc(s)) for s in range(3)], None, KEY)
    d = gg.winansi_doc(7)
    m = re.search(rb"/(\w+) [\d.]+ Tf", _page_body(d))
    assert m is not None
    assert _critical(d, prof) == []
    for new in (b"Zq", b"X" * 64):
        found = _critical(_rename_font(d, b"/" + m.group(1) + b" ", b"/" + new + b" "), prof)
        assert any(c == "CONTENT_OPS" and "operands" in x for c, x in found), found


def test_frame_template_and_off() -> None:
    n = lambda h, i=1, d=0, z=0: ["n", h, i, d, z]  # noqa: E731
    nm = lambda h, ok=True: ["N", h, 2, ok]  # noqa: E731
    tf = hp.frame_template([[nm("a"), n("x")], [nm("a"), n("x")], [nm("a"), n("x")]], 3)
    assert tf == [["N", ["a"]], ["=", "x", 1, 0, -1]]  # -1: every sample had 0 places
    assert hp.frame_off(tf, [nm("a"), n("x")]) == (False, False)
    assert hp.frame_off(tf, [nm("a"), n("y")]) == (False, True)  # another value, same digits
    assert hp.frame_off(tf, [nm("a"), n("y", 3)]) == (True, False)  # more digits
    assert hp.frame_off(tf, [nm("b"), n("x")]) == (True, False)  # another name
    assert hp.frame_off(tf, [n("x"), n("x")]) == (True, False)  # another kind
    # several resource names at a position: any resource of the category, no longer
    tr = hp.frame_template([[nm("a")], [nm("b")]], 2)
    assert tr == [["R", 2]]
    assert hp.frame_off(tr, [nm("c")]) == (False, False)
    assert hp.frame_off(tr, [nm("c", False)]) == (True, False)
    assert hp.frame_off(tr, [["N", "c", 9, True]]) == (True, False)
    assert hp.frame_template([None, None], 2) is None  # shown text: field data


def test_text_showing_instructions_have_no_frame() -> None:
    assert hf.instruction_frame("Tj", [pikepdf.String("x")], None, pikepdf) is None
    fr = hf.instruction_frame(
        "Tf", [pikepdf.Name("/F1"), 12], pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=1)), pikepdf
    )
    assert fr is not None and fr[0][3] is True and fr[1][0] == "n"


# ---------------------------------------------------------------- OS/2, name, glyph names
def _type0(edit: Any = None, seed: int = 7) -> bytes:
    return gg.type0_doc(seed, edit=edit)


@pytest.fixture(scope="module")
def type0_profile() -> dict[str, Any]:
    refs = {"/DejaVuSans": hf.reference_glyphs(gg.REGULAR)}
    return hp.learn([_facts(gg.type0_doc(s)) for s in range(4)], refs, KEY)


def _set(table: str, field: str, value: Any) -> Any:
    def edit(tt: Any) -> None:
        setattr(tt[table], field, value)

    return edit


def test_os2_fields_are_pinned_or_derived(type0_profile: dict[str, Any]) -> None:
    assert _critical(_type0(), type0_profile) == []
    found = _critical(_type0(_set("OS/2", "achVendID", "ZZZZ")), type0_profile)
    assert any(c == "FONT_TABLES" for c, _ in found), found
    found = _critical(_type0(_set("OS/2", "ulUnicodeRange3", 0x7FFFFFFF)), type0_profile)
    assert any(c == "FONT_TABLES" for c, _ in found), found


def test_a_name_record_the_reference_lacks_is_critical(type0_profile: dict[str, Any]) -> None:
    def edit(tt: Any) -> None:
        tt["name"].setName("payload payload payload", 200, 3, 1, 0x409)

    found = _critical(_type0(edit), type0_profile)
    assert any(c == "FONT_TABLES" and "name records" in x for c, x in found), found


def test_glyph_names_are_canonical() -> None:
    assert hf.canonical_name("fi") and hf.canonical_name("uni0041") and hf.canonical_name("f_f_i")
    assert not hf.canonical_name("A.payloadpayload") and not hf.canonical_name("zzzzqq")
    tt = gg.subset_font(gg.REGULAR, "AB")
    assert hf.odd_names(tt) == []
    order = tt.getGlyphOrder()
    tt.setGlyphOrder([order[0], "uni0042", order[2]])  # A named as B
    for sub in tt["cmap"].tables:
        sub.cmap = {cp: "uni0042" if n == "A" else n for cp, n in sub.cmap.items()}
    assert hf.odd_names(tt) == [1]


# ---------------------------------------------------------------- inline images
def _inline_exact(abbrev: bytes, data: bytes) -> Any:
    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.pages[0].Contents = pdf.make_stream(
        b"q 2 0 0 1 0 0 cm\nBI /W 2 /H 1 /BPC 8 /CS /G /F " + abbrev + b" ID " + data + b"\nEI\nQ\n"
    )
    out = io.BytesIO()
    pdf.save(out)
    ims = _facts(out.getvalue())[1]["content"]["inlineImages"]
    assert len(ims) == 1, ims
    return ims[0].get("exact")


def _jpeg() -> bytes:
    b = io.BytesIO()
    Image.new("L", (2, 1), 128).save(b, "JPEG")
    return b.getvalue()


def _inline_data(flt: str) -> tuple[bytes, bytes] | None:
    return {
        "/ASCII85Decode": (b"/A85", base64.a85encode(b"AB") + b"~>"),
        "/ASCIIHexDecode": (b"/AHx", b"4142>"),
        "/FlateDecode": (b"/Fl", zlib.compress(b"AB")),
        "/RunLengthDecode": (b"/RL", b"\x01AB\x80"),
        "/LZWDecode": (b"/LZW", _lzw_encode(b"AB")),
        "/DCTDecode": (b"/DCT", _jpeg()),
    }.get(flt)


@pytest.mark.parametrize("flt", sorted(hf.INLINE_FILTER_END))
def test_every_inline_filter_has_an_exact_end(flt: str) -> None:
    """Every supported filter: its data ends exactly, and bytes after the end never do."""
    got = _inline_data(flt)
    if got is None:  # no end rule: refused whatever the data
        assert "refused" in hf.INLINE_FILTER_END[flt]
        assert _inline_exact(b"/CCF", b"\x00\x01") is False
        return
    abbrev, data = got
    assert _inline_exact(abbrev, data) is True
    assert _inline_exact(abbrev, data + b"PAYLOAD" * 60) is False


# ---------------------------------------------------------------- new glyph budget
def test_the_new_glyph_budget_has_floors() -> None:
    ref = {
        "glyphMax": {"points": 10, "contours": 1, "instructions": 20, "bytes": 100, "instructionsMean": 10}
    }
    stats = [[0, 0, 0, 0, 0], [100, 1, 200, 150, 0]]
    ft = {"glyphStats": stats}
    assert hp.unverified_overrun(ft, ref, [1], [], {"x"}) == []
    stats[1] = [200, 1, 300, 150, 0]
    assert hp.unverified_overrun(ft, ref, [1], [], {"x"})


# ---------------------------------------------------------------- dates
def test_document_dates_lie_between_the_samples_and_the_verify_date() -> None:
    def doc(date: str) -> bytes:
        pdf = pikepdf.new()
        pdf.add_blank_page()
        pdf.pages[0].Contents = pdf.make_stream(b"q Q\n")
        pdf.docinfo["/CreationDate"] = pikepdf.String(date)
        out = io.BytesIO()
        pdf.save(out)
        return out.getvalue()

    prof = hp.learn([_facts(doc(f"D:202401{d:02d}120000Z")) for d in (3, 5, 9)], None, KEY)
    today = dt.date(2024, 3, 1)
    assert _codes(doc("D:20240215120000Z"), prof, today) == []
    for bad in ("D:20221215120000Z", "D:20240402120000Z"):
        found = _codes(doc(bad), prof, today)
        assert any("window" in x for _, x in found), (bad, found)
    assert hf.pdf_date_epoch(b"D:20240101000000+01'00'") == hf.pdf_date_epoch(b"D:20231231230000Z")


# ---------------------------------------------------------------- ToUnicode
def test_tounicode_entry_counts_and_duplicates() -> None:
    good = (
        b"2 beginbfchar\n<01> <0041>\n<02> <0042>\nendbfchar\n1 beginbfrange\n<03> <05> <0043>\nendbfrange\n"
    )
    assert hf.tounicode_entries_bad(good) == 0
    assert hf.tounicode_entries_bad(good.replace(b"2 beginbfchar", b"3 beginbfchar")) == 1
    assert hf.tounicode_entries_bad(good.replace(b"<02> <0042>", b"<04> <0042>")) == 1
    space = b"1 begincodespacerange\n<00> <FF>\nendcodespacerange\n"
    assert hf.tounicode_entries_bad(space + good) == 0
    assert hf.tounicode_entries_bad(space.replace(b"1 begin", b"2 begin") + good) == 1


# ---------------------------------------------------------------- font descriptors
def test_descriptor_values_follow_the_program() -> None:
    docs = [_facts(gg.winansi_doc(s)) for s in range(3)]
    prof = hp.learn(docs, None, KEY)
    fam = next(iter(prof["fonts"].values()))
    assert "/Ascent" in fam["descriptorDerived"]
    pdf = pikepdf.open(io.BytesIO(gg.winansi_doc(7)))
    for o in pdf.objects:
        if isinstance(o, pikepdf.Dictionary) and "/FontFile2" in o:
            o.Ascent = int(o.Ascent) + 37
    out = io.BytesIO()
    pdf.save(out)
    found = _critical(out.getvalue(), prof)
    assert any(c == "FONT_TABLES" and "descriptor" in x for c, x in found), found


# ---------------------------------------------------------------- sfnt directory
def test_sfnt_search_fields_follow_the_table_count() -> None:
    tt = gg.subset_font(gg.REGULAR, "AB")
    b = io.BytesIO()
    tt.save(b)
    raw = bytearray(b.getvalue())
    assert hf.sfnt_structure(bytes(raw), TTFont(io.BytesIO(bytes(raw))))["dirBad"] == 0
    raw[7] ^= 1
    assert hf.sfnt_structure(bytes(raw), TTFont(io.BytesIO(bytes(raw))))["dirBad"] == 1


# ---------------------------------------------------------------- xref streams
def test_xref_stream_row_filters_are_the_producers() -> None:
    def doc(seed: int) -> bytes:
        pdf = pikepdf.new()
        pdf.add_blank_page()
        pdf.pages[0].Contents = pdf.make_stream(b"q Q\n%d 0 0 1 0 0 cm\n" % seed)
        out = io.BytesIO()
        pdf.save(out, object_stream_mode=pikepdf.ObjectStreamMode.generate)
        return out.getvalue()

    d = doc(1)
    x = _facts(d)[1]["xrefStreams"]
    assert x["objstmIndexBad"] == 0 and x["predictors"] and x["rowTypes"]


# ---------------------------------------------------------------- earlier false positives
def test_hmetrics_may_be_the_glyph_count_or_compacted() -> None:
    derived = {"hhea.numberOfHMetrics": 5, "maxp.numGlyphs": 9}
    assert hp._derived_eq("hhea.numberOfHMetrics", 5, derived)
    assert hp._derived_eq("hhea.numberOfHMetrics", 9, derived)
    assert not hp._derived_eq("hhea.numberOfHMetrics", 7, derived)


def test_raw_inline_data_ending_in_a_carriage_return() -> None:
    """A raw image whose last pixel is 0x0D before the newline that precedes EI."""
    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.pages[0].Contents = pdf.make_stream(b"q 2 0 0 1 0 0 cm\nBI /W 2 /H 1 /BPC 8 /CS /G ID A\r\nEI\nQ\n")
    out = io.BytesIO()
    pdf.save(out)
    ims = _facts(out.getvalue())[1]["content"]["inlineImages"]
    assert ims[0].get("exact") is True, ims
