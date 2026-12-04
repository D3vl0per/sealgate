# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Profile version 8: operand arity, glyph records and programs, unverified glyph budget,
undrawn glyphs, cmap and post sizes, string classes and decimal places."""

from __future__ import annotations

import datetime as dt
import io
import random
import struct
from decimal import Decimal
from typing import Any

import pikepdf
import pytest
from fontTools.ttLib import TTFont
from sealgate.hardening import facts as hf
from sealgate.hardening import profile as hp
from sealgate.tools import fixtures as fx


# ---------------------------------------------------------------- operand arity
@pytest.mark.parametrize(
    ("op", "operands", "bad"),
    [
        ("Tj", [pikepdf.String(b"AB")], False),
        ("Tj", [pikepdf.String(b"AB"), 7], True),  # a number riding along with the text
        ("Tf", [pikepdf.Name("/F1"), 12], False),
        ("Tf", [12, pikepdf.Name("/F1")], True),
        ("re", [1, 2, 3, 4], False),
        ("re", [1, 2, 3], True),
        ("w", [Decimal("0.5")], False),
        ("w", [1, 2], True),
        ("sc", [1, 0, 0], False),
        ("sc", [1, 0, 0, 0, 0], True),
        ("scn", [pikepdf.Name("/P0")], False),
        ("TJ", [pikepdf.Array([pikepdf.String(b"AB"), -20, pikepdf.String(b"C")])], False),
        ("TJ", [pikepdf.Array([pikepdf.String(b"A"), 1, 2, 3])], True),  # more numbers than gaps
        ("TJ", [pikepdf.Array([pikepdf.String(b"A"), pikepdf.Name("/X")])], True),
        ("d", [pikepdf.Array([3, 1]), 0], False),
        ("BDC", [pikepdf.Name("/Span"), pikepdf.Dictionary()], False),
        ("BDC", [pikepdf.Name("/Span")], True),
    ],
)
def test_operands_misfit(op, operands, bad) -> None:
    assert hf.operands_misfit(op, operands, pikepdf) is bad


# ---------------------------------------------------------------- glyph records and programs
def test_program_ok_accepts_real_programs_and_rejects_random_bytes() -> None:
    tt: Any = TTFont(fx.find_font())
    progs = [tt.reader["fpgm"], tt.reader["prep"]]
    assert all(hf.program_ok(p) for p in progs)
    assert hf.program_ok(b"")
    assert not hf.program_ok(b"\x40\x05\x01")  # NPUSHB of 5 bytes with 1 left
    assert not hf.program_ok(b"\x28")  # an undefined opcode
    # pushes dropped at once carry data and do nothing
    assert not hf.program_ok(b"\x40\x03abc\x21\x21\x21")  # NPUSHB 3, POP x 3
    assert not hf.program_ok(b"\xb1xy\x22")  # PUSHB 2, CLEAR
    assert hf.program_ok(b"\xb0\x01\x2e")  # PUSHB 1, MDAP: the pushed value is used
    # font programs pop pushed values inside function definitions: allowed there
    assert hf.program_ok(b"\xb1xy\x21", glyph=False)


def _simple_glyph(prog: bytes = b"") -> bytes:
    # one contour, three on-curve points, header box (0, 0, 10, 10)
    return (
        struct.pack(">hhhhh", 1, 0, 0, 10, 10)
        + struct.pack(">H", 2)
        + struct.pack(">H", len(prog))
        + prog
        + bytes([0x37, 0x27, 0x15])  # x/y short flags
        + bytes([10, 0])  # x: +10, same, -10 ... kept simple
        + bytes([10, 10])
    )


def test_strip_instructions_keeps_every_other_byte() -> None:
    rec = _simple_glyph(b"\xb0\x01")
    out = hf.strip_instructions(rec)
    assert out == _simple_glyph()
    assert hf.strip_instructions(out) == out


def test_glyph_record_zeroes_component_indexes() -> None:
    comp = struct.pack(">hhhhh", -1, 0, 0, 10, 10) + struct.pack(">HHbb", 0x0002, 7, 0, 0)
    rec, ok = hf.glyph_record(comp + b"\0\0")
    assert ok
    assert rec == struct.pack(">hhhhh", -1, 0, 0, 10, 10) + struct.pack(">HHbb", 0x0002, 0, 0, 0)


# ---------------------------------------------------------------- unverified glyph budget
_GM = {"points": 40, "contours": 3, "instructions": 100, "bytes": 200}


def _ft(stats):
    return {"glyphStats": stats}


def test_unverified_overrun() -> None:
    # learned maxima above the fixed floors (128 points, 512 B program, 8 contours, 128 B mean program)
    gm = _GM | {"points": 200, "instructions": 400, "instructionsMean": 160}
    ref = {"glyphMax": gm}
    ok = [[30, 2, 50, 150, 0]]
    assert hp.unverified_overrun(_ft(ok), ref, [0], [], {"Z"}) == []
    assert hp.unverified_overrun(_ft(ok * 2), ref, [0, 1], [], {"Z"})  # 2 glyphs, 1 new character
    assert hp.unverified_overrun(_ft([[251, 2, 50, 150, 0]]), ref, [0], [], {"Z"})  # points over 1.25x
    assert hp.unverified_overrun(
        _ft([[30, 9, 50, 150, 0]]), ref, [0], [], {"Z"}
    )  # contours (over the floor of 8)
    assert hp.unverified_overrun(_ft([[30, 2, 513, 150, 0]]), ref, [0], [], {"Z"})  # program over 512
    assert hp.unverified_overrun(_ft([[30, 2, 50, 150, 1]]), ref, [0], [], {"Z"})  # outside the box
    assert hp.unverified_overrun(_ft([[30, 2, 50, 401, 0]]), ref, [0], [], {"Z"})  # bytes over 2x
    # the samples' maxp limits raise the point and contour bounds
    big = {"glyphMax": gm | {"maxpPoints": 400, "maxpContours": 9}}
    assert hp.unverified_overrun(_ft([[390, 8, 50, 150, 0]]), big, [0], [], {"Z"}) == []
    # small samples: the floors
    tiny = {"glyphMax": _GM | {"points": 10, "instructions": 20, "instructionsMean": 10}}
    assert hp.unverified_overrun(_ft([[128, 2, 512, 150, 0]]), tiny, [0], [], {"Z"}) == []
    assert hp.unverified_overrun(_ft([[129, 2, 50, 150, 0]]), tiny, [0], [], {"Z"})
    assert hp.unverified_overrun(_ft([[30, 2, 513, 150, 0]]), tiny, [0], [], {"Z"})
    # one glyph may reach the largest program, the others the mean
    pair = [[30, 2, 512, 150, 0], [30, 2, 160, 150, 0]]  # the largest program: the floor of 512
    assert hp.unverified_overrun(_ft(pair), ref, [0, 1], [], {"Y", "Z"}) == []
    pair[1][2] = 161
    assert hp.unverified_overrun(_ft(pair), ref, [0, 1], [], {"Y", "Z"})


# ---------------------------------------------------------------- cmap and post sizes
def _cmap6(extra_length: int = 0, tail: bytes = b"") -> bytes:
    sub = struct.pack(">HHHHH", 6, 10 + 2 * 3 + extra_length, 0, 32, 3) + struct.pack(">HHH", 1, 2, 3)
    return struct.pack(">HH", 0, 1) + struct.pack(">HHI", 1, 0, 12) + sub + tail


def test_cmap_subtable_length_must_be_its_format_size() -> None:
    assert hf.table_unused("cmap", _cmap6(), 4) == 0
    assert hf.table_unused("cmap", _cmap6(132, b"\0" * 132), 4) == -1
    unknown = struct.pack(">HH", 0, 1) + struct.pack(">HHI", 1, 0, 12) + struct.pack(">HH", 99, 4)
    assert hf.table_unused("cmap", unknown, 4) == -1


def test_cmap_of_the_reference_font_fits() -> None:
    tt: Any = TTFont(fx.find_font())
    assert hf.table_unused("cmap", tt.reader["cmap"], tt["maxp"].numGlyphs) == 0


def _post2(names: list[int], strings: list[bytes]) -> bytes:
    head = struct.pack(">I", 0x00020000) + b"\0" * 28
    body = struct.pack(">H", len(names)) + b"".join(struct.pack(">H", n) for n in names)
    return head + body + b"".join(bytes([len(s)]) + s for s in strings)


def test_post_names_are_consumed_exactly() -> None:
    assert hf.table_unused("post", _post2([0, 258], [b"a1"]), 2) == 0
    assert hf.table_unused("post", _post2([0, 258], [b"a1", b"payload"]), 2) != 0
    assert hf.table_unused("post", _post2([0, 259], [b"a1", b"a2"]), 2) == -1


# ---------------------------------------------------------------- undrawn glyphs
def test_unused_glyphs_follow_the_shown_text() -> None:
    data = fx.draw_template(fx.genuine_values(random.Random(1), dt.date(2026, 1, 1)))  # noqa: S311
    with pikepdf.open(io.BytesIO(data)) as pdf:
        un = hf.unused_glyphs(pdf, pikepdf)
    ((n, size, idx, *_),) = un.values()
    # ReportLab keeps the printable ASCII glyphs; the text draws only some of them
    assert 0 < n == len([i for i in idx if i]) and size > 0


def test_an_undrawn_glyph_with_unused_count_zero_is_reported() -> None:
    prof = {"unusedGlyphsMax": [0, 0]}
    found = hp._check_font_programs({"fonts": [], "unusedGlyphs": {"5": [1, 400]}}, prof)
    assert any(f["code"] == "FONT_TABLES" for f in found)
    assert not hp._check_font_programs({"fonts": [], "unusedGlyphs": {"5": [0, 0]}}, prof)


# ---------------------------------------------------------------- strings and numbers
@pytest.mark.parametrize(
    ("raw", "cls"),
    [
        (b"Plain", hf.CS_ASCII),
        ("François".encode("latin-1"), hf.CS_PDFDOC),
        (b"\xfe\xff" + "Łódź".encode("utf-16-be"), hf.CS_UTF16),
        (b"\xfe\xff\xd8\x00", hf.CS_BINARY),  # an unpaired surrogate
        (b"A\x01B", hf.CS_BINARY),  # a control character
        (b"\xfe\xff" + "A\x02".encode("utf-16-be"), hf.CS_BINARY),
    ],
)
def test_charset_class(raw, cls) -> None:
    assert hf.charset_class(raw) == cls


def test_text_classes_nest_for_variable_strings() -> None:
    allowed = hp._charset_allowed(hf.CS_ASCII)
    assert hf.CS_PDFDOC & allowed and hf.CS_UTF16 & allowed
    assert not hf.CS_BINARY & allowed
