# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Hardening profile: learn from genuine samples, check genuine and targeted mutations."""

import base64
import io
import json
import random
import re
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pikepdf
import pytest
from fontTools.ttLib import TTFont
from PIL import Image
from sealgate import worker
from sealgate.checks.intake import eof_positions
from sealgate.hardening import ProfileKeyError, check, learn, load_key
from sealgate.hardening import facts as hf
from sealgate.hardening import profile as hp
from sealgate.sandbox import run_worker
from sealgate.settings import SandboxLimits
from sealgate.tools import fixtures as fx
from sealgate.tools.mutate import restore_comments

KEY = bytes(range(32))
TRAIN = 10
RECTS = [{"name": n, "rect": [x, y, 500, 40]} for n, _, x, y in fx.FIELDS]
JUNK_LEN = 600


def facts_of(data: bytes) -> dict[str, Any]:
    result = run_worker(data, {"fields": RECTS}, SandboxLimits())
    assert result["ok"] is True
    return result["hardening"]


def codes(data: bytes, prof: dict[str, Any], key: bytes = KEY) -> set[str]:
    return {f["code"] for f in check(data, facts_of(data), prof, key)}


@pytest.fixture(scope="module")
def genuine(corpus: Path) -> list[bytes]:
    manifest = json.loads((corpus / "manifest.json").read_text())
    files = [e["id"] for e in manifest["fixtures"] if e["cls"] == "genuine" and e["layout"] == "v1"]
    return [(corpus / f).read_bytes() for f in files]


@pytest.fixture(scope="module")
def profile(genuine: list[bytes]) -> dict[str, Any]:
    samples = [(d, facts_of(d)) for d in genuine[:TRAIN]]
    ref = {"/DejaVuSans": hf.reference_glyphs(fx.find_font())}
    return learn(samples, ref, KEY)


@pytest.fixture(scope="module")
def base(genuine: list[bytes]) -> bytes:
    return genuine[TRAIN]  # not part of the training samples


# ---------------------------------------------------------------- mutation helpers
def _junk(n: int, seed: int = 7) -> bytes:
    rng = random.Random(seed)  # noqa: S311
    return bytes(rng.getrandbits(8) for _ in range(n))


def _save(pdf: pikepdf.Pdf) -> bytes:
    """Faithful rewrite: keep stream encodings, so only the mutation changes bytes."""
    out = io.BytesIO()
    pdf.save(out, stream_decode_level=pikepdf.StreamDecodeLevel.none, compress_streams=False)
    return out.getvalue()


def _rewrite(stream: Any, data: bytes) -> None:
    stream.write(zlib.compress(data), filter=pikepdf.Name.FlateDecode)


def _font_stream(pdf: pikepdf.Pdf) -> Any:
    for o in pdf.objects:
        if isinstance(o, pikepdf.Dictionary) and o.get("/Type") == "/FontDescriptor" and "/FontFile2" in o:
            return o.FontFile2
    raise AssertionError("no font program")


def _contents(pdf: pikepdf.Pdf) -> Any:
    c = pdf.pages[0].obj.Contents
    return c if isinstance(c, pikepdf.Stream) else c[0]


def mut(base: bytes, edit: Callable[[pikepdf.Pdf], None]) -> bytes:
    """The edit, saved by qpdf, with the producer's comments put back."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        edit(pdf)
        return restore_comments(base, _save(pdf))


def _font_swap(pdf: pikepdf.Pdf) -> None:
    fs = _font_stream(pdf)
    _rewrite(fs, _junk(4000))
    fs.Length1 = 4000


def _inline_image(pdf: pikepdf.Pdf) -> None:
    cs = _contents(pdf)
    blob = _junk(JUNK_LEN).replace(b"EI", b"E_")
    body = b"\nq 10 0 0 10 0 0 cm BI /W 8 /H 8 /CS /G /BPC 8 /F /DCT ID " + blob + b" EI Q\n"
    _rewrite(cs, cs.read_bytes() + body)


def _extra_stream(pdf: pikepdf.Pdf) -> None:
    page = pdf.pages[0].obj
    extra = pdf.make_stream(b"q 1 0 0 1 0 0 cm " + b"0 0 m 1 1 l S " * 2000 + b"Q")
    page.Contents = pikepdf.Array([page.Contents, extra])


def _tounicode_binary(pdf: pikepdf.Pdf) -> None:
    for o in pdf.objects:
        if isinstance(o, pikepdf.Dictionary) and isinstance(o.get("/ToUnicode"), pikepdf.Stream):
            _rewrite(o.ToUnicode, _junk(len(o.ToUnicode.read_bytes())))
            return
    raise AssertionError("no ToUnicode map")


def _numeric_operand(pdf: pikepdf.Pdf) -> None:
    cs = _contents(pdf)
    data = cs.read_bytes()
    m = re.search(rb"(\d+) (\d+) Tm", data)
    assert m
    _rewrite(cs, data[: m.start(1)] + m.group(1) + b".000137" + data[m.end(1) :])


def _empty_text_run(pdf: pikepdf.Pdf) -> None:
    cs = _contents(pdf)
    _rewrite(cs, cs.read_bytes() + b"\nBT /F1 1 Tf () Tj ET\n")


def _table_range(ttf: bytearray, tag: bytes) -> tuple[int, int]:
    for i in range(int.from_bytes(ttf[4:6], "big")):
        rec = 12 + 16 * i
        if bytes(ttf[rec : rec + 4]) == tag:
            return int.from_bytes(ttf[rec + 8 : rec + 12], "big"), int.from_bytes(
                ttf[rec + 12 : rec + 16], "big"
            )
    raise KeyError(tag)


def _patch_font(base: bytes, patch: Callable[[bytearray], None]) -> bytes:
    def edit(pdf: pikepdf.Pdf) -> None:
        fs = _font_stream(pdf)
        ttf = bytearray(fs.read_bytes())
        patch(ttf)
        _rewrite(fs, bytes(ttf))

    return mut(base, edit)


def _post_tamper(ttf: bytearray) -> None:
    off, _ = _table_range(ttf, b"post")
    ttf[off + 4 : off + 8] = (-12 << 16).to_bytes(4, "big", signed=True)


def _glyph_program(ttf: bytearray) -> None:
    tt = TTFont(io.BytesIO(bytes(ttf)))
    goff, _ = _table_range(ttf, b"glyf")
    loca = tt["loca"]
    for gid, name in enumerate(tt.getGlyphOrder()):
        g = tt["glyf"][name]
        prog = getattr(g, "program", None)
        if g.numberOfContours > 0 and prog is not None and len(prog.getBytecode()) > 4:
            at = goff + loca[gid] + 10 + 2 * g.numberOfContours
            ilen = int.from_bytes(ttf[at : at + 2], "big")
            ttf[at + 2 + ilen - 1] ^= 0x01
            return
    raise AssertionError("no hinted glyph")


def _incremental(base: bytes, body: bytes, dict_extra: str = "") -> bytes:
    """Append a revision holding one new object (number = old /Size)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        root, size = pdf.Root.objgen[0], int(pdf.trailer.Size)
    prev = int(base[base.rfind(b"startxref") :].split()[1])
    out = bytearray(base)
    off = len(out)
    out += f"{size} 0 obj\n<< /Length {len(body)} /Filter [/FlateDecode]{dict_extra} >>\nstream\n".encode()
    out += body + b"\nendstream\nendobj\n"
    xref = len(out)
    out += f"xref\n0 1\n0000000000 65535 f \n{size} 1\n{off:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {size + 1} /Root {root} 0 R /Prev {prev} >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return bytes(out)


# ---------------------------------------------------------------- genuine and mutations
def test_genuine_files_have_no_findings(profile: dict[str, Any], genuine: list[bytes]) -> None:
    for d in genuine[TRAIN : TRAIN + 4]:
        assert codes(d, profile) == set()


def test_control_rewrite_is_another_writer(profile: dict[str, Any], base: bytes) -> None:
    """A resave by another writer (qpdf), with the producer's comments put back, changes no
    value but every separator: only the separator spelling finding."""
    data = mut(base, lambda pdf: None)
    assert data != base
    found = check(data, facts_of(data), profile, KEY)
    assert [f["code"] for f in found] == ["GAP_BYTES"]
    assert "separator spellings" in found[0]["detail"]


@pytest.mark.parametrize(
    ("edit", "expected"),
    [
        (_font_swap, "FONT_ERROR"),
        (_inline_image, "CONTENT_OPS"),
        (_extra_stream, "CONTENT_LAYOUT"),
        (_tounicode_binary, "RESOURCE_UNKNOWN"),
        (_numeric_operand, "CONTENT_OPS"),
        (_empty_text_run, "CONTENT_SEQUENCE"),
    ],
)
def test_content_and_resource_mutations(
    profile: dict[str, Any], base: bytes, edit: Callable[[pikepdf.Pdf], None], expected: str
) -> None:
    assert expected in codes(mut(base, edit), profile)


@pytest.mark.parametrize(
    ("patch", "expected"), [(_glyph_program, "FONT_GLYPH"), (_post_tamper, "FONT_TABLES")]
)
def test_font_patches(
    profile: dict[str, Any], base: bytes, patch: Callable[[bytearray], None], expected: str
) -> None:
    assert expected in codes(_patch_font(base, patch), profile)


def test_incremental_orphan_stream(profile: dict[str, Any], base: bytes) -> None:
    got = codes(_incremental(base, zlib.compress(_junk(5000))), profile)
    assert {"EOF_COUNT", "OBJECT_BUDGET", "UNREFERENCED_OBJECT", "RESOURCE_COUNT"} <= got


def test_incremental_stream_swap(profile: dict[str, Any], base: bytes) -> None:
    with pikepdf.open(io.BytesIO(base)) as pdf:
        num = _contents(pdf).objgen[0]
        root, size = pdf.Root.objgen[0], int(pdf.trailer.Size)
        body = _contents(pdf).read_bytes() + b"\nq BI /W 4 /H 4 /CS /G /BPC 8 /F /JPX ID abcd EI Q\n"
    prev = int(base[base.rfind(b"startxref") :].split()[1])
    comp = zlib.compress(body)
    out = bytearray(base)
    off = len(out)
    out += f"{num} 0 obj\n<< /Length {len(comp)} /Filter /FlateDecode >>\nstream\n".encode() + comp
    out += b"\nendstream\nendobj\n"
    xref = len(out)
    out += f"xref\n0 1\n0000000000 65535 f \n{num} 1\n{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {size} /Root {root} 0 R /Prev {prev} >>\nstartxref\n{xref}\n%%EOF\n".encode()
    assert "EOF_COUNT" in codes(bytes(out), profile)


@pytest.mark.parametrize("tail", [b"AB", b" " * 1000, b"\r\n\r\n"])
def test_tail_must_match_baseline(profile: dict[str, Any], base: bytes, tail: bytes) -> None:
    assert "TAIL_MISMATCH" in codes(base + tail, profile)


def test_resaved_subset_font_must_not_pass(base: bytes) -> None:
    """A subset font (tagged name) is never pinned whole: another document has other glyphs.
    A re-serialised copy (same glyphs, new bytes) still must not pass: the writer's table
    layout is learned. The profile is learned from five copies of one document."""
    prof = learn([(base, facts_of(base))] * 5, None, KEY)
    assert not any(x.startswith("font:") for x in prof["fixed"])

    def resave(pdf: pikepdf.Pdf) -> None:
        fs = _font_stream(pdf)
        out = io.BytesIO()
        TTFont(io.BytesIO(fs.read_bytes())).save(out)
        _rewrite(fs, out.getvalue())

    found = check(mut(base, resave), facts_of(mut(base, resave)), prof, KEY)
    assert any(f["code"] == "FONT_TABLES" and "laid out" in f["detail"] for f in found)


# ---------------------------------------------------------------- key handling and field values
def test_wrong_key_fails_closed(profile: dict[str, Any], base: bytes) -> None:
    assert codes(base, profile, key=b"\x11" * 32) == {"HARDENING_ERROR"}


def test_missing_or_error_facts_fail_closed(profile: dict[str, Any], base: bytes) -> None:
    """Missing facts are the document's doing: HARDENING_INCOMPLETE (critical), not the
    configuration code HARDENING_ERROR."""
    assert [f["code"] for f in check(base, None, profile, KEY)] == ["HARDENING_INCOMPLETE"]
    found = check(base, {"error": "ValueError"}, profile, KEY)
    assert [(f["code"], f["detail"]) for f in found] == [("HARDENING_INCOMPLETE", "ValueError")]


def test_load_key(tmp_path: Path) -> None:
    good = tmp_path / "good.key"
    good.write_text("ab" * 32 + "\n")
    assert load_key(good) == bytes.fromhex("ab" * 32)
    for name, text in (("short.key", "ab" * 8), ("bad.key", "zz" * 32)):
        p = tmp_path / name
        p.write_text(text)
        with pytest.raises(ProfileKeyError):
            load_key(p)
    with pytest.raises(ProfileKeyError):
        load_key(tmp_path / "missing.key")


def test_profile_contains_no_plain_content_hash(profile: dict[str, Any], base: bytes) -> None:
    with pikepdf.open(io.BytesIO(base)) as pdf:
        plain = {
            x[0]
            for x in hf.content_facts(pdf, pikepdf, [[r["rect"][0], r["rect"][1], 500, 40] for r in RECTS])[
                "instructions"
            ]
        }
    stored = json.dumps(profile)
    assert plain
    assert not any(h in stored for h in plain)


def test_field_area_instructions_are_never_pinned(profile: dict[str, Any]) -> None:
    templates = profile["content"]["templates"].values()
    field = [t for tp in templates for t in tp if t.get("field")]
    assert field
    assert all("pin" not in t for t in field)


def test_keyed_hashes_depend_on_the_key() -> None:
    facts = {
        "resources": [{"rawSha": "ab" * 16}],
        "fonts": [],
        "content": {"sequence": "s", "instructions": [["cd" * 16, 5, False]]},
    }
    a, b = hp.keyed(facts, b"a" * 32), hp.keyed(facts, b"b" * 32)
    assert a["resources"][0]["rawSha"] != b["resources"][0]["rawSha"] != "ab" * 16
    assert a["content"]["instructions"][0][1:] == [5, False]
    assert hp.key_id(b"a" * 32) != hp.key_id(b"b" * 32)


# ---------------------------------------------------------------- unit checks
def test_learn_pins_resources_seen_in_every_sample() -> None:
    def facts(sha: str) -> dict[str, Any]:
        profile = {"w": 2, "h": 2, "bpc": 8, "cs": "/DeviceGray", "filter": "/FlateDecode", "smask": False}
        res = {
            "obj": 1,
            "kind": "image",
            "rawSha": sha,
            "rawBytes": 10,
            "decodedBytes": 4,
            "profile": profile,
        }
        return {"signatures": [], "fonts": [], "content": {"pages": [], "ops": {}}, "resources": [res]}

    key = b"k" * 32
    raw = b"%PDF-1.7\n%%EOF\n"
    prof = learn([(raw, facts("aa"))] * 3, None, key)
    assert prof["fixed"] == ["image:" + hp._k(key, "aa")]
    assert prof["tails"] == ["0a"]
    prof = learn([(raw, facts("aa"))] * 2, None, key)
    assert prof["fixed"] == []  # fewer than 3 samples: nothing is pinned
    prof = learn([(raw, facts("aa")), (raw, facts("bb"))], None, key)
    assert prof["fixed"] == []
    assert prof["variableImages"]["2x2/8//DeviceGray//FlateDecode/0"]["maxRawBytes"] == 15


def test_tail_of() -> None:
    assert hp.tail_of(b"x\n%%EOF\r\n") == b"\r\n"
    assert hp.tail_of(b"x\n%%EOF\n% %%EOF junk") == b"\n% %%EOF junk"
    assert eof_positions(b"x\n%%EOF\n") == [2]


def test_codes_are_declared() -> None:
    assert {"SIG_PADDING", "TAIL_MISMATCH", "FONT_GLYPH", "CONTENT_OPS", "SIG_MISSING"} <= hp.HARDENING_CODES


def test_signature_presence_flags_missing_signature() -> None:
    approved = [{"hardening": {"signatures": {"count": [1]}}}]
    unsigned = {"signatures": [{"field": "Sig1", "hasValue": False}]}
    assert hp.signature_presence(unsigned, approved)[0]["code"] == "SIG_MISSING"
    assert hp.signature_presence({"signatures": []}, approved)[0]["code"] == "SIG_MISSING"
    assert hp.signature_presence({"signatures": [{"hasValue": True}]}, approved) == []
    assert hp.signature_presence({"signatures": []}, [{"hardening": {"signatures": {"count": [0]}}}]) == []
    assert hp.signature_presence(None, approved) == []
    assert hp.signature_presence({"error": "X"}, approved) == []


def _sig(**kw: Any) -> dict[str, Any]:
    rec = {
        "field": "Sig1",
        "hasValue": True,
        "byteRange": [0, 10, 30, 80],
        "slotWellFormed": True,
        "slotBytes": 20,
        "subFilter": "/x",
        "cmsDerBytes": 5,
        "paddingNonZero": 0,
        "cmsError": None,
        "cmsSignerInfos": 1,
        "cmsSignedAttrs": ["1"],
        "cmsUnsignedAttrs": [],
    }
    rec.update(kw)
    return rec


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({}, set()),
        ({"byteRange": [0, 10, 30, 70]}, {"SIG_COVERAGE"}),
        ({"slotBytes": 99}, {"SIG_SLOT"}),
        ({"slotWellFormed": False}, {"SIG_SLOT"}),
        ({"paddingNonZero": 3}, {"SIG_PADDING"}),
        ({"cmsDerBytes": None}, {"SIG_PADDING"}),
        ({"cmsSignerInfos": 2}, {"SIG_CMS"}),
        ({"cmsError": "ValueError"}, {"SIG_CMS"}),
        ({"cmsSignedAttrs": ["9"]}, {"SIG_CMS"}),
        ({"cmsUnsignedAttrs": ["7"]}, {"SIG_CMS"}),
        ({"subFilter": "/other"}, {"SIG_CMS"}),
    ],
)
def test_signature_container_checks(change: dict[str, Any], expected: set[str]) -> None:
    sp = {"count": [1], "slotBytes": [20], "subFilter": ["/x"], "signedAttrs": [["1"]], "unsignedAttrs": []}
    data = b" /ByteRange " + b"x" * 92 + b"\n%%EOF"  # one revision, ending at 110
    got = {f["code"] for f in hp._check_signatures(data, [_sig(**change)], sp)}
    assert got == expected


def test_signature_count_mismatch() -> None:
    sp = {"count": [0], "slotBytes": [], "subFilter": [], "signedAttrs": [], "unsignedAttrs": []}
    assert next(f["code"] for f in hp._check_signatures(b"x", [_sig()], sp)) == "SIG_COUNT"


def test_field_marks_follow_text_position() -> None:
    ins: list[tuple[str, list[Any]]] = [
        ("BT", []),
        ("Tm", [1, 0, 0, 1, 132, 706]),
        ("Tj", [b"x"]),
        ("ET", []),
        ("BT", []),
        ("Tm", [1, 0, 0, 1, 48, 706]),
        ("Tj", [b"label"]),
        ("ET", []),
        ("q", []),
        ("cm", [1, 0, 0, 1, 84, 0]),
        ("BT", []),
        ("Td", [48, 706]),
        ("Tj", [b"y"]),
        ("ET", []),
        ("Q", []),
    ]
    m = hf.field_marks(ins, [[124, 696, 184, 22]])
    assert m[:4] == [184.0] * 4  # the width of the field box
    assert m[4:8] == [False] * 4
    assert m[10:14] == [184.0] * 4


def test_sfnt_bytes_outside_tables_are_reported() -> None:
    facts: dict[str, Any] = {
        "objects": {},
        "resources": [],
        "content": {},
        "glyphBindings": {},
        "fonts": [{"family": "/X", "sfntUnaccounted": 2 << 20}],
    }
    prof: dict[str, Any] = {"fixed": [], "fileBytes": [0, 1 << 40]}
    assert any(f["code"] == "FONT_TABLES" for f in hp.check_accounting(b"x", facts, prof))


def test_glyph_mapping_detects_a_remapped_glyph() -> None:
    prof: dict[str, Any] = {
        "fixed": [],
        "fileBytes": [0, 1 << 40],
        "glyphBindings": {"/F": {"g1": "A", "g2": "B"}},
    }
    base: dict[str, Any] = {"objects": {}, "resources": [], "content": {}, "fonts": []}
    ok = {**base, "glyphBindings": {"/F": [["g1", "A"]]}}
    bad = {**base, "glyphBindings": {"/F": [["g1", "B"]]}}
    assert hp.check_accounting(b"x", ok, prof) == []
    assert [f["code"] for f in hp.check_accounting(b"x", bad, prof)] == ["GLYPH_MAPPING"]


def test_jpeg_images_are_not_decoded_and_size_is_checked() -> None:
    jb = io.BytesIO()
    Image.new("RGB", (16, 8), (200, 10, 10)).save(jb, "JPEG")
    pdf = pikepdf.new()
    pdf.add_blank_page()
    img = pdf.make_stream(
        jb.getvalue(),
        Type=pikepdf.Name.XObject,
        Subtype=pikepdf.Name.Image,
        Width=16,
        Height=8,
        ColorSpace=pikepdf.Name.DeviceRGB,
        BitsPerComponent=8,
        Filter=pikepdf.Name.DCTDecode,
    )
    pdf.pages[0].Resources = pikepdf.Dictionary(XObject=pikepdf.Dictionary(Im0=img))
    rec = next(r for r in hf.resource_facts(pdf, pikepdf) if r["kind"] == "image")
    assert "decodeError" not in rec
    assert rec["jpegOk"]
    assert rec["jpegSize"] == [16, 8]


def test_flate_helpers() -> None:
    raw = zlib.compress(b"abc" * 100)
    assert hf.flate_trailing(raw) is False
    assert hf.flate_trailing(raw + b"X") is True
    assert hf.flate_trailing(b"not zlib") is None
    assert hf.flate_ratio(raw) is not None
    assert hf.flate_layer(raw, ["/FlateDecode"]) == (raw, False)
    assert hf.flate_layer(raw, ["/DCTDecode"]) == (None, False)


def test_flate_padding_and_trailing_flagged(profile: dict[str, Any], base: bytes) -> None:
    def pad(pdf: pikepdf.Pdf) -> None:
        cs = _contents(pdf)
        cs.write(zlib.compress(cs.read_bytes()) + b"\x00" * 64, filter=pikepdf.Name.FlateDecode)

    assert "FLATE_TRAILING" in codes(mut(base, pad), profile)


# ---------------------------------------------------------------- worker wiring
def _request(**extra: Any) -> dict[str, Any]:
    return {"fields": RECTS, **extra}


def test_worker_returns_facts_and_parser_warnings(base: bytes) -> None:
    result = worker.run(base, _request())
    assert set(result["hardening"]) >= {"signatures", "resources", "objects", "fonts", "content"}
    assert result["hardening"]["parserWarnings"] == result["parserWarnings"]


def test_worker_hardening_flag_off(base: bytes) -> None:
    assert "hardening" not in worker.run(base, _request(hardening=False))


def test_collector_failure_is_hardening_incomplete_not_parse_error(
    base: bytes, monkeypatch: pytest.MonkeyPatch, profile: dict[str, Any]
) -> None:
    def boom(*a: Any, **k: Any) -> None:
        raise ZeroDivisionError

    monkeypatch.setattr(hf, "collect", boom)
    result = worker.run(base, _request())
    assert result["ok"] is True
    assert result["hardening"] == {"error": "ZeroDivisionError"}
    assert [f["code"] for f in check(base, result["hardening"], profile, KEY)] == ["HARDENING_INCOMPLETE"]


# ---------------------------------------------------------------- check-level units (hand-built)
def _font(**kw: Any) -> dict[str, Any]:
    rec = {
        "obj": 5,
        "family": "/F",
        "glyphs": ["g1"],
        "tables": ["cmap", "post"],
        "tableSha": {"post": "p1", "fpgm": "h1"},
        "tableBytes": {"post": 10},
        "locaOk": True,
    }
    rec.update(kw)
    return rec


FONT_PROF: dict[str, Any] = {
    "/F": {
        "glyphs": ["g1"],
        "tables": [["cmap", "post"]],
        "pinnedTableSha": {"post": "p1"},
        "hintingSha": {"fpgm": ["h1"]},
        "tableMaxBytes": {"post": 20},
    }
}


def _font_findings(font: dict[str, Any]) -> list[tuple[str, str]]:
    res = [{"obj": 5, "kind": "font", "rawSha": "sha"}]
    return [(f["code"], f["detail"]) for f in hp._check_fonts([font], FONT_PROF, [], res)]


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({}, []),
        ({"tableSha": {"post": "other", "fpgm": "h1"}}, [("FONT_TABLES", "/F post pinned")]),
        ({"tableSha": {"post": "p1", "fpgm": "other"}}, [("FONT_TABLES", "/F fpgm")]),
        ({"locaOk": False}, [("FONT_TABLES", "/F loca")]),
        ({"tableBytes": {"post": 21}}, [("FONT_TABLES", "/F post size")]),
        ({"tables": ["cmap"]}, [("FONT_TABLES", "/F table set")]),
        ({"glyphs": ["g1", "g2", "g3"]}, [("FONT_GLYPH", "/F 2 glyphs differ from the approved ones")]),
        ({"family": "/Other"}, [("FONT_TABLES", "/Other unknown family")]),
        ({"error": "ValueError"}, [("FONT_ERROR", "/F")]),
    ],
)
def test_check_fonts_branches(change: dict[str, Any], expected: list[tuple[str, str]]) -> None:
    assert _font_findings(_font(**change)) == expected


def test_check_fonts_pinned_program_is_skipped() -> None:
    res = [{"obj": 5, "kind": "font", "rawSha": "sha"}]
    assert hp._check_fonts([_font(locaOk=False)], FONT_PROF, ["font:sha"], res) == []


IMG_KEY = "2x2/8//DeviceGray//FlateDecode/0"


def _image(**kw: Any) -> dict[str, Any]:
    rec = {
        "obj": 9,
        "kind": "image",
        "rawSha": "s",
        "rawBytes": 10,
        "decodedBytes": 4,
        "profile": {"w": 2, "h": 2, "bpc": 8, "cs": "/DeviceGray", "filter": "/FlateDecode", "smask": False},
    }
    rec.update(kw)
    return rec


def _res_prof() -> dict[str, Any]:
    counts = {k: [0, 5] for k in hp.CHECKED_KINDS}
    return {
        "fixed": [],
        "counts": counts,
        "variableImages": {IMG_KEY: {"maxRawBytes": 20, "decodedBytes": [4]}},
        "variableCmapMaxBytes": 100,
        "variableCidmapMaxBytes": 100,
        "variableOther": {"metadata": 50},
    }


def _res_findings(res: list[dict[str, Any]], prof: dict[str, Any] | None = None) -> list[tuple[str, str]]:
    return [(f["code"], f["detail"]) for f in hp._check_resources(res, prof or _res_prof())]


@pytest.mark.parametrize(
    ("res", "expected"),
    [
        ([_image()], []),
        ([_image(rawBytes=21)], [("IMAGE_PROFILE", "obj 9")]),
        ([_image(decodedBytes=5)], [("IMAGE_PROFILE", "obj 9")]),
        ([_image(decodeError="X")], [("IMAGE_PROFILE", "obj 9")]),
        ([_image(jpegOk=False)], [("IMAGE_PROFILE", "obj 9")]),
        ([_image(jpegSize=[3, 2])], [("IMAGE_PROFILE", "obj 9")]),
        (
            [
                _image(
                    profile={
                        "w": 3,
                        "h": 2,
                        "bpc": 8,
                        "cs": "/DeviceGray",
                        "filter": "/FlateDecode",
                        "smask": False,
                    }
                )
            ],
            [("IMAGE_PROFILE", "obj 9")],
        ),
        ([{"obj": 3, "kind": "cmap", "rawSha": "c", "rawBytes": 10, "printable": True}], []),
        (
            [{"obj": 3, "kind": "cmap", "rawSha": "c", "rawBytes": 10, "printable": False}],
            [("RESOURCE_UNKNOWN", "cmap obj 3")],
        ),
        (
            [{"obj": 3, "kind": "cmap", "rawSha": "c", "rawBytes": 101, "printable": True}],
            [("RESOURCE_UNKNOWN", "cmap obj 3")],
        ),
        ([{"obj": 4, "kind": "cidmap", "rawSha": "c", "rawBytes": 10, "decodedBytes": 8}], []),
        (
            [{"obj": 4, "kind": "cidmap", "rawSha": "c", "rawBytes": 10, "decodedBytes": 7}],
            [("RESOURCE_UNKNOWN", "cidmap obj 4")],
        ),
        ([{"obj": 6, "kind": "metadata", "rawSha": "m", "rawBytes": 50}], []),
        (
            [{"obj": 6, "kind": "metadata", "rawSha": "m", "rawBytes": 51}],
            [("RESOURCE_UNKNOWN", "metadata obj 6")],
        ),
        ([{"obj": 7, "kind": "other", "rawSha": "o", "rawBytes": 1}], [("RESOURCE_UNKNOWN", "other obj 7")]),
    ],
)
def test_check_resources_branches(res: list[dict[str, Any]], expected: list[tuple[str, str]]) -> None:
    assert _res_findings(res) == expected


def test_check_resources_count_and_pinned() -> None:
    prof = _res_prof()
    prof["counts"]["image"] = [1, 1]
    assert _res_findings([], prof) == [("RESOURCE_COUNT", "image=0")]
    assert _res_findings([_image(), _image(obj=10)], prof) == [("RESOURCE_COUNT", "image=2")]
    prof["fixed"] = ["image:s"]
    assert _res_findings([_image(rawBytes=999)], prof) == []


def _acc_prof(**kw: Any) -> dict[str, Any]:
    prof: dict[str, Any] = {
        "fixed": [],
        "fileBytes": [10, 100],
        "objectKinds": {"dict:/Page": {"count": [1, 2], "maxBytes": 50}},
        "unreferencedMax": {},
        "flateRatioMax": {"other": 1.5},
        "filterChains": {"other": ["/FlateDecode"]},
        "formSequences": ["seq1"],
        "containerMaxBytes": 100,
        "contentExtraBytesMax": 16,
        "sfntUnaccountedMax": 0,
        "glyphBindings": {},
    }
    prof.update(kw)
    return prof


def _acc_facts(**kw: Any) -> dict[str, Any]:
    facts: dict[str, Any] = {
        "objects": {"kinds": {"dict:/Page": [1, 40]}, "unreferenced": []},
        "resources": [],
        "content": {"pages": [{"decodedBytes": 1000}], "canonicalBytes": 1000},
        "fonts": [],
        "glyphBindings": {},
    }
    facts.update(kw)
    return facts


def _acc(
    data: bytes = b"x" * 50, facts: dict[str, Any] | None = None, prof: dict[str, Any] | None = None
) -> list[tuple[str, str]]:
    found = hp.check_accounting(data, facts or _acc_facts(), prof or _acc_prof())
    return [(f["code"], f["detail"]) for f in found]


def test_accounting_clean_baseline() -> None:
    assert _acc() == []


def test_file_size() -> None:
    assert _acc(b"x" * 101) == [("FILE_SIZE", "101 bytes, approved range 10-100")]
    assert _acc(b"x" * 9)[0][0] == "FILE_SIZE"


def test_object_budget_branches() -> None:
    kinds = {"dict:/Page": [3, 40]}
    assert _acc(facts=_acc_facts(objects={"kinds": kinds, "unreferenced": []})) == [
        ("OBJECT_BUDGET", "dict:/Page count 3")
    ]
    kinds = {"dict:/Page": [1, 51]}
    assert _acc(facts=_acc_facts(objects={"kinds": kinds, "unreferenced": []})) == [
        ("OBJECT_BUDGET", "dict:/Page 51 bytes")
    ]
    kinds = {"dict:/Page": [1, 40], "stream:/New": [1, 1]}
    assert _acc(facts=_acc_facts(objects={"kinds": kinds, "unreferenced": []})) == [
        ("OBJECT_BUDGET", "unknown object kind stream:/New")
    ]
    cont = {"obj": 2, "kind": "container", "rawSha": "c", "rawBytes": 101}
    assert _acc(facts=_acc_facts(resources=[cont])) == [("OBJECT_BUDGET", "container obj 2 size")]
    cont = {"obj": 2, "kind": "container", "rawSha": "c", "rawBytes": 1, "referenced": True}
    assert _acc(facts=_acc_facts(resources=[cont])) == [("OBJECT_BUDGET", "container obj 2 referenced")]


def test_unreferenced_object() -> None:
    facts = _acc_facts(objects={"kinds": {"dict:/Page": [1, 40]}, "unreferenced": ["stream:/X", "stream:/X"]})
    assert _acc(facts=facts, prof=_acc_prof(unreferencedMax={"stream:/X": 1})) == [
        ("UNREFERENCED_OBJECT", "stream:/X x2")
    ]
    assert _acc(facts=facts, prof=_acc_prof(unreferencedMax={"stream:/X": 2})) == []


def test_flate_padding_and_encoding_and_form_sequence() -> None:
    def rec(**kw: Any) -> dict[str, Any]:
        r = {
            "obj": 8,
            "kind": "other",
            "rawSha": "o",
            "rawBytes": 5,
            "filters": ["/FlateDecode"],
            "flateRatio": 1.0,
        }
        r.update(kw)
        return r

    assert _acc(facts=_acc_facts(resources=[rec()])) == []
    assert _acc(facts=_acc_facts(resources=[rec(flateRatio=1.6)])) == [
        ("FLATE_PADDING", "other obj 8 ratio 1.6")
    ]
    pinned = _acc_prof(fixed=["other:o"])
    assert _acc(facts=_acc_facts(resources=[rec(flateRatio=9.0)]), prof=pinned) == []
    assert _acc(facts=_acc_facts(resources=[rec(filters=["/LZWDecode"])]))[0][0] == "RESOURCE_UNKNOWN"
    form = {"obj": 4, "kind": "form", "rawSha": "f", "rawBytes": 5, "formSequence": "seq1", "formOps": {}}
    assert _acc(facts=_acc_facts(resources=[form])) == []
    form["formSequence"] = "seq2"
    assert _acc(facts=_acc_facts(resources=[form])) == [("RESOURCE_UNKNOWN", "form obj 4 sequence")]


def test_content_extra_bytes_have_a_flat_slack() -> None:
    """Whitespace and comments in page content: 16 bytes over the samples, however large."""

    def extra(n: int) -> dict[str, Any]:
        return _acc_facts(content={"pages": [{"decodedBytes": 100_000 + n}], "canonicalBytes": 100_000})

    assert _acc(facts=extra(16)) == []
    assert _acc(facts=extra(17)) == [("CONTENT_SIZE", "17 non-instruction bytes (comments or filler)")]


def test_real_flate_padding_is_detected(profile: dict[str, Any], base: bytes) -> None:
    """Empty sync-flush blocks inflate a stream without changing its data."""

    def pad(pdf: pikepdf.Pdf) -> None:
        cs = _contents(pdf)
        data = cs.read_bytes()
        comp = zlib.compressobj(9)
        out = b""
        for i in range(0, len(data), 2):  # a sync flush after every two bytes
            out += comp.compress(data[i : i + 2]) + comp.flush(zlib.Z_SYNC_FLUSH)
        out += comp.flush()
        chain = [str(x) for x in cs.get("/Filter", [])]
        if chain == ["/ASCII85Decode", "/FlateDecode"]:  # keep the issuer's encoding chain
            enc = base64.a85encode(out, wrapcol=72) + b"~>"
            cs.write(enc, filter=pikepdf.Array([pikepdf.Name.ASCII85Decode, pikepdf.Name.FlateDecode]))
        else:
            cs.write(out, filter=pikepdf.Name.FlateDecode)

    assert "FLATE_PADDING" in codes(mut(base, pad), profile)


def test_check_level_codes_from_facts(profile: dict[str, Any], base: bytes) -> None:
    facts = facts_of(base)
    assert check(base, facts, profile, KEY) == []
    warn = {**facts, "parserWarnings": ["something repaired"]}
    assert [f["code"] for f in check(base, warn, profile, KEY)] == ["PARSER_REPAIR"]
    big = json.loads(json.dumps(facts))
    big["content"]["pages"][0]["decodedBytes"] *= 10
    big["content"]["extraBytes"] = big["content"]["pages"][0]["decodedBytes"]
    found = check(base, big, profile, KEY)
    # ten times the decoded bytes, all of it whitespace and comments: filler, and a page over its size
    assert sorted(f["detail"].split(" ", 1)[1] for f in found if f["code"] == "CONTENT_SIZE") == [
        "1",
        "non-instruction bytes (comments or filler)",
    ]
    assert {f["code"] for f in found} == {"CONTENT_SIZE"}
    assert "FILE_SIZE" in {f["code"] for f in check(base + b"\n" * (len(base) * 2), facts, profile, KEY)}


def test_whitespace_budgets_have_a_flat_slack() -> None:
    """16 bytes over the largest sample, with no share of it: a share grows with the data."""
    big = _acc_facts(
        gaps={"whitespaceBytes": 4000}, content={"pages": [{"decodedBytes": 9000}], "canonicalBytes": 5000}
    )
    small = _acc_facts(gaps={"whitespaceBytes": 10})
    prof: dict[str, Any] = {}
    hp.learn_accounting(prof, [(b"x" * 100, big), (b"x" * 100, small)], [big, small])
    assert prof["gaps"]["whitespaceBytes"] == 4000 + hp.WS_SLACK == 4016
    assert prof["contentExtraBytesMax"] == 4000 + 16
