# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Regression tests for hidden-data and downgrade attacks found in a review.

Every attack is built here from the synthetic corpus, so no attack PDF is stored:
  - comments between objects, after the header and before startxref (GAP_BYTES)
  - bytes after the zlib data of object and xref streams, and padded object streams
  - decompression bombs in object streams (plain and with a nested Flate chain)
  - a signature field nested under /Kids in the AcroForm field tree
  - a skeleton change (one catalog key in an incremental update) that hid other findings
"""

import base64
import copy
import datetime as dt
import io
import json
import random
import re
import resource
import time
import zlib
from pathlib import Path
from typing import Any, cast

import pikepdf
import pytest
import sealgate
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from fontTools.ttLib import TTFont
from sealgate import worker
from sealgate.api import Engine
from sealgate.checks import similarity
from sealgate.checks.intake import eof_positions, intake
from sealgate.checks.rawscan import syntax_bytes
from sealgate.checks.revisions import duplicate_objects, orphan_objects
from sealgate.cli import main
from sealgate.hardening import decode, gaps
from sealgate.hardening import facts as hf
from sealgate.hardening import profile as hp
from sealgate.matchers import load_library
from sealgate.pipeline import _bound
from sealgate.sandbox import run_worker
from sealgate.settings import SandboxLimits, Settings
from sealgate.signals import classify
from sealgate.templates import TemplateError, TemplateStore, approve, learn, load_template
from sealgate.templates.approval import approval_digest, refresh_summary
from sealgate.templates.store import dump
from sealgate.tools import fixtures
from sealgate.tools.mutate import encode_like, restore_comments
from sealgate.types import Template, Verdict, Version, finding
from sealgate.worker import skeleton_of

GOLDEN_KEY = bytes(range(32))  # the key of the golden template in conftest.py
EXAMPLE_TEMPLATE = Path(__file__).resolve().parents[3] / "examples" / "templates" / "inspection-report.yaml"
COMMENT = b"% " + b"HIDDEN-PAYLOAD-" * 128 + b"\n"  # about 2 KB
SIGNED_TRAIN = 5
SLOT_HEX = 8192


def signal_of(codes: list[str]) -> str:
    return classify([finding(c, "QUARANTINE", "t") for c in codes])["level"]


# ---------------------------------------------------------------- corpus helpers
def _entries(corpus: Path, layout: str) -> list[dict[str, Any]]:
    manifest = json.loads((corpus / "manifest.json").read_text())
    return [e for e in manifest["fixtures"] if e["cls"] == "genuine" and e["layout"] == layout]


def _held_out(corpus: Path, layout: str) -> tuple[bytes, Any]:
    """A genuine file of the layout that the golden template was not trained on."""
    e = _entries(corpus, layout)[-1]
    return (corpus / e["id"]).read_bytes(), json.loads((corpus / e["expected_file"]).read_text())


def _codes(v: Verdict) -> set[str]:
    return {f["code"] for f in v["findings"]}


def _startxref(data: bytes) -> int:
    return int(data[data.rfind(b"startxref") :].split()[1])


def _set_startxref(data: bytes, value: int) -> bytes:
    i = data.rfind(b"startxref")
    return data[:i] + re.sub(rb"startxref\s+\d+", b"startxref\n%d" % value, data[i:], count=1)


def _append_revision(base: bytes, objects: list[tuple[int, bytes]], size: int, root: int) -> bytes:
    """An incremental update with a classic xref section."""
    out = bytearray(base if base.endswith(b"\n") else base + b"\n")
    offsets = []
    for num, body in objects:
        offsets.append((num, len(out)))
        out += b"%d 0 obj\n" % num + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 1\n0000000000 65535 f \n"
    for num, off in sorted(offsets):
        out += b"%d 1\n%010d 00000 n \n" % (num, off)
    out += b"trailer\n<< /Size %d /Root %d 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n" % (
        size,
        root,
        _startxref(base),
        xref,
    )
    return bytes(out)


def _with_catalog_key(base: bytes) -> bytes:
    """One new catalog key (not a harmless metadata key) in an incremental update: a new
    skeleton, nothing else."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        root, size = pdf.Root.objgen[0], int(pdf.trailer.Size)
        body = pdf.Root.unparse(resolved=True).strip()
    return _append_revision(base, [(root, body[:-2] + b" /Version /1.7 >>")], size, root)


# ---------------------------------------------------------------- object stream surgery (layout v2)
def _streams(data: bytes, typ: str) -> list[Any]:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        return [
            (o.objgen[0], o.read_raw_bytes(), o.read_bytes())
            for o in pdf.objects
            if isinstance(o, pikepdf.Stream) and o.get("/Type") == typ
        ]


def _png_up(rows: bytes, width: int) -> bytes:
    out, prev = bytearray(), bytes(width)
    for i in range(0, len(rows), width):
        row = rows[i : i + width]
        out += b"\x02" + bytes((a - b) & 0xFF for a, b in zip(row, prev, strict=True))
        prev = row
    return bytes(out)


def _patch_stream(
    data: bytes,
    num: int,
    new_raw: bytes,
    new_filter: bytes | None = None,
    subs: tuple[tuple[bytes, bytes], ...] = (),
) -> bytes:
    """Replace the raw bytes of stream object `num` and keep the file valid: /Length, the
    offsets in the xref stream and startxref are rewritten, so the parser sees no damage."""
    with pikepdf.open(io.BytesIO(data)) as pdf:
        old = pdf.get_object((num, 0)).read_raw_bytes()
        xs = next(o for o in pdf.objects if isinstance(o, pikepdf.Stream) and o.get("/Type") == "/XRef")
        xnum, w = xs.objgen[0], [int(x) for x in xs.W]
        rows, xraw, png = bytearray(xs.read_bytes()), xs.read_raw_bytes(), "/DecodeParms" in xs
    hdr = re.search(rb"(?<![0-9])%d 0 obj" % num, data)
    assert hdr is not None
    at = data.find(old, hdr.end())
    head = re.sub(rb"/Length \d+", b"/Length %d" % len(new_raw), data[hdr.start() : at], count=1)
    if new_filter is not None:
        head = re.sub(rb"/Filter /FlateDecode", b"/Filter " + new_filter, head, count=1)
    for pattern, repl in subs:  # other keys of the stream dictionary
        head = re.sub(pattern, repl, head, count=1)
    out = data[: hdr.start()] + head + new_raw + data[at + len(old) :]
    delta = len(out) - len(data)
    if num == xnum or delta == 0:
        return out
    width = sum(w)
    for i in range(0, len(rows), width):
        kind = int.from_bytes(rows[i : i + w[0]], "big") if w[0] else 1
        off = int.from_bytes(rows[i + w[0] : i + w[0] + w[1]], "big")
        if kind == 1 and off > hdr.start():
            rows[i + w[0] : i + w[0] + w[1]] = (off + delta).to_bytes(w[1], "big")
    new_x = zlib.compress(_png_up(bytes(rows), width) if png else bytes(rows))
    xh = re.search(rb"(?<![0-9])%d 0 obj" % xnum, out)
    assert xh is not None
    xat = out.find(xraw, xh.end())
    xhead = re.sub(rb"/Length \d+", b"/Length %d" % len(new_x), out[xh.start() : xat], count=1)
    out = out[: xh.start()] + xhead + new_x + out[xat + len(xraw) :]
    return _set_startxref(out, _startxref(data) + delta)


def _padded(data: bytes, empty_blocks: int) -> bytes:
    """Deflate `data` behind empty stored blocks: valid zlib, much larger than needed."""
    raw = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = raw.compress(data) + raw.flush()
    return b"\x78\x9c" + b"\x00\x00\x00\xff\xff" * empty_blocks + body + zlib.adler32(data).to_bytes(4, "big")


# ---------------------------------------------------------------- 1. gaps between objects
def _comment_before_xref(v1: bytes) -> bytes:
    at = v1.rfind(b"\nxref\n") + 1
    return _set_startxref(v1[:at] + COMMENT + v1[at:], _startxref(v1) + len(COMMENT))


def _comment_after_header(v1: bytes) -> bytes:
    nl = v1.index(b"\n") + 1
    out = v1[:nl] + COMMENT + v1[nl:]
    xref = out.rfind(b"\nxref\n")
    table = re.sub(
        rb"(\d{10})( 00000 n)", lambda m: b"%010d" % (int(m.group(1)) + len(COMMENT)) + m.group(2), out[xref:]
    )
    return _set_startxref(out[:xref] + table, _startxref(v1) + len(COMMENT))


def _comment_before_startxref(v2: bytes) -> bytes:
    at = v2.rfind(b"startxref")
    return v2[:at] + COMMENT + v2[at:]


def _junk_between_objects(v1: bytes) -> bytes:
    at = v1.rfind(b"\nxref\n") + 1
    junk = b"(" + b"STRAY" * 200 + b")\n"
    return _set_startxref(v1[:at] + junk + v1[at:], _startxref(v1) + len(junk))


@pytest.mark.parametrize(
    ("layout", "attack"),
    [
        ("v1", _comment_before_xref),
        ("v1", _comment_after_header),
        ("v2", _comment_before_startxref),
        ("v1", _junk_between_objects),
    ],
)
def test_bytes_between_objects_are_found(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, layout: str, attack: Any
) -> None:
    base, expected = _held_out(corpus, layout)
    data = attack(base)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        assert not pdf.get_warnings()  # the file is valid: only the gap check can see it
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert v["status"] == "QUARANTINE"
    assert "GAP_BYTES" in _codes(v)
    assert v["signal"]["level"] == "critical"


# ---------------------------------------------------------------- 1b. syntax a reader skips over
HIDDEN_STR = b"(" + b"HIDDEN-PAYLOAD-" * 80 + b")"  # about 1.2 KB


def _hex_whitespace(v1: bytes) -> bytes:
    """3000 bytes of whitespace and NUL inside the trailer /ID hex string."""
    at = v1.rfind(b"/ID")
    lt = v1.index(b"<", at) + 1
    return v1[:lt] + b" \x00\t" * 1000 + v1[lt:]


def _shadow_object_v1(v1: bytes) -> bytes:
    """A second body for object 2 that no xref section points at."""
    at = v1.rfind(b"\nxref\n") + 1
    shadow = b"2 0 obj\n" + HIDDEN_STR + b"\nendobj\n"
    return _set_startxref(v1[:at] + shadow + v1[at:], _startxref(v1) + len(shadow))


def _shadow_object_v2(v2: bytes) -> bytes:
    """A top-level body for an object that lives in an object stream."""
    with pikepdf.open(io.BytesIO(v2)) as pdf:
        num = next(k[0] for k, e in pdf.get_xref_table().items() if e.type == 2)
    at = v2.rfind(b"startxref")
    return v2[:at] + b"%d 0 obj\n" % num + HIDDEN_STR + b"\nendobj\n" + v2[at:]


def _empty_xref_subsections(v1: bytes) -> bytes:
    at = v1.rfind(b"\nxref\n") + len(b"\nxref\n")
    return v1[:at] + b"1000000000 0\n" * 100 + v1[at:]


def _xref_entry_separator(sep: bytes) -> Any:
    def attack(v1: bytes) -> bytes:
        at = v1.rfind(b"\nxref\n")
        table = re.sub(rb"(\d{10}) (\d{5} n)", lambda m: m.group(1) + sep + m.group(2), v1[at:])
        return v1[:at] + table

    attack.__name__ = f"xref_separator_{sep.hex()}"
    return attack


def _odd_separator(sep: bytes) -> Any:
    def attack(v1: bytes) -> bytes:
        at = v1.rfind(b"\nxref\n")
        return v1[:at].replace(b" 0 R", sep + b"0 R", 40) + v1[at:]

    attack.__name__ = f"separator_{sep.hex()}"
    return attack


FAKE_TRAILER = b"trailer\n<< /X (" + b"SMUGGLED-PAYLOAD-" * 110 + b") >>\n"


def _fake_trailer_v1(v1: bytes) -> bytes:
    at = v1.rfind(b"\nxref\n") + 1
    return _set_startxref(v1[:at] + FAKE_TRAILER + v1[at:], _startxref(v1) + len(FAKE_TRAILER))


def _before_startxref(extra: bytes) -> Any:
    def attack(v2: bytes) -> bytes:
        at = v2.rfind(b"startxref")
        return v2[:at] + extra + v2[at:]

    return attack


_fake_trailer_v2 = _before_startxref(FAKE_TRAILER)
_fake_trailer_v2.__name__ = "fake_trailer_v2"
_fake_trailer_hex_v2 = _before_startxref(b"trailer\n<< /Z <" + b"DEADBEEF" * 250 + b"> >>\n")
_fake_trailer_hex_v2.__name__ = "fake_trailer_hex_v2"
_fake_startxref_v2 = _before_startxref(b"startxref\n" + b"9876543210" * 200 + b"\n")
_fake_startxref_v2.__name__ = "fake_startxref_v2"


def _repeated_startxref_v2(v2: bytes) -> bytes:
    """Copies of the real startxref line: the value is on the chain, the copies are not."""
    at = v2.rfind(b"startxref")
    return v2[:at] + b"startxref\n%d\n" % _startxref(v2) * 150 + v2[at:]


def _fake_xref_v1(v1: bytes) -> bytes:
    at = v1.rfind(b"\nxref\n") + 1
    fake = b"xref\n0 1\n" + b"1234567890 00000 n \n" * 100
    return _set_startxref(v1[:at] + fake + v1[at:], _startxref(v1) + len(fake))


def _startxref_whitespace_v1(v1: bytes) -> bytes:
    """32 spaces after "startxref" used to hide the chain, and with it an orphan
    xref table and trailer before the real one."""
    at = v1.rfind(b"\nxref\n") + 1
    orphan = b"xref\n0 1\n0000000000 65535 f \n" + FAKE_TRAILER
    out = _set_startxref(v1[:at] + orphan + v1[at:], _startxref(v1) + len(orphan))
    at = out.rfind(b"startxref") + len(b"startxref")
    return out[:at] + b" " * 32 + out[at:]


def _free_rows_v1(v1: bytes) -> bytes:
    """100 well-formed free rows with arbitrary digits, /Size raised to match."""
    rng = random.Random(1)  # noqa: S311 (test data)
    at = v1.rfind(b"\ntrailer") + 1
    m = re.search(rb"/Size (\d+)", v1[at:])
    assert m is not None
    size = int(m.group(1))
    rows = b"".join(b"%010d %05d f \n" % (rng.randrange(10**10), rng.randrange(10**5)) for _ in range(100))
    tail = re.sub(rb"/Size \d+", b"/Size %d" % (size + 100), v1[at:], count=1)
    return v1[:at] + b"%d 100\n" % size + rows + tail


def _free_rows_v2(v2: bytes) -> bytes:
    """200 type-0 rows with arbitrary fields in the xref stream, /Size raised."""
    rng = random.Random(2)  # noqa: S311 (test data)
    with pikepdf.open(io.BytesIO(v2)) as pdf:
        xs = next(o for o in pdf.objects if isinstance(o, pikepdf.Stream) and o.get("/Type") == "/XRef")
        num, w, rows, size = xs.objgen[0], [int(x) for x in xs.W], xs.read_bytes(), int(xs.Size)
        png, has_index = "/DecodeParms" in xs, "/Index" in xs
    extra = b"".join(bytes(w[0]) + rng.randbytes(w[1]) + rng.randbytes(w[2]) for _ in range(200))
    new = rows + extra
    subs = [(rb"/Size \d+", b"/Size %d" % (size + 200))]
    if has_index:
        subs.append((rb"/Index \[([^\]]*)\]", b"/Index [\\1 %d 200]" % size))
    return _patch_stream(v2, num, zlib.compress(_png_up(new, sum(w)) if png else new), subs=tuple(subs))


def _objstm_rewrite(v2: bytes, pairs: bytes, extra_n: int, tail: bytes) -> bytes:
    """Rewrite the first object stream: more header pairs, more bytes after the members."""
    num, _raw, dec = _streams(v2, "/ObjStm")[0]
    with pikepdf.open(io.BytesIO(v2)) as pdf:
        o = pdf.get_object((num, 0))
        n, first = int(o.N), int(o.First)
    head = dec[:first].rstrip() + b" " + pairs + b"\n"
    new = head + dec[first:] + tail
    subs = ((rb"/N \d+", b"/N %d" % (n + extra_n)), (rb"/First \d+", b"/First %d" % len(head)))
    return _patch_stream(v2, num, zlib.compress(new), subs=subs)


def _objstm_out_of_bounds_pairs_v2(v2: bytes) -> bytes:
    """60 header pairs (960 bytes of digits) whose offsets lie past the stream."""
    pairs = b" ".join(b"%07d %08d" % (1000000 + i, 90000000 + i) for i in range(60))
    return _objstm_rewrite(v2, pairs, 60, b"")


def _objstm_unlisted_whitespace_v2(v2: bytes) -> bytes:
    """One unlisted pair naming 800 bytes of NUL, tab, form feed and space."""
    num, _raw, dec = _streams(v2, "/ObjStm")[0]
    with pikepdf.open(io.BytesIO(v2)) as pdf:
        first = int(pdf.get_object((num, 0)).First)
    return _objstm_rewrite(v2, b"99 %d" % (len(dec) - first), 1, b"\x00\t\x0c " * 200)


@pytest.mark.parametrize(
    ("layout", "attack"),
    [
        ("v1", _fake_trailer_v1),
        ("v2", _fake_trailer_v2),
        ("v2", _fake_trailer_hex_v2),
        ("v2", _fake_startxref_v2),
        ("v2", _repeated_startxref_v2),
        ("v1", _fake_xref_v1),
        ("v1", _hex_whitespace),
        ("v1", _shadow_object_v1),
        ("v2", _shadow_object_v2),
        ("v1", _empty_xref_subsections),
        ("v1", _xref_entry_separator(b"\t")),
        ("v1", _odd_separator(b"\x00")),
        ("v1", _odd_separator(b"\x0c")),
        ("v1", _startxref_whitespace_v1),
        ("v1", _free_rows_v1),
        ("v2", _free_rows_v2),
        ("v2", _objstm_out_of_bounds_pairs_v2),
        ("v2", _objstm_unlisted_whitespace_v2),
    ],
    ids=lambda x: getattr(x, "__name__", x),
)
def test_syntax_a_reader_skips_is_found(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, layout: str, attack: Any
) -> None:
    base, expected = _held_out(corpus, layout)
    data = attack(base)
    assert data != base
    with pikepdf.open(io.BytesIO(data)) as pdf:
        assert not pdf.get_warnings()  # the reader is happy: only the gap check can see it
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert v["status"] == "QUARANTINE"
    assert "GAP_BYTES" in _codes(v)
    assert v["signal"]["level"] == "critical"


def _objstm_unlisted_entry(v2: bytes) -> bytes:
    """One more header pair in an object stream (N raised to match) that no xref entry names,
    and the object it points at."""
    num, _, dec = _streams(v2, "/ObjStm")[0]
    with pikepdf.open(io.BytesIO(v2)) as pdf:
        o = pdf.get_object((num, 0))
        n, first = int(o.N), int(o.First)
    pairs = [int(x) for x in dec[:first].split()]
    body = dec[first:]
    pairs += [9999, len(body) + 1]
    head = b" ".join(b"%d" % x for x in pairs) + b"\n"
    new = head + body + b"\n" + HIDDEN_STR
    return _patch_stream(
        v2,
        num,
        zlib.compress(new, 9),
        subs=((rb"/N \d+", b"/N %d" % (n + 1)), (rb"/First \d+", b"/First %d" % len(head))),
    )


def test_object_stream_entry_no_xref_names_is_found(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine
) -> None:
    base, expected = _held_out(corpus, "v2")
    data = _objstm_unlisted_entry(base)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        assert not pdf.get_warnings()
    assert _streams(data, "/ObjStm")[0][2].endswith(HIDDEN_STR)
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert "GAP_BYTES" in _codes(v)
    assert v["signal"]["level"] == "critical"


def _tab_runs(v1: bytes) -> bytes:
    at = v1.rfind(b"\nxref\n") + 1
    run = b"\t" * 400
    return _set_startxref(v1[:at] + run + v1[at:], _startxref(v1) + len(run))


@pytest.mark.parametrize(
    ("attack", "codes", "level"),
    [
        # unseen tabs: the kind warns, and as separators off the producer's spelling they are critical
        (_odd_separator(b"\t"), {"GAP_WHITESPACE_KIND", "GAP_BYTES"}, "critical"),
        (_odd_separator(b"\x0c"), {"GAP_BYTES"}, "critical"),  # form feed: critical on its own
        (_tab_runs, {"GAP_BYTES"}, "critical"),  # unseen tab with whitespace over the budget
    ],
    ids=["tab", "form_feed", "tab_over_budget"],
)
def test_unseen_whitespace_kind_severity(  # noqa: PLR0913, PLR0917 (fixtures and parameters)
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, attack: Any, codes: set[str], level: str
) -> None:
    """D3: NUL or form feed, or any unseen value with excess whitespace, is critical; an
    unseen tab is a separator off the producer's spelling, critical once over the slack."""
    base, expected = _held_out(corpus, "v1")
    v = golden_engine.verify(attack(base), expected=expected, today=corpus_today)
    got = _codes(v) & {"GAP_BYTES", "GAP_WHITESPACE_KIND"}
    assert got == codes, v["findings"]
    assert v["signal"]["level"] == level


@pytest.mark.parametrize("mode", [pikepdf.ObjectStreamMode.disable, pikepdf.ObjectStreamMode.generate])
def test_linearized_genuine_file_has_no_gap_bytes(corpus: Path, mode: Any) -> None:
    """A linearized file has two xref sections and a first-page trailer: all on the chain."""
    base, _ = _held_out(corpus, "v1")
    buf = io.BytesIO()
    with pikepdf.open(io.BytesIO(base)) as pdf:
        pdf.save(buf, linearize=True, object_stream_mode=mode)
    data = buf.getvalue()
    with pikepdf.open(io.BytesIO(data)) as pdf:
        assert not pdf.get_warnings()
        facts = hf.collect(pdf, pikepdf, data)
    assert "incomplete" not in facts
    assert facts["gaps"]["strayBytes"] == 0


def test_bytes_skipped_past_the_stream_length_are_stray() -> None:
    body = b"1 0 obj\n<< /Length 3 >>\nstream\nabc" + b"HIDDEN" * 50 + b"\nendstream\nendobj\n"
    data = b"%PDF-1.7\n" + body
    assert gaps.walk(data, len(data), lambda a, b: None)["strayBytes"] == 300
    exact = b"%PDF-1.7\n1 0 obj\n<< /Length 3 >>\nstream\nabc\nendstream\nendobj\n"
    assert gaps.walk(exact, len(exact), lambda a, b: None)["strayBytes"] == 0


def test_object_stream_counts_whitespace_inside_hex_strings() -> None:
    plain = gaps.objstm_gaps(b"1 0 <4142>", 1, 4)
    padded = gaps.objstm_gaps(b"1 0 <41" + b" \x00" * 500 + b"42>", 1, 4)
    assert cast(int, padded["whitespaceBytes"]) - cast(int, plain["whitespaceBytes"]) >= 1000


@pytest.mark.parametrize("layout", ["v1", "v2"])
def test_genuine_incremental_update_has_no_gap_bytes(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, layout: str
) -> None:
    """The old body of an updated object is listed by an older xref section: superseded, not
    stray. A producer that writes one revision has a superseded budget of zero."""
    base, expected = _held_out(corpus, layout)
    assert "GAP_BYTES" not in _codes(golden_engine.verify(base, expected=expected, today=corpus_today))
    data = _with_catalog_key(base)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        g = hf.collect(pdf, pikepdf, data)["gaps"]
    assert g["strayBytes"] == 0
    assert g["supersededBytes"] > 0
    assert g["sections"] == 2
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    gap = [f["detail"] for f in v["findings"] if f["code"] == "GAP_BYTES"]
    assert any(d.startswith("supersededBytes") for d in gap)
    assert not any("stray" in d for d in gap)


def test_indirect_number_objects_are_accounted() -> None:
    """An indirect integer (an indirect /Length, common in real files) has no objgen in
    pikepdf: the object accounting used to fail on every such file."""
    bodies = [
        b"<< /Type /Catalog /Pages 2 0 R /N 4 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] /Resources << >> >>",
        b"7",
    ]
    out = bytearray(b"%PDF-1.7\n")
    offsets = []
    for i, body in enumerate(bodies, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 5\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref
    data = bytes(out)
    with pikepdf.open(io.BytesIO(data)) as doc:
        assert not doc.get_warnings()
        facts = hf.collect(doc, pikepdf, data)
    assert "incomplete" not in facts
    assert facts["objects"]["kinds"]["value:number"] == [1, 1]
    assert facts["objects"]["unreferenced"] == []


def test_strings_inside_values_are_not_counted_as_gaps() -> None:
    """Brackets and whitespace inside literal strings are content, on the fast path and the
    token path alike; an unbalanced closer outside a string is stray."""
    clean = b"%PDF-1.7\n1 0 obj\n<< /A (ab) /B (x [ << y) /C (a\tb   c) /D [(q)(r)] >>\nendobj\n"
    got = gaps.walk(clean, len(clean), lambda a, b: None)
    assert (got["strayBytes"], got["whitespaceBytes"]) == (0, 0)
    assert set(cast(dict[str, int], got["whitespaceKinds"])) == {"0a", "20"}
    bad = clean.replace(b"/D [(q)(r)]", b"/D [(q)(r)>>]")
    assert gaps.walk(bad, len(bad), lambda a, b: None)["strayBytes"] == 2


def test_gap_scan_out_of_time_is_a_critical_finding(
    corpus: Path, golden_template: Template, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A document whose syntax takes longer to scan than the budget gets a finding of its
    own, instead of the worker being killed (a PARSE_ERROR at warning level)."""
    base, _ = _held_out(corpus, "v1")
    monkeypatch.setattr(hf, "gap_budget", lambda: gaps.Budget(-1.0))
    monkeypatch.setattr(gaps, "CHECK_EVERY", 1)
    with pikepdf.open(io.BytesIO(base)) as pdf:
        facts = hf.collect(pdf, pikepdf, base)
    assert facts["incomplete"] == {"gaps": "CpuBudget"}
    assert facts["gaps"] is None
    prof = next(v for v in golden_template["versions"] if v["id"] == "layout-1")["hardening"]
    found = hp.check(base, facts, prof, GOLDEN_KEY)
    assert [f["code"] for f in found] == ["HARDENING_INCOMPLETE"]
    assert signal_of(["HARDENING_INCOMPLETE"]) == "critical"


@pytest.mark.parametrize(("limit", "used", "share"), [(10, 0.5, 4.75), (2, 1.5, 0.25), (1, 1.2, 0.0)])
def test_gap_budget_stays_below_the_worker_cpu_limit(
    monkeypatch: pytest.MonkeyPatch, limit: int, used: float, share: float
) -> None:
    """Half of the CPU time left, never negative (D6: a small limit after a slow start)."""
    monkeypatch.setattr(resource, "getrlimit", lambda _: (limit, limit))
    monkeypatch.setattr(time, "process_time", lambda: used)
    budget = hf.gap_budget()
    assert budget.deadline == pytest.approx(used + share)
    assert used <= budget.deadline <= max(used, limit)
    monkeypatch.undo()


def test_gap_budget_without_a_cpu_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(resource, "getrlimit", lambda _: (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    assert hf.gap_budget().deadline <= time.process_time() + hf.GAP_CPU_DEFAULT


# ---------------------------------------------------------------- variable streams: decoded budget
VARIABLE_NAMES = ["ÉLÉGANT", "ÜBER", "ÖFFNEN", "ÑANDÚ", "ÇEDILLA", "ÅNGSTRÖM", "ŁÓDŹ", "ŽELVA"]


@pytest.fixture(scope="module")
def variable_subsets(
    golden_key_file: Path, tmp_path_factory: pytest.TempPathFactory
) -> tuple[Engine, list[tuple[bytes, Any]]]:
    """A template whose font subsets (and so their ToUnicode maps) differ per document."""
    rng = random.Random(42)  # noqa: S311 (test data)
    today = dt.date(2026, 12, 1)
    docs = []
    for w in VARIABLE_NAMES:
        vals = fixtures.genuine_values(rng, today, inspector=f"ROWAN {w}")
        docs.append((fixtures.draw_template(vals), fixtures.requested(vals)))
    tpl = load_template(EXAMPLE_TEMPLATE, load_library())
    res = learn(
        [d for d, _ in docs[:6]],
        template=tpl,
        template_id=tpl["id"],
        settings=Settings(profile_key_path=golden_key_file),
        reference_fonts={"/DejaVuSans": hf.reference_glyphs(fixtures.find_font())},
    )
    tpl = res["template"]
    for n, cand in enumerate(res["added_candidates"], start=1):
        approve(tpl, cand, f"v-{n}", "test-suite")
    store = TemplateStore(tmp_path_factory.mktemp("varsub"), load_library())
    store.put(tpl)
    return Engine(store, Settings(profile_key_path=golden_key_file)), docs[6:]


def _cmap_minibomb(data: bytes) -> tuple[bytes, int]:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        tu = next(
            o.ToUnicode
            for o in pdf.objects
            if isinstance(o, pikepdf.Dictionary) and isinstance(o.get("/ToUnicode"), pikepdf.Stream)
        )
        encode_like(tu, zlib.compress(tu.read_bytes() + b"\n" + b" " * (200 << 10), 9))
        raw = len(tu.read_raw_bytes())
        buf = io.BytesIO()
        pdf.save(
            buf, static_id=True, stream_decode_level=pikepdf.StreamDecodeLevel.none, compress_streams=False
        )
    return buf.getvalue(), raw


def _cmap_comment(data: bytes) -> tuple[bytes, int]:
    """A 200-byte comment (hex digits) after the end of a variable ToUnicode map (fuzz 1)."""
    with pikepdf.open(io.BytesIO(data)) as pdf:
        tu = next(
            o.ToUnicode
            for o in pdf.objects
            if isinstance(o, pikepdf.Dictionary) and isinstance(o.get("/ToUnicode"), pikepdf.Stream)
        )
        dec = tu.read_bytes() + b"%" + random.Random(5).randbytes(100).hex().encode() + b"\n"  # noqa: S311
        encode_like(tu, zlib.compress(dec, 9))
        buf = io.BytesIO()
        pdf.save(
            buf, static_id=True, stream_decode_level=pikepdf.StreamDecodeLevel.none, compress_streams=False
        )
    return buf.getvalue(), len(dec)


def test_comment_inside_a_variable_cmap_is_counted(variable_subsets: Any) -> None:
    engine, held = variable_subsets
    data, expected = held[0]
    bomb, _ = _cmap_comment(data)
    v = engine.verify(bomb, expected=expected, today=dt.date(2026, 12, 1))
    assert v["status"] == "QUARANTINE"
    assert "GAP_BYTES" in _codes(v)
    assert v["signal"]["level"] == "critical"


def test_decoded_growth_with_a_new_skeleton_is_still_critical(variable_subsets: Any) -> None:
    """Fuzz 2: decoded growth plus a skeleton change (a new catalog key) used to warn only."""
    engine, held = variable_subsets
    data, expected = held[0]
    bomb, _ = _cmap_minibomb(data)
    v = engine.verify(_with_catalog_key(bomb), expected=expected, today=dt.date(2026, 12, 1))
    assert "UNKNOWN_TEMPLATE" in _codes(v)
    assert "OBJECT_BUDGET" in _codes(v)
    assert (v["signal"]["level"], v["signal"]["handling"]) == ("critical", "malware_analysis")


def test_expansion_ceiling_needs_no_profile() -> None:
    """An absolute ceiling on decoded size per stream and in total, layout independent."""
    res = [
        {"obj": 1, "kind": "cmap", "rawBytes": 1000, "decodedBytes": 200 << 10},
        {"obj": 2, "kind": "content", "rawBytes": 10 << 10, "decodedBytes": 60 << 10},
        {"obj": 3, "kind": "image", "rawBytes": 10, "decodedBytes": 30 << 20},
    ]
    codes = [f["detail"] for f in hp.check_layout_free(b"", {"resources": res, "signatures": []})]
    assert codes == [f"streams over 50x decode to {200 << 10} bytes"]
    many = [{"obj": i, "kind": "form", "rawBytes": 4 << 20, "decodedBytes": 5 << 20} for i in range(14)]
    out = hp.check_layout_free(b"", {"resources": many, "signatures": []})
    assert [f["code"] for f in out] == ["OBJECT_BUDGET"]


def test_many_small_padded_streams_add_up() -> None:
    """1,000 streams of 63 KiB each from 86 bytes stay under any per-stream
    ceiling; the streams over the ratio are summed."""
    split = [{"obj": i, "kind": "form", "rawBytes": 86, "decodedBytes": 63 << 10} for i in range(1000)]
    out = hp.check_layout_free(b"", {"resources": split, "signatures": []})
    assert [f["code"] for f in out] == ["OBJECT_BUDGET"]
    assert "over 50x" in out[0]["detail"]
    prof = {"expansion": {"ratio": 3.0, "highRatioBytes": 64 << 10}}
    learned = hp._check_learned_expansion({"resources": split}, prof)
    assert {f["code"] for f in learned} == {"OBJECT_BUDGET"}


def test_images_count_in_the_ceilings() -> None:
    """Images were left out of every ceiling (a 200 MiB Flate image passed)."""
    big = [{"obj": 1, "kind": "image", "rawBytes": 1 << 20, "decodedBytes": 300 << 20}]
    out = hp.check_layout_free(b"", {"resources": big, "signatures": []})
    assert ["images decode to" in f["detail"] for f in out] == [True]


def test_variable_jpeg_is_not_an_image_profile_finding() -> None:
    """Fuzz 5: a DCT image is not decoded here (decodedBytes None), and the learned set has
    no None, so every variable JPEG was flagged. Its frame size is checked instead."""
    prof_img = {"w": 40, "h": 30, "bpc": 8, "cs": "/DeviceRGB", "filter": "/DCTDecode", "smask": False}
    rec = {
        "obj": 7,
        "kind": "image",
        "rawSha": "x",
        "rawBytes": 900,
        "profile": prof_img,
        "decodedBytes": None,
        "jpegOk": True,
        "jpegSize": [40, 30],
    }
    prof = {
        "fixed": [],
        "counts": {"image": [1, 1]},
        "variableImages": {hp._profile_key(prof_img): {"maxRawBytes": 1000, "decodedBytes": []}},
    }
    assert hp._check_resources([rec], prof) == []
    assert [f["code"] for f in hp._check_resources([{**rec, "jpegSize": [41, 30]}], prof)] == [
        "IMAGE_PROFILE"
    ]


def test_variable_cmap_decoded_size_has_a_budget(variable_subsets: Any) -> None:
    """A variable ToUnicode map of normal raw size that decodes to 200 KiB (P1)."""
    engine, held = variable_subsets
    data, expected = held[0]
    today = dt.date(2026, 12, 1)
    assert _codes(engine.verify(data, expected=expected, today=today)) == set()
    bomb, raw = _cmap_minibomb(data)
    assert raw < 2000
    v = engine.verify(bomb, expected=expected, today=today)
    assert v["status"] == "QUARANTINE"
    assert "OBJECT_BUDGET" in _codes(v)
    assert engine.verify(held[1][0], expected=held[1][1], today=today)["status"] == "PASS"


def test_tail_checks_run_without_a_profile(corpus: Path, corpus_today: dt.date, tmp_path: Path) -> None:
    """P8: a template learned without hardening still catches a NUL tail and a fake end
    marker after the real one (intake runs regardless of hardening)."""
    tpl = load_template(EXAMPLE_TEMPLATE, load_library())
    res = learn(
        [(corpus / e["id"]).read_bytes() for e in _entries(corpus, "v1")[:3]],
        template=tpl,
        template_id=tpl["id"],
        settings=Settings(),
        harden=False,
    )
    tpl = res["template"]
    approve(tpl, res["added_candidates"][0], "plain-1", "test-suite")
    store = TemplateStore(tmp_path, load_library())
    store.put(tpl)
    engine = Engine(store, Settings())
    base, expected = _held_out(corpus, "v1")
    assert engine.verify(base, expected=expected, today=corpus_today)["status"] == "PASS"
    for tail in (b"\x00" * 500, b"HIDDEN_PAYLOAD_" * 25 + b"\n%%EOF\n"):
        v = engine.verify(base + tail, expected=expected, today=corpus_today)
        assert "TRAILING_DATA" in _codes(v), tail[:8]


@pytest.fixture(scope="module")
def worker_killer() -> bytes:
    """400 000 short strings with spaces: the gap scan, the text extraction and the rest take
    well over one CPU second, so a worker limited to one second is killed (SIGXCPU)."""
    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.trailer.Info = pdf.make_indirect(
        pikepdf.Dictionary(X=pikepdf.Array([pikepdf.String("a b")] * 400_000))
    )
    buf = io.BytesIO()
    pdf.save(buf)
    return buf.getvalue()


def test_worker_failure_ranks_by_template_binding(
    golden_key_file: Path, golden_template: Template, worker_killer: bytes, tmp_path: Path
) -> None:
    """Bound to a template (an id, inline rules, or a store of one template), a worker crash
    is critical; unbound it keeps the parser_abuse policy (warning)."""
    limits = Settings(profile_key_path=golden_key_file, sandbox=SandboxLimits(cpu_s=1))
    many = TemplateStore(tmp_path / "many", load_library())
    other = copy.deepcopy(golden_template)
    other["id"] = "other-report"
    many.put(golden_template)
    many.put(other)
    engine = Engine(many, limits)
    single = TemplateStore(tmp_path / "one", load_library())
    single.put(golden_template)
    unbound = engine.verify(worker_killer)
    bound = engine.verify(worker_killer, template_id=golden_template["id"])
    inline = engine.verify(worker_killer, templates=[golden_template])
    only = Engine(single, limits).verify(worker_killer)
    for v in (unbound, bound, inline, only):
        assert v["status"] == "QUARANTINE"
        assert [(f["code"], f["check"]) for f in v["findings"]] == [("CHECK_ERROR", "worker")], v["findings"]
    assert (unbound["signal"]["level"], unbound["signal"]["handling"]) == ("warning", "malware_analysis")
    for v in (bound, inline, only):
        assert (v["signal"]["level"], v["signal"]["handling"]) == ("critical", "malware_analysis")


def test_worker_failure_rule_keys_off_the_check_not_the_code() -> None:
    parse = finding("PARSE_ERROR", "QUARANTINE", "worker", "MemoryError")
    other = finding("PARSE_ERROR", "QUARANTINE", "structure", "x")
    assert classify([parse], bound=True)["level"] == "critical"
    assert classify([parse], bound=False)["level"] == "warning"
    assert classify([other], bound=True)["level"] == "warning"


# ---------------------------------------------------------------- 2. object and xref streams
def _objstm_trailing(v2: bytes) -> bytes:
    num, raw, _ = _streams(v2, "/ObjStm")[0]
    return _patch_stream(v2, num, raw + b"HIDDEN-AFTER-ZLIB-" * 30)


def _xref_trailing(v2: bytes) -> bytes:
    num, raw, _ = _streams(v2, "/XRef")[0]
    return _patch_stream(v2, num, raw + b"HIDDEN-AFTER-ZLIB-" * 30)


def _objstm_padding(v2: bytes) -> bytes:
    num, _, dec = _streams(v2, "/ObjStm")[0]
    return _patch_stream(v2, num, _padded(dec, 200))


@pytest.mark.parametrize(
    ("attack", "code"),
    [
        (_objstm_trailing, "FLATE_TRAILING"),
        (_xref_trailing, "FLATE_TRAILING"),
        (_objstm_padding, "FLATE_PADDING"),
    ],
)
def test_hidden_bytes_in_container_streams(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, attack: Any, code: str
) -> None:
    base, expected = _held_out(corpus, "v2")
    v = golden_engine.verify(attack(base), expected=expected, today=corpus_today)
    assert v["status"] == "QUARANTINE"
    assert code in _codes(v)


def test_object_stream_value_beyond_its_objects(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine
) -> None:
    """Extra values after the last object inside a decoded object stream are stray bytes."""
    base, expected = _held_out(corpus, "v2")
    num, _, dec = _streams(base, "/ObjStm")[0]
    v = golden_engine.verify(
        _patch_stream(base, num, zlib.compress(dec + b"\n(" + b"HIDDEN" * 100 + b")\n", 9)),
        expected=expected,
        today=corpus_today,
    )
    assert "GAP_BYTES" in _codes(v)


# ---------------------------------------------------------------- 3. decompression bombs in containers
def test_object_stream_bomb(corpus: Path, corpus_today: dt.date, golden_engine: Engine) -> None:
    base, expected = _held_out(corpus, "v2")
    num, _, dec = _streams(base, "/ObjStm")[0]
    v = golden_engine.verify(
        _patch_stream(base, num, zlib.compress(dec + b"\n" + b" " * (2 << 20), 9)),
        expected=expected,
        today=corpus_today,
    )
    assert v["status"] == "QUARANTINE"
    assert {"OBJECT_BUDGET", "GAP_BYTES"} <= _codes(v)


def test_object_stream_nested_flate_bomb(corpus: Path, corpus_today: dt.date, golden_engine: Engine) -> None:
    base, expected = _held_out(corpus, "v2")
    num, _, dec = _streams(base, "/ObjStm")[0]
    inner = zlib.compress(dec + b"\n" + b" " * (8 << 20), 9)
    data = _patch_stream(base, num, zlib.compress(inner, 9), new_filter=b"[/FlateDecode /FlateDecode]")
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert v["status"] == "QUARANTINE"
    assert {"RESOURCE_UNKNOWN", "OBJECT_BUDGET"} <= _codes(v)


def test_container_decode_is_bounded(corpus: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Decoding a container for the checks stops at the cap instead of inflating everything."""
    base, _ = _held_out(corpus, "v2")
    num, _, dec = _streams(base, "/ObjStm")[0]
    inner = zlib.compress(dec + b"\n" + b" " * (4 << 20), 9)
    data = _patch_stream(base, num, zlib.compress(inner, 9), new_filter=b"[/FlateDecode /FlateDecode]")
    monkeypatch.setattr(hf, "CONTAINER_INFLATE_CAP", 1 << 20)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        rec = hf.container_facts(pdf.get_object((num, 0)), pikepdf, set())
    assert rec["decodedOverCap"] is True
    assert rec["decodedBytes"] is None
    assert hf.inflate(zlib.compress(b"x" * 5000), 1000)["over"] is True
    assert hf.inflate(b"not zlib")["error"] is True
    assert hf.chain_decode(b"abc", ["/LZWDecode"], 10) == (None, False)


def _container(raw: bytes, filters: list[str]) -> Any:
    pdf = pikepdf.new()
    o = pdf.make_stream(b"")
    o.write(raw, filter=pikepdf.Array([pikepdf.Name(f) for f in filters]))
    o.Type, o.N, o.First = pikepdf.Name.ObjStm, 0, 0
    return pdf, o


@pytest.mark.parametrize(
    ("outer", "encode"),
    [
        ("/ASCII85Decode", lambda b: base64.a85encode(b) + b"~>"),
        ("/ASCIIHexDecode", lambda b: b.hex().encode() + b">"),
    ],
)
def test_ascii_wrapped_container_is_measured_not_guessed(
    monkeypatch: pytest.MonkeyPatch, outer: str, encode: Any
) -> None:
    """An ASCII layer over Flate is decoded to measure the Flate layer (P6): a bomb stops at
    the cap, and a large genuine container is not flagged by a worst-case guess."""
    monkeypatch.setattr(hf, "CONTAINER_INFLATE_CAP", 1 << 20)
    bomb = encode(zlib.compress(b" " * (2 << 20), 9))
    _pdf, o = _container(bomb, [outer, "/FlateDecode"])
    rec = hf.container_facts(o, pikepdf, set())
    assert (rec["decodedOverCap"], rec["decodedBytes"]) == (True, None)
    assert [f["code"] for f in hp.check_layout_free(b"", {"resources": [rec], "signatures": []})] == [
        "OBJECT_BUDGET"
    ]
    noise = random.Random(7).randbytes(300 << 10)  # noqa: S311 (test data); does not compress: raw size near decoded size
    _pdf, o = _container(encode(zlib.compress(noise, 9)), [outer, "/FlateDecode"])
    rec = hf.container_facts(o, pikepdf, set())
    assert rec["decodedBytes"] == len(noise)
    assert "decodedOverCap" not in rec
    assert hf.chain_decode(encode(zlib.compress(b"abc")), [outer, "/FlateDecode"], 10) == (b"abc", False)
    assert hf.chain_decode(encode(zlib.compress(b"a" * 100)), [outer, "/FlateDecode"], 10) == (None, True)


@pytest.mark.parametrize("ws", [b"\n", b" " * 32 + b"\n", b"\r\n\t\x0c" * 50])
def test_startxref_value_is_found_after_any_whitespace(ws: bytes) -> None:
    """The value used to be looked for in a 40-byte window."""
    data = b"%PDF-1.4\n...\nstartxref" + ws + b"1234\n%%EOF\n"
    assert hf._startxref(data, len(data)) == 1234


def test_unresolved_xref_chain_is_a_finding() -> None:
    """Without a readable chain the gap checks cannot run: that is reported, not skipped."""
    pdf = pikepdf.new()
    pdf.add_blank_page()
    buf = io.BytesIO()
    pdf.save(buf)
    data = re.sub(rb"startxref\s+\d+", b"startxref\n9", buf.getvalue())
    with pikepdf.open(io.BytesIO(data)) as broken:
        facts = hf.collect(broken, pikepdf, data)
    assert facts["incomplete"] == {"gaps": "XrefUnresolved"}


def _lzw_encode(data: bytes) -> bytes:
    """LZW with early change, as PDF readers expect (test helper)."""
    table = {bytes([i]): i for i in range(256)}
    width, nxt, bits, n, out, w = 9, 258, 0, 0, bytearray(), b""

    def emit(code: int) -> None:
        nonlocal bits, n
        bits, n = (bits << width) | code, n + width
        while n >= 8:
            n -= 8
            out.append((bits >> n) & 0xFF)

    emit(256)
    for c in data:
        wc = w + bytes([c])
        if wc in table:
            w = wc
            continue
        emit(table[w])
        table[wc], nxt = nxt, nxt + 1
        if nxt + 1 > (1 << width) and width < 12:
            width += 1
        if nxt >= 4094:
            emit(256)
            table, width, nxt = {bytes([i]): i for i in range(256)}, 9, 258
        w = bytes([c])
    if w:
        emit(table[w])
    emit(257)
    if n:
        out.append((bits << (8 - n)) & 0xFF)
    return bytes(out)


def _run_length(data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 128):
        chunk = data[i : i + 128]
        if len(set(chunk)) == 1 and len(chunk) > 1:
            out += bytes([257 - len(chunk), chunk[0]])
        else:
            out += bytes([len(chunk) - 1]) + chunk
    return bytes(out + b"\x80")


SAMPLE = (b"BT /F1 12 Tf 72 712 Td (sample text) Tj ET\n" * 400) + bytes(range(256)) * 20 + b"\x00" * 3000


@pytest.mark.parametrize(
    ("filters", "encode"),
    [
        (["/FlateDecode"], zlib.compress),
        (["/ASCII85Decode"], lambda b: base64.a85encode(b, wrapcol=72) + b"~>"),
        (["/ASCIIHexDecode"], lambda b: b.hex().encode() + b">"),
        (["/RunLengthDecode"], _run_length),
        (["/LZWDecode"], _lzw_encode),
        (["/ASCII85Decode", "/FlateDecode"], lambda b: base64.a85encode(zlib.compress(b)) + b"~>"),
        (["/ASCIIHexDecode", "/LZWDecode"], lambda b: _lzw_encode(b).hex().encode() + b">"),
    ],
    ids=lambda x: "+".join(x) if isinstance(x, list) else "",
)
def test_streaming_decoders_agree_with_the_reader(filters: list[str], encode: Any) -> None:
    """Every layer is measured by decoding it in chunks, and the result is what
    qpdf decodes (not an estimate)."""
    raw = encode(SAMPLE)
    pdf = pikepdf.new()
    o = pdf.make_stream(b"")
    o.write(raw, filter=pikepdf.Array([pikepdf.Name(f) for f in filters]))
    assert o.read_bytes(pikepdf.StreamDecodeLevel.specialized) == SAMPLE
    assert decode.decode(raw, filters, 10 << 20) == SAMPLE
    assert decode.measure(raw, filters, 10 << 20) == len(SAMPLE)
    with pytest.raises(decode.OverCap):
        decode.measure(raw, filters, len(SAMPLE) - 1)


def test_ascii85_wrapped_flate_is_not_guessed_over_the_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 265 KiB genuine [/ASCII85Decode /FlateDecode] stream (the ReportLab
    default) used to be estimated at 280 MB."""
    data = random.Random(3).randbytes(265 << 10)  # noqa: S311 (test data)
    raw = base64.a85encode(zlib.compress(data)) + b"~>"
    assert hf.decoded_bound(raw, ["/ASCII85Decode", "/FlateDecode"], hf.INFLATE_CAP) == len(data)
    lzw = _lzw_encode(b"x" * (100 << 10))
    assert hf.decoded_bound(lzw, ["/LZWDecode"], hf.INFLATE_CAP) == 100 << 10


def test_broken_flate_is_never_decoded_unbounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """A bad Adler-32 made the bound 0, and qpdf then decoded the whole bomb."""
    monkeypatch.setattr(hf, "CONTAINER_INFLATE_CAP", 1 << 20)
    inner = zlib.compress(b" " * (4 << 20), 9)
    outer = bytearray(zlib.compress(inner, 9))
    outer[-1] ^= 1  # the checksum of the outer layer
    _pdf, o = _container(bytes(outer), ["/FlateDecode", "/FlateDecode"])
    rec = hf.container_facts(o, pikepdf, set())
    assert rec["decodedOverCap"] is True
    assert [f["code"] for f in hp.check_layout_free(b"", {"resources": [rec], "signatures": []})] == [
        "OBJECT_BUDGET"
    ]
    assert hf.decoded_bound(bytes(outer[:-4]) + b"\0\0\0\0", ["/FlateDecode"], 1 << 30) > 1 << 30


def test_legacy_19_byte_xref_rows_are_accepted(corpus: Path) -> None:
    """Some writers end rows with a single "\\n" (19 bytes); qpdf accepts them."""
    base, _ = _held_out(corpus, "v1")
    at = base.rfind(b"\nxref\n")
    table = re.sub(rb"(\d{10} \d{5} [nf]) \n", rb"\1\n", base[at:])
    data = base[:at] + table
    assert data != base
    with pikepdf.open(io.BytesIO(data)) as pdf:
        facts = hf.collect(pdf, pikepdf, data)
    assert "incomplete" not in facts
    assert facts["gaps"]["strayBytes"] == 0


@pytest.mark.parametrize(
    "shape",
    [
        b"%s",  # a bare run of digits at top level
        b"%sX",  # digits that turn out to be a keyword
        b"[ %sX ]",  # the same inside an array (the bulk path)
        b"<< /K %s.%sQ >>",
    ],
    ids=["digits", "digits_kw", "array", "dict_real"],
)
def test_number_tokens_are_linear(shape: bytes) -> None:
    """Fuzz 3: 16k digits took seconds (backtracking in the number token); 1 MB of digits
    must finish well inside the budget."""
    digits = b"7" * (1 << 20)
    body = shape.replace(b"%s", digits)
    data = b"%PDF-1.7\n1 0 obj\n" + body + b"\nendobj\n"
    t = time.process_time()
    out = gaps.walk(data, len(data), lambda a, b: None)
    assert time.process_time() - t < 2.0
    assert isinstance(out["strayBytes"], int)


def test_huge_digit_runs_do_not_break_the_checks() -> None:
    """Fuzz 4: int() on more than 4300 digits raises ValueError (a CHECK_ERROR before)."""
    big = b"9" * 6000
    data = (
        b"%PDF-1.7\n" + big + b" 0 obj\n<< /Length " + big + b" >>\nstream\nabc\nendstream\nendobj\n"
        b"% " + big + b" 0 obj\n1 0 obj\n<< /Prev " + big + b" /R " + big + b" 0 R >>\nendobj\n"
        b"trailer\n<< /Prev " + big + b" >>\nstartxref\n" + big + b"\n%%EOF\n"
    )
    assert duplicate_objects(data) == []
    orphan_objects(data, set())
    syntax_bytes(data)
    intake(data, max_bytes=1 << 30)
    gaps.walk(data, len(data), lambda a, b: None)
    gaps.objstm_gaps(big + b" 0 1 " + big + b" (x) (y)", 2, 8 + 2 * len(big))
    gaps._top_level_ints(b"<< /Prev " + big + b" >>", 0, (b"/Prev",), gaps.UNLIMITED)
    assert hf._startxref(data, len(data)) is None


# ---------------------------------------------------------------- 4 and 5. signatures
@pytest.fixture(scope="module")
def signer() -> tuple[Any, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic test signer")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.UTC))
        .not_valid_after(dt.datetime(2028, 1, 1, tzinfo=dt.UTC))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def sign(
    base: bytes,
    signer: tuple[Any, x509.Certificate],
    *,
    nested: bool,
    extra: x509.Certificate | None = None,
    kid_name: bool = True,
) -> bytes:
    """Sign in an incremental update. With `nested`, the signature field is a kid of a parent
    field in the AcroForm tree (its /FT and /V on the kid), as some signing tools write it;
    `kid_name=False` leaves that kid without its own /T."""
    key, cert = signer
    with pikepdf.open(io.BytesIO(base)) as pdf:
        root, page, size = pdf.Root.objgen[0], pdf.pages[0].obj.objgen[0], int(pdf.trailer.Size)
        catalog = pdf.Root.unparse(resolved=True).strip()
    parent, field, value = size, size + 1, size + 2
    top = parent if nested else field
    widget = (
        b"/Type /Annot /Subtype /Widget /FT /Sig /T (Sig1) /V %d 0 R /Rect [0 0 0 0] /P %d 0 R /F 132"
        % (
            value,
            page,
        )
    )
    objects = [(root, catalog[:-2] + b" /AcroForm << /Fields [%d 0 R] /SigFlags 3 >> >>" % top)]
    if nested:
        objects.append((parent, b"<< /T (Signatures) /Kids [%d 0 R] >>" % field))
        widget += b" /Parent %d 0 R" % parent
        if not kid_name:
            widget = widget.replace(b" /T (Sig1)", b"")
    objects.append((field, b"<< " + widget + b" >>"))
    placeholder_br = b"[0000000000 0000000000 0000000000 0000000000]"
    slot = b"<" + b"0" * SLOT_HEX + b">"
    objects.append(
        (
            value,
            b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange "
            + placeholder_br
            + b" /Contents "
            + slot
            + b" /M (D:20261201120000Z) >>",
        )
    )
    out = bytearray(_append_revision(base, objects, size + 3, root))
    br_at = out.rfind(placeholder_br)
    c0 = out.rfind(slot)
    c1 = c0 + len(slot)
    out[br_at : br_at + len(placeholder_br)] = b"[%010d %010d %010d %010d]" % (0, c0, c1, len(out) - c1)
    builder = pkcs7.PKCS7SignatureBuilder().set_data(bytes(out[:c0]) + bytes(out[c1:]))
    builder = builder.add_signer(cert, key, hashes.SHA256())
    if extra is not None:
        builder = builder.add_certificate(extra)
    cms = builder.sign(
        serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary]
    )
    out[c0:c1] = b"<" + cms.hex().encode().ljust(SLOT_HEX, b"0") + b">"
    return bytes(out)


def _signed_template(
    corpus: Path, signer: Any, key_file: Path, *, nested: bool, tid: str
) -> tuple[Template, list[tuple[bytes, Any]]]:
    """A template learned from signed genuine v1 files; returns it with held-out signed files."""
    files = [
        (
            sign((corpus / e["id"]).read_bytes(), signer, nested=nested),
            json.loads((corpus / e["expected_file"]).read_text()),
        )
        for e in _entries(corpus, "v1")[: SIGNED_TRAIN + 2]
    ]
    tpl = load_template(EXAMPLE_TEMPLATE, load_library())
    res = learn(
        [d for d, _ in files[:SIGNED_TRAIN]],
        template=tpl,
        template_id=tid,
        settings=Settings(profile_key_path=key_file),
        reference_fonts={"/DejaVuSans": hf.reference_glyphs(fixtures.find_font())},
    )
    assert len(res["added_candidates"]) == 1
    tpl = res["template"]
    approve(tpl, res["added_candidates"][0], "signed-1", "test-suite")
    return tpl, files[SIGNED_TRAIN:]


@pytest.fixture(scope="module")
def signed_engine(golden_key_file: Path, tmp_path_factory: pytest.TempPathFactory) -> Engine:
    return Engine(
        TemplateStore(tmp_path_factory.mktemp("signed"), load_library()),
        Settings(profile_key_path=golden_key_file),
    )


@pytest.fixture(scope="module")
def flat_signed(corpus: Path, signer: Any, golden_key_file: Path) -> tuple[Template, list[tuple[bytes, Any]]]:
    return _signed_template(corpus, signer, golden_key_file, nested=False, tid="signed-flat")


@pytest.fixture(scope="module")
def nested_signed(
    corpus: Path, signer: Any, golden_key_file: Path
) -> tuple[Template, list[tuple[bytes, Any]]]:
    return _signed_template(corpus, signer, golden_key_file, nested=True, tid="signed-nested")


def _nonzero_padding(data: bytes) -> bytes:
    m = hf.BYTERANGE.search(data)
    assert m is not None
    end = int(m.group(3)) - 1  # the closing ">" of the slot
    return data[: end - 64] + b"DEADBEEF" * 8 + data[end:]


def _verify(engine: Engine, tpl: Template, data: bytes, expected: Any, today: dt.date) -> Verdict:
    return engine.verify(data, expected=expected, templates=[tpl], today=today)


def test_nested_signature_field_is_seen(corpus: Path, signer: Any) -> None:
    base, _ = _held_out(corpus, "v1")
    data = sign(base, signer, nested=True)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        sigs = hf.signature_facts(pdf, pikepdf, data)
    assert len(sigs) == 1
    assert sigs[0]["field"] == "Signatures.Sig1"
    assert sigs[0]["hasValue"] is True
    assert sigs[0]["paddingNonZero"] == 0


def test_field_type_and_value_are_inherited() -> None:
    """/FT and /V on the parent, two widget kids without /T: one signature field; a loop in
    the tree and a non-dictionary entry do not break the walk."""
    pdf = pikepdf.new()
    v = pdf.make_indirect(pikepdf.Dictionary(Type=pikepdf.Name.Sig))
    parent = pdf.make_indirect(pikepdf.Dictionary(T=pikepdf.String("P"), FT=pikepdf.Name.Sig, V=v))
    kids = [pdf.make_indirect(pikepdf.Dictionary(Parent=parent)) for _ in range(2)]
    parent.Kids = pikepdf.Array(kids)
    child = pdf.make_indirect(pikepdf.Dictionary(T=pikepdf.String("C")))
    loop = pdf.make_indirect(pikepdf.Dictionary(T=pikepdf.String("L"), FT=pikepdf.Name.Tx))
    loop.Kids = pikepdf.Array([loop, child])
    acro = pikepdf.Dictionary(Fields=pikepdf.Array([parent, loop, 3]))
    got = hf.signature_fields(acro, pikepdf)
    assert [n for n, _ in got] == ["P"]


@pytest.mark.parametrize("bad", [pikepdf.Name.X, 7, pikepdf.String("x"), True])
def test_hostile_types_in_the_field_tree_do_not_break_the_walk(bad: Any) -> None:
    pdf = pikepdf.new()
    v = pdf.make_indirect(pikepdf.Dictionary(Type=pikepdf.Name.Sig, ByteRange=bad))
    sig = pdf.make_indirect(pikepdf.Dictionary(T=pikepdf.String("S"), FT=pikepdf.Name.Sig, V=v, Kids=bad))
    assert hf.signature_fields(pikepdf.Dictionary(Fields=bad), pikepdf) == []
    assert [n for n, _ in hf.signature_fields(pikepdf.Dictionary(Fields=pikepdf.Array([sig])), pikepdf)] == [
        "S"
    ]
    pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([sig]))
    assert hf.signature_facts(pdf, pikepdf, b"")[0]["byteRange"] == []


@pytest.mark.parametrize("bad", [pikepdf.Name.X, 7, pikepdf.String("x")])
def test_hostile_types_do_not_stop_the_skeleton(bad: Any) -> None:
    """A wrong type used to raise in the skeleton walk: the whole run became a PARSE_ERROR
    (warning), hiding every critical finding of the document."""
    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.add_blank_page()
    pdf.pages[0].obj.Resources = bad
    pdf.pages[0].obj.Annots = bad
    pdf.pages[1].obj.Resources = pikepdf.Dictionary(Font=bad, XObject=pikepdf.Dictionary(X=bad))
    pdf.pages[1].obj.Annots = pikepdf.Array([bad])
    pdf.Root.AcroForm = pikepdf.Dictionary(Fields=bad)
    skel, _ = skeleton_of(pdf, pikepdf)
    assert skel["fields"] == []
    pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([bad]))
    assert skeleton_of(pdf, pikepdf)[0]["fields"] == []


def test_worker_survives_an_indirect_integer() -> None:
    """An indirect /Length (a plain int to pikepdf) must not crash the worker."""
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] /Contents 4 0 R >>",
        b"<< /Length 5 0 R >>\nstream\nq Q\nendstream",
        b"3",
    ]
    data, offs = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        offs.append(len(data))
        data += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(data)
    data += b"xref\n0 6\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % o for o in offs)
    data += b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % x
    out = worker.run(bytes(data), {"fieldSets": {}})
    assert out["ok"], out
    assert "incomplete" not in out["hardening"]
    assert out["objectNumbers"] == [1, 2, 3, 4, 5]
    assert out["hardening"]["gaps"]["strayBytes"] == 0


def test_page_only_signature_widget_under_a_visited_parent() -> None:
    """A /Sig widget only in the page /Annots whose /Parent is a text field of the
    tree (whose /Kids leave the widget out) still counts as a signature."""
    pdf = pikepdf.new()
    pdf.add_blank_page()
    tx_kid = pdf.make_indirect(pikepdf.Dictionary(Subtype=pikepdf.Name.Widget))
    parent = pdf.make_indirect(
        pikepdf.Dictionary(T=pikepdf.String("P"), FT=pikepdf.Name.Tx, Kids=pikepdf.Array([tx_kid]))
    )
    tx_kid.Parent = parent
    sig = pdf.make_indirect(
        pikepdf.Dictionary(
            Subtype=pikepdf.Name.Widget, FT=pikepdf.Name.Sig, T=pikepdf.String("S"), Parent=parent
        )
    )
    pdf.pages[0].Annots = pdf.make_indirect(pikepdf.Array([tx_kid, sig]))
    pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([parent]))
    assert [s["field"] for s in hf.signature_facts(pdf, pikepdf, b"")] == ["P.S"]


def test_kid_without_a_name_can_be_the_signature_field() -> None:
    """P7: the parent has /T and nothing else; its kid has no /T but /FT /Sig and /V."""
    pdf = pikepdf.new()
    v = pdf.make_indirect(pikepdf.Dictionary(Type=pikepdf.Name.Sig))
    kid = pdf.make_indirect(pikepdf.Dictionary(Subtype=pikepdf.Name.Widget, FT=pikepdf.Name.Sig, V=v))
    parent = pdf.make_indirect(pikepdf.Dictionary(T=pikepdf.String("Signatures"), Kids=pikepdf.Array([kid])))
    kid.Parent = parent
    got = hf.signature_fields(pikepdf.Dictionary(Fields=pikepdf.Array([parent])), pikepdf)
    assert [(n, val is not None) for n, val in got] == [("Signatures", True)]


def test_wide_tree_of_direct_fields_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    fields = pikepdf.Array(
        [pikepdf.Dictionary(T=pikepdf.String(f"f{i}"), FT=pikepdf.Name.Tx) for i in range(10)]
    )
    acro = pikepdf.Dictionary(Fields=fields)
    assert hf.signature_fields(acro, pikepdf) == []
    monkeypatch.setattr(hf, "MAX_FIELDS", 5)
    with pytest.raises(hf.FieldTreeTooLarge):
        hf.signature_fields(acro, pikepdf)


def test_skeleton_lists_nested_fields_by_full_name() -> None:
    pdf = pikepdf.new()
    child = pdf.make_indirect(pikepdf.Dictionary(T=pikepdf.String("C"), FT=pikepdf.Name.Sig))
    parent = pdf.make_indirect(pikepdf.Dictionary(T=pikepdf.String("P"), Kids=pikepdf.Array([child])))
    flat = pdf.make_indirect(pikepdf.Dictionary(T=pikepdf.String("F"), FT=pikepdf.Name.Tx))
    pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([parent, flat]))
    assert skeleton_of(pdf, pikepdf)[0]["fields"] == [
        {"name": "P.C", "type": "/Sig"},
        {"name": "F", "type": "/Tx"},
    ]


def test_field_tree_over_the_limits_is_not_skipped_silently(monkeypatch: pytest.MonkeyPatch) -> None:
    pdf = pikepdf.new()
    node = pdf.make_indirect(pikepdf.Dictionary(T=pikepdf.String("leaf"), FT=pikepdf.Name.Sig))
    for i in range(5):
        node = pdf.make_indirect(pikepdf.Dictionary(T=pikepdf.String(f"n{i}"), Kids=pikepdf.Array([node])))
    acro = pikepdf.Dictionary(Fields=pikepdf.Array([node]))
    assert len(hf.signature_fields(acro, pikepdf)) == 1
    monkeypatch.setattr(hf, "MAX_FIELD_DEPTH", 3)
    with pytest.raises(hf.FieldTreeTooLarge):
        hf.signature_fields(acro, pikepdf)
    monkeypatch.setattr(hf, "MAX_FIELD_DEPTH", 32)
    monkeypatch.setattr(hf, "MAX_FIELDS", 3)
    with pytest.raises(hf.FieldTreeTooLarge):
        hf.signature_fields(acro, pikepdf)


def test_signature_widget_only_on_a_page_is_seen() -> None:
    """A /Sig widget in the page /Annots but in no AcroForm field is still a signature."""
    pdf = pikepdf.new()
    pdf.add_blank_page()
    v = pdf.make_indirect(pikepdf.Dictionary(Type=pikepdf.Name.Sig, ByteRange=pikepdf.Array([0, 1, 2, 3])))
    w = pdf.make_indirect(
        pikepdf.Dictionary(Subtype=pikepdf.Name.Widget, FT=pikepdf.Name.Sig, T=pikepdf.String("W"), V=v)
    )
    pdf.pages[0].obj.Annots = pikepdf.Array([w])
    got = hf.signature_facts(pdf, pikepdf, b"x" * 10)
    assert [(s["field"], s["byteRange"]) for s in got] == [("W", [0, 1, 2, 3])]
    pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([w]))
    assert len(hf.signature_facts(pdf, pikepdf, b"x" * 10)) == 1  # the same widget, once


def test_escaped_byterange_name_is_counted() -> None:
    assert hp.name_count(b"/ByteRange [0 1 2 3] /Byte#52ange [0 1 2 3] /B#79teRange", "ByteRange") == 3
    assert hp.name_count(b"/ByteRanges /ByteRange", "ByteRange") == 1


def _with_acroform(base: bytes, fields: bytes) -> bytes:
    with pikepdf.open(io.BytesIO(base)) as pdf:
        root, size = pdf.Root.objgen[0], int(pdf.trailer.Size)
        body = pdf.Root.unparse(resolved=True).strip()
    return _append_revision(
        base, [(root, body[:-2] + b" /AcroForm << /Fields " + fields + b" >> >>")], size, root
    )


def test_hostile_field_tree_does_not_downgrade_the_signal(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine
) -> None:
    """A non-array /Fields used to fail every collector, leaving one warning-level finding
    in place of the critical ones the document earns."""
    base, expected = _held_out(corpus, "v1")
    data = _with_acroform(_comment_before_xref(base), b"/NotAnArray")
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert "GAP_BYTES" in _codes(v)
    assert "HARDENING_ERROR" not in _codes(v)
    assert v["signal"]["level"] == "critical"


def test_a_failing_collector_is_critical_and_the_others_still_run(
    corpus: Path, golden_template: Template, monkeypatch: pytest.MonkeyPatch
) -> None:
    base, _ = _held_out(corpus, "v1")
    data = _comment_before_xref(base)

    def boom(*_: Any) -> Any:
        raise TypeError

    monkeypatch.setattr(hf, "signature_facts", boom)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        facts = hf.collect(pdf, pikepdf, data)
    assert facts["incomplete"] == {"signatures": "TypeError"}
    prof = next(v for v in golden_template["versions"] if v["id"] == "layout-1")["hardening"]
    for check in (hp.check, hp.check_unmatched):
        codes = {f["code"] for f in check(data, facts, prof, GOLDEN_KEY)}
        assert {"HARDENING_INCOMPLETE", "GAP_BYTES"} <= codes, check
        assert "HARDENING_ERROR" not in codes
    codes = {f["code"] for f in hp.check_layout_free(data, facts)}
    assert "HARDENING_INCOMPLETE" in codes


@pytest.mark.parametrize("facts", [None, {"error": "TypeError"}])
def test_no_facts_is_a_finding_not_silence(corpus: Path, golden_template: Template, facts: Any) -> None:
    base, _ = _held_out(corpus, "v1")
    prof = next(v for v in golden_template["versions"] if v["id"] == "layout-1")["hardening"]
    for got in (hp.check(base, facts, prof, GOLDEN_KEY), hp.check_layout_free(base, facts)):
        assert [f["code"] for f in got] == ["HARDENING_INCOMPLETE"]
    assert signal_of(["HARDENING_INCOMPLETE"]) == "critical"
    assert signal_of(["HARDENING_ERROR"]) == "warning"  # a configuration problem stays one


def test_template_learned_from_nested_signatures_enforces_them(
    signed_engine: Engine, nested_signed: Any, corpus_today: dt.date
) -> None:
    tpl, held = nested_signed
    assert tpl["versions"][0]["hardening"]["signatures"]["count"] == [1]
    data, expected = held[0]
    assert _verify(signed_engine, tpl, data, expected, corpus_today)["status"] == "PASS"
    v = _verify(signed_engine, tpl, _nonzero_padding(data), expected, corpus_today)
    assert "SIG_PADDING" in _codes(v)
    # an unsigned revision after the signature: the signature still covers its own revision;
    # the samples had no later revision, so the learned revision count holds the file
    v = _verify(signed_engine, tpl, data + b"\n% x\n%%EOF\n", expected, corpus_today)
    assert "EOF_COUNT" in _codes(v)
    assert v["status"] == "QUARANTINE"


def test_skeleton_change_does_not_hide_signature_padding(
    signed_engine: Engine, flat_signed: Any, corpus_today: dt.date
) -> None:
    tpl, held = flat_signed
    data, expected = held[0]
    assert _verify(signed_engine, tpl, data, expected, corpus_today)["status"] == "PASS"
    padded = _nonzero_padding(data)
    direct = _verify(signed_engine, tpl, padded, expected, corpus_today)
    assert "SIG_PADDING" in _codes(direct)
    v = _verify(signed_engine, tpl, _with_catalog_key(padded), expected, corpus_today)
    assert v["templateVersion"] is None
    assert {"UNKNOWN_TEMPLATE", "SIG_PADDING", "EOF_COUNT"} <= _codes(v)
    assert all(f["check"] == "hardening-nearest" for f in v["findings"] if f["code"] == "SIG_PADDING")
    order = {"none": 0, "warning": 1, "critical": 2}
    assert order[v["signal"]["level"]] >= order[direct["signal"]["level"]]
    assert v["signal"]["handling"] == "malware_analysis"


def _content_trailing(v1: bytes) -> bytes:
    with pikepdf.open(io.BytesIO(v1)) as pdf:
        c = pdf.pages[0].obj.Contents
        cs = c if isinstance(c, pikepdf.Stream) else c[0]
        cs.write(zlib.compress(cs.read_bytes()) + b"HIDDEN" * 20, filter=pikepdf.Name.FlateDecode)
        out = io.BytesIO()
        pdf.save(
            out, static_id=True, stream_decode_level=pikepdf.StreamDecodeLevel.none, compress_streams=False
        )
        return out.getvalue()


def test_skeleton_change_does_not_hide_hidden_bytes(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine
) -> None:
    base, expected = _held_out(corpus, "v1")
    v = golden_engine.verify(
        _with_catalog_key(_content_trailing(base)), expected=expected, today=corpus_today
    )
    assert "UNKNOWN_TEMPLATE" in _codes(v)
    assert "FLATE_TRAILING" in _codes(v)
    assert v["signal"]["level"] == "critical"
    plain = golden_engine.verify(_with_catalog_key(base), expected=expected, today=corpus_today)
    assert "FLATE_TRAILING" not in _codes(plain)
    gap = [f["detail"] for f in plain["findings"] if f["code"] == "GAP_BYTES"]
    assert all("stray" not in d for d in gap)  # only the update itself: superseded bytes


def test_unknown_layout_without_any_profile_still_gets_layout_free_checks(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine
) -> None:
    """No approved version has a profile: the checks that need none still run."""
    base, expected = _held_out(corpus, "v1")
    tpl = load_template(EXAMPLE_TEMPLATE, load_library())
    v = golden_engine.verify(_content_trailing(base), expected=expected, templates=[tpl], today=corpus_today)
    assert "FLATE_TRAILING" in _codes(v)


def test_profile_without_its_required_keys_is_incomplete(corpus: Path, golden_template: Template) -> None:
    """A profile of the current version that lacks required keys is broken: one critical
    HARDENING_INCOMPLETE, not a budget finding for every container of every document."""
    base, _ = _held_out(corpus, "v2")
    facts = run_worker(base, {"fields": []}, SandboxLimits())["hardening"]
    version = next(v for v in golden_template["versions"] if v["id"] == "layout-2")
    prof = copy.deepcopy(version["hardening"])
    assert hp.check(base, facts, prof, GOLDEN_KEY) == []
    for k in hp.REQUIRED_KEYS:
        del prof[k]
    got = hp.check(base, facts, prof, GOLDEN_KEY)
    assert [(f["code"], f["detail"]) for f in got] == [
        ("HARDENING_INCOMPLETE", "profile lacks " + ",".join(hp.REQUIRED_KEYS))
    ]


def test_nearest_profiled_version() -> None:
    """Approved versions with a profile of the policy template only, nearest by TLSH; never
    a version of another template."""
    rnd = [bytes((i * 37 + j * 11 + (i * j) % 251) % 256 for j in range(4096)) for i in range(3)]
    h = [similarity.tlsh_hash(b) for b in rnd]
    prof = {"samples": 1}

    def ver(vid: str, ref: str | None, status: str = "approved", hard: Any = prof) -> dict[str, Any]:
        return {"id": vid, "status": status, "tlshReference": ref, "hardening": hard}

    a = cast(
        Template,
        {"id": "a", "versions": [ver("a1", h[1]), ver("a2", h[0], status="pending"), ver("a3", h[2])]},
    )
    b = cast(Template, {"id": "b", "versions": [ver("b1", h[0]), ver("b2", h[0], hard=None)]})
    c = cast(Template, {"id": "c", "versions": [ver("c1", h[0], hard=None)]})

    def pick(templates: list[Template], ref: str | None, policy: Template | None) -> str | None:
        v = similarity.nearest_profiled(templates, ref, policy)
        return None if v is None else v["id"]

    assert pick([a, b], h[0], a) in ("a1", "a3")  # b1 is identical, but belongs to another template
    assert pick([a, b], h[1], a) == "a1"
    assert pick([a, b], h[2], a) == "a3"
    assert pick([a, b], h[0], b) == "b1"
    assert pick([a, b], None, a) == "a1"
    assert pick([a, b], h[0], None) is None  # no policy template: layout-free checks only
    assert pick([a, b, c], h[0], c) is None  # the policy template has no profile: the same


# ---------------------------------------------------------------- profile version
def _version(tpl: Template, vid: str = "layout-1") -> dict[str, Any]:
    return cast(dict[str, Any], next(v for v in tpl["versions"] if v["id"] == vid))


@pytest.fixture(scope="module")
def v1_facts(corpus: Path) -> tuple[bytes, dict[str, Any]]:
    base, _ = _held_out(corpus, "v1")
    return base, run_worker(base, {"fields": []}, SandboxLimits())["hardening"]


def test_learn_writes_the_current_version_and_the_sealgate_version(golden_template: Template) -> None:
    prof = _version(golden_template)["hardening"]
    assert prof["profileVersion"] == hp.PROFILE_VERSION_CURRENT
    assert prof["learnedWith"] == sealgate.__version__
    assert hp.PROFILE_VERSION_MIN <= hp.PROFILE_VERSION_CURRENT


@pytest.mark.parametrize(
    ("version", "status", "detail"),
    [
        (None, "learn again", "profile version 1, this sealgate needs 11 or newer: learn again"),
        (10, "learn again", "profile version 10, this sealgate needs 11 or newer: learn again"),
        ("11", "learn again", "profile version 0, this sealgate needs 11 or newer: learn again"),
        (12, "upgrade sealgate", "profile version 12 is newer than this sealgate supports: upgrade sealgate"),
    ],
)
def test_a_profile_of_another_version_is_refused(
    golden_template: Template, v1_facts: Any, version: Any, status: str, detail: str
) -> None:
    base, facts = v1_facts
    prof = copy.deepcopy(_version(golden_template)["hardening"])
    assert hp.profile_status(prof) == "ok"
    assert hp.check(base, facts, prof, GOLDEN_KEY) == []
    if version is None:
        del prof["profileVersion"]
    else:
        prof["profileVersion"] = version
    assert hp.profile_status(prof) == status
    for check in (hp.check, hp.check_unmatched):
        assert [(f["code"], f["detail"]) for f in check(base, facts, prof, GOLDEN_KEY)] == [
            ("HARDENING_ERROR", detail)
        ]


def test_a_refused_profile_keeps_the_checks_that_need_none(corpus: Path, golden_template: Template) -> None:
    base, _ = _held_out(corpus, "v1")
    data = _content_trailing(base)
    facts = run_worker(data, {"fields": []}, SandboxLimits())["hardening"]
    prof = copy.deepcopy(_version(golden_template)["hardening"])
    prof["profileVersion"] = 1
    assert {f["code"] for f in hp.check(data, facts, prof, GOLDEN_KEY)} == {
        "HARDENING_ERROR",
        "FLATE_TRAILING",
    }


@pytest.mark.parametrize("missing", ["roles", "gaps"])
def test_a_broken_profile_keeps_the_checks_that_need_none(
    corpus: Path, golden_template: Template, missing: str
) -> None:
    """One missing key is enough for HARDENING_INCOMPLETE (critical), and the findings that
    need no profile (here bytes after a stream's compressed data) still come with it."""
    base, _ = _held_out(corpus, "v1")
    data = _content_trailing(base)
    facts = run_worker(data, {"fields": []}, SandboxLimits())["hardening"]
    prof = copy.deepcopy(_version(golden_template)["hardening"])
    del prof[missing]
    got = [(f["code"], f["detail"]) for f in hp.check(data, facts, prof, GOLDEN_KEY)]
    assert got[0] == ("HARDENING_INCOMPLETE", f"profile lacks {missing}")
    assert "FLATE_TRAILING" in {c for c, _ in got}
    assert signal_of([c for c, _ in got]) == "critical"
    assert hp.check_unmatched(data, facts, prof, GOLDEN_KEY)[0]["code"] == "HARDENING_INCOMPLETE"


def test_profile_version_is_covered_by_the_approval_digest(golden_template: Template, tmp_path: Path) -> None:
    tpl = copy.deepcopy(golden_template)
    path = tmp_path / f"{tpl['id']}.yaml"
    path.write_text(dump(tpl))
    load_template(path, load_library())
    _version(tpl)["hardening"]["profileVersion"] = 12
    path.write_text(dump(tpl))
    with pytest.raises(TemplateError, match="approval digest mismatch"):
        load_template(path, load_library())


def _store_with(tmp_path: Path, tpl: Template) -> Path:
    d = tmp_path / "templates"
    d.mkdir(exist_ok=True)
    (d / f"{tpl['id']}.yaml").write_text(dump(tpl))
    return d


def _reapproved(tpl: Template, vid: str, version: int | None) -> Template:
    """The template with one version's profileVersion changed and its digest recomputed, as
    an older or newer sealgate would have written it."""
    out = copy.deepcopy(tpl)
    v = _version(out, vid)
    if version is None:
        del v["hardening"]["profileVersion"]
    else:
        v["hardening"]["profileVersion"] = version
    probe = {k: x for k, x in v.items() if k != "approval"}
    v["approval"]["digest"] = approval_digest(out, cast(Version, probe))
    return out


def test_templates_check_command(
    golden_template: Template, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d = _store_with(tmp_path, golden_template)
    assert main(["templates", "check", str(d)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["needsAction"] is False
    rows = {(t["id"], v["id"]): v for t in out["templates"] for v in t["versions"]}
    assert rows[(golden_template["id"], "layout-1")] == {
        "id": "layout-1",
        "status": "approved",
        "profileVersion": hp.PROFILE_VERSION_CURRENT,
        "learnedWith": sealgate.__version__,
        "profile": "ok",
    }
    tpl = _reapproved(_reapproved(golden_template, "layout-1", None), "layout-2", 12)
    d = _store_with(tmp_path, tpl)
    assert main(["templates", "check", str(d)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["needsAction"] is True
    got = {v["id"]: (v["profileVersion"], v["profile"]) for t in out["templates"] for v in t["versions"]}
    assert got == {"layout-1": (1, "learn again"), "layout-2": (12, "upgrade sealgate")}


def test_templates_check_reports_a_template_that_does_not_load(
    golden_template: Template, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tpl = copy.deepcopy(golden_template)
    _version(tpl)["hardening"]["profileVersion"] = 12  # edited without a new approval
    d = _store_with(tmp_path, tpl)
    assert main(["templates", "check", str(d)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["templates"] == [
        {"file": f"{tpl['id']}.yaml", "error": f"approval digest mismatch: {tpl['id']}/layout-1"}
    ]
    assert main(["templates", "check", str(tmp_path / "nope")]) == 2


# ================================================================ round 4: the reader's view
HIDDEN = b"HIDDEN-PAYLOAD-" * 60


def _insert(data: bytes, pos: int, blob: bytes) -> bytes:
    """`blob` inserted at `pos` in a file with one classic xref table, rows and startxref
    shifted so that the file stays well-formed."""
    out = data[:pos] + blob + data[pos:]
    xr = out.rfind(b"\nxref\n") + 1

    def shift(m: re.Match[bytes]) -> bytes:
        o = int(m.group(1))
        return b"%010d" % (o + (len(blob) if o >= pos else 0)) + m.group(2)

    out = out[:xr] + re.sub(rb"(\d{10})( 00000 n)", shift, out[xr:])
    sx = _startxref(data)
    i = out.rfind(b"startxref")
    return out[:i] + re.sub(
        rb"startxref\s+\d+", b"startxref\n%d" % (sx + len(blob) if sx >= pos else sx), out[i:], count=1
    )


def _gaps(data: bytes) -> dict[str, Any]:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        assert not pdf.get_warnings()
        facts = hf.collect(pdf, pikepdf, data)
    assert "incomplete" not in facts
    return facts["gaps"]


def _gap_detail(v: Any) -> str:
    return " ".join(f["detail"] for f in v["findings"] if f["code"] == "GAP_BYTES")


# ---------------------------------------------------------------- where a stream ends
def _length_hijack(v1: bytes) -> bytes:
    """A "/X (/Length N)" before the real /Length made the walk skip
    past the real endstream over a payload to a second endstream."""
    hdr = v1.index(b"11 0 obj\n<<\n")
    body = v1.index(b"stream\n", hdr) + 7
    end_real = v1.index(b"endobj\n", body) + 7
    n = (end_real - body) + len(HIDDEN) + 2
    d = _insert(v1, end_real, b"(" + HIDDEN + b")\nendstream\nendobj\n")
    return _insert(d, hdr + len(b"11 0 obj\n<<\n"), b"/X (/Length %d) " % n)


def _nested_length(v1: bytes) -> bytes:
    """The same with a nested dictionary: << /Length N >> is not the stream's length."""
    hdr = v1.index(b"11 0 obj\n<<\n")
    body = v1.index(b"stream\n", hdr) + 7
    end_real = v1.index(b"endobj\n", body) + 7
    n = (end_real - body) + len(HIDDEN) + 2
    d = _insert(v1, end_real, b"(" + HIDDEN + b")\nendstream\nendobj\n")
    return _insert(d, hdr + len(b"11 0 obj\n<<\n"), b"/X << /Length %d >> " % n)


def _long_length(v1: bytes) -> bytes:
    """A /Length of 23 digits made the walk skip to endstream without counting."""
    hdr = v1.index(b"11 0 obj\n<<\n")
    at = v1.index(b"/Length ", hdr) + 8
    end = v1.index(b"endstream", hdr)
    rng = random.Random(3)  # noqa: S311 (a fixed test pattern)
    ws = bytes(rng.choice(b" \n") for _ in range(4000))
    return _insert(_insert(v1, end, ws), at, b"0" * 20)


@pytest.mark.parametrize("attack", [_length_hijack, _nested_length, _long_length])
def test_the_stream_ends_where_the_reader_ends_it(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, attack: Any
) -> None:
    base, expected = _held_out(corpus, "v1")
    data = attack(base)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        facts = hf.collect(pdf, pikepdf, data)
    assert facts["gaps"]["strayBytes"] > 500
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert "GAP_BYTES" in _codes(v)
    assert v["signal"]["level"] == "critical"


def test_stream_length_is_a_top_level_key() -> None:
    d = b"<< /X (/Length 99) /Y << /Length 98 >> /Length 5 >>"
    assert gaps._stream_length(d, (0, len(d)), lambda a, b: None) == 5
    d = b"<< /Length " + b"9" * 23 + b" >>"
    assert gaps._stream_length(d, (0, len(d)), lambda a, b: None) is None


# ---------------------------------------------------------------- which body is placed
def _duplicate_index_row(v2: bytes, *, first: bool) -> bytes:
    """A second /Index row for object 8 (an object stream member) pointing at a
    top-level body before the xref stream."""
    with pikepdf.open(io.BytesIO(v2)) as pdf:
        rows = bytearray(pdf.get_object((13, 0)).read_bytes())
        trailer_id = pdf.trailer.ID.unparse()
    at13 = v2.index(b"13 0 obj")
    payload = HIDDEN
    hidden = b"8 0 obj\n<< /Length %d >>\nstream\n" % len(payload) + payload + b"\nendstream\nendobj\n"
    head = v2[:at13] + hidden
    off13 = len(head)
    rows[13 * 4 : 14 * 4] = bytes([1]) + off13.to_bytes(2, "big") + b"\x00"
    extra = bytes([1]) + at13.to_bytes(2, "big") + b"\x00"
    allrows, index = (
        (extra + bytes(rows), b"[ 8 1 0 14 ]") if first else (bytes(rows) + extra, b"[ 0 14 8 1 ]")
    )
    z = zlib.compress(allrows)
    return head + (
        b"13 0 obj\n<< /Type /XRef /Length %d /Filter /FlateDecode /W [ 1 2 1 ] /Index %s"
        b" /Info 8 0 R /Root 7 0 R /Size 14 /ID %s >>\nstream\n"
        % (len(z), index, trailer_id)
        + z
        + b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % off13
    )


def _prev_shadows_member(v2: bytes) -> bytes:
    """An older classic section (reached by /Prev) maps object 8, an object stream
    member, to a top-level body; qpdf keeps the member, the body is never read."""
    with pikepdf.open(io.BytesIO(v2)) as pdf:
        rows = pdf.get_object((13, 0)).read_bytes()
        trailer_id = pdf.trailer.ID.unparse()
    at13 = v2.index(b"13 0 obj")
    hidden = b"8 0 obj\n<< /Length %d >>\nstream\n" % len(HIDDEN) + HIDDEN + b"\nendstream\nendobj\n"
    head = v2[:at13] + hidden
    old = len(head)
    head += b"xref\n8 1\n%010d 00000 n \ntrailer\n<< /Size 14 >>\n" % at13
    off13 = len(head)
    rows = rows[: 13 * 4] + bytes([1]) + off13.to_bytes(2, "big") + b"\x00" + rows[14 * 4 :]
    z = zlib.compress(rows)
    return head + (
        b"13 0 obj\n<< /Type /XRef /Length %d /Filter /FlateDecode /W [ 1 2 1 ] /Index [ 0 14 ]"
        b" /Info 8 0 R /Root 7 0 R /Size 14 /Prev %d /ID %s >>\nstream\n"
        % (len(z), old, trailer_id)
        + z
        + b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % off13
    )


@pytest.mark.parametrize(
    "attack",
    [
        lambda d: _duplicate_index_row(d, first=False),
        lambda d: _duplicate_index_row(d, first=True),
        _prev_shadows_member,
    ],
    ids=["index_row_after", "index_row_first", "prev_shadows_member"],
)
def test_only_the_body_the_reader_uses_is_placed(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, attack: Any
) -> None:
    base, expected = _held_out(corpus, "v2")
    data = attack(base)
    with pikepdf.open(io.BytesIO(data)) as pdf:
        facts = hf.collect(pdf, pikepdf, data)
    assert facts["gaps"]["strayBytes"] > 0  # the shadow row, or the member it displaced
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert v["status"] != "PASS"
    assert v["signal"]["level"] == "critical"


def test_missing_endobj_counts_the_body() -> None:
    """An object not closed by endobj is not a placed body."""
    d = b"%PDF-1.7\n1 0 obj\n<< /A 1 >>\n2 0 obj\n<< /B 2 >>\nendobj\n"
    assert cast(int, gaps.walk(d, len(d), lambda a, b: None)["strayBytes"]) >= len(b"1 0 obj\n<< /A 1 >>")


def test_type2_row_for_a_missing_slot_is_stray() -> None:
    """A member row the object stream header does not hold places nothing."""
    out = gaps.objstm_gaps(b"5 0 (x)", 1, 4, members={(0, 5), (3, 9)})
    assert out["strayBytes"] == gaps.ROW_BYTES


def test_old_members_of_an_update_are_superseded() -> None:
    out = gaps.objstm_gaps(b"5 0 6 4 (x) (y)", 2, 8, members={(0, 5)}, old={(1, 6)})
    assert out["supersededBytes"] == len(b"(y)")
    assert out["strayBytes"] == 0


# ---------------------------------------------------------------- sections
def _chained_sections(v1: bytes, n: int) -> bytes:
    """Classic xref and trailer sections chained by /Prev, each carrying data in
    its trailer; the real trailer gets a /Prev to the newest of them."""
    sx = _startxref(v1)
    eof = v1.rindex(b"startxref")
    body, prev = bytearray(v1[:sx]), None
    for _ in range(n):
        at = len(body)
        link = b" /Prev %d" % prev if prev is not None else b""
        body += b"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 /X (%s)%s >>\n" % (b"Q" * 40, link)
        prev = at
    xr = len(body)
    table = v1[sx:eof].replace(b"trailer\n<<", b"trailer\n<< /Prev %d" % (prev or 0), 1)
    return bytes(body) + table + b"startxref\n%d\n%%%%EOF\n" % xr


def test_chained_sections_are_counted(corpus: Path, corpus_today: dt.date, golden_engine: Engine) -> None:
    base, expected = _held_out(corpus, "v1")
    data = _chained_sections(base, 18)
    g = _gaps(data)
    assert g["sections"] == 19
    assert g["freeEntries"] >= 19
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert "GAP_BYTES" in _codes(v)
    assert "sections" in _gap_detail(v)


def test_a_section_must_be_closed_by_startxref_and_eof() -> None:
    """A chain table and trailer that no "startxref N" and %%EOF close are stray."""
    d = (
        b"%PDF-1.7\n1 0 obj\n<< >>\nendobj\nxref\n0 2\n0000000000 65535 f \n0000000009 00000 n \n"
        b"trailer\n<< /Size 2 >>\n"
    )
    x = gaps.Xref(rows=[(0, 1, 1, 9, 0)], tables={d.index(b"xref"): 0}, sections={d.index(b"xref")}, count=1)
    out = gaps.walk(d, len(d), lambda a, b: None, x, effective={1: (1, 9, 0)})
    assert cast(int, out["strayBytes"]) >= len(d) - d.index(b"xref") - 4  # line ends are whitespace


def test_a_repeated_prev_follows_the_last_value() -> None:
    d = b"<< /Prev 10 /Prev 20 >>"
    assert gaps._top_level_ints(d, 0, (b"/Prev",), gaps.UNLIMITED) == {b"/Prev": 20}


def test_xref_stream_dictionary_is_read_with_the_lexer(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine
) -> None:
    """A literal "(stream)" in the /XRef dictionary cut its counted size."""
    base, expected = _held_out(corpus, "v2")
    at = base.index(b"/Type /XRef")
    pad = b"/A (stream) /B (" + b"Z" * 100 + b") "
    data = base[:at] + pad + base[at:]
    plain = _gaps(base)["trailerBytes"]
    assert _gaps(data)["trailerBytes"] == plain + len(pad)
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert "trailerBytes" in _gap_detail(v)


# ---------------------------------------------------------------- free spelling
@pytest.mark.parametrize(
    ("token", "excess"),
    [(b"0", 0), (b"0012", 2), (b"+5", 1), (b"1.0", 2), (b"1.", 1), (b".5", 0), (b"-0.250", 1)],
)
def test_number_spelling(token: bytes, excess: int) -> None:
    assert gaps.number_excess(token) == excess


@pytest.mark.parametrize(
    ("body", "excess"),
    [
        (b"(abc)", 0),
        (b"(a\\\nb)", 2),
        (b"(\\101)", 3),
        (b"(\\q)", 1),
        (b"(\\(x\\))", 0),
        (b"(\\050)", 0),
        (b"<< /T#79pe /A#20B >>", 2),
        (b"[ 007 1 ]", 2),
    ],
)
def test_spelling_bytes(body: bytes, excess: int) -> None:
    d = b"%PDF-1.7\n1 0 obj\n" + body + b"\nendobj\n"
    assert gaps.walk(d, len(d), lambda a, b: None)["spellingBytes"] == excess


def _leading_zeros(v1: bytes) -> bytes:
    return _insert(v1, v1.index(b"/Count 1") + 7, b"0" * 500)


def _line_continuations(v1: bytes) -> bytes:
    k = v1.index(b"9 0 obj")
    return _insert(v1, v1.index(b"(", k) + 1, b"\\\n" * 300)


@pytest.mark.parametrize("attack", [_leading_zeros, _line_continuations])
def test_spelling_carries_no_data(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, attack: Any
) -> None:
    """Leading zeros and line continuations carried data for free."""
    base, expected = _held_out(corpus, "v1")
    v = golden_engine.verify(attack(base), expected=expected, today=corpus_today)
    assert "spellingBytes" in _gap_detail(v)
    assert v["signal"]["level"] == "critical"


# ---------------------------------------------------------------- keys and comments
@pytest.mark.parametrize(
    "where",
    [b"9 0 obj\n<<", b"/Type /Pages", b"trailer\n<<"],
    ids=["info", "pages", "trailer"],
)
def test_an_unseen_key_is_critical(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, where: bytes
) -> None:
    """A key the samples never had carried data within the size slack."""
    base, expected = _held_out(corpus, "v1")
    at = base.rindex(where) if where.startswith(b"trailer") else base.index(where)
    at += len(where) if where.endswith(b"<<") else 0
    data = _insert(base, at, b" /Zz <" + b"de" * 12 + b"> ")
    if where.startswith(b"trailer"):  # after the table: nothing to shift
        data = base[:at] + b" /Zz <" + b"de" * 12 + b"> " + base[at:]
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    details = " ".join(f["detail"] for f in v["findings"] if f["code"] == "OBJECT_BUDGET")
    assert "keys not seen" in details and "/Zz" in details
    assert v["signal"]["level"] == "critical"


@pytest.mark.parametrize("layout", ["v1", "v2"])
def test_rewritten_comment_of_the_same_length_is_found(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, layout: str
) -> None:
    """Fuzz C1: the content of a comment was never compared."""
    base, expected = _held_out(corpus, layout)
    m = re.search(rb"(?m)^%[^%\r\n][^\r\n]*", base[9:])
    assert m is not None
    s, e = 9 + m.start() + 1, 9 + m.end()
    data = base[:s] + bytes(0x41 + (i % 26) for i in range(e - s)) + base[e:]
    assert len(data) == len(base)
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert "comment contents" in _gap_detail(v)
    assert v["signal"]["level"] == "critical"


def test_whitespace_inside_the_id_is_found(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine
) -> None:
    """Fuzz R1: 23 spaces inside a hex string stayed within the whitespace budget."""
    base, expected = _held_out(corpus, "v1")
    at = base.rindex(b"/ID \n[<") + 9
    data = base[:at] + b" " * 23 + base[at:]
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert "hexWhitespace" in _gap_detail(v)


def test_one_empty_subsection_is_found(corpus: Path, corpus_today: dt.date, golden_engine: Engine) -> None:
    """Fuzz R4: one zero-count subsection passed within the stray slack."""
    base, expected = _held_out(corpus, "v1")
    at = base.rindex(b"\nxref\n") + 6
    data = base[:at] + b"5 0\n" + base[at:]
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert "emptySubsectionBytes" in _gap_detail(v)


# ---------------------------------------------------------------- intake
def test_a_later_revision_must_point_inside_itself() -> None:
    """Junk, "startxref <the existing table>" and %%EOF closed no revision."""
    d = (
        b"%PDF-1.7\n1 0 obj\n<< >>\nendobj\nxref\n0 2\n0000000000 65535 f \n0000000009 00000 n \n"
        b"trailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n30\n%%EOF\n"
    )
    assert intake(d, max_bytes=1 << 20) == []
    junk = d + b"JUNK " * 20 + b"\nstartxref\n30\n%%EOF\n"
    assert [f["code"] for f in intake(junk, max_bytes=1 << 20)] == ["TRAILING_DATA"]


def test_eof_inside_a_stream_body_is_not_a_marker() -> None:
    d = b"%PDF-1.7\n1 0 obj\n<< /Length 13 >>\nstream\n%%EOF\n%%EOF\n\nendstream\nendobj\n%%EOF\n"
    assert eof_positions(d) == [d.rindex(b"%%EOF")]
    open_stream = b"%PDF-1.7\n1 0 obj\n<< /Length 9 >>\nstream\nabc\n%%EOF\n"
    assert eof_positions(open_stream) == [open_stream.rindex(b"%%EOF")]


def test_eof_scan_is_linear() -> None:
    """Many stream bodies before one marker: each was a search to the marker (a 3 MiB real
    file took 17 s)."""
    body = b"1 0 obj\n<< >>\nstream\nx\nendstream\nendobj\n" * 40000
    for d in (
        b"%PDF-1.7\n" + body + b"%%EOF\n",
        b"%PDF-1.7\n" + body.replace(b"endstream", b"end") + b"%%EOF\n",
    ):
        t = time.process_time()
        assert eof_positions(d) == [len(d) - 6]
        assert time.process_time() - t < 1


def test_linearized_and_updated_files_close_their_revisions(corpus: Path) -> None:
    base, _ = _held_out(corpus, "v1")
    buf = io.BytesIO()
    with pikepdf.open(io.BytesIO(base)) as pdf:
        pdf.save(buf, linearize=True)
    assert intake(buf.getvalue(), max_bytes=1 << 30) == []
    with pikepdf.open(io.BytesIO(base)) as pdf:
        root, size = pdf.Root.objgen[0], int(pdf.trailer.Size)
        body = pdf.Root.unparse(resolved=True).strip()
    upd = _append_revision(base, [(root, body)], size, root)
    assert intake(upd, max_bytes=1 << 30) == []


# ---------------------------------------------------------------- decoding
def test_form_over_the_cap_is_not_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Content_facts parsed /Form streams without the bound of page content."""
    pdf = pikepdf.new()
    pdf.add_blank_page()
    form = pikepdf.Stream(pdf, zlib.compress(b"0 0 m " * 5000))
    form.Filter, form.Subtype, form.BBox = pikepdf.Name.FlateDecode, pikepdf.Name.Form, [0, 0, 1, 1]
    pdf.pages[0].Resources = pikepdf.Dictionary(XObject=pikepdf.Dictionary(X=pdf.make_indirect(form)))
    monkeypatch.setattr(hf, "INFLATE_CAP", 1000)
    monkeypatch.setattr(hf.read_bounded, "__defaults__", (1000,))
    parsed: list[Any] = []
    real = pikepdf.parse_content_stream
    monkeypatch.setattr(pikepdf, "parse_content_stream", lambda o, *a: parsed.append(o) or real(o, *a))
    hf.content_facts(pdf, pikepdf)
    assert not any(isinstance(o, pikepdf.Stream) and o.get("/Subtype") == "/Form" for o in parsed)


def test_abbreviated_filter_names_are_normalized() -> None:
    """/Fl skipped the Flate trailing check; /DCT images were over the cap."""
    pdf = pikepdf.new()
    s = pikepdf.Stream(pdf, zlib.compress(b"x" * 100) + b"HIDDEN")
    s.Filter = pikepdf.Name("/Fl")
    s = pdf.make_indirect(s)
    pdf.Root.X = s
    res = hf.resource_facts(pdf, pikepdf)
    assert res[0]["filters"] == ["/FlateDecode"]
    assert res[0]["flateTrailing"] is True


def test_image_decodes_within_its_geometry() -> None:
    """A Flate image may not decode past width x height x components."""
    pdf = pikepdf.new()
    img = pikepdf.Stream(pdf, zlib.compress(b"\x00" * (1 << 20)))
    img.Filter, img.Subtype = pikepdf.Name.FlateDecode, pikepdf.Name.Image
    img.Width, img.Height, img.BitsPerComponent, img.ColorSpace = 10, 10, 8, pikepdf.Name.DeviceGray
    pdf.Root.X = pdf.make_indirect(img)
    rec = hf.resource_facts(pdf, pikepdf)[0]
    assert rec["decodedOverCap"] is True
    out = hp.check_layout_free(b"", {"resources": [rec], "signatures": []})
    assert [f["code"] for f in out] == ["OBJECT_BUDGET"]


@pytest.mark.parametrize("codec", ["/JPXDecode", "/JBIG2Decode", "/CCITTFaxDecode"])
def test_codec_images_must_fit_their_geometry(codec: str) -> None:
    pdf = pikepdf.new()
    img = pikepdf.Stream(pdf, b"\x00" * (200 << 10))
    img.Filter, img.Subtype = pikepdf.Name(codec), pikepdf.Name.Image
    img.Width, img.Height, img.BitsPerComponent, img.ColorSpace = 8, 8, 1, pikepdf.Name.DeviceGray
    pdf.Root.X = pdf.make_indirect(img)
    rec = hf.resource_facts(pdf, pikepdf)[0]
    assert rec["codecOk"] is False
    out = hp.check_layout_free(b"", {"resources": [rec], "signatures": []})
    assert [f["code"] for f in out] == ["OBJECT_BUDGET"]


def test_codec_on_a_stream_that_is_not_an_image_is_over_the_cap() -> None:
    pdf = pikepdf.new()
    s = pikepdf.Stream(pdf, b"\xff\xd8 not an image")
    s.Filter = pikepdf.Name.DCTDecode
    pdf.Root.X = pdf.make_indirect(s)
    assert hf.resource_facts(pdf, pikepdf)[0].get("decodedOverCap") is True


@pytest.mark.parametrize("raw", [b"9jqo^~GARBAGE", b"<~9jqo^~>", b"9jqo^~"])
def test_ascii85_ends_only_at_its_marker(raw: bytes) -> None:
    """A bare "~" ended the data; "<~" is not a prefix in a stream."""
    with pytest.raises(decode.DecodeError):
        decode.decode(raw, ["/ASCII85Decode"], 100)
    assert decode.decode(b"9jqo^~>", ["/ASCII85Decode"], 100) == b"Man "


def test_lzw_work_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """The pure-Python LZW decoder could be made to run for minutes."""
    data = _lzw_encode(b"abcdefgh" * 2000)
    assert decode.measure(data, ["/LZWDecode"], 1 << 30) == 16000
    decode.reset_work()
    monkeypatch.setattr(decode, "_lzw_left", [1000])
    with pytest.raises(decode.OverCap):
        decode.measure(data, ["/LZWDecode"], 1 << 30)


# ---------------------------------------------------------------- ceilings (ruling R1)
def test_matched_profiles_use_learned_expansion_not_the_ceiling() -> None:
    """A training sample with a 410x vector stream is not a finding on its own profile."""
    res = [{"obj": 1, "kind": "form", "rawBytes": 200, "decodedBytes": 82 << 10}]
    assert hp.check_layout_free(b"", {"resources": res, "signatures": []}) != []
    prof = hp.expansion_stats({"resources": res})
    learned = {"expansion": {"ratio": prof["ratio"] * 1.25 + 0.5, "highRatioBytes": 82 << 10}}
    assert hp._check_learned_expansion({"resources": res}, learned) == []


def test_unmatched_check_bounds_the_resource_count() -> None:
    """An unmatched layout may not carry far more resources than the nearest version."""
    prof = {"resourceTotal": 4, "fixed": [], "filterChains": {"other": [""]}}
    res = [{"obj": i, "kind": "other", "rawSha": "x", "rawBytes": 1} for i in range(60)]
    facts = {"resources": res}
    out = [f for f in hp._check_unmatched_streams(facts, prof) if f["code"] == "RESOURCE_COUNT"]
    assert out


# ---------------------------------------------------------------- refresh
def _refresh_candidate(tpl: Template, **changes: Any) -> Template:
    out = copy.deepcopy(tpl)
    old = next(v for v in out["versions"] if v["status"] == "approved")
    cand = copy.deepcopy(old)
    cand.pop("approval")
    cand["status"], cand["id"], cand["supersedes"] = "pending", "cand-x", old["id"]
    raw = cast(dict[str, Any], cand)
    for k, v in changes.items():
        if v is None:
            raw.pop(k, None)
        else:
            raw[k] = v
    out["versions"].append(cand)
    return out


def test_refresh_keeps_the_skeleton(golden_template: Template) -> None:
    tpl = _refresh_candidate(golden_template, skeletonSha256="f" * 64)
    with pytest.raises(TemplateError, match="skeleton"):
        approve(tpl, "cand-x", "layout-9", "bob")


def test_refresh_cannot_drop_the_profile(golden_template: Template) -> None:
    tpl = _refresh_candidate(golden_template, hardening=None)
    with pytest.raises(TemplateError, match="hardening"):
        approve(tpl, "cand-x", "layout-9", "bob")


def test_refresh_keeps_its_lineage(golden_template: Template) -> None:
    tpl = _refresh_candidate(golden_template)
    old = next(v for v in tpl["versions"] if v["status"] == "approved")
    summary = refresh_summary(tpl, "cand-x")
    assert summary is not None and summary["removes"] == old["id"] and summary["sameSkeleton"]
    v = approve(tpl, "cand-x", old["id"], "bob")  # the replaced id may be reused
    assert v["superseded"] == {"id": old["id"], "digest": old["approval"]["digest"]}
    assert "supersedes" not in v
    assert sum(1 for x in tpl["versions"] if x["id"] == old["id"]) == 1


# ---------------------------------------------------------------- signal rules
@pytest.mark.parametrize(("detail", "level"), [("spawn_failed", "warning"), ("timeout", "critical")])
def test_only_document_induced_worker_failures_escalate(detail: str, level: str) -> None:
    f = finding("CHECK_ERROR", "QUARANTINE", "worker", detail)
    assert classify([f], bound=True)["level"] == level


def test_empty_inline_rules_are_unbound() -> None:
    def req(**kw: Any) -> Any:
        base = {"template_id": None, "rules_source": "inline", "templates": [{"id": "x", "fields": []}]}
        return type("R", (), base | kw)()

    assert _bound(req()) is False
    assert _bound(req(templates=[{"id": "x", "fields": [{"name": "a"}]}])) is True
    assert _bound(req(template_id="unknown", rules_source="store", templates=[])) is True


# ---------------------------------------------------------------- round 5: room inside legitimate values
def _same(data: bytes, old: bytes, new: bytes) -> bytes:
    assert len(old) == len(new) and data.count(old) == 1, old
    return data.replace(old, new)


def _verify_v1(golden_engine: Engine, corpus: Path, today: dt.date, edit: Any) -> Verdict:
    base, expected = _held_out(corpus, "v1")
    return golden_engine.verify(edit(base), expected=expected, today=today)


def _details(v: Verdict, code: str) -> list[str]:
    return [f["detail"] for f in v["findings"] if f["code"] == code]


def test_constant_info_strings_are_pinned(corpus: Path, corpus_today: dt.date, golden_engine: Engine) -> None:
    """An information string that every sample had the same is pinned: a same-length rewrite
    changes nothing a size budget sees."""
    v = _verify_v1(
        golden_engine,
        corpus,
        corpus_today,
        lambda d: _same(d, b"/Creator (anonymous)", b"/Creator (EXFILTRA2)"),
    )
    assert any("/Creator#str value" in d for d in _details(v, "OBJECT_BUDGET"))
    assert v["signal"]["level"] == "critical"


@pytest.mark.parametrize(
    ("where", "blob", "expect"),
    [
        (b"/Name /F1", b"X" * 50, "/Name#name value"),  # a font name no reader uses
        (b"/Trapped /False", b"Q" * 40, "/Trapped#name value"),
        (b"/Keywords (", b"K" * 100, "/Keywords#str"),
    ],
)
def test_values_keep_their_learned_shape(  # noqa: PLR0913, PLR0917 (fixtures and parameters)
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, where: bytes, blob: bytes, expect: str
) -> None:
    def edit(d: bytes) -> bytes:
        return _insert(d, d.find(where) + len(where), blob)

    v = _verify_v1(golden_engine, corpus, corpus_today, edit)
    assert any(expect in d for d in _details(v, "OBJECT_BUDGET")), v["findings"]


def test_role_size_has_a_tight_slack(golden_template: Template) -> None:
    roles = _version(golden_template)["hardening"]["roles"]
    font = next(r for k, r in roles.items() if k.startswith("dict:/Font{") and "/Widths" not in k)
    assert font["bytes"] < 200  # the Type1 font dictionary, not the largest dictionary of its kind


def test_widths_follow_the_font_program(corpus: Path, corpus_today: dt.date, golden_engine: Engine) -> None:
    """Same-length digit changes in /Widths: the embedded program fixes every width."""

    def edit(d: bytes) -> bytes:
        m = re.search(rb"/Widths\s*\[[^\]]*\]", d)
        assert m is not None
        w = re.sub(rb"(\d)(?=[ \n\]])", lambda x: b"1" if x.group(1) != b"1" else b"2", m.group())
        return d[: m.start()] + w + d[m.end() :]

    v = _verify_v1(golden_engine, corpus, corpus_today, edit)
    assert any("/Widths entries do not follow the font program" in d for d in _details(v, "FONT_TABLES"))
    base, _ = _held_out(corpus, "v1")
    with pikepdf.open(io.BytesIO(base)) as pdf:
        assert hf.widths_off(pdf, pikepdf) == 0


def _a85_padded(d: bytes, ws: bytes) -> bytes:
    """Whitespace `ws` inserted just before the end marker of the first ASCII85 stream."""
    m = re.search(rb"/Length (\d+)[^>]*/ASCII85Decode|/ASCII85Decode[^>]*/Length (\d+)", d)
    assert m is not None
    length = int(m.group(1) or m.group(2))
    body = d.find(b"stream\n", m.end()) + 7
    assert d[body + length - 2 : body + length] == b"~>"
    out = _insert(d, body + length - 2, ws)
    old = b"/Length %d" % length
    new = b"/Length %d" % (length + len(ws))
    assert len(old) == len(new)
    return out[: m.start()] + out[m.start() : m.end() + 20].replace(old, new, 1) + out[m.end() + 20 :]


@pytest.mark.parametrize("ws", [b" \n" * 50, b"\x0c\x00" * 10])
def test_whitespace_inside_ascii85_is_counted(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, ws: bytes
) -> None:
    """Every PDF whitespace byte inside an ASCII85 body is skipped by the decoders (no parse
    error, even for NUL and form feed) and counted as wrapperWhitespace, with no slack."""
    v = _verify_v1(golden_engine, corpus, corpus_today, lambda d: _a85_padded(d, ws))
    assert "PARSE_ERROR" not in _codes(v)
    assert v["status"] == "QUARANTINE"
    assert any("wrapper" in d for d in _details(v, "GAP_BYTES")), v["findings"]


def test_wrapper_layout() -> None:
    body = base64.a85encode(bytes(range(256)) * 3, wrapcol=72) + b"~>"
    # the layout is the line width x 10 + the end of line (1 LF, 2 CRLF, 3 CR)
    assert hf.wrapper_layout(body, ["/ASCII85Decode", "/FlateDecode"]) == (0, 721)
    assert hf.wrapper_layout(body.replace(b"\n", b"\r\n"), ["/ASCII85Decode"]) == (0, 722)
    assert hf.wrapper_layout(body[:-2] + b"   \n~>", ["/ASCII85Decode"]) == (17, 720)
    assert hf.wrapper_layout(b"41 42>", ["/ASCIIHexDecode"]) == (1, 20)
    mixed = body.replace(b"\n", b"\r\n", 1)  # one CR before an LF: not the producer's layout
    assert (hf.wrapper_layout(mixed, ["/ASCII85Decode"]) or (0, 0))[0] > 0
    assert hf.wrapper_layout(b"x", ["/FlateDecode"]) is None


def _glyf_with_slack() -> tuple[bytes, list[int]]:
    tt: Any = TTFont(fixtures.find_font())
    glyf, loca = tt.reader["glyf"], list(tt["loca"])
    i = next(k for k in range(len(loca) - 1) if loca[k + 1] > loca[k])
    junk = b"HIDDEN-PAYLOAD!!"
    new = glyf[: loca[i + 1]] + junk + glyf[loca[i + 1] :]
    return new, [x + (len(junk) if k > i else 0) for k, x in enumerate(loca)]


def test_glyph_spans_are_used_exactly() -> None:
    """Bytes after a glyph's description inside its loca span are not read by any rasterizer."""
    tt: Any = TTFont(fixtures.find_font())
    assert hf.glyf_excess(tt.reader["glyf"], list(tt["loca"])) == 0
    glyf, loca = _glyf_with_slack()
    assert hf.glyf_excess(glyf, loca) == 16
    assert hf.glyph_length(b"\x00\x01" + b"\x00" * 8) is None  # one contour, no points data


def test_tounicode_entries_must_reach_a_glyph(corpus: Path) -> None:
    """ToUnicode codes outside the codespace or mapping no glyph of the font are room for data."""
    assert hf.codespace_ranges(b"1 begincodespacerange <00> <FF> endcodespacerange") == [(0, 255)]
    base, _ = _held_out(corpus, "v1")
    with pikepdf.open(io.BytesIO(base)) as pdf:
        stats: dict[str, int] = {}
        hf.glyph_bindings(pdf, pikepdf, stats)
        before = stats["unmapped"]
        tu = next(o.ToUnicode for o in pdf.objects if isinstance(o, pikepdf.Dictionary) and "/ToUnicode" in o)
        text = tu.read_bytes()
        assert b"begincodespacerange" in text
        extra = b"2 beginbfchar <01FF> <0041> <00FE> <0042> endbfchar\n"
        tu.write(text.replace(b"endcmap", extra + b"endcmap"))
        stats = {}
        hf.glyph_bindings(pdf, pikepdf, stats)
    assert stats["unmapped"] >= before
    assert stats["outside"] == 2  # both codes are two bytes wide: outside the codespace


def test_content_comments_and_field_operands_are_bound(golden_template: Template, v1_facts: Any) -> None:
    base, facts = v1_facts
    prof = _version(golden_template)["hardening"]
    assert prof["contentCommentSha"]  # no sample had comments: pinned
    assert hp.check(base, facts, prof, GOLDEN_KEY) == []
    f = copy.deepcopy(facts)
    f["content"]["commentSha"] = "0" * 32
    assert ("GAP_BYTES", "page content comments differ from the approved samples") in {
        (x["code"], x["detail"]) for x in hp.check(base, f, prof, GOLDEN_KEY)
    }
    f = copy.deepcopy(facts)
    f["content"]["fieldOperandShape"]["Td"] = [3, 9]  # more decimals than any sample's field text
    assert "CONTENT_OPERANDS" in {x["code"] for x in hp.check(base, f, prof, GOLDEN_KEY)}


def _generation(d: bytes, gen: bytes) -> bytes:
    with pikepdf.open(io.BytesIO(d)) as pdf:
        num = pdf.trailer.Info.objgen[0]
    out = _same(d, b"\n%d 0 obj" % num, b"\n%d %s obj" % (num, gen))
    out = _same(out, b"/Info %d 0 R" % num, b"/Info %d %s R" % (num, gen))
    at = out.find(b"\n%d %s obj" % (num, gen)) + 1
    return _same(out, b"%010d 00000 n" % at, b"%010d 0000%s n" % (at, gen))


def _free_head(d: bytes) -> bytes:
    return _same(d, b"0000000000 65535 f", b"0000000000 65534 f")


def _offset_into_whitespace(d: bytes) -> bytes:
    """40 spaces before an object header (a reader skips up to 63), its xref row left
    pointing at the spaces: whitespace that only the offset makes legal."""
    with pikepdf.open(io.BytesIO(d)) as pdf:
        num = pdf.trailer.Info.objgen[0]
    at = d.find(b"\n%d 0 obj" % num) + 1
    out = _insert(d, at, b" " * 40)
    return _same(out, b"%010d 00000 n" % (at + 40), b"%010d 00000 n" % at)


@pytest.mark.parametrize(
    ("edit", "expect"),
    [
        (lambda d: _generation(d, b"7"), "generation numbers not seen"),
        (_free_head, "free xref rows differ"),
        (_offset_into_whitespace, "strayBytes"),
    ],
)
def test_xref_rows_are_pinned(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, edit: Any, expect: str
) -> None:
    v = _verify_v1(golden_engine, corpus, corpus_today, edit)
    assert any(expect in d for d in _details(v, "GAP_BYTES")), v["findings"]


def test_flate_level_is_pinned(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine, golden_template: Template
) -> None:
    """Every sample stream of a kind recompresses at one zlib level: another encoding of the
    same data (sync flushes, another level) carries a choice."""
    assert _version(golden_template)["hardening"]["flateLevels"].get("content") == [6]
    assert hf.flate_level(zlib.compress(SAMPLE, 6)) == 6
    assert hf.flate_level(zlib.compress(SAMPLE, 1)) == 1
    z = zlib.compressobj(6)
    flushed = z.compress(SAMPLE[:500]) + z.flush(zlib.Z_SYNC_FLUSH) + z.compress(SAMPLE[500:]) + z.flush()
    assert hf.flate_level(flushed) == -1
    assert hf.flate_level(b"not zlib") is None
    base, expected = _held_out(corpus, "v1")
    data = _rewrite_content(base, lambda b: b, level=1)
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert any("re-encoded" in d for d in _details(v, "FLATE_PADDING"))


def _rewrite_content(base: bytes, change: Any, *, level: int = 6) -> bytes:
    with pikepdf.open(io.BytesIO(base)) as pdf:
        c = pdf.pages[0].obj.Contents
        c = c if isinstance(c, pikepdf.Stream) else c[0]
        encode_like(c, zlib.compress(change(c.read_bytes()), level))
        out = io.BytesIO()
        pdf.save(
            out, static_id=True, stream_decode_level=pikepdf.StreamDecodeLevel.none, compress_streams=False
        )
    return restore_comments(base, out.getvalue())


def test_spelling_has_no_share_slack(golden_template: Template) -> None:
    g = _version(golden_template)["hardening"]["gaps"]
    assert g["spellingBytes"] <= hp.SPELLING_SLACK + 64  # the samples' own spelling plus 4


def test_superseded_bodies_are_pinned(signed_engine: Engine, flat_signed: Any, corpus_today: dt.date) -> None:
    """A single-producer signer writes the same old bodies in every sample: pinned, so a
    respelling inside them (zero runs, other digits) is found even within the byte budget."""
    tpl, held = flat_signed
    assert tpl["versions"][0]["hardening"]["gaps"]["supersededSha"]
    data, expected = held[0]
    with pikepdf.open(io.BytesIO(data)) as pdf:
        root = pdf.Root.objgen[0]
    at = data.find(b"\n%d 0 obj" % root) + 1
    end = data.find(b"endobj", at)
    body = data[at:end]
    assert b"/Pages " in body
    respelled = body.replace(b"/Pages ", b"/Pages\n", 1)  # same length, a reader sees no change
    v = _verify(signed_engine, tpl, data[:at] + respelled + data[end:], expected, corpus_today)
    assert any("superseded bodies differ" in d for d in _details(v, "GAP_BYTES")), v["findings"]


# ---------------------------------------------------------------- round 5: refresh validation and diff
@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"profileVersion": hp.PROFILE_VERSION_CURRENT - 1}, "must be version"),
        ({"hashKeyId": "0" * 16}, "same key"),
        ({"roles": None}, "lacks roles"),
    ],
)
def test_refresh_profile_must_be_complete(
    golden_template: Template, change: dict[str, Any], match: str
) -> None:
    old = next(v for v in golden_template["versions"] if v["status"] == "approved")
    prof = copy.deepcopy(old["hardening"])
    for k, v in change.items():
        if v is None:
            del prof[k]
        else:
            prof[k] = v
    tpl = _refresh_candidate(golden_template, hardening=prof)
    with pytest.raises(TemplateError, match=match):
        approve(tpl, "cand-x", "layout-9", "bob")


def test_refresh_diff_lists_every_loosening(golden_template: Template) -> None:
    old = next(v for v in golden_template["versions"] if v["status"] == "approved")
    prof = copy.deepcopy(old["hardening"])
    same = _refresh_candidate(golden_template, hardening=copy.deepcopy(prof))
    summary = refresh_summary(same, "cand-x")
    assert summary is not None and summary["loosens"] == 0 and summary["loosening"] == []
    prof["gaps"]["strayBytes"] += 100
    prof["fileBytes"][0] -= 100  # over 64 bytes: not noise
    prof["gaps"]["commentSha"] = []
    prof["fixed"] = [*prof["fixed"], "font:" + "0" * 32]  # an exemption added
    prof["containerMaxBytes"] -= 1  # tighter
    tpl = _refresh_candidate(golden_template, hardening=prof)
    summary = refresh_summary(tpl, "cand-x")
    assert summary is not None
    loose = {d["path"] for d in summary["loosening"]}
    assert loose == {"gaps/strayBytes", "fileBytes/0", "gaps/commentSha", "fixed"}
    assert summary["tightens"] == 1
    with pytest.raises(TemplateError, match="loosens 4 budget"):
        approve(tpl, "cand-x", "layout-9", "bob")
    assert approve(tpl, "cand-x", "layout-9", "bob", accept_loosening=True)["status"] == "approved"


def test_refresh_from_poisoned_samples_needs_acceptance(
    corpus: Path,
    golden_template: Template,
    golden_key_file: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Samples padded with 600 bytes in an information string learn a looser profile: the
    approver sees the loosened budgets and must accept them explicitly."""
    samples = []
    for e in _entries(corpus, "v1")[:5]:
        d = (corpus / e["id"]).read_bytes()
        samples.append(_insert(d, d.find(b"/Keywords (") + 11, b"K" * 600))
    res = learn(
        samples,
        template=copy.deepcopy(golden_template),
        template_id=golden_template["id"],
        settings=Settings(profile_key_path=golden_key_file),
        refresh=True,
    )
    tpl, cand = res["template"], res["added_candidates"][0]
    summary = refresh_summary(tpl, cand)
    assert summary is not None and summary["loosens"] > 0
    assert any(d["path"].startswith("roles/dict:info") for d in summary["loosening"])
    store = _store_with(tmp_path, tpl)
    args = ["approve", "--id", tpl["id"], "--candidate", cand, "--as", "layout-1", "--by", "bob"]
    args += ["--templates", str(store)]
    assert main(args) != 0
    out = json.loads(capsys.readouterr().out)
    assert out["approved"] is None and out["refresh"]["loosens"] == summary["loosens"]
    assert main([*args, "--accept-loosening"]) == 0


# ---------------------------------------------------------------- round 5: several signatures and DSS
def _sign_again(base: bytes, signer: tuple[Any, x509.Certificate], idx: int) -> bytes:
    """One more signature field in its own incremental update, next to the earlier ones."""
    key, cert = signer
    with pikepdf.open(io.BytesIO(base)) as pdf:
        root, page, size = pdf.Root.objgen[0], pdf.pages[0].obj.objgen[0], int(pdf.trailer.Size)
        old = [f.objgen[0] for f in pdf.Root.AcroForm.Fields] if "/AcroForm" in pdf.Root else []
        if "/AcroForm" in pdf.Root:
            del pdf.Root["/AcroForm"]
        catalog = pdf.Root.unparse(resolved=True).strip()
    field, value = size, size + 1
    fields = b" ".join(b"%d 0 R" % n for n in [*old, field])
    objects = [
        (root, catalog[:-2] + b" /AcroForm << /Fields [%s] /SigFlags 3 >> >>" % fields),
        (
            field,
            b"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Sig%d) /V %d 0 R /Rect [0 0 0 0]" % (idx, value)
            + b" /P %d 0 R /F 132 >>" % page,
        ),
    ]
    placeholder = b"[0000000000 0000000000 0000000000 0000000000]"
    slot = b"<" + b"0" * SLOT_HEX + b">"
    objects.append(
        (
            value,
            b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange "
            + placeholder
            + b" /Contents "
            + slot
            + b" /M (D:20261201120000Z) >>",
        )
    )
    out = bytearray(_append_revision(base, objects, size + 2, root))
    br, c0 = out.rfind(placeholder), out.rfind(slot)
    c1 = c0 + len(slot)
    out[br : br + len(placeholder)] = b"[%010d %010d %010d %010d]" % (0, c0, c1, len(out) - c1)
    cms = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(bytes(out[:c0]) + bytes(out[c1:]))
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary])
    )
    out[c0:c1] = b"<" + cms.hex().encode().ljust(SLOT_HEX, b"0") + b">"
    return bytes(out)


def _dss(base: bytes) -> bytes:
    """An unsigned DSS update after the last signature (long-term validation data)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        root, size = pdf.Root.objgen[0], int(pdf.trailer.Size)
        catalog = pdf.Root.unparse(resolved=True).strip()
    return _append_revision(
        base,
        [(root, catalog[:-2] + b" /DSS %d 0 R >>" % size), (size, b"<< /Type /DSS /Certs [] >>")],
        size + 1,
        root,
    )


def _multi_signed(
    corpus: Path, signer: Any, key_file: Path, *, dss: bool, tid: str
) -> tuple[Template, list[tuple[bytes, Any]]]:
    files = []
    for e in _entries(corpus, "v1")[: SIGNED_TRAIN + 2]:
        d = _sign_again(_sign_again((corpus / e["id"]).read_bytes(), signer, 1), signer, 2)
        files.append((_dss(d) if dss else d, json.loads((corpus / e["expected_file"]).read_text())))
    res = learn(
        [d for d, _ in files[:SIGNED_TRAIN]],
        template=load_template(EXAMPLE_TEMPLATE, load_library()),
        template_id=tid,
        settings=Settings(profile_key_path=key_file),
        reference_fonts={"/DejaVuSans": hf.reference_glyphs(fixtures.find_font())},
    )
    tpl = res["template"]
    approve(tpl, res["added_candidates"][0], "signed-1", "test-suite")
    return tpl, files[SIGNED_TRAIN:]


@pytest.mark.parametrize("dss", [False, True])
def test_two_signatures_and_a_dss_update_are_genuine(  # noqa: PLR0913, PLR0917 (fixtures and parameters)
    corpus: Path, signer: Any, golden_key_file: Path, signed_engine: Engine, corpus_today: dt.date, dss: bool
) -> None:
    """Each earlier signature covers its own revision exactly; a DSS update the samples had
    may follow the last one."""
    tpl, held = _multi_signed(corpus, signer, golden_key_file, dss=dss, tid=f"two-sigs-{int(dss)}")
    for data, expected in held:
        v = _verify(signed_engine, tpl, data, expected, corpus_today)
        assert v["status"] == "PASS", v["findings"]
    data, expected = held[0]
    if not dss:  # a DSS update the samples lacked: one revision too many
        v = _verify(signed_engine, tpl, _dss(data), expected, corpus_today)
        assert "EOF_COUNT" in _codes(v) and v["status"] == "QUARANTINE"
    # the first signature ending 3 bytes short of its revision end
    m = next(hf.BYTERANGE.finditer(data))
    n = int(m.group(4))
    bad = data[: m.start(4)] + b"%010d" % (n - 3) + data[m.end(4) :]
    assert "SIG_COVERAGE" in _codes(_verify(signed_engine, tpl, bad, expected, corpus_today))


def test_layout_free_coverage_needs_the_last_signature_at_the_end(
    corpus: Path, signer: Any, golden_template: Template
) -> None:
    base, _ = _held_out(corpus, "v1")
    one = sign(base, signer, nested=False)
    facts = run_worker(one, {"fields": []}, SandboxLimits())["hardening"]
    assert "SIG_COVERAGE" not in {f["code"] for f in hp.check_layout_free(one, facts)}
    more = _dss(one)
    facts = run_worker(more, {"fields": []}, SandboxLimits())["hardening"]
    assert "SIG_COVERAGE" in {f["code"] for f in hp.check_layout_free(more, facts)}


def test_top_level_body_moved_into_an_object_stream_is_superseded() -> None:
    """A newer section that moves an object into an object stream supersedes the older
    top-level body; the same section listing both is a shadow."""
    data = b"%PDF-1.5\n1 0 obj\n<< /A 1 >>\nendobj\n"
    xref = gaps.Xref(rows=[(0, 1, 2, 9, 0), (1, 1, 1, 9, 0)])
    eff = {1: (2, 9, 0)}
    assert 9 in gaps.place(data, xref, eff, len(data)).superseded
    xref = gaps.Xref(rows=[(0, 1, 2, 9, 0), (0, 1, 1, 9, 0)])
    assert 9 in gaps.place(data, xref, eff, len(data)).shadow


# ---------------------------------------------------------------- round 5: unknown kinds, EOF scan, images
def test_unknown_object_kinds_have_a_small_budget(golden_template: Template, v1_facts: Any) -> None:
    """A new layout may bring a small dictionary of a new kind; 10 KB under a made-up /Type is
    a container for data."""
    base, facts = v1_facts
    prof = _version(golden_template)["hardening"]
    f = copy.deepcopy(facts)
    f["objects"]["kinds"]["dict:/Group"] = [1, 80]
    assert hp._check_unknown_kinds(f, prof) == []
    f["objects"]["kinds"]["dict:/CustomResources"] = [1, 10_000]
    got = hp.check_unmatched(base, f, prof, GOLDEN_KEY)
    assert any(
        "object kinds the nearest version lacks" in x["detail"] for x in got if x["code"] == "OBJECT_BUDGET"
    )


def test_a_grown_object_behind_a_skeleton_change_has_a_bound(
    golden_template: Template, v1_facts: Any
) -> None:
    """A longer catalog name changes the skeleton; the nearest version's kind budget still holds."""
    base, facts = v1_facts
    prof = _version(golden_template)["hardening"]
    f = copy.deepcopy(facts)
    assert hp._check_kind_sizes(f, prof) == []
    limit = prof["objectKinds"]["dict:/Catalog"]["maxBytes"]
    f["objects"]["kinds"]["dict:/Catalog"] = [1, limit + 1]
    got = [x["detail"] for x in hp.check_unmatched(base, f, prof, GOLDEN_KEY) if x["code"] == "OBJECT_BUDGET"]
    assert got == [f"dict:/Catalog {limit + 1} bytes"]


def test_keys_of_dictionaries_inside_indirect_arrays_are_seen() -> None:
    pdf = pikepdf.new()
    arr = pdf.make_indirect(pikepdf.Array([pikepdf.Dictionary(Hidden=pikepdf.String("x" * 50))]))
    pdf.Root.Extra = arr
    out = io.BytesIO()
    pdf.save(out)
    with pikepdf.open(io.BytesIO(out.getvalue())) as saved:
        got = hf.object_facts(saved, pikepdf, set())
    assert "/Hidden" in got["keys"]["value:array"]


def test_stream_keyword_inside_a_string_is_not_a_stream() -> None:
    """ ">>stream" inside a literal string starts no stream body: the %%EOF after it is real."""
    data = (
        b"%PDF-1.4\n1 0 obj\n<< /A (x >>stream\n y) >>\nendobj\n%%EOF\n"
        b"2 0 obj\n<< /Length 5 >>\nstream\nab%%E\nendstream\nendobj\n%%EOF\n"
    )
    assert eof_positions(data) == [data.find(b"%%EOF\n"), data.rfind(b"%%EOF")]
    hidden = b"2 0 obj\n<< /Length 7 >>\nstream\n\n%%EOF\n\nendstream\nendobj\n%%EOF\n"
    assert eof_positions(b"%PDF-1.4\n" + hidden) == [9 + hidden.rfind(b"%%EOF")]


def test_eof_scan_uses_the_declared_length() -> None:
    """A stream body is skipped by its /Length when "endstream" follows there."""
    body = b"x" * 10 + b"\nendstream fake\n%%EOF\n" + b"y" * 5
    head = b"1 0 obj\n<< /Length %d >>\nstream\n" % len(body)
    data = b"%PDF-1.4\n" + head + body + b"\nendstream\nendobj\n%%EOF\n"
    assert eof_positions(data) == [data.rfind(b"%%EOF")]


def test_image_without_a_sane_size_fails_closed() -> None:
    for w, h in ((0, 10), (70_000, 1), (20_000, 20_000)):
        img = {"kind": "image", "obj": 5, "geometryBad": True}
        got = hp._check_images({"resources": [img]})
        assert [f["code"] for f in got] == ["OBJECT_BUDGET"], (w, h)
    pdf = pikepdf.new()
    s = pdf.make_stream(b"\x00" * 10, Width=20_000, Height=20_000, BitsPerComponent=1)
    assert hf.image_geometry(s, pikepdf) is None  # 400 million pixels
    s = pdf.make_stream(b"\x00" * 10, Width=2000, Height=3000, BitsPerComponent=8)
    assert hf.image_geometry(s, pikepdf) is not None


def test_lzw_clear_codes_count_as_work(monkeypatch: pytest.MonkeyPatch) -> None:
    """A stream of clear codes emits nothing but costs time: each code counts."""
    monkeypatch.setattr(decode, "LZW_WORK_MAX", 1000)
    decode.reset_work()
    bits = "100000000" * 2000  # 2000 clear codes of 9 bits
    raw = int(bits, 2).to_bytes((len(bits) + 7) // 8, "big")
    with pytest.raises(decode.OverCap):
        list(decode._lzw(iter([raw]), {}))
    decode.reset_work()


# --- CIDFont /W widths --------------------------------------------------------------------------


def _cid_font_pdf(widths: list[Any]) -> bytes:
    """A document with one CIDFontType2 (Identity map) carrying the given /W array."""
    raw = fixtures.find_font().read_bytes()
    pdf = pikepdf.new()
    pdf.add_blank_page()
    desc = pdf.make_indirect(
        pikepdf.Dictionary(Type=pikepdf.Name.FontDescriptor, FontFile2=pdf.make_stream(raw))
    )
    cid = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Font,
            Subtype=pikepdf.Name.CIDFontType2,
            FontDescriptor=desc,
            CIDToGIDMap=pikepdf.Name.Identity,
            W=pikepdf.Array(widths),
        )
    )
    pdf.pages[0].Resources = pikepdf.Dictionary(
        Font=pikepdf.Dictionary(
            F1=pikepdf.Dictionary(
                Type=pikepdf.Name.Font, Subtype=pikepdf.Name.Type0, DescendantFonts=pikepdf.Array([cid])
            )
        )
    )
    out = io.BytesIO()
    pdf.save(out)
    return out.getvalue()


def _advances(gids: list[int]) -> list[int]:
    tt = TTFont(str(fixtures.find_font()))
    order, upem = tt.getGlyphOrder(), cast(Any, tt["head"]).unitsPerEm
    return [round(tt["hmtx"].metrics[order[g]][0] * 1000 / upem) for g in gids]


def _cid_widths_off(widths: list[Any]) -> int:
    with pikepdf.open(io.BytesIO(_cid_font_pdf(widths))) as pdf:
        return hf.cid_widths_off(pdf, pikepdf)


def test_cid_widths_follow_the_font_program() -> None:
    a, b, c = _advances([36, 37, 38])
    assert _cid_widths_off([36, pikepdf.Array([a, b, c])]) == 0
    assert _cid_widths_off([36, 36, a, 37, 37, b]) == 0
    assert _cid_widths_off([36, pikepdf.Array([a, b + 7, c])]) == 1  # a width carrying data
    assert _cid_widths_off([36, pikepdf.Array([a, b, c]), 10**6, pikepdf.Array([a])]) == 1  # no such glyph


def test_cid_width_array_length_is_left_to_the_byte_budget() -> None:
    """/W and /Widths grow with the glyphs a document uses; their entries are checked against
    the program."""
    role = "dict:/Font{/W}"

    def facts(n: int) -> dict[str, Any]:
        shape = {"/W#arr": {"n": [n, n]}, "/Widths#arr": {"n": [n, n]}}
        return {"objects": {"roles": {role: {"n": 1, "bytes": 100, "values": shape}}}}

    values = {"/W#arr": {"n": [4, 4]}, "/Widths#arr": {"n": [4, 4]}}
    prof: dict[str, Any] = {"cidWidthsExact": True, "roles": {role: {"bytes": 1000, "values": values}}}
    details = [f["detail"] for f in hp._check_roles(facts(9), prof)]
    assert details == []  # /Widths is bound to the program too (the widths rounding check)
    prof["cidWidthsExact"] = False  # a producer whose /W does not follow the program: lengths stay bound
    details = [f["detail"] for f in hp._check_roles(facts(9), prof)]
    assert details == ["dict:/Font values: /W#arr array length 9-9, /Widths#arr array length 9-9"]


def test_cid_widths_are_enforced_only_for_an_exact_producer() -> None:
    a, b, c = _advances([36, 37, 38])
    exact = [_cid_font_pdf([36, pikepdf.Array([a, b, c])]) for _ in range(3)]
    loose = _cid_font_pdf([36, pikepdf.Array([a, b + 7, c])])

    def run(data: bytes) -> tuple[bytes, dict[str, Any]]:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            return data, hf.collect(pdf, pikepdf, data)

    def font_findings(sample: tuple[bytes, dict[str, Any]], prof: dict[str, Any]) -> list[str]:
        return [f["detail"] for f in hp.check(*sample, prof, key) if "/W entries" in f["detail"]]

    key = b"k" * 32
    prof = hp.learn([run(d) for d in exact], None, key)
    assert prof["cidWidthsExact"] is True
    assert font_findings(run(loose), prof) == ["1 /W entries do not follow the font program"]
    prof = hp.learn([run(d) for d in [*exact, loose]], None, key)
    assert prof["cidWidthsExact"] is False
    assert font_findings(run(loose), prof) == []


# ---------------------------------------------------------------- profile version 6
def _payload_certificate(n: int) -> x509.Certificate:
    """A self-signed certificate with n bytes of data in an unknown extension."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "intermediate")])
    ext = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x04" * n)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(2)
        .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.UTC))
        .not_valid_after(dt.datetime(2028, 1, 1, tzinfo=dt.UTC))
        .add_extension(ext, critical=False)
        .sign(key, hashes.SHA256())
    )


@pytest.mark.parametrize("payload", [0, 512])
def test_an_extra_certificate_is_critical(  # noqa: PLR0913, PLR0917 (fixtures)
    corpus: Path,
    corpus_today: dt.date,
    signer: Any,
    signed_engine: Engine,
    flat_signed: tuple[Template, list[tuple[bytes, Any]]],
    payload: int,
) -> None:
    """The certificate count is pinned; every certificate is bounded by the largest sample."""
    tpl, held = flat_signed
    assert _verify(signed_engine, tpl, held[0][0], held[0][1], corpus_today)["status"] == "PASS"
    base, expected = _held_out(corpus, "v1")
    data = sign(base, signer, nested=False, extra=_payload_certificate(payload))
    v = _verify(signed_engine, tpl, data, expected, corpus_today)
    assert v["signal"]["level"] == "critical"
    assert any("2 certificates" in d for d in _details(v, "SIG_CMS")), v["findings"]


def test_cms_facts_name_the_signer_certificate(corpus: Path, signer: Any) -> None:
    base, _ = _held_out(corpus, "v1")
    data = sign(base, signer, nested=False, extra=_payload_certificate(0))
    with pikepdf.open(io.BytesIO(data)) as pdf:
        rec = hf.signature_facts(pdf, pikepdf, data)[0]
    assert len(rec["cmsCertBytes"]) == 2
    assert rec["cmsSignerCertBytes"] == len(signer[1].public_bytes(serialization.Encoding.DER))
    assert len(rec["cmsChainSha"]) == 1  # every certificate but the signer's
    assert rec["cmsCrls"] == 0


def test_sfnt_structure_counts_what_a_writer_computes() -> None:
    raw = fixtures.find_font().read_bytes()
    clean = hf.sfnt_structure(raw, TTFont(io.BytesIO(raw)))
    assert clean["checksumBad"] == 0 and clean["padNonZero"] == 0 and clean["tableExcess"] == 0
    glyf: Any = cast(Any, TTFont(io.BytesIO(raw)).reader).tables["glyf"]
    bad = bytearray(raw)
    bad[glyf.offset + glyf.length - 1] ^= 0xFF  # a byte of data in a glyph, checksums left alone
    got = hf.sfnt_structure(bytes(bad), TTFont(io.BytesIO(bytes(bad))))
    assert got["checksumBad"] == 1
    assert got["headAdjustOk"] is False
    assert got["tableLayout"] == clean["tableLayout"]


def test_widths_rounding_is_exact() -> None:
    """A writer spells a width one way: one more zero, or another rounding, fits none of its ways."""
    names = [hf.rounding_name(i) for i in range(hf.N_ROUNDING)]

    def fits(written: bytes) -> set[str]:
        miss = [0] * hf.N_ROUNDING
        hf.rounding_miss(pikepdf.Object.parse(written), 1612, 2048, miss)  # 787.109375
        return {names[i] for i, m in enumerate(miss) if m == 0}

    assert {"7 significant digits", "halfup 4 stripped"} <= fits(b"787.1094")
    assert fits(b"787.10940") == set()
    assert not fits(b"787.1094") & fits(b"787.109")


def test_separator_misfit() -> None:
    learned = {"n|n": {"20": [0, 80]}, "#|#@9": {"20": [0, 70], "0a": [72, 80]}}
    assert gaps.separator_misfit({"n|n": {"20": 40}}, {"n|n": {"20": [3, 70]}}, learned) == 0
    assert gaps.separator_misfit({"n|n": {"20": 38, "2020": 2}}, {}, learned) == 4  # two longer runs
    assert gaps.separator_misfit({"x|y": {"0d0a": 1}}, {}, learned) == 2  # a context never seen
    # where the producer both wraps and does not, a line end long before the wrap column counts
    assert gaps.separator_misfit({"#|#@9": {"0a": 1}}, {"#|#@9": {"0a": [10, 10]}}, learned) == 1
    assert gaps.separator_misfit({"#|#@9": {"0a": 1}}, {"#|#@9": {"0a": [70, 70]}}, learned) == 0


def test_the_header_version_is_pinned(golden_engine: Engine, corpus: Path, corpus_today: dt.date) -> None:
    """The header is not part of the skeleton (another version would only move the document to
    the unmatched checks): it is pinned like a gap, critical on its own."""
    base, _ = _held_out(corpus, "v1")
    head = base[: base.index(b"\n")]
    assert head.startswith(b"%PDF-1.")
    other = head[:-1] + (b"7" if head[-1:] != b"7" else b"6")
    v = _verify_v1(golden_engine, corpus, corpus_today, lambda d: d.replace(head, other, 1))
    assert "header line not seen in the approved samples" in _details(v, "GAP_BYTES"), v["findings"]
    assert v["signal"]["level"] == "critical"


def test_refresh_noise_and_identity(golden_template: Template) -> None:
    old = next(v for v in golden_template["versions"] if v["status"] == "approved")
    prof = copy.deepcopy(old["hardening"])
    prof["fileBytes"][1] += 10  # under 2 % and 64 bytes: listed, no acceptance needed
    tpl = _refresh_candidate(golden_template, hardening=prof)
    summary = refresh_summary(tpl, "cand-x")
    assert summary is not None and summary["loosens"] == 0 and summary["minorLoosens"] == 1
    assert approve(tpl, "cand-x", "layout-9", "bob")["status"] == "approved"
    same = copy.deepcopy(old["hardening"])
    tpl = _refresh_candidate(golden_template, hardening=same, boilerplateSha256="0" * 64)
    summary = refresh_summary(tpl, "cand-x")
    assert summary is not None and [d["path"] for d in summary["loosening"]] == ["boilerplateSha256"]


def test_refresh_from_an_older_profile_version(golden_template: Template) -> None:
    """Keys the older profile version did not have are listed, not counted as loosening."""
    tpl = copy.deepcopy(golden_template)
    old = next(v for v in tpl["versions"] if v["status"] == "approved")
    current = copy.deepcopy(old["hardening"])
    assert old["hardening"] is not None
    del old["hardening"]["separators"]
    old["hardening"]["profileVersion"] = 5
    summary = refresh_summary(_refresh_candidate(tpl, hardening=current), "cand-x")
    assert summary is not None and summary["loosens"] == 0


def test_few_samples_disable_value_pins(corpus: Path, golden_key_file: Path) -> None:
    files = [(corpus / e["id"]).read_bytes() for e in _entries(corpus, "v1")[:2]]
    res = learn(
        files,
        template=load_template(EXAMPLE_TEMPLATE, load_library()),
        template_id="few",
        settings=Settings(profile_key_path=golden_key_file),
    )
    assert [w.split(": ", 1)[1] for w in res.get("warnings", [])] == [
        hp.FEW_SAMPLES_WARNING,
        hp.NO_REFERENCE_WARNING.format("/DejaVuSans"),
    ]
    prof = res["template"]["versions"][0].get("hardening")
    assert prof is not None and prof["fixed"] == []
    assert not any("pin" in r for r in prof["roles"].values())


@pytest.mark.parametrize("edit", [b"/Trapped /True ", b"/Trapped/F /X 1"], ids=["value", "new_key"])
def test_an_unmatched_layout_keeps_the_nearest_roles(
    golden_engine: Engine, corpus: Path, corpus_today: dt.date, edit: bytes
) -> None:
    """Another name value on a known key is a pinned-value deviation; a document whose
    structure matches no version still gets the tight checks of every role the nearest
    version has. Both are critical."""

    def change(d: bytes) -> bytes:
        assert b"/Trapped /False" in d and len(edit) == len(b"/Trapped /False")  # offsets stay
        return d.replace(b"/Trapped /False", edit, 1)

    v = _verify_v1(golden_engine, corpus, corpus_today, change)
    assert v["status"] == "QUARANTINE"
    assert v["signal"]["level"] == "critical", v["findings"]
    assert _details(v, "OBJECT_BUDGET"), v["findings"]


# ---------------------------------------------------------------- fuzz campaign regressions
# Found by the local fuzzing suite (fuzz/README.md); each passes on the fixed tree.


def test_content_stream_decoded_growth_is_found(
    corpus: Path, corpus_today: dt.date, golden_engine: Engine
) -> None:
    """Fuzz F2 (content kind): the page content decodes to 256 KiB more spaces while its raw
    size grows by a few hundred bytes."""
    base, expected = _held_out(corpus, "v2")
    with pikepdf.open(io.BytesIO(base)) as pdf:
        content = pdf.pages[0].obj.Contents
        num, dec = content.objgen[0], content.read_bytes()
    data = _patch_stream(base, num, zlib.compress(dec + b"\n" + b" " * (256 << 10), 9))
    with pikepdf.open(io.BytesIO(data)) as pdf:
        assert not pdf.get_warnings()
    v = golden_engine.verify(data, expected=expected, today=corpus_today)
    assert v["status"] == "QUARANTINE"
    assert "OBJECT_BUDGET" in _codes(v)
    assert v["signal"]["level"] == "critical"


def test_signature_kid_without_a_name_is_counted_in_a_real_file(corpus: Path, signer: Any) -> None:
    """Fuzz R10: a real detached signature whose widget kid has no /T is still one signature."""
    base, _ = _held_out(corpus, "v1")
    data = sign(base, signer, nested=True, kid_name=False)
    assert b"/T (Sig1)" not in data
    with pikepdf.open(io.BytesIO(data)) as pdf:
        sigs = hf.signature_facts(pdf, pikepdf, data)
    assert [(s["field"], s["hasValue"]) for s in sigs] == [("Signatures", True)]


def _replace_body(data: bytes, num: int, new_raw: bytes) -> bytes:
    """Replace the raw body of stream `num` in a file with one classic xref table; /Length, the
    rows after it and startxref are shifted, so a reader sees no damage."""
    hdr = re.search(rb"(?:^|\n)%d 0 obj" % num, data)
    assert hdr is not None
    lm = re.compile(rb"/Length (\d+)").search(data, hdr.end())
    assert lm is not None
    start = data.index(b"stream\n", lm.end()) + 7
    end = start + int(lm.group(1))
    delta = len(new_raw) - (end - start) + len(b"%d" % len(new_raw)) - len(lm.group(1))
    out = data[: lm.start(1)] + b"%d" % len(new_raw) + data[lm.end(1) : start] + new_raw + data[end:]
    xr = out.rfind(b"\nxref\n") + 1

    def shift(m: re.Match[bytes]) -> bytes:
        o = int(m.group(1))
        return b"%010d" % (o + (delta if o > start else 0)) + m.group(2)  # not the object itself

    out = out[:xr] + re.sub(rb"(\d{10})( 00000 n)", shift, out[xr:])
    i = out.rfind(b"startxref")
    return out[:i] + re.sub(
        rb"startxref\s+\d+", b"startxref\n%d" % (_startxref(data) + delta), out[i:], count=1
    )


def test_unused_tounicode_targets_carry_no_data(variable_subsets: Any) -> None:
    """Fuzz R19: the unused `<xx> <0000>` entries of a variable ToUnicode map rewritten to other
    code points (two bytes of data each) passed when the map was recompressed at its own level."""
    engine, held = variable_subsets
    data, expected = held[0]
    with pikepdf.open(io.BytesIO(data)) as pdf:
        tu = next(o.ToUnicode for o in pdf.objects if isinstance(o, pikepdf.Dictionary) and "/ToUnicode" in o)
        num, raw, dec = tu.objgen[0], tu.read_raw_bytes(), tu.read_bytes()
    level = next(lvl for lvl in range(10) if zlib.compress(dec, lvl) == raw)
    same = _replace_body(data, num, zlib.compress(dec, level))
    assert engine.verify(same, expected=expected, today=dt.date(2026, 12, 1))["status"] == "PASS"
    unused = list(re.finditer(rb"<[0-9A-F]{2}> <(0000)>", dec))[:8]
    assert len(unused) == 8
    for i, m in enumerate(reversed(unused)):
        dec = dec[: m.start(1)] + b"%04X" % (0x4E00 + i) + dec[m.end(1) :]
    v = engine.verify(
        _replace_body(data, num, zlib.compress(dec, level)), expected=expected, today=dt.date(2026, 12, 1)
    )
    assert v["status"] == "QUARANTINE"
    assert v["signal"]["level"] == "critical"


@pytest.fixture(scope="module")
def variable_subsets_noref(
    golden_key_file: Path, tmp_path_factory: pytest.TempPathFactory
) -> tuple[Engine, list[tuple[bytes, Any]]]:
    """``variable_subsets`` learned without a reference font: new glyphs only have a budget."""
    rng = random.Random(42)  # noqa: S311 (test data)
    today = dt.date(2026, 12, 1)
    docs = []
    for w in VARIABLE_NAMES:
        vals = fixtures.genuine_values(rng, today, inspector=f"ROWAN {w}")
        docs.append((fixtures.draw_template(vals), fixtures.requested(vals)))
    tpl = load_template(EXAMPLE_TEMPLATE, load_library())
    res = learn(
        [d for d, _ in docs[:6]],
        template=tpl,
        template_id=tpl["id"],
        settings=Settings(profile_key_path=golden_key_file),
        reference_fonts={},
    )
    tpl = res["template"]
    for n, cand in enumerate(res["added_candidates"], start=1):
        approve(tpl, cand, f"v-{n}", "test-suite")
    store = TemplateStore(tmp_path_factory.mktemp("varsub-noref"), load_library())
    store.put(tpl)
    return Engine(store, Settings(profile_key_path=golden_key_file)), docs[6:]


def _sfnt_sum(data: bytes) -> int:
    data += b"\0" * (-len(data) % 4)
    return sum(int.from_bytes(data[i : i + 4], "big") for i in range(0, len(data), 4)) & 0xFFFFFFFF


def _sfnt_replace(font: bytes, tables: dict[bytes, bytes]) -> bytes:
    """``font`` with some tables replaced, the producer's table order kept, offsets, lengths,
    table checksums and the head checksum adjustment rewritten as a font writer would."""
    n = int.from_bytes(font[4:6], "big")
    recs = [font[12 + 16 * i : 28 + 16 * i] for i in range(n)]
    out = bytearray(font[: 12 + 16 * n])
    where = {}
    for r in sorted(recs, key=lambda r: int.from_bytes(r[8:12], "big")):
        off, ln = int.from_bytes(r[8:12], "big"), int.from_bytes(r[12:16], "big")
        body = tables.get(r[:4], font[off : off + ln])
        if r[:4] == b"head":
            body = body[:8] + b"\0\0\0\0" + body[12:]
        where[r[:4]] = (len(out), len(body))
        out += body + b"\0" * (-len(body) % 4)
    for i, r in enumerate(recs):
        o, ln = where[r[:4]]
        csum = _sfnt_sum(bytes(out[o : o + ln])).to_bytes(4, "big")
        out[12 + 16 * i + 4 : 12 + 16 * i + 16] = csum + o.to_bytes(4, "big") + ln.to_bytes(4, "big")
    o, _ = where[b"head"]
    out[o + 8 : o + 12] = ((0xB1B0AFBA - _sfnt_sum(bytes(out))) & 0xFFFFFFFF).to_bytes(4, "big")
    return bytes(out)


def _font_with_new_glyph(font: bytes, code: int, payload: bytes, *, program: bool, width: int) -> bytes:
    """``font`` with a glyph for ``code`` whose hinting program (NPUSHB runs, each value popped
    again) or outline coordinates (one byte each) carry ``payload``; only the tables a new glyph
    touches change."""
    from fontTools.pens.ttGlyphPen import TTGlyphPen  # noqa: PLC0415 (test helper)
    from fontTools.ttLib.tables import ttProgram  # noqa: PLC0415 (test helper)

    tt: Any = TTFont(io.BytesIO(font), recalcTimestamp=False, recalcBBoxes=False)
    pen = TTGlyphPen(None)
    pts = [(100, 100), (900, 100), (900, 900)]
    if not program:
        pts = [(100 + 4 * payload[i], 100 + 4 * payload[i + 1]) for i in range(0, len(payload) - 1, 2)]
    pen.moveTo((100, 0))
    for p in pts:
        pen.lineTo(p)
    pen.lineTo((0, 0))
    pen.closePath()
    g = pen.glyph()
    if program:
        code_bytes = b""
        for i in range(0, len(payload), 255):
            run = payload[i : i + 255]
            code_bytes += bytes([0x40, len(run)]) + run + b"\x21" * len(run)
        g.program = ttProgram.Program()
        g.program.fromBytecode(code_bytes)
    order = [*tt.getGlyphOrder(), "glyphNEW"]
    tt.setGlyphOrder(order)
    tt["glyf"].glyphOrder = order
    tt["glyf"]["glyphNEW"] = g
    g.recalcBounds(tt["glyf"])
    tt["hmtx"]["glyphNEW"] = (round(width * tt["head"].unitsPerEm / 1000), 100)
    tt["maxp"].numGlyphs = len(order)
    tt["hhea"].numberOfHMetrics = len(order)
    for st in tt["cmap"].tables:
        st.cmap[code] = "glyphNEW"
    glyf = tt["glyf"].compile(tt)  # also fills loca
    tags = {b"loca": "loca", b"hmtx": "hmtx", b"maxp": "maxp", b"hhea": "hhea", b"cmap": "cmap"}
    return _sfnt_replace(font, {b"glyf": glyf} | {k: tt[v].compile(tt) for k, v in tags.items()})


@pytest.mark.parametrize(
    ("program", "size", "code", "detail"),
    [(True, 224, "FONT_TABLES", "hinting programs"), (False, 2048, "FONT_GLYPH", "differ from the approved")],
)
def test_new_glyphs_no_text_draws_are_caught_without_a_reference_font(
    variable_subsets_noref: Any, program: bool, size: int, code: str, detail: str
) -> None:
    """Fuzz R21 (r21_program_224, r21_outline_2048): without a reference font a new glyph for an
    unused code passed as FONT_GLYPH_UNVERIFIED (INFO) with 224 bytes in its hinting program
    (pushed values popped again) or 2 KiB in its outline, though no text drew it."""
    engine, held = variable_subsets_noref
    data, expected = held[0]
    today = dt.date(2026, 12, 1)
    assert engine.verify(data, expected=expected, today=today)["status"] == "PASS"
    with pikepdf.open(io.BytesIO(data)) as pdf:
        fd = next(o for o in pdf.objects if isinstance(o, pikepdf.Dictionary) and "/FontFile2" in o)
        font_dict = next(o for o in pdf.objects if isinstance(o, pikepdf.Dictionary) and "/Widths" in o)
        ff = fd.FontFile2
        num, raw, font = ff.objgen[0], ff.read_raw_bytes(), ff.read_bytes()
        free = re.findall(rb"<([0-9A-F]{2})> <0000>", font_dict.ToUnicode.read_bytes())
        unused = int(free[-1], 16)  # a code the text map lists as unused
        width = int(font_dict.Widths[unused - int(font_dict.FirstChar)])
    level = next(lvl for lvl in range(10) if zlib.compress(font, lvl) == raw)
    payload = random.Random(size).randbytes(size)  # noqa: S311 (test data)
    new = _font_with_new_glyph(font, unused, payload, program=program, width=width)
    hdr = re.search(rb"(?:^|\n)%d 0 obj" % num, data)
    assert hdr is not None
    l1 = re.compile(rb"/Length1 (\d+)").search(data, hdr.end())
    assert l1 is not None and len(l1.group(1)) == len(b"%d" % len(new))
    data = data[: l1.start(1)] + b"%d" % len(new) + data[l1.end(1) :]
    v = engine.verify(_replace_body(data, num, zlib.compress(new, level)), expected=expected, today=today)
    assert v["status"] == "QUARANTINE"
    assert v["signal"]["level"] == "critical"
    caught = [f for f in v["findings"] if f["code"] == code and detail in f["detail"]]
    assert caught, v["findings"]


@pytest.mark.parametrize(
    "producer",
    ["differences", "inline-image", "q-Q-font-switch", "symbol-3-0", "type0-fonttools", "winansi-euro"],
)
def test_new_characters_of_genuine_producers_stay_in_the_glyph_budget(producer: str) -> None:
    """Fuzz false-positive oracle (profile version 9): learned from 2 documents without a
    reference font, fresh documents of the test-suite producers warned FONT_GLYPH_UNVERIFIED
    (new glyphs over the budget the 2 samples' glyphs bound)."""
    import genuine_gen as gg  # noqa: PLC0415 (test helper module)

    def facts(data: bytes) -> tuple[bytes, dict[str, Any]]:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            return data, hf.collect(pdf, pikepdf, data)

    gen = gg.GENERATORS[producer]
    key = b"k" * 32
    prof = hp.learn([facts(gen(seed)) for seed in range(2)], None, key)
    for seed in range(500, 510):
        data, f = facts(gen(seed))
        assert [x for x in hp.check(data, f, prof, key) if x["severity"] != "INFO"] == [], seed
