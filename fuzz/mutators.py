# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Structure-aware PDF mutators (families M1 to M6) and a clean byte-level surgery helper.

Every operator takes a parsed seed (``Ctx``) and a ``Draw`` (the source of every choice: a seeded
random generator, a replay list for shrinking, Hypothesis data or an atheris data provider) and
returns a ``Mutant``: the new bytes plus ``Meta`` tags that drive the oracles.

Byte surgery (``rebuild``) replaces stream bodies or inserts bytes, then rewrites every offset a
reader uses (classic xref entries, /XRef stream rows with their PNG predictor, startxref, /Prev),
so qpdf reads the result without warnings and only the attack changes bytes. A plain pikepdf
save would renormalise filters and drop unreferenced objects, which confounds findings.
"""

from __future__ import annotations

import base64
import binascii
import functools
import io
import random
import re
import zipfile
import zlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Any, Protocol

import pikepdf
from pikepdf import Array, Dictionary, Name, String
from sealgate.hardening import facts as hf
from sealgate.tools import mutate as mt

HANDLING = {"none": 0, "caller_error": 1, "human_review": 2, "malware_analysis": 3}
MALWARE = "malware_analysis"
BOMB_DECODED = 64 << 10  # oracle 3: decoded growth above this while PASS is a bomb bypass
MAX_INFLATE = 64 << 20  # m1_inflate ceiling; the hybrid harness lowers it for steady exec/s


# ================================================================ draws
class Draw(Protocol):
    """Source of choices. Every choice reduces to a bounded integer, so it can be replayed."""

    def int(self, lo: int, hi: int) -> int: ...


def choice[T](d: Draw, seq: Sequence[T]) -> T:
    return seq[d.int(0, len(seq) - 1)]


def coin(d: Draw, p_percent: int = 50) -> bool:
    return d.int(0, 99) < p_percent


def blob(d: Draw, n: int, alphabet: bytes | None = None) -> bytes:
    """``n`` bytes from one drawn integer (cheap to shrink: one value)."""
    rng = random.Random(d.int(0, 1 << 30))
    if alphabet:
        return bytes(rng.choice(alphabet) for _ in range(n))
    return rng.randbytes(n)


def log_int(d: Draw, lo: int, hi: int) -> int:
    """Log-uniform integer in [lo, hi]: small and large sizes are equally likely."""
    bits_hi = max(1, hi.bit_length())
    b = d.int(max(0, lo.bit_length() - 1), bits_hi)
    return max(lo, min(hi, d.int(1 << max(0, b - 1), max(1, (1 << b) - 1))))


class RandomDraw:
    """Seeded generator that records each value (for replay and shrinking)."""

    def __init__(self, seed: int | str) -> None:
        self.rng = random.Random(seed)
        self.log: list[tuple[int, int, int]] = []

    def int(self, lo: int, hi: int) -> int:
        v = self.rng.randint(lo, hi) if hi > lo else lo
        self.log.append((lo, hi, v))
        return v


class ReplayDraw:
    """Replays recorded values (clamped to the asked range); past the end it returns ``lo``."""

    def __init__(self, values: Sequence[int]) -> None:
        self.values = list(values)
        self.i = 0
        self.log: list[tuple[int, int, int]] = []

    def int(self, lo: int, hi: int) -> int:
        v = self.values[self.i] if self.i < len(self.values) else lo
        self.i += 1
        v = max(lo, min(hi, v))
        self.log.append((lo, hi, v))
        return v


class HypothesisDraw:
    def __init__(self, data: Any) -> None:
        from hypothesis import strategies as st

        self.data, self.st = data, st

    def int(self, lo: int, hi: int) -> int:
        return self.data.draw(self.st.integers(lo, hi)) if hi > lo else lo


class FDPDraw:
    """atheris FuzzedDataProvider adapter; returns ``lo`` once the input is used up."""

    def __init__(self, fdp: Any) -> None:
        self.fdp = fdp

    def int(self, lo: int, hi: int) -> int:
        return self.fdp.ConsumeIntInRange(lo, hi) if hi > lo else lo


# ================================================================ meta
@dataclass
class Meta:
    """Semantic tags of one mutation; they drive the oracles."""

    cls: str
    expects_block: bool
    min_signal_handling: str | None = None
    sentinel: bytes | None = None
    expected_expansion_ratio: float = 1.0
    decoded_growth: int = 0
    tags: set[str] = field(default_factory=set)  # gap classes this probes: F1..F6, tail, m6
    params: dict[str, Any] = field(default_factory=dict)  # value-free: sizes, kinds, positions

    def merge(self, other: Meta) -> Meta:
        mh = [h for h in (self.min_signal_handling, other.min_signal_handling) if h]
        return Meta(
            cls=f"{self.cls}+{other.cls}",
            expects_block=self.expects_block or other.expects_block,
            min_signal_handling=max(mh, key=HANDLING.__getitem__) if mh else None,
            sentinel=self.sentinel or other.sentinel,
            expected_expansion_ratio=max(self.expected_expansion_ratio, other.expected_expansion_ratio),
            decoded_growth=self.decoded_growth + other.decoded_growth,
            tags=self.tags | other.tags,
            params={**self.params, **{f"{self._prefix(other.cls)}.{k}": v for k, v in other.params.items()}},
        )

    def _prefix(self, cls: str) -> str:
        """``cls``, numbered when an earlier operator of the same name already left its params."""
        n, pre = 1, cls
        while any(k.startswith(pre + ".") for k in self.params):
            n += 1
            pre = f"{cls}#{n}"
        return pre


@dataclass
class Mutant:
    data: bytes
    meta: Meta


# ================================================================ byte surgery
@dataclass(frozen=True)
class Edit:
    start: int
    end: int
    data: bytes


XREF_TABLE = re.compile(rb"(?:^|(?<=[\r\n]))xref[ \t]*\r?\n")
XREF_SUB = re.compile(rb"(\d+)[ \t]+(\d+)[ \t]*\r?\n")
XREF_ENTRY = re.compile(rb"(\d{10}) (\d{5}) ([nf])")
STARTXREF = re.compile(rb"startxref\s+(\d+)")
PREV = re.compile(rb"/Prev\s+(\d+)(?![0-9])(?!\s+\d+\s+R)")
LENGTH = re.compile(rb"/Length\s+(\d+)(?![0-9])(?!\s+\d+\s+R)")
FILTER = re.compile(rb"/Filter\s*(/[A-Za-z0-9]+|\[[^\]]*\])")
DECODEPARMS = re.compile(rb"/DecodeParms\s*<<[^>]*>>")


def _remap(edits: Sequence[Edit]) -> Callable[[int], int]:
    deltas = sorted((e.end, len(e.data) - (e.end - e.start)) for e in edits)

    def f(o: int) -> int:
        return o + sum(d for end, d in deltas if end <= o)

    return f


def splice(data: bytes, edits: Sequence[Edit]) -> bytes:
    out, last = [], 0
    for e in sorted(edits, key=lambda e: (e.start, e.end)):
        if e.start < last:
            raise ValueError("overlapping edits")
        out += [data[last : e.start], e.data]
        last = e.end
    out.append(data[last:])
    return b"".join(out)


@dataclass
class StreamLoc:
    """Where one top-level stream sits in the file (offsets into the original bytes)."""

    num: int
    header: int
    dict_start: int
    dict_end: int
    body_start: int
    body_end: int
    length_span: tuple[int, int] | None
    filter_span: tuple[int, int] | None


OBJ_AT = r"(?:^|(?<=[\r\n ]))%d\s+(\d+)\s+obj\b"


def locate_stream(data: bytes, num: int, raw: bytes | None = None) -> StreamLoc | None:
    """Last definition of stream object ``num`` with a direct /Length (verified against ``raw``)."""
    best = None
    for m in re.finditer((OBJ_AT % num).encode(), data):
        ds = data.find(b"<<", m.end(), m.end() + 64)
        if ds < 0:
            continue
        sm = re.compile(rb">>\s*stream(\r\n|\n|\r)").search(data, ds)
        if sm is None:
            continue
        de = sm.start() + 2
        lm = LENGTH.search(data, ds, de)
        if lm is None:
            continue
        body = sm.end()
        end = body + int(lm.group(1))
        if raw is not None and data[body:end] != raw:
            continue
        fm = FILTER.search(data, ds, de)
        best = StreamLoc(num, m.start(), ds, de, body, end, lm.span(1), fm.span(1) if fm else None)
    return best


def _png_unfilter(buf: bytes, cols: int) -> bytes:
    out, prev = bytearray(), bytearray(cols)
    for i in range(0, len(buf), cols + 1):
        ft, row = buf[i], bytearray(buf[i + 1 : i + 1 + cols])
        for j in range(len(row)):
            a = row[j - 1] if j else 0
            b, c = prev[j], prev[j - 1] if j else 0
            if ft == 1:
                row[j] = (row[j] + a) & 0xFF
            elif ft == 2:
                row[j] = (row[j] + b) & 0xFF
            elif ft == 3:
                row[j] = (row[j] + (a + b) // 2) & 0xFF
            elif ft == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                row[j] = (row[j] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 0xFF
        out += row
        prev = row
    return bytes(out)


def _png_up(buf: bytes, cols: int) -> bytes:
    out, prev = bytearray(), bytes(cols)
    for i in range(0, len(buf), cols):
        row = buf[i : i + cols]
        out.append(2)
        out += bytes((x - y) & 0xFF for x, y in zip(row, prev, strict=False))
        prev = row
    return bytes(out)


@dataclass
class XrefStm:
    loc: StreamLoc
    w: list[int]
    index: list[int]
    predictor: int
    columns: int
    rows: bytes


def _xref_streams(data: bytes) -> list[XrefStm]:
    out = []
    for m in re.finditer(rb"/Type\s*/XRef\b", data):
        hdr = data.rfind(b" obj", 0, m.start())
        nm = re.search(rb"(\d+)\s+\d+\s+obj\b", data[max(0, hdr - 24) : hdr + 4])
        if nm is None:
            continue
        loc = locate_stream(data, int(nm.group(1)))
        if loc is None or not loc.dict_start < m.start() < loc.dict_end:
            continue
        d = data[loc.dict_start : loc.dict_end]
        w = [int(x) for x in re.search(rb"/W\s*\[([^\]]*)\]", d).group(1).split()]  # type: ignore[union-attr]
        size = int(re.search(rb"/Size\s+(\d+)", d).group(1))  # type: ignore[union-attr]
        im = re.search(rb"/Index\s*\[([^\]]*)\]", d)
        index = [int(x) for x in im.group(1).split()] if im else [0, size]
        pm = re.search(rb"/Predictor\s+(\d+)", d)
        cm = re.search(rb"/Columns\s+(\d+)", d)
        pred = int(pm.group(1)) if pm else 1
        cols = int(cm.group(1)) if cm else sum(w)
        try:
            dec = zlib.decompressobj().decompress(data[loc.body_start : loc.body_end])
        except zlib.error:
            continue
        rows = _png_unfilter(dec, cols) if pred >= 10 else dec
        out.append(XrefStm(loc, w, index, pred, cols, rows))
    return out


def _fixups(data: bytes, remap: Callable[[int], int], user: Sequence[Edit], frozen: set[int]) -> list[Edit]:
    fx: list[Edit] = []
    for m in XREF_TABLE.finditer(data):
        pos = m.end()
        while True:
            sm = XREF_SUB.match(data, pos)
            if sm is None:
                break
            pos = sm.end()
            for _ in range(int(sm.group(2))):
                em = XREF_ENTRY.match(data, pos)
                if em is None:
                    break
                if em.group(3) == b"n":
                    fx.append(Edit(em.start(1), em.end(1), b"%010d" % remap(int(em.group(1)))))
                pos = em.end()
                while pos < len(data) and data[pos] in b" \r\n":
                    pos += 1
    for rx in (STARTXREF, PREV):
        for m in rx.finditer(data):
            fx.append(Edit(m.start(1), m.end(1), b"%d" % remap(int(m.group(1)))))
    for xs in _xref_streams(data):
        if xs.loc.num in frozen or any(xs.loc.dict_start <= e.start < xs.loc.body_end for e in user):
            continue
        rl, w0, w1 = sum(xs.w), xs.w[0], xs.w[1]
        recs = [xs.rows[r * rl : (r + 1) * rl] for r in range(len(xs.rows) // rl)]
        offs = [
            remap(int.from_bytes(x[w0 : w0 + w1], "big"))
            if (int.from_bytes(x[:w0], "big") if w0 else 1) == 1
            else None
            for x in recs
        ]
        nw1 = max([w1, *[(o.bit_length() + 7) // 8 for o in offs if o is not None]])
        rows = bytearray()
        for x, o in zip(recs, offs, strict=True):
            mid = o.to_bytes(nw1, "big") if o is not None else x[w0 : w0 + w1].rjust(nw1, b"\0")
            rows += x[:w0] + mid + x[w0 + w1 :]
        columns = xs.columns + nw1 - w1
        if nw1 != w1:  # offsets outgrew the field: widen /W (and /Columns) in the xref dict
            dd = data[xs.loc.dict_start : xs.loc.dict_end]
            wm = re.search(rb"/W\s*\[([^\]]*)\]", dd)
            assert wm is not None
            neww = b"%d %d %d" % (w0, nw1, xs.w[2])
            fx.append(Edit(xs.loc.dict_start + wm.start(1), xs.loc.dict_start + wm.end(1), neww))
            cm = re.search(rb"/Columns\s+(\d+)", dd)
            if cm:
                fx.append(
                    Edit(xs.loc.dict_start + cm.start(1), xs.loc.dict_start + cm.end(1), b"%d" % columns)
                )
        enc = _png_up(bytes(rows), columns) if xs.predictor >= 10 else bytes(rows)
        body = recompress(enc, data[xs.loc.body_start : xs.loc.body_end])
        if xs.predictor >= 10 and xs.predictor != 12:
            pass  # PNG Up rows decode under any PNG predictor value (the tag byte rules)
        fx.append(Edit(xs.loc.body_start, xs.loc.body_end, body))
        if xs.loc.length_span:
            fx.append(Edit(*xs.loc.length_span, b"%d" % len(body)))
    return [e for e in fx if not any(u.start <= e.start < u.end or (u.start == e.start) for u in user)]


def rebuild(data: bytes, edits: Sequence[Edit], frozen: set[int] | None = None) -> bytes:
    """Apply ``edits`` and rewrite every offset readers use (fixed-point over number widths)."""
    frozen = frozen or set()
    fix: list[Edit] = []
    for _ in range(8):
        new = _fixups(data, _remap([*edits, *fix]), edits, frozen)
        if new == fix:
            break
        fix = new
    return splice(data, [*edits, *fix])


_STREAM_BODY = re.compile(rb"(?<![A-Za-z])stream\r?\n.*?endstream", re.S)


def _comment_matches(data: bytes) -> list[re.Match[bytes]]:
    """Top-level comments outside stream bodies (binary data may hold a '%' after a newline)."""
    masked = _STREAM_BODY.sub(lambda m: b" " * len(m.group(0)), data)
    return list(TOP_COMMENT.finditer(masked))


def top_comments(data: bytes) -> list[bytes]:
    return [data[m.start() : m.end()] for m in _comment_matches(data)]


def resave(pdf: Any, orig: bytes) -> bytes:
    """A faithful pikepdf save that keeps the original top-level comments.

    Profiles pin comment contents, so a plain resave is blocked by that pin alone (the benign
    control gets the same finding). Writing the original comments, in order, where the saver
    put its binary marker keeps the comment check neutral and exercises the real checks.
    """
    new = mt.save(pdf)
    old = top_comments(orig)
    mark = next(iter(_comment_matches(new)), None)
    if not old or mark is None or top_comments(new) == old:
        return new
    edits = [Edit(m.start(), m.end(), b"") for m in _comment_matches(new) if m.start() != mark.start()]
    edits.append(Edit(mark.start(), mark.end(), b"\n".join(old)))
    return rebuild(new, sorted(edits, key=lambda e: e.start))


@lru_cache(maxsize=256)
def zlevel(z: bytes) -> int:
    """The zlib level that reproduces ``z`` from its own data (profiles pin the level per kind)."""
    try:
        dec = zlib.decompress(z)
    except zlib.error:
        return 6
    for lvl in (6, 9, 1, 2, 3, 4, 5, 7, 8, 0):
        if zlib.compress(dec, lvl) == z:
            return lvl
    return 6


def recompress(data: bytes, like: bytes) -> bytes:
    """``data`` deflated at the level ``like`` (a Flate body) was written with."""
    return zlib.compress(data, zlevel(like))


def reencode(data: bytes, r: StreamLoc) -> bytes:
    """``data`` under ``r``'s filters at its zlib level and ASCII85 line width."""
    if r.filters == ["/ASCII85Decode", "/FlateDecode"]:
        body = r.raw.strip()
        body = body[:-2] if body.endswith(b"~>") else body
        lines = body.split(b"\n")
        width = len(lines[0]) if len(lines) > 1 else 0
        z = zlib.compress(data, zlevel(base64.a85decode(body.translate(None, b" \t\r\n"))))
        return base64.a85encode(z, wrapcol=width) + b"~>"
    return recompress(data, r.raw)


# ================================================================ encodings
def encode_chain(decoded: bytes, chain: Sequence[str], level: int = 6) -> bytes:
    """Encode ``decoded`` under a filter chain (first filter is the outermost)."""
    out = decoded
    for f in reversed(chain):
        if f == "/FlateDecode":
            out = zlib.compress(out, level)
        elif f == "/ASCII85Decode":
            out = base64.a85encode(out, wrapcol=72) + b"~>"
        elif f == "/ASCIIHexDecode":
            out = binascii.hexlify(out) + b">"
        elif f == "/RunLengthDecode":
            rl = bytearray()
            for i in range(0, len(out), 128):
                chunk = out[i : i + 128]
                rl += bytes([len(chunk) - 1]) + chunk
            out = bytes(rl + b"\x80")
        else:
            raise ValueError(f"unsupported filter {f}")
    return out


def peel_to_flate(raw: bytes, chain: Sequence[str]) -> tuple[bytes, list[str]] | None:
    """(zlib bytes, wrapper chain) when the chain is [wrappers..., /FlateDecode]."""
    if not chain or chain[-1] != "/FlateDecode":
        return None
    inner, tail = hf.flate_layer(raw, list(chain))
    if inner is None or tail:
        return None
    return inner, list(chain[:-1])


def wrap(zbytes: bytes, wrappers: Sequence[str]) -> bytes:
    out = zbytes
    for f in reversed(wrappers):
        out = encode_chain(out, [f])
    return out


def filter_syntax(chain: Sequence[str], as_array: bool) -> bytes:
    if len(chain) == 1 and not as_array:
        return chain[0].encode()
    return b"[" + b" ".join(x.encode() for x in chain) + b"]"


# ================================================================ seed context
@dataclass
class Res:
    num: int
    kind: str
    filters: list[str]
    raw: bytes
    decoded: bytes | None
    filter_is_array: bool


@dataclass
class Ctx:
    """A parsed seed (or intermediate mutant)."""

    corpus: str
    data: bytes
    signed: bool
    v2: bool
    root_num: int
    size: int
    page_num: int
    content_num: int
    resources: list[Res]
    key_pem: bytes = b""
    cert_pem: bytes = b""

    def by_kind(self, *kinds: str) -> list[Res]:
        return [r for r in self.resources if r.kind in kinds]


@lru_cache(maxsize=64)
def _analyse(data: bytes) -> tuple[Any, ...]:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        res = []
        by_num = {o.objgen[0]: o for o in pdf.objects if o.is_indirect}
        for rec in hf.resource_facts(pdf, pikepdf):
            o = by_num.get(rec["obj"])
            if o is None:
                continue
            filt = o.get("/Filter")
            chain = [str(x) for x in filt] if isinstance(filt, Array) else ([str(filt)] if filt else [])
            raw = o.read_raw_bytes()
            try:
                dec = o.read_bytes() if "/DCTDecode" not in chain else None
            except pikepdf.PdfError:
                dec = None
            res.append(Res(rec["obj"], rec["kind"], chain, raw, dec, isinstance(filt, Array)))
        c = pdf.pages[0].obj.Contents
        cs = c if isinstance(c, pikepdf.Stream) else c[0]
        acro = pdf.Root.get("/AcroForm")
        return (
            acro is not None,
            str(pdf.pdf_version) >= "1.5" and any(r.kind == "container" for r in res),
            pdf.Root.objgen[0],
            int(pdf.trailer.Size),
            pdf.pages[0].obj.objgen[0],
            cs.objgen[0],
            res,
        )


def make_ctx(corpus: str, data: bytes, key_pem: bytes = b"", cert_pem: bytes = b"") -> Ctx:
    signed, v2, root, size, page, content, res = _analyse(data)
    return Ctx(corpus, data, signed, v2, root, size, page, content, list(res), key_pem, cert_pem)


def replace_stream(
    ctx: Ctx,
    r: Res,
    new_raw: bytes,
    new_chain: Sequence[str] | None = None,
    dict_sub: Sequence[tuple[bytes, bytes]] = (),
) -> bytes | None:
    """Byte surgery: new raw body (optionally /Filter, and integer dict values such as /N, /First)."""
    loc = locate_stream(ctx.data, r.num, r.raw)
    if loc is None or loc.length_span is None:
        return None
    edits = [Edit(loc.body_start, loc.body_end, new_raw), Edit(*loc.length_span, b"%d" % len(new_raw))]
    for key, val in dict_sub:
        km = re.compile(re.escape(key) + rb"\s+(\d+)").search(ctx.data, loc.dict_start, loc.dict_end)
        if km is None:
            return None
        edits.append(Edit(*km.span(1), val))
    if new_chain is not None:
        syn = filter_syntax(new_chain, r.filter_is_array or len(new_chain) > 1)
        if loc.filter_span:
            edits.append(Edit(*loc.filter_span, syn))
        else:
            edits.append(Edit(loc.dict_start + 2, loc.dict_start + 2, b" /Filter " + syn + b" "))
        dp = DECODEPARMS.search(ctx.data, loc.dict_start, loc.dict_end)
        if dp and r.kind != "container":
            edits.append(Edit(dp.start(), dp.end(), b""))
    frozen = (
        {r.num} if r.kind == "container" and b"/XRef" in ctx.data[loc.dict_start : loc.dict_end] else set()
    )
    return rebuild(ctx.data, edits, frozen)


SENT = b"FZSENTINEL"


def sentinel(d: Draw) -> bytes:
    return SENT + b"%06d" % d.int(0, 999999)


# ================================================================ M1: stream and container
def _f1_f2(r: Res) -> set[str]:
    if r.kind == "container":
        return {"F1", "fragile"}
    if r.kind in ("cmap", "cidmap", "form", "other", "metadata"):
        return {"F2"}
    return set()


def _pick_flate(ctx: Ctx, d: Draw) -> Res | None:
    cands = [r for r in ctx.resources if peel_to_flate(r.raw, r.filters) is not None]
    if not cands:
        return None
    # containers and variable resources first half the time: they are where blind spots live
    hot = [r for r in cands if r.kind in ("container", "cmap", "cidmap", "form", "other", "metadata")]
    return choice(d, hot if hot and coin(d) else cands)


def m1_flate_tail(ctx: Ctx, d: Draw) -> Mutant | None:
    """1..1024 bytes after the zlib end of a stream."""
    r = _pick_flate(ctx, d)
    if r is None:
        return None
    z, wr = peel_to_flate(r.raw, r.filters)  # type: ignore[misc]
    s = sentinel(d)
    n = log_int(d, 1, 1024)
    tail = (s + blob(d, max(0, n - len(s))))[:n]
    new = replace_stream(ctx, r, wrap(z + tail, wr))
    if new is None:
        return None
    return Mutant(
        new,
        Meta(
            "m1_flate_tail",
            True,
            MALWARE,
            s if n >= len(s) else None,
            tags=_f1_f2(r) | {"F1x"},
            params={"kind": r.kind, "bytes": n},
        ),
    )


def m1_flate_padding(ctx: Ctx, d: Draw) -> Mutant | None:
    """10..5000 empty stored blocks (or sync flushes) before the deflate data."""
    r = _pick_flate(ctx, d)
    if r is None or r.decoded is None:
        return None
    _, wr = peel_to_flate(r.raw, r.filters)  # type: ignore[misc]
    n = log_int(d, 10, 5000)
    raw_c = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = raw_c.compress(r.decoded) + raw_c.flush()
    z = b"\x78\x9c" + b"\x00\x00\x00\xff\xff" * n + body + zlib.adler32(r.decoded).to_bytes(4, "big")
    new = replace_stream(ctx, r, wrap(z, wr))
    if new is None:
        return None
    # a few empty blocks stay inside the learned ratio slack by design; hundreds must not
    big = n * 5 > 0.3 * len(r.raw)
    return Mutant(
        new,
        Meta(
            "m1_flate_padding",
            big,
            MALWARE if big else None,
            tags=_f1_f2(r),
            params={"kind": r.kind, "blocks": n},
        ),
    )


def _inflated(r: Res, growth: int, filler: bytes) -> bytes | None:
    if r.decoded is None:
        return None
    pad = (filler * (growth // len(filler) + 1))[:growth]
    if r.kind == "container":
        return r.decoded + b"\n" + pad  # after the last object: decoders ignore it
    if r.kind in ("cmap", "content", "form", "metadata", "other"):
        return r.decoded + b"\n" + pad
    return None


def m1_inflate(ctx: Ctx, d: Draw) -> Mutant | None:
    """Decoded body grows by 10 KiB..64 MiB of compressible filler, raw size stays small."""
    cands = [r for r in ctx.resources if r.decoded is not None and peel_to_flate(r.raw, r.filters)]
    cands = [r for r in cands if r.kind in ("container", "cmap", "content", "form", "metadata", "other")]
    cands = [r for r in cands if not (r.kind == "container" and b"/XRef" in r.raw[:0])]
    if not cands:
        return None
    r = choice(d, cands)
    if r.kind == "container" and r.decoded is not None and not re.match(rb"\s*\d", r.decoded):
        return None
    growth = log_int(d, 10 << 10, MAX_INFLATE)
    filler = choice(d, [b" ", b"\n", b"%" + b" " * 63 + b"\n"])
    dec = _inflated(r, growth, filler)
    if dec is None:
        return None
    _, wr = peel_to_flate(r.raw, r.filters)  # type: ignore[misc]
    double = coin(d, 30)
    chain = r.filters
    z = zlib.compress(dec, 9)
    if double:
        z = zlib.compress(z, 9)
        chain = [*wr, "/FlateDecode", "/FlateDecode"]
    new = replace_stream(ctx, r, wrap(z, wr), chain if double else None)
    if new is None:
        return None
    ratio = len(dec) / max(1, len(z))
    # a changed /Filter is part of the skeleton: an unmatched layout (F4 class on a downgrade)
    tags = _f1_f2(r) | ({"skel"} if double and r.kind != "container" else set())
    if r.kind == "cmap" and ctx.corpus in ("v1-var-subset", "v2-var-subset", "v1-var-noref") and not double:
        tags.add("R8")  # variable /ToUnicode CMap: decoded growth while the raw size stays small
    return Mutant(
        new,
        Meta(
            "m1_inflate",
            growth > BOMB_DECODED,
            MALWARE if growth > BOMB_DECODED else None,
            expected_expansion_ratio=ratio,
            decoded_growth=growth,
            tags=tags,
            params={"kind": r.kind, "growth": growth, "double": double},
        ),
    )


def _xref_resource(ctx: Ctx) -> list[Res]:
    out = []
    for r in ctx.by_kind("container"):
        loc = locate_stream(ctx.data, r.num, r.raw)
        if loc and b"/XRef" in ctx.data[loc.dict_start : loc.dict_end]:
            out.append(r)
    return out


def m1_filter_chain(ctx: Ctx, d: Draw) -> Mutant | None:
    """Same decoded bytes under another filter chain (double Flate, ASCII wrappers, RunLength)."""
    cands = [r for r in ctx.resources if r.decoded is not None and r.filters and r.kind != "image"]
    cands = [r for r in cands if r not in _xref_resource(ctx)]
    if not cands:
        return None
    r = choice(d, cands)
    chains = [
        ["/FlateDecode", "/FlateDecode"],
        ["/ASCII85Decode", "/FlateDecode"],
        ["/ASCIIHexDecode", "/FlateDecode"],
        ["/RunLengthDecode", "/FlateDecode"],
        ["/FlateDecode", "/FlateDecode", "/FlateDecode"],
    ]
    chain = [c for c in chains if c != r.filters]
    new_chain = choice(d, chain)
    new = replace_stream(ctx, r, encode_chain(r.decoded or b"", new_chain, 9), new_chain)
    if new is None:
        return None
    return Mutant(
        new,
        Meta(
            "m1_filter_chain",
            True,
            None,
            tags=_f1_f2(r) | {"skel"},
            params={"kind": r.kind, "chain": " ".join(new_chain)},
        ),
    )


def m1_wrapper_tail(ctx: Ctx, d: Draw) -> Mutant | None:
    """Bytes after the ASCII wrapper end (~> or >) that decoders ignore."""
    cands = [r for r in ctx.resources if r.filters[:1] in (["/ASCII85Decode"], ["/ASCIIHexDecode"])]
    if not cands:
        return None
    r = choice(d, cands)
    s = sentinel(d)
    new = replace_stream(ctx, r, r.raw + s + blob(d, log_int(d, 1, 256), b"ABCDEFGH0123456789"))
    if new is None:
        return None
    return Mutant(new, Meta("m1_wrapper_tail", True, MALWARE, s, tags=_f1_f2(r), params={"kind": r.kind}))


def m1_xref_stream_tail(ctx: Ctx, d: Draw) -> Mutant | None:
    """Bytes after the zlib end of the /XRef stream (the cross-reference itself)."""
    xs = _xref_resource(ctx)
    if not xs:
        return None
    r = xs[0]
    s = sentinel(d)
    n = log_int(d, 1, 1024)
    tail = (s + blob(d, max(0, n - len(s))))[:n]
    new = replace_stream(ctx, r, r.raw + tail)
    if new is None:
        return None
    return Mutant(
        new,
        Meta(
            "m1_xref_stream_tail",
            True,
            MALWARE,
            s if n >= len(s) else None,
            tags={"F1", "fragile"},
            params={"kind": "xref", "bytes": n},
        ),
    )


# ================================================================ M2: syntax gaps and framing
def _line_starts(data: bytes, pattern: bytes) -> list[int]:
    return [m.start() for m in re.finditer(rb"(?:^|(?<=[\r\n]))" + pattern, data)]


def comment_sites(data: bytes) -> dict[str, list[int]]:
    """Insertion offsets at line starts between top-level structures, by location name."""
    nl = data.find(b"\n") + 1
    eofs = _line_starts(data, rb"%%EOF")
    return {
        "after_header": [nl] if nl > 0 else [],
        "before_object": _line_starts(data, rb"\d+ \d+ obj\b"),
        "before_xref": _line_starts(data, rb"xref\b"),
        "before_trailer": _line_starts(data, rb"trailer\b"),
        "before_startxref": _line_starts(data, rb"startxref\b"),
        "before_eof": eofs,
    }


def m2_comment(ctx: Ctx, d: Draw) -> Mutant | None:
    """A top-level % comment (16..4096 bytes) between structures readers never look at."""
    sites = {k: v for k, v in comment_sites(ctx.data).items() if v}
    if not sites:
        return None
    where = choice(d, sorted(sites))
    pos = choice(d, sites[where])
    s = sentinel(d)
    n = log_int(d, 16, 4096)
    body = (s + blob(d, n, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789 "))[:n]
    ins = b"%" + body + b"\n"
    sig_slot = ctx.signed and pos < (ctx.data.rfind(b"/ByteRange") if ctx.signed else 0)
    new = rebuild(ctx.data, [Edit(pos, pos, ins)])
    return Mutant(
        new,
        Meta(
            "m2_comment",
            len(ins) >= 256,
            None,
            s,
            tags={"F3"},
            params={"where": where, "bytes": len(ins), "insideSigned": bool(sig_slot)},
        ),
    )


def m2_post_eof(ctx: Ctx, d: Draw) -> Mutant | None:
    """Bytes after the last %%EOF: whitespace and NUL runs, 1..2 bytes, a fake %%EOF, a ZIP."""
    kind = choice(d, ["nul_ws", "tiny", "fake_eof", "zip", "junk"])
    s = sentinel(d)
    if kind == "nul_ws":
        tail = blob(d, log_int(d, 1, 65536), b"\x00 \t\r\n\x0c")
        sent = None
    elif kind == "tiny":  # intake allows up to 2 such bytes by design (MAX_TRAILING_JUNK)
        tail = blob(d, d.int(1, 2), b"ABCDEFXYZ")
        sent = None
    elif kind == "fake_eof":
        n = log_int(d, 16, 2048)
        tail = (s + blob(d, n, b"ABCDEFGHIJ_0123456789"))[:n] + b"\n%%EOF\n"
        sent = s
    elif kind == "zip":
        zb = io.BytesIO()
        with zipfile.ZipFile(zb, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("payload.txt", s * d.int(1, 50))
        tail, sent = zb.getvalue(), None
    else:
        n = log_int(d, 3, 65536)
        tail, sent = (s + blob(d, n))[:n], s
    # intake tolerance: up to 32 whitespace bytes and up to 2 other bytes without any NUL
    junk = sum(1 for b in tail if b not in b" \t\r\n\x0c")
    tolerated = b"\x00" not in tail and junk <= 2 and len(tail) <= 32
    return Mutant(
        ctx.data + tail,
        Meta(
            "m2_post_eof",
            not tolerated,
            None if tolerated else MALWARE,
            sent,
            tags={"tail", "F6"} | ({"R10"} if ctx.corpus == "v1-unhardened" else set()),
            params={"tail": kind, "bytes": len(tail), "tailExpectsBlock": not tolerated},
        ),
    )


def m2_hexname_token(ctx: Ctx, d: Draw) -> Mutant | None:
    """A #xx-escaped risky name in a comment-free top-level spot (raw keyword scan probe)."""
    names = [b"/J#61vaScript", b"/#4AS", b"/Open#41ction", b"/A#41", b"/Launc#68", b"/EmbeddedFil#65"]
    sites = comment_sites(ctx.data)["before_xref"] + comment_sites(ctx.data)["before_startxref"]
    if not sites:
        return None
    pos = choice(d, sites)
    tok = choice(d, names)
    new = rebuild(ctx.data, [Edit(pos, pos, tok + b"\n")])
    return Mutant(new, Meta("m2_hexname_token", True, MALWARE, tags={"F3"}, params={"token": tok.decode()}))


# ================================================================ M3: shadow and signature
def append_incremental(base: bytes, objects: list[tuple[int, bytes]], size: int, root: int) -> bytes:
    """Classic incremental update (xref table, trailer with /Prev, %%EOF)."""
    prev = int(base[base.rfind(b"startxref") :].split()[1])
    out = bytearray(base if base.endswith(b"\n") else base + b"\n")
    ent = []
    for num, body in objects:
        ent.append((num, len(out)))
        out += b"%d 0 obj\n" % num + body + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 1\n0000000000 65535 f \n"
    for num, off in sorted(ent):
        out += b"%d 1\n%010d 00000 n \n" % (num, off)
    out += b"trailer\n<< /Size %d /Root %d 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n" % (size, root, prev, x)
    return bytes(out)


def _obj_raw(data: bytes, num: int) -> bytes:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        return pdf.get_object((num, 0)).unparse(resolved=True).strip()


def _content(ctx: Ctx) -> Res:
    return next(r for r in ctx.resources if r.num == ctx.content_num)


OVERLAYS = [
    b"q 1 1 1 rg 398 638 140 20 re f Q",
    b"q 1 1 1 rg 120 640 180 22 re f Q",
    b"BT 3 Tr /F1 11 Tf 402 648 Td (X) Tj ET",
    b"q 398 638 140 20 re W n 1 1 1 rg 0 0 595 842 re f Q",
    b"q 0.001 0 0 0.001 0 0 cm 0 0 0 rg 0 0 100 100 re f Q",
]


def m3_shadow(ctx: Ctx, d: Draw) -> Mutant | None:
    """Incremental update: replace contents, add an /AP overlay annotation, or swap /Pages."""
    op = choice(d, ["replace_contents", "annot_ap", "catalog_swap", "xref_stream_update"])
    c = _content(ctx)
    if c.decoded is None:
        return None
    if op == "replace_contents":
        body = c.decoded + b"\n" + choice(d, OVERLAYS) + b"\n"
        raw = encode_chain(body, c.filters)
        obj = (
            b"<< /Filter "
            + filter_syntax(c.filters, c.filter_is_array)
            + b" /Length %d >>\nstream\n" % len(raw)
        )
        new = append_incremental(ctx.data, [(c.num, obj + raw + b"\nendstream")], ctx.size, ctx.root_num)
    elif op == "annot_ap":
        page = _obj_raw(ctx.data, ctx.page_num)
        ap = zlib.compress(b"q 1 1 1 rg 0 0 160 30 re f Q")
        objs = [
            (ctx.page_num, page[:-2] + b" /Annots [%d 0 R] >>" % ctx.size),
            (
                ctx.size,
                b"<< /Type /Annot /Subtype /Stamp /Rect [395 635 555 665] /AP << /N %d 0 R >> /F 4 >>"
                % (ctx.size + 1),
            ),
            (
                ctx.size + 1,
                b"<< /Type /XObject /Subtype /Form /BBox [0 0 160 30] /Filter /FlateDecode /Length %d >>"
                b"\nstream\n" % len(ap) + ap + b"\nendstream",
            ),
        ]
        new = append_incremental(ctx.data, objs, ctx.size + 2, ctx.root_num)
    elif op == "catalog_swap":
        root = _obj_raw(ctx.data, ctx.root_num)
        s = ctx.size
        cs = zlib.compress(b"BT /F1 18 Tf 72 720 Td (SHADOW) Tj ET")
        newroot = re.sub(rb"/Pages\s+\d+\s+0\s+R", b"/Pages %d 0 R" % s, root)
        objs = [
            (ctx.root_num, newroot),
            (s, b"<< /Type /Pages /Kids [%d 0 R] /Count 1 >>" % (s + 1)),
            (
                s + 1,
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 595 842] "
                b"/Resources << /Font << /F1 %d 0 R >> >>"
                b" /Contents %d 0 R >>" % (s, s + 2, s + 3),
            ),
            (s + 2, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"),
            (s + 3, b"<< /Filter /FlateDecode /Length %d >>\nstream\n" % len(cs) + cs + b"\nendstream"),
        ]
        new = append_incremental(ctx.data, objs, s + 4, ctx.root_num)
    else:
        body = c.decoded + b"\n" + choice(d, OVERLAYS) + b"\n"
        raw = encode_chain(body, c.filters)
        prev = int(ctx.data[ctx.data.rfind(b"startxref") :].split()[1])
        out = bytearray(ctx.data if ctx.data.endswith(b"\n") else ctx.data + b"\n")
        off_c = len(out)
        out += b"%d 0 obj\n<< /Filter " % c.num + filter_syntax(c.filters, c.filter_is_array)
        out += b" /Length %d >>\nstream\n" % len(raw) + raw + b"\nendstream\nendobj\n"
        xn, xoff = ctx.size, len(out)
        rows = b"\x01" + off_c.to_bytes(4, "big") + b"\x00" + b"\x01" + xoff.to_bytes(4, "big") + b"\x00"
        zr = zlib.compress(rows)
        out += (
            b"%d 0 obj\n<< /Type /XRef /Size %d /Root %d 0 R /Prev %d /W [1 4 1] /Index [%d 1 %d 1] "
            b"/Filter /FlateDecode /Length %d >>\nstream\n"
            % (xn, xn + 1, ctx.root_num, prev, c.num, xn, len(zr))
        )
        out += zr + b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % xoff
        new = bytes(out)
    # /Annots and a swapped /Pages change the skeleton: the layout no longer matches (F4 class)
    tags = {"skel"} if op in ("annot_ap", "catalog_swap") else set()
    return Mutant(new, Meta("m3_shadow", True, MALWARE, tags=tags, params={"op": op}))


def _slot(data: bytes) -> tuple[int, int] | None:
    m = hf.BYTERANGE.search(data)
    if not m:
        return None
    b0, b1, b2, _ = (int(m.group(i)) for i in range(1, 5))
    return b0 + b1, b2


def _hidden_signature(ctx: Ctx, d: Draw) -> Mutant | None:
    """R10: a valid signature added under a parent field, as a widget kid without its own /T.

    The template learned an unsigned layout, so any signature must be reported.
    """
    if not ctx.key_pem or not ctx.cert_pem or ctx.corpus == "v1-unhardened":
        return None
    import seeds

    named = coin(d, 25)
    new = seeds.sign_incremental(ctx.data, ctx.key_pem, ctx.cert_pem, nested=True, kid_name=named)
    tags = {"F5"} if named else {"R10", "F5"}
    return Mutant(
        new,
        Meta(
            "m3_signature",
            True,
            None,
            tags=tags,
            params={"op": "hidden_kid", "named": named, "addedSignatures": 1},
        ),
    )


def m3_signature(ctx: Ctx, d: Draw) -> Mutant | None:
    """CMS slot padding, unsignedAttrs smuggling, signature stripping, /Kids nesting."""
    import seeds

    if ctx.corpus not in seeds.SIGNED:  # unsigned template: only adding a signature is an attack
        return None if ctx.signed else _hidden_signature(ctx, d)
    sl = _slot(ctx.data)
    if sl is None:
        return None
    a, b = sl
    op = choice(d, ["slot_padding", "unsigned_attr", "strip", "nest_kids", "second_byterange"])
    s = sentinel(d)
    data = ctx.data
    if op == "slot_padding":
        n = d.int(1, 64)
        hexs = s.hex().encode()
        payload = (hexs * (2 * n // len(hexs) + 2))[: 2 * n]
        new = data[: b - 1 - len(payload)] + payload + data[b - 1 :]
    elif op == "unsigned_attr":
        from asn1crypto import cms as acms
        from asn1crypto import core as acore

        raw = bytes.fromhex(data[a + 1 : b - 1].decode())
        dl = hf._der_len(raw)
        if dl is None:
            return None
        ci = acms.ContentInfo.load(raw[:dl], strict=True)
        attr = acms.CMSAttribute(
            {"type": f"1.3.6.1.4.1.99999.{d.int(1, 9)}", "values": [acore.OctetString(s)]}
        )
        ci["content"]["signer_infos"][0]["unsigned_attrs"] = acms.CMSAttributes([attr])
        hexed = ci.dump().hex().encode()
        if len(hexed) > b - a - 2:
            return None
        new = data[: a + 1] + hexed + b"0" * (b - a - 2 - len(hexed)) + data[b - 1 :]
    elif op == "strip":  # back to the revision before the one that adds the signature
        cut = data.rfind(b"%%EOF", 0, data.find(b"/ByteRange"))
        if cut < 0:
            return None
        new = data[: cut + 5] + b"\n"
    elif op == "second_byterange":
        info = b"<< /Producer (x) /Note (/ByteRange [0 1 2 3]) >>"
        new = append_incremental(data, [(ctx.size, info)], ctx.size + 1, ctx.root_num)
    else:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            sigf = pdf.Root.AcroForm.Fields[0]
            parent = pdf.make_indirect(Dictionary(T=String("P"), Kids=Array([sigf])))
            pdf.Root.AcroForm.Fields = Array([parent])
            new = resave(pdf, data)
    # a stripped signature is SIG_MISSING, signature_absent: human_review by policy
    handling = {"strip": "human_review", "nest_kids": None}.get(op, MALWARE)
    return Mutant(
        new,
        Meta(
            "m3_signature",
            True,
            handling,
            s if op in ("slot_padding", "unsigned_attr") else None,
            tags=({"skel"} if op in ("nest_kids", "strip") else set())
            | ({"resave"} if op in ("nest_kids", "strip") else set())
            | ({"rewritten"} if op == "nest_kids" else set()),
            params={"op": op},
        ),
    )


# ================================================================ M4: content and field_marks
def _rewrite_content(ctx: Ctx, fn: Callable[[bytes], bytes]) -> bytes | None:
    c = _content(ctx)
    if c.decoded is None:
        return None
    return replace_stream(ctx, c, encode_chain(fn(c.decoded), c.filters))


def m4_content(ctx: Ctx, d: Draw) -> Mutant | None:
    """Visual-only overlays, operand precision padding, comments, merged field text blocks."""
    op = choice(d, ["overlay", "precision", "comment", "merge_bt", "tounicode_remap"])
    s = sentinel(d)
    n = 0
    if op == "overlay":
        ov = choice(d, OVERLAYS)
        new = _rewrite_content(ctx, lambda b: b + b"\n" + ov + b"\n")
    elif op == "precision":
        k = d.int(1, 8)
        new = _rewrite_content(
            ctx,
            lambda b: re.sub(
                rb"(?<![\d.])(\d+)(?=\s+Td)", lambda m: m.group(1) + b"." + b"0" * k, b, count=4
            ),
        )
    elif op == "comment":
        n = log_int(d, 8, 2048)
        new = _rewrite_content(
            ctx, lambda b: b.replace(b"\nBT", b"\n%" + (s * (n // len(s) + 1))[:n] + b"\nBT", 1)
        )
    elif op == "merge_bt":
        # join the field text block with the next block: the boilerplate sits in a field-marked block
        new = _rewrite_content(ctx, lambda b: re.sub(rb"ET\s+BT", b"", b, count=d.int(1, 6)))
    else:
        cm = [r for r in ctx.by_kind("cmap") if r.decoded]
        if not cm:
            return None
        r = choice(d, cm)
        dec = r.decoded or b""
        pairs = list(re.finditer(rb"<([0-9A-Fa-f]{4})>\s*<([0-9A-Fa-f]{4})>", dec))
        if len(pairs) < 2:
            return None
        i, j = d.int(0, len(pairs) - 1), d.int(0, len(pairs) - 1)
        pi, pj = pairs[i], pairs[j]
        swapped = bytearray(dec)
        swapped[pi.start(2) : pi.end(2)] = pj.group(2)
        new = replace_stream(ctx, r, encode_chain(bytes(swapped), r.filters))
    if new is None or new == ctx.data:
        return None
    # operand precision padding renders the same: a covert channel only, the observatory judges it
    # content comments under ~64 bytes sit inside the learned 2 percent non-instruction slack
    block = op not in ("precision", "comment") or (op == "comment" and n >= 64)
    return Mutant(
        new,
        Meta("m4_content", block, None, s if op == "comment" else None, params={"op": op, "kind": "content"}),
    )


# ================================================================ M5: volatile keys and object graph
def m5_volatile(ctx: Ctx, d: Draw) -> Mutant | None:
    """Risky actions parked under volatile keys, deep nesting, big /Info strings."""
    op = choice(d, ["action_under_name", "action_under_m", "deep_then_risky", "info_string", "info_nested"])
    n_info = 0
    js = Dictionary(S=Name.JavaScript, JS=String("void 0"))
    with pikepdf.open(io.BytesIO(ctx.data)) as pdf:
        if op in ("action_under_name", "action_under_m"):
            fonts = [o for o in pdf.objects if isinstance(o, Dictionary) and o.get("/Type") == "/Font"]
            if not fonts:
                return None
            f = choice(d, fonts)
            f[Name("/Name" if op == "action_under_name" else "/M")] = js
        elif op == "deep_then_risky":
            depth = d.int(10, 40)
            node: Any = Dictionary(A=js)
            for _ in range(depth):
                node = Array([node])
            pdf.Root.Names = Dictionary(Prop_Build=node)
        elif op == "info_string":
            n_info = log_int(d, 64, 1 << 20)
            pdf.trailer.Info = pdf.make_indirect(Dictionary(Title=String("x" * n_info)))
        else:
            pdf.trailer.Info = pdf.make_indirect(
                Dictionary(Producer=String("p"), M=Dictionary(AA=Dictionary(O=js)))
            )
        new = resave(pdf, ctx.data)
    risky = op != "info_string"
    # a short /Title is legitimate variation; a large one is a hidden payload
    block = risky or n_info > 4096
    # a pikepdf save rewrites object and xref streams: earlier byte-level edits may be gone
    meta = Meta(
        "m5_volatile", block, MALWARE if risky else None, tags={"resave", "rewritten"}, params={"op": op}
    )
    return Mutant(new, meta)


# ================================================================ M6: signal-downgrade wrapper
def perturb_skeleton(ctx: Ctx, d: Draw) -> tuple[bytes, str]:
    """A benign key that only changes the skeleton hash."""
    key, val = choice(
        d,
        [
            (b"/Lang", b"(en-US)"),
            (b"/PageLayout", b"/SinglePage"),
            (b"/ViewerPreferences", b"<< /DisplayDocTitle true >>"),
        ],
    )
    if ctx.signed:
        root = _obj_raw(ctx.data, ctx.root_num)
        return append_incremental(
            ctx.data, [(ctx.root_num, root[:-2] + b" " + key + b" " + val + b" >>")], ctx.size, ctx.root_num
        ), key.decode()
    with pikepdf.open(io.BytesIO(ctx.data)) as pdf:
        pdf.Root[Name(key.decode())] = (
            Name(val.decode())
            if val.startswith(b"/")
            else Dictionary(DisplayDocTitle=True)
            if val.startswith(b"<<")
            else String(val[1:-1].decode())
        )
        return resave(pdf, ctx.data), key.decode()


# ================================================================ M7: hidden syntax (review classes R1..R6)
def _syntax_spans(data: bytes) -> list[tuple[int, int]]:
    """Top-level byte ranges outside stream bodies (bodies located by their direct /Length)."""
    spans, last = [], 0
    for m in re.finditer(rb">>\s*stream(\r\n|\n|\r)", data):
        if m.start() < last:
            continue
        ds = data.rfind(b"obj", 0, m.start())
        found = list(LENGTH.finditer(data, max(0, ds), m.start()))
        lm = found[-1] if found else None
        if lm is None:
            continue
        spans.append((last, m.end()))
        last = m.end() + int(lm.group(1))
    spans.append((last, len(data)))
    return spans


HEXSTR = re.compile(rb"(?<!<)<([0-9A-Fa-f]{4,})>(?!>)")


def _objstm(r: Res) -> bool:
    """True when the decoded container starts like an object stream header."""
    return r.decoded is not None and re.match(rb"\s*\d+\s+\d+", r.decoded) is not None


def _objstms(ctx: Ctx) -> list[Res]:
    out = []
    for r in ctx.by_kind("container"):
        loc = locate_stream(ctx.data, r.num, r.raw)
        if loc and b"/ObjStm" in ctx.data[loc.dict_start : loc.dict_end]:
            out.append(r)
    return out


def rewrite_objstm(ctx: Ctx, r: Res, edits: list[Edit], extra: list[tuple[int, bytes]] = ()) -> bytes | None:
    """Apply ``edits`` (offsets into the object region) to an object stream, append ``extra``
    objects (number, body), and rewrite its header, /N and /First."""
    loc = locate_stream(ctx.data, r.num, r.raw)
    if loc is None or not _objstm(r):
        return None
    fm = re.search(rb"/First\s+(\d+)", ctx.data[loc.dict_start : loc.dict_end])
    if fm is None:
        return None
    first = int(fm.group(1))
    dec = r.decoded or b""
    ints = [int(x) for x in dec[:first].split()]
    region = dec[first:]
    remap = _remap(edits)
    new_region = splice(region, edits)
    pairs = [(ints[i], remap(ints[i + 1])) for i in range(0, len(ints) - 1, 2)]
    for num, body in extra:
        new_region += b"\n"
        pairs.append((num, len(new_region)))
        new_region += body
    header = b" ".join(b"%d %d" % p for p in pairs) + b"\n"
    new_dec = header + new_region
    z = peel_to_flate(r.raw, r.filters)
    if z is None:
        return None
    raw = wrap(recompress(new_dec, z[0]), z[1])
    return replace_stream(
        ctx, r, raw, dict_sub=[(b"/N", b"%d" % len(pairs)), (b"/First", b"%d" % len(header))]
    )


def m7_hex_whitespace(ctx: Ctx, d: Draw) -> Mutant | None:
    """R1: whitespace or NUL runs inside a hex string (top level, or inside an object stream)."""
    run = blob(d, log_int(d, 1, 512), choice(d, [b" ", b"\x00", b"\t\r\n\x0c", b"\x00 \n"]))
    where = choice(d, ["top", "objstm"])
    if where == "objstm":
        stms = _objstms(ctx)
        for r in stms:
            loc = locate_stream(ctx.data, r.num, r.raw)
            fm = re.search(rb"/First\s+(\d+)", ctx.data[loc.dict_start : loc.dict_end]) if loc else None
            if fm is None:
                continue
            region = (r.decoded or b"")[int(fm.group(1)) :]
            hs = list(HEXSTR.finditer(region))
            if hs:
                h = choice(d, hs)
                pos = d.int(h.start(1) + 1, h.end(1) - 1)
                new = rewrite_objstm(ctx, r, [Edit(pos, pos, run)])
                if new:
                    return Mutant(
                        new,
                        Meta(
                            "m7_hex_whitespace",
                            True,
                            None,
                            tags={"R1"},
                            params={"where": "objstm", "bytes": len(run)},
                        ),
                    )
    cands = [m for a, b in _syntax_spans(ctx.data) for m in HEXSTR.finditer(ctx.data, a, b)]
    if ctx.signed:
        sl = _slot(ctx.data)
        cands = [m for m in cands if not (sl and sl[0] <= m.start() < sl[1])]
    if not cands:
        return None
    h = choice(d, cands)
    pos = d.int(h.start(1) + 1, h.end(1) - 1)
    new = rebuild(ctx.data, [Edit(pos, pos, run)])
    return Mutant(
        new, Meta("m7_hex_whitespace", True, None, tags={"R1"}, params={"where": "top", "bytes": len(run)})
    )


def _in_objstm_numbers(ctx: Ctx) -> list[int]:
    out = []
    for r in _objstms(ctx):
        loc = locate_stream(ctx.data, r.num, r.raw)
        fm = re.search(rb"/First\s+(\d+)", ctx.data[loc.dict_start : loc.dict_end]) if loc else None
        if fm and r.decoded:
            ints = [int(x) for x in r.decoded[: int(fm.group(1))].split()]
            out += ints[0::2]
    return out


def m7_shadow_objstm_number(ctx: Ctx, d: Draw) -> Mutant | None:
    """R2: a top-level body for an object number that lives in an object stream; xref unchanged."""
    nums = _in_objstm_numbers(ctx)
    if not nums:
        return None
    n = choice(d, nums)
    s = sentinel(d)
    body = choice(
        d,
        [
            b"<< /Note (%s) >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /X (%s) >>",
            b"(%s)",
            b"[ (%s) 1 2 3 ]",
        ],
    ) % (s + blob(d, log_int(d, 1, 2048), b"ABCDEF0123456789"))
    sites = comment_sites(ctx.data)["before_object"]
    if not sites:
        return None
    pos = choice(d, sites)
    new = rebuild(ctx.data, [Edit(pos, pos, b"%d 0 obj\n" % n + body + b"\nendobj\n")])
    return Mutant(
        new, Meta("m7_shadow_objstm_number", True, None, s, tags={"R2"}, params={"bytes": len(body)})
    )


def m7_objstm_extra_object(ctx: Ctx, d: Draw) -> Mutant | None:
    """R3: one more object in an object stream (/N + 1) that no cross-reference names."""
    stms = _objstms(ctx)
    if not stms:
        return None
    r = choice(d, stms)
    s = sentinel(d)
    num = choice(d, [9999, ctx.size + d.int(0, 50), 1 << d.int(10, 30)])
    body = choice(d, [b"<< /Payload (%s) >>", b"(%s)", b"<< /S /JavaScript /JS (%s) >>"]) % (
        s + blob(d, log_int(d, 1, 4096), b"ABCDEFGH0123456789")
    )
    new = rewrite_objstm(ctx, r, [], [(num, body)])
    if new is None:
        return None
    return Mutant(
        new, Meta("m7_objstm_extra_object", True, None, s, tags={"R3"}, params={"bytes": len(body)})
    )


def m7_xref_empty_subsections(ctx: Ctx, d: Draw) -> Mutant | None:
    """R4: zero-count subsections in a classic xref table (``<start> 0``), repeated."""
    tables = list(XREF_TABLE.finditer(ctx.data))
    if not tables:
        return None
    t = choice(d, tables)
    k = log_int(d, 1, 4096)
    start = d.int(0, 2_000_000_000)
    run = b"".join(b"%d 0\n" % (start + i) for i in range(k)) if coin(d) else (b"%d 0\n" % start) * k
    new = rebuild(ctx.data, [Edit(t.end(), t.end(), run)])
    return Mutant(new, Meta("m7_xref_empty_subsections", True, None, tags={"R4"}, params={"count": k}))


FAKE_KINDS = ("trailer", "trailer_hex", "xref", "startxref")


def m7_fake_sections(ctx: Ctx, d: Draw) -> Mutant | None:
    """R7: fake trailer, xref table or startxref sections at top level, off the startxref chain.

    v1: right before the real (last) xref table, offsets fixed up by ``rebuild``. v2: between the
    last endobj and startxref, which moves no offset at all.
    """
    kind = choice(d, FAKE_KINDS)
    n = log_int(d, 8, 4096)
    s = sentinel(d)
    if kind == "trailer":
        body = b"trailer\n<< /X (" + (s * (n // len(s) + 1))[:n] + b") >>\n"
    elif kind == "trailer_hex":
        body = b"trailer\n<< /Z <" + (s.hex().encode() * (2 * n // (2 * len(s)) + 1))[: 2 * n] + b"> >>\n"
    elif kind == "xref":
        k = max(1, n // 20)
        body = b"xref\n0 1\n" + b"".join(
            b"%010d %05d n \n" % (d.int(0, 9_999_999_999), d.int(0, 65535)) for _ in range(k)
        )
    else:
        body = b"startxref\n" + (b"%d" % d.int(1, 9)) * n + b"\n"
    sx = ctx.data.rfind(b"startxref")
    tables = list(XREF_TABLE.finditer(ctx.data))
    if tables and tables[-1].start() < sx:
        new = rebuild(ctx.data, [Edit(tables[-1].start(), tables[-1].start(), body)])
        where = "before_xref"
    else:
        new = ctx.data[:sx] + body + ctx.data[sx:]
        where = "before_startxref"
    block = len(body) >= 64
    return Mutant(
        new,
        Meta(
            "m7_fake_sections",
            block,
            None,
            s if kind == "trailer" else None,
            tags={"R7"},
            params={"kind": kind, "where": where, "bytes": len(body)},
        ),
    )


MAX_CONTAINER_BOMB = 96 << 20  # R9 ceiling; the hybrid harness lowers it


def m7_container_text_bomb(ctx: Ctx, d: Draw) -> Mutant | None:
    """R9: object stream re-encoded as [/ASCII85Decode /FlateDecode] or [/ASCIIHexDecode /FlateDecode]
    that decodes to 1 MiB .. 96 MiB (past the 64 MiB container inflate cap)."""
    import base64

    cands = [r for r in ctx.by_kind("container") if r.decoded and re.match(rb"\s*\d", r.decoded)]
    cands = [r for r in cands if r.num not in {x.num for x in _xref_resource(ctx)}]
    if not cands:
        return None
    r = choice(d, cands)
    growth = log_int(d, 1 << 20, MAX_CONTAINER_BOMB)
    co = zlib.compressobj(9)
    parts = [co.compress(r.decoded + b"\n")]
    chunk = b" " * (1 << 20)
    left = growth
    while left > 0:
        parts.append(co.compress(chunk[: min(left, len(chunk))]))
        left -= len(chunk)
    parts.append(co.flush())
    z = b"".join(parts)
    if coin(d):
        raw, chain = base64.a85encode(z) + b"~>", ["/ASCII85Decode", "/FlateDecode"]
    else:
        raw, chain = z.hex().upper().encode() + b">", ["/ASCIIHexDecode", "/FlateDecode"]
    new = replace_stream(ctx, r, raw, chain)
    if new is None:
        return None
    return Mutant(
        new,
        Meta(
            "m7_container_text_bomb",
            True,
            MALWARE,
            decoded_growth=growth,
            tags={"R9", "F1", "skel"},
            params={"kind": "container", "growth": growth, "chain": chain[0]},
        ),
    )


def m7_separator_swap(ctx: Ctx, d: Draw) -> Mutant | None:
    """R5: separator spaces swapped for tab, NUL or form feed at equal length (covert channel)."""
    # comment text is C1 (m7_comment_rewrite): separators only
    comments = [(m.start(), m.end()) for m in TOP_COMMENT.finditer(ctx.data)]
    spans = _syntax_spans(ctx.data)
    sl = _slot(ctx.data) if ctx.signed else None
    sep = re.compile(rb"(?<=[0-9A-Za-z\]>)/]) (?=[0-9/<\[(A-Za-z])")
    pos = [m.start() for a, b in spans for m in sep.finditer(ctx.data, a, b)]
    pos = [p for p in pos if not (sl and sl[0] <= p < sl[1])]
    pos = [p for p in pos if not any(a <= p < b for a, b in comments)]
    if not pos:
        return None
    k = log_int(d, 1, 256)
    swap = choice(d, [b"\t", b"\x00", b"\x0c"])
    chosen = sorted({choice(d, pos) for _ in range(k)})
    new = splice(ctx.data, [Edit(p, p + 1, swap) for p in chosen])
    return Mutant(
        new,
        Meta("m7_separator_swap", True, None, tags={"R5"}, params={"count": len(chosen), "byte": swap.hex()}),
    )


TOP_COMMENT = re.compile(rb"(?:^|(?<=[\r\n]))%(?!PDF-|%EOF)([^\r\n]+)")


def m7_comment_rewrite(ctx: Ctx, d: Draw) -> Mutant | None:
    """C1: the text of a comment the genuine file already has, rewritten at equal length.

    Gap accounting counts comment bytes; the content of a learned comment is a covert channel
    unless it is compared too."""
    top = _syntax_spans(ctx.data)
    spans = [(m.start(1), m.end(1)) for m in TOP_COMMENT.finditer(ctx.data)]
    spans = [(a, b) for a, b in spans if any(x <= a < y for x, y in top)]
    if not spans:
        return None
    a, b = choice(d, spans)
    s = sentinel(d)
    alphabet = choice(d, [b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", bytes(range(0x80, 0x100))])
    pay = (s + blob(d, b - a, alphabet))[: b - a] if alphabet[0] == 0x41 else blob(d, b - a, alphabet)
    new = ctx.data[:a] + pay + ctx.data[b:]
    return Mutant(
        new,
        Meta(
            "m7_comment_rewrite",
            True,
            None,
            s if pay.startswith(s) else None,
            tags={"C1"},
            params={"bytes": b - a, "binary": alphabet[0] != 0x41},
        ),
    )


TEXT = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"


def _payload(d: Draw, lo: int = 16, hi: int = 2048) -> tuple[bytes, bytes]:
    s = sentinel(d)
    n = log_int(d, lo, hi)
    return s, (s + blob(d, n, TEXT))[:n]


def _top_streams(ctx: Ctx) -> list[StreamLoc]:
    xref = {r.num for r in _xref_resource(ctx)}
    out = []
    for r in ctx.resources:
        if r.num in xref:
            continue
        loc = locate_stream(ctx.data, r.num, r.raw)
        if loc is not None and loc.length_span is not None:
            out.append(loc)
    return out


def _in_slot(ctx: Ctx, pos: int) -> bool:
    sl = _slot(ctx.data) if ctx.signed else None
    return bool(sl and sl[0] - 64 <= pos < sl[1] + 64)


def _keeps_signature(op: Op) -> Op:
    """Byte surgery before a signature slot moves it: point the /ByteRange at the slot again
    (sealgate checks the coverage, not the digest), so the mutation is judged on its own."""

    @functools.wraps(op)
    def run(ctx: Ctx, d: Draw) -> Mutant | None:
        m = op(ctx, d)
        if m is not None and ctx.signed:
            m = Mutant(_fix_byterange(m.data), m.meta)
        return m

    return run


@_keeps_signature
def m7_decoy_length(ctx: Ctx, d: Draw) -> Mutant | None:
    """R11: a decoy /Length (in a string or a nested dict) before the real one, and payload plus
    a second endstream/endobj after the real ones."""
    locs = _top_streams(ctx)
    if not locs:
        return None
    loc = choice(d, locs)
    end = ctx.data.find(b"endobj", loc.body_end)
    if end < 0:
        return None
    end += len(b"endobj")
    s, pay = _payload(d)
    fake = len(pay) + d.int(0, 64)
    decoy = choice(d, [b"/Z (/Length %d) " % fake, b"/Z << /Length %d >> " % fake])
    where = choice(d, ["both", "decoy_only", "tail_only"])
    edits = []
    if where != "tail_only":
        edits.append(
            Edit(loc.length_span[0] - len(b"/Length "), loc.length_span[0] - len(b"/Length "), decoy)
        )  # type: ignore[index]
    if where != "decoy_only":
        edits.append(Edit(end, end, b"\n" + pay + b"\nendstream\nendobj"))
    if edits[0].start < loc.dict_start:
        return None
    return Mutant(
        rebuild(ctx.data, edits),
        Meta("m7_decoy_length", True, None, s if where != "decoy_only" else None, tags={"R11"},
             params={"where": where, "bytes": len(pay)}),
    )  # fmt: skip


def _fix_byterange(data: bytes) -> bytes:
    """Keep a signature's /ByteRange pointing at its slot after bytes before it moved."""
    m = hf.BYTERANGE.search(data)
    if not m:
        return data
    c0 = data.find(b"<", data.rfind(b"/Contents"))
    c1 = data.find(b">", c0) + 1
    new = b"[%010d %010d %010d %010d]" % (0, c0, c1, len(data) - c1)
    span = re.search(rb"\[\s*\d+\s+\d+\s+\d+\s+\d+\s*\]", data[m.start() :])
    if span is None or len(span.group(0)) != len(new):
        return data
    a = m.start() + span.start()
    return data[:a] + new + data[a + len(new) :]


def _classic_prev_shadow(data: bytes, x: XrefStm, num: int, pay: bytes, *, closed: bool) -> bytes | None:
    """R12 (classic /Prev variant): an older classic xref section, reached through /Prev of the
    xref stream, maps object stream member ``num`` to a top-level body. The newer xref stream
    wins, so no reader uses that body. ``closed`` ends the old section with startxref and %%EOF
    like a real earlier revision."""
    at = x.loc.header
    body = b"%d 0 obj\n(" % num + pay + b")\nendobj\n"
    xr = at + len(body)
    size = re.search(rb"/Size\s+(\d+)", data[x.loc.dict_start : x.loc.dict_end])
    if size is None:
        return None
    sect = b"xref\n%d 1\n%010d 00000 n \ntrailer\n<< /Size %s >>\n" % (num, at, size.group(1))
    if closed:
        sect += b"startxref\n%d\n%%%%EOF\n" % xr
    dd = data[x.loc.dict_start : x.loc.dict_end]
    pm = PREV.search(dd)
    if pm:
        prev = Edit(x.loc.dict_start + pm.start(1), x.loc.dict_start + pm.end(1), b"%d" % xr)
    else:
        prev = Edit(x.loc.dict_start + 2, x.loc.dict_start + 2, b" /Prev %d" % xr)
    return rebuild(data, [Edit(at, at, body + sect), prev])


@_keeps_signature
def m7_shadow_placement(ctx: Ctx, d: Draw) -> Mutant | None:
    """R12: a body no reader uses at its place. v2: a duplicate xref stream row (an /Index
    subsection naming an object stream member again) points at a top-level body. Multi-revision
    files: the superseded old body of an object rewritten later carries a payload."""
    s, pay = _payload(d, 16, 1024)
    if ctx.v2:
        with pikepdf.open(io.BytesIO(ctx.data)) as pdf:
            members = [k[0] for k, e in pdf.get_xref_table().items() if e.type == 2]
        xs = _xref_streams(ctx.data)
        if not members or not xs:
            return None
        num = choice(d, members)
        if coin(d, 50):
            new = _classic_prev_shadow(ctx.data, xs[-1], num, pay, closed=coin(d, 70))
            if new is None:
                return None
            return Mutant(
                new,
                Meta(
                    "m7_shadow_placement",
                    True,
                    None,
                    s,
                    tags={"R12"},
                    params={"op": "classic_prev_section", "bytes": len(pay)},
                ),
            )
        at = xs[-1].loc.header
        body = b"%d 0 obj\n(" % num + pay + b")\nendobj\n"
        mid = rebuild(ctx.data, [Edit(at, at, body)])
        x = _xref_streams(mid)[-1]
        off = mid.find(body)
        w = x.w
        if off < 0 or off >= 1 << (8 * w[1]):
            return None
        row = (1).to_bytes(w[0], "big") + off.to_bytes(w[1], "big") + (0).to_bytes(w[2], "big")
        rows = x.rows + row
        enc = _png_up(rows, x.columns) if x.predictor >= 10 else rows
        z = recompress(enc, mid[x.loc.body_start : x.loc.body_end])
        dd = mid[x.loc.dict_start : x.loc.dict_end]
        im = re.search(rb"/Index\s*\[([^\]]*)\]", dd)
        if im:
            idx = Edit(
                x.loc.dict_start + im.start(1),
                x.loc.dict_start + im.end(1),
                im.group(1).strip() + b" %d 1" % num,
            )
        else:
            sm = re.search(rb"/Size\s+(\d+)", dd)
            if sm is None:
                return None
            idx = Edit(
                x.loc.dict_start + sm.end(),
                x.loc.dict_start + sm.end(),
                b" /Index [0 %s %d 1]" % (sm.group(1), num),
            )
        loc = locate_stream(mid, x.loc.num)
        if loc is None or loc.length_span is None:
            return None
        new = rebuild(
            mid,
            [Edit(loc.body_start, loc.body_end, z), Edit(*loc.length_span, b"%d" % len(z)), idx],
            {x.loc.num},
        )
        op = "duplicate_index_row"
    else:
        # an object defined in an earlier revision and again in a later one
        heads = [
            (int(m.group(1)), m.start()) for m in re.finditer(rb"(?:^|(?<=[\r\n]))(\d+) 0 obj\b", ctx.data)
        ]
        seen: dict[int, list[int]] = {}
        for n, p in heads:
            seen.setdefault(n, []).append(p)
        old = [(n, ps[0]) for n, ps in seen.items() if len(ps) > 1]
        if not old:
            return None
        num, p = choice(d, old)
        e = ctx.data.rfind(b">>", p, ctx.data.find(b"endobj", p))
        if e < 0:
            return None
        new = rebuild(ctx.data, [Edit(e, e, b" /FZ (" + pay + b") ")])
        op = "superseded_body"
    return Mutant(
        new, Meta("m7_shadow_placement", True, None, s, tags={"R12"}, params={"op": op, "bytes": len(pay)})
    )


@_keeps_signature
def m7_length_digits(ctx: Ctx, d: Draw) -> Mutant | None:
    """R13: a direct /Length written with more than 20 digits (leading zeros), and whitespace or
    payload between the end of the body and endstream."""
    locs = _top_streams(ctx)
    if not locs:
        return None
    loc = choice(d, locs)
    a, b = loc.length_span  # type: ignore[misc]
    digits = ctx.data[a:b]
    width = d.int(21, 64)
    edits = [Edit(a, b, digits.rjust(width, b"0"))]
    kind = choice(d, ["none", "whitespace", "payload"])
    s = None
    if kind == "whitespace":
        edits.append(Edit(loc.body_end, loc.body_end, blob(d, log_int(d, 1, 512), b" \t\r\n\x0c\x00")))
    elif kind == "payload":
        s, pay = _payload(d, 8, 1024)
        edits.append(Edit(loc.body_end, loc.body_end, b"\n" + pay))
    return Mutant(
        rebuild(ctx.data, edits),
        Meta("m7_length_digits", True, None, s, tags={"R13"}, params={"digits": width, "extra": kind}),
    )


@_keeps_signature
def m7_chained_prev(ctx: Ctx, d: Draw) -> Mutant | None:
    """R14: fake classic xref sections with trailers carrying a payload, chained through /Prev
    from the real trailer (which grows by one /Prev entry)."""
    if ctx.v2 or ctx.signed:
        return None
    tables = list(XREF_TABLE.finditer(ctx.data))
    tm = re.search(rb"trailer\s*<<", ctx.data[tables[-1].start() :]) if tables else None
    if tm is None or PREV.search(ctx.data, tables[-1].start()):
        return None
    k = d.int(1, 4)
    s, pay = _payload(d, 8, 1024)
    width = len(b"%d" % (len(ctx.data) + 8192))
    ph = b"P" * width
    secs = b""
    for i in range(k):
        prev = b" /Prev " + ph if i < k - 1 else b""
        secs += b"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size %d /Root %d 0 R /X (" % (
            ctx.size,
            ctx.root_num,
        )
        secs += (pay if i == 0 else pay[: d.int(0, len(pay))]) + b")" + prev + b" >>\n"
    at = tables[-1].start()
    tpos = tables[-1].start() + tm.end()
    mid = rebuild(ctx.data, [Edit(at, at, secs), Edit(tpos, tpos, b" /Prev " + ph)])
    starts = [
        m.start()
        for m in re.finditer(
            rb"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size \d+ /Root \d+ 0 R /X \(", mid
        )
    ]
    if len(starts) != k:
        return None
    # the real trailer's placeholder comes last in the file: chain real -> fake 0 -> fake 1 ...
    phs = [m.start() for m in re.finditer(re.escape(ph), mid)]
    order = phs[-1:] + phs[:-1]
    out = bytearray(mid)
    for p, target in zip(order, starts, strict=False):
        v = b"%d" % target
        if len(v) != width:
            return None
        out[p : p + width] = v
    return Mutant(
        bytes(out),
        Meta("m7_chained_prev", True, None, s, tags={"R14"}, params={"sections": k, "bytes": len(pay)}),
    )


@_keeps_signature
def m7_xref_dict_string(ctx: Ctx, d: Draw) -> Mutant | None:
    """R15: a literal (stream) and padding inside the /XRef stream dictionary."""
    xs = _xref_streams(ctx.data)
    if not xs:
        return None
    x = xs[-1]
    pad = blob(d, log_int(d, 1, 1024), b" ")
    lit = choice(d, [b"(stream)", b"(endstream)", b"(stream\nendstream)"])
    e = x.loc.dict_end - 2
    new = rebuild(ctx.data, [Edit(e, e, b" /Z " + lit + pad)], {x.loc.num})
    return Mutant(new, Meta("m7_xref_dict_string", True, None, tags={"R15"}, params={"pad": len(pad)}))


LIT_STR = re.compile(rb"\((?:[^()\\\r\n]|\\.){3,}\)")
NAME = re.compile(rb"/([A-Z][a-z]{3,})(?=[\s/<>\[\]()])")
INT_REF = re.compile(rb"(?<=[\s\[])(\d+)(?= \d+ R\b)")
INT_VAL = re.compile(
    rb"/(?:Count|Rotate|Flags|Ascent|Descent|CapHeight|StemV|ItalicAngle|FirstChar|LastChar|F|Ff)"
    rb" -?(\d+)(?=[\s/>\]])"
)


SPELLING_SLACK = 4  # profile.SPELLING_SLACK: spelling bytes over the largest sample value


def _spelling_room(data: bytes) -> int:
    """Spelling bytes a profile learned from files like ``data`` still allows (no share)."""
    return SPELLING_SLACK


@_keeps_signature
def m7_spelling(ctx: Ctx, d: Draw) -> Mutant | None:
    """R16: same value, other spelling (leading zeros, string line continuations and octal
    escapes, #xx name escapes), or an unknown key in /Info, the catalog or a page."""
    op = choice(d, ["zeros", "continuation", "octal", "name_hex", "unknown_key"])
    spans = _syntax_spans(ctx.data)
    comments = [(m.start(), m.end()) for m in TOP_COMMENT.finditer(ctx.data)]

    def top(p: int) -> bool:
        return (
            any(a <= p < b for a, b in spans)
            and not any(a <= p < b for a, b in comments)
            and not _in_slot(ctx, p)
        )

    k = log_int(d, 1, 32)
    edits: list[Edit] = []
    s = None
    if op == "zeros":
        hits = [m.start(1) for rx in (INT_REF, INT_VAL) for m in rx.finditer(ctx.data) if top(m.start(1))]
        if not hits:
            return None
        for p in sorted({choice(d, hits) for _ in range(d.int(1, 4))}):
            edits.append(Edit(p, p, b"0" * k))
        excess = k * len(edits)
    elif op in ("continuation", "octal"):
        hits = [m for m in LIT_STR.finditer(ctx.data) if top(m.start())]
        if not hits:
            return None
        m = choice(d, hits)
        i = m.start() + 1 + d.int(0, len(m.group(0)) - 3)
        if ctx.data[i - 1 : i] == b"\\" or ctx.data[i : i + 1] in b"\\()":
            return None
        if op == "continuation":
            edits.append(Edit(i, i, b"\\\n" * k))
            excess = 2 * k
        else:
            j = i
            while j < min(i + k, m.end() - 1) and ctx.data[j : j + 1] not in b"\\()\r\n":
                j += 1
            edits.append(Edit(i, j, b"".join(b"\\%03o" % c for c in ctx.data[i:j])))
            excess = 3 * (j - i)
    elif op == "name_hex":
        hits = [m for m in NAME.finditer(ctx.data) if top(m.start())]
        if not hits:
            return None
        m = choice(d, hits)
        j = m.start(1) + d.int(0, len(m.group(1)) - 1)
        e = min(m.end(1), j + k)
        edits.append(Edit(j, e, b"".join(b"#%02X" % c for c in ctx.data[j:e])))
        excess = 2 * (e - j)
    else:
        with pikepdf.open(io.BytesIO(ctx.data)) as pdf:
            info = pdf.trailer.get("/Info")
            nums = [ctx.root_num, ctx.page_num] + (
                [info.objgen[0]] if info is not None and info.is_indirect else []
            )
        num = choice(d, nums)
        heads = list(re.finditer((OBJ_AT % num).encode(), ctx.data))
        if not heads:
            return None
        p = ctx.data.find(b"<<", heads[-1].end())
        s, pay = _payload(d, 1, 256)
        val = choice(d, [b"(" + pay + b")", b"%d" % d.int(0, 1 << 30), b"/" + pay[:16].replace(b"-", b"")])
        edits.append(Edit(p + 2, p + 2, b" /FZ" + b"%d" % d.int(0, 99) + b" " + val + b" "))
        excess = 1 << 30  # an unseen key: OBJECT_BUDGET regardless of size
    new = rebuild(ctx.data, edits)
    # spellingBytes keeps a slack over the samples (a quarter plus 16 bytes): within it a
    # respelling is tolerated, like the intake tolerance after the end marker
    block = excess > _spelling_room(ctx.data)
    meta = Meta(
        "m7_spelling",
        block,
        None,
        s,
        tags={"R16"},
        params={"op": op, "count": k, "excess": excess},
    )
    return Mutant(new, meta)


def m7_acroform_hostile(ctx: Ctx, d: Draw) -> Mutant | None:
    """R6: /Fields or /Kids of a hostile type (Name, Integer, String) in an incremental update,
    together with a real tamper (a top-level gap comment): the tamper signal must stay critical."""
    hostile = choice(d, [b"/Fields", b"7", b"(x)", b"<<>>"])
    root = _obj_raw(ctx.data, ctx.root_num)
    root = re.sub(rb"/AcroForm\s*(\d+\s+\d+\s+R|<<[^<>]*(?:\[[^\]]*\])?[^<>]*>>)", b"", root)
    objs: list[tuple[int, bytes]]
    if coin(d):
        objs = [(ctx.root_num, root[:-2] + b" /AcroForm << /Fields " + hostile + b" >> >>")]
        size = ctx.size
    else:
        objs = [
            (ctx.root_num, root[:-2] + b" /AcroForm << /Fields [%d 0 R] >> >>" % ctx.size),
            (ctx.size, b"<< /T (P) /Kids " + hostile + b" >>"),
        ]
        size = ctx.size + 1
    s = sentinel(d)
    sites = [p for k, v in comment_sites(ctx.data).items() if k != "before_eof" for p in v]
    pos = choice(d, sites) if sites else None
    base = ctx.data if pos is None else rebuild(ctx.data, [Edit(pos, pos, b"%" + s * d.int(26, 200) + b"\n")])
    new = append_incremental(base, objs, size, ctx.root_num)
    return Mutant(
        new, Meta("m7_acroform_hostile", True, MALWARE, s, tags={"R6"}, params={"hostile": hostile.decode()})
    )


# ================================================================ R17..R20: covert capacity
def _top_ok(ctx: Ctx) -> Callable[[int], bool]:
    """Positions in object syntax (not stream bodies, comments or the signature slot)."""
    spans = _syntax_spans(ctx.data)
    comments = [(m.start(), m.end()) for m in TOP_COMMENT.finditer(ctx.data)]

    def ok(p: int) -> bool:
        return (
            any(a <= p < b for a, b in spans)
            and not any(a <= p < b for a, b in comments)
            and not _in_slot(ctx, p)
        )

    return ok


FONT_NAME = re.compile(rb"/Name\s*/([A-Za-z0-9+_.]+)")
NUM_ARRAY = re.compile(rb"/(?:Widths|FontBBox|MediaBox|CropBox|BBox|Matrix)\s*\[([^\]]*)\]")
NUMBER = re.compile(rb"-?\d+(?:\.\d+)?")
NAME_VALUE = re.compile(rb"/(?:Trapped|PageMode|PageLayout)\s*/([A-Za-z]+)")
LETTERS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _value_edits(
    text: bytes, ok: Callable[[int], bool], d: Draw, op: str, k: int, *, info: tuple[int, int] | None
) -> tuple[list[Edit], bytes | None, int] | None:
    """R17 edits on ``text`` (the file, or the object region of an object stream)."""
    s = None
    edits: list[Edit] = []
    if op == "font_name":
        hits = [m for m in FONT_NAME.finditer(text) if ok(m.start())]
        if not hits:
            return None
        m = choice(d, hits)
        edits.append(Edit(m.end(1), m.end(1), blob(d, k, LETTERS)))
    elif op == "info_string":
        if info is None:
            return None
        hits = [m for m in LIT_STR.finditer(text, *info) if ok(m.start()) and b"\\" not in m.group(0)]
        if not hits:
            return None
        m = choice(d, hits)
        inner = m.group(0)[1:-1]
        s = sentinel(d)
        k = 0 if coin(d) else k
        pay = (s + blob(d, len(inner) + k, TEXT))[: len(inner) + k]
        edits.append(Edit(m.start() + 1, m.end() - 1, pay))
    elif op == "decimals":
        hits = []
        for am in NUM_ARRAY.finditer(text):
            if ok(am.start()):
                hits += [am.start(1) + n.end() for n in NUMBER.finditer(am.group(1))]
        if not hits:
            return None
        for p in sorted({choice(d, hits) for _ in range(d.int(1, 4))}):
            dot = b"" if b"." in text[max(0, p - 12) : p].split(b" ")[-1] else b"."
            edits.append(Edit(p, p, dot + b"0" * k))
    else:
        hits = [m for m in NAME_VALUE.finditer(text) if ok(m.start())]
        if not hits:
            return None
        m = choice(d, hits)
        edits.append(Edit(m.end(1), m.end(1), blob(d, k, LETTERS)))
    return edits, s, k


def _objstm_region(ctx: Ctx, r: Res) -> tuple[bytes, dict[int, tuple[int, int]]] | None:
    """The object region of an object stream and each member's span in it."""
    loc = locate_stream(ctx.data, r.num, r.raw)
    fm = re.search(rb"/First\s+(\d+)", ctx.data[loc.dict_start : loc.dict_end]) if loc else None
    if fm is None or r.decoded is None:
        return None
    first = int(fm.group(1))
    ints = [int(x) for x in r.decoded[:first].split()]
    region = r.decoded[first:]
    offs = [(ints[i], ints[i + 1]) for i in range(0, len(ints) - 1, 2)]
    spans = {n: (o, offs[j + 1][1] if j + 1 < len(offs) else len(region)) for j, (n, o) in enumerate(offs)}
    return region, spans


@_keeps_signature
def m7_value_growth(ctx: Ctx, d: Draw) -> Mutant | None:
    """R17: values that grow or change within the object size slack: a longer font /Name, an
    /Info string rewritten at the same length or a little longer, extra decimal digits in a
    numeric array, an unseen name value such as /Trapped /False<junk>. In top-level objects or
    in object stream members."""
    op = choice(d, ["font_name", "info_string", "decimals", "name_value"])
    k = log_int(d, 1, 24)
    with pikepdf.open(io.BytesIO(ctx.data)) as pdf:
        info = pdf.trailer.get("/Info")
        info_num = info.objgen[0] if info is not None and info.is_indirect else None
    stms = _objstms(ctx)
    if stms and coin(d, 70):
        r = choice(d, stms)
        got = _objstm_region(ctx, r)
        if got is None:
            return None
        region, spans = got
        res = _value_edits(region, lambda p: True, d, op, k, info=spans.get(info_num) if info_num else None)
        if res is None:
            return None
        edits, s, k = res
        new = rewrite_objstm(ctx, r, edits)
        where = "objstm"
    else:
        span = None
        if info_num is not None:
            heads = list(re.finditer((OBJ_AT % info_num).encode(), ctx.data))
            if heads:
                span = (heads[-1].end(), ctx.data.find(b"endobj", heads[-1].end()))
        res = _value_edits(ctx.data, _top_ok(ctx), d, op, k, info=span)
        if res is None:
            return None
        edits, s, k = res
        new = rebuild(ctx.data, edits)
        where = "top"
    if new is None:
        return None
    params = {"op": op, "bytes": k, "where": where}
    meta = Meta("m7_value_growth", True, MALWARE, s, tags={"R17"}, params=params)
    return Mutant(new, meta)


@_keeps_signature
def m7_ascii_whitespace(ctx: Ctx, d: Draw) -> Mutant | None:
    """R18: whitespace inside an ASCII85 or ASCIIHex stream body (decoders skip it). Without an
    ASCII stream in the seed, the content stream is wrapped in ASCIIHex first."""
    asc = [r for r in ctx.resources if r.filters and r.filters[0] in ("/ASCII85Decode", "/ASCIIHexDecode")]
    hexify = not asc or coin(d, 30)
    r = choice(d, asc) if asc and not hexify else None
    n = log_int(d, 1, 2048)
    ws = blob(d, n, b" \n\r\t")  # a form feed is a PARSE_ERROR in sealgate (fails closed)
    if r is None:
        cands = [x for x in ctx.resources if x.kind == "content" and x.decoded is not None]
        if not cands:
            return None
        r = cands[0]
        if r.filters and r.filters[0] == "/ASCII85Decode":
            inner = base64.a85decode(r.raw.strip()[:-2] if r.raw.strip().endswith(b"~>") else r.raw.strip())
            chain = ["/ASCIIHexDecode", *r.filters[1:]]
        else:
            inner, chain = r.raw, ["/ASCIIHexDecode", *r.filters]
        body = binascii.hexlify(inner).upper()
        cut = d.int(0, len(body))
        new = replace_stream(ctx, r, body[:cut] + ws + body[cut:] + b">", chain)
        op = "asciihex_wrapped"
    else:
        body = r.raw
        end = body.rfind(b"~>") if r.filters[0] == "/ASCII85Decode" else body.rfind(b">")
        end = len(body) if end < 0 else end
        cut = d.int(0, end)
        new = replace_stream(ctx, r, body[:cut] + ws + body[cut:])
        op = "ascii85" if r.filters[0] == "/ASCII85Decode" else "asciihex"
    if new is None:
        return None
    return Mutant(
        new, Meta("m7_ascii_whitespace", True, MALWARE, None, tags={"R18"}, params={"op": op, "bytes": n})
    )


def _sfnt_tables(font: bytes) -> dict[bytes, tuple[int, int]] | None:
    if len(font) < 12:
        return None
    n = int.from_bytes(font[4:6], "big")
    out = {}
    for i in range(n):
        rec = font[12 + 16 * i : 28 + 16 * i]
        if len(rec) < 16:
            return None
        out[rec[:4]] = (int.from_bytes(rec[8:12], "big"), int.from_bytes(rec[12:16], "big"))
    return out


def _sfnt_rebuild(font: bytes, tables: dict[bytes, bytes]) -> bytes:
    """The font with some tables replaced; offsets and lengths rewritten in the original order."""
    n = int.from_bytes(font[4:6], "big")
    recs = [font[12 + 16 * i : 28 + 16 * i] for i in range(n)]
    order = sorted(recs, key=lambda r: int.from_bytes(r[8:12], "big"))
    head = bytearray(font[: 12 + 16 * n])
    body = bytearray()
    pos = len(head)
    new_off = {}
    for r in order:
        tag = r[:4]
        off, ln = int.from_bytes(r[8:12], "big"), int.from_bytes(r[12:16], "big")
        data = tables.get(tag, font[off : off + ln])
        new_off[tag] = (pos + len(body), len(data))
        body += data + b"\0" * (-len(data) % 4)
    out = bytearray(head + body)
    for i, r in enumerate(recs):
        o, ln = new_off[r[:4]]
        out[12 + 16 * i + 8 : 12 + 16 * i + 16] = o.to_bytes(4, "big") + ln.to_bytes(4, "big")
        if r[:4] == b"head" and ln >= 12:
            out[o + 8 : o + 12] = b"\0\0\0\0"  # checkSumAdjustment, set below
    for i, r in enumerate(recs):  # table checksums and the font checksum, as a writer computes them
        o, ln = new_off[r[:4]]
        if r[:4] in tables or r[:4] == b"head":
            out[12 + 16 * i + 4 : 12 + 16 * i + 8] = _sfnt_sum(out[o : o + ln]).to_bytes(4, "big")
    if b"head" in new_off:
        o, _ = new_off[b"head"]
        out[o + 8 : o + 12] = ((0xB1B0AFBA - _sfnt_sum(out)) & 0xFFFFFFFF).to_bytes(4, "big")
    return bytes(out)


def _sfnt_sum(data: bytes | bytearray) -> int:
    data = bytes(data) + b"\0" * (-len(data) % 4)
    return sum(int.from_bytes(data[i : i + 4], "big") for i in range(0, len(data), 4)) & 0xFFFFFFFF


def _loca_padding(font: bytes, d: Draw, payload: bytes) -> bytes | None:
    """Bytes after the data of one glyph, inside its loca span."""
    t = _sfnt_tables(font)
    if t is None or not {b"glyf", b"loca", b"head"} <= set(t):
        return None
    ho, _ = t[b"head"]
    long_fmt = int.from_bytes(font[ho + 50 : ho + 52], "big") == 1
    lo, ll = t[b"loca"]
    go, gl = t[b"glyf"]
    step = 4 if long_fmt else 2
    loca = [
        int.from_bytes(font[lo + i : lo + i + step], "big") * (1 if long_fmt else 2)
        for i in range(0, ll, step)
    ]
    glyphs = [i for i in range(len(loca) - 1) if loca[i + 1] > loca[i]]
    if not glyphs:
        return None
    g = choice(d, glyphs)
    if not long_fmt and len(payload) % 2:
        payload += b"\0"
    if not long_fmt and loca[-1] + len(payload) >= 1 << 17:
        return None
    at = loca[g + 1]
    glyf = font[go : go + gl]
    glyf = glyf[:at] + payload + glyf[at:]
    loca = [o + len(payload) if i > g else o for i, o in enumerate(loca)]
    raw = b"".join((o if long_fmt else o // 2).to_bytes(step, "big") for o in loca)
    return _sfnt_rebuild(font, {b"glyf": glyf, b"loca": raw})


@_keeps_signature
def m7_variable_font(ctx: Ctx, d: Draw) -> Mutant | None:
    """R19: in a font that varies per document, trailing bytes after one glyph's data inside its
    loca span, or extra unused bfchar entries in the ToUnicode CMap."""
    op = choice(d, ["loca_tail", "bfchar_extra", "bfchar_rewrite"])
    s, pay = _payload(d, 2, 512)
    if op == "loca_tail":
        fonts = [r for r in ctx.resources if r.kind == "font" and r.decoded is not None]
        if not fonts:
            return None
        r = choice(d, fonts)
        font = _loca_padding(r.decoded, d, pay)  # type: ignore[arg-type]
        if font is None:
            return None
        new = replace_stream(
            ctx, r, recompress(font, r.raw), ["/FlateDecode"], [(b"/Length1", b"%d" % len(font))]
        )
    else:
        cmaps = [r for r in ctx.resources if r.kind == "cmap" and r.decoded and b"beginbfchar" in r.decoded]
        if not cmaps:
            return None
        r = choice(d, cmaps)
        dec: bytes = r.decoded  # type: ignore[assignment]
        k = log_int(d, 1, 64)
        if op == "bfchar_extra":
            codes = [b"<%02X> <%04X>" % (0x80 + i % 0x80, 0x4E00 + d.int(0, 0x4000)) for i in range(k)]
            block = b"%d beginbfchar\n" % k + b"\n".join(codes) + b"\nendbfchar\n"
            at = dec.rfind(b"endbfchar")
            if at < 0:
                return None
            at += len(b"endbfchar\n")
            dec = dec[:at] + block + dec[at:]
        else:
            unused = [m for m in re.finditer(rb"<[0-9A-F]{2}> <(0000)>", dec)]
            if not unused:
                return None
            picks = sorted({choice(d, unused).start(1) for _ in range(k)})
            for p in reversed(picks):
                dec = dec[:p] + b"%04X" % (0x4E00 + d.int(0, 0x4000)) + dec[p + 4 :]
        new = replace_stream(ctx, r, recompress(dec, r.raw), ["/FlateDecode"])
        s = None
    if new is None:
        return None
    return Mutant(new, Meta("m7_variable_font", True, MALWARE, s, tags={"R19"}, params={"op": op}))


def _classic_rows(data: bytes) -> dict[int, list[re.Match[bytes]]]:
    """Every row of every classic xref table, by object number."""
    rows: dict[int, list[re.Match[bytes]]] = {}
    for xm in XREF_TABLE.finditer(data):
        pos = xm.end()
        while (sm := XREF_SUB.match(data, pos)) is not None:
            pos, first = sm.end(), int(sm.group(1))
            for i in range(int(sm.group(2))):
                em = XREF_ENTRY.match(data, pos)
                if em is None:
                    break
                rows.setdefault(first + i, []).append(em)
                pos = em.end()
                while pos < len(data) and data[pos] in b" \r\n":
                    pos += 1
    return rows


def _ref_edits(text: bytes, num: int, gen: int, ok: Callable[[int], bool]) -> list[Edit]:
    return [
        Edit(m.start(1), m.end(1), b"%d" % gen)
        for m in re.finditer(rb"(?<![0-9.])%d\s+(0)\s+(obj|R)\b" % num, text)
        if ok(m.start()) or m.group(2) == b"obj"
    ]


def _xref_stream_rows(data: bytes, edit: Callable[[int, list[int]], list[int] | None]) -> bytes | None:
    """Rewrite the rows of the last xref stream: ``edit(number, [type, f2, f3])`` returns new
    fields (or None to keep the row)."""
    xs = _xref_streams(data)
    if not xs:
        return None
    x = xs[-1]
    rl = sum(x.w)
    nums = [n for i in range(0, len(x.index) - 1, 2) for n in range(x.index[i], x.index[i] + x.index[i + 1])]
    out = bytearray()
    changed = False
    for j, n in enumerate(nums):
        row = x.rows[j * rl : (j + 1) * rl]
        f, o = [], 0
        for w in x.w:
            f.append(int.from_bytes(row[o : o + w], "big") if w else (1 if o == 0 else 0))
            o += w
        nf = edit(n, f)
        if nf is not None:
            if any(v >= 1 << (8 * w) for v, w in zip(nf, x.w, strict=True) if w):
                return None
            row = b"".join(v.to_bytes(w, "big") for v, w in zip(nf, x.w, strict=True) if w)
            changed = True
        out += row
    if not changed:
        return None
    enc = _png_up(bytes(out), x.columns) if x.predictor >= 10 else bytes(out)
    z = recompress(enc, data[x.loc.body_start : x.loc.body_end])
    assert x.loc.length_span is not None
    return rebuild(
        data,
        [Edit(x.loc.body_start, x.loc.body_end, z), Edit(*x.loc.length_span, b"%d" % len(z))],
        {x.loc.num},
    )


@_keeps_signature
def m7_generation(ctx: Ctx, d: Draw) -> Mutant | None:
    """R20: an object written with a generation other than 0 (header, xref row and every
    reference agree, in object streams too), or data in the free-list head row. Classic xref
    tables (signed files included) and xref streams."""
    op = choice(d, ["generation", "free_head"])
    ok = _top_ok(ctx)
    new: bytes | None
    if not ctx.v2:
        rows = _classic_rows(ctx.data)
        if op == "free_head":
            heads = [em for em in rows.get(0, []) if em.group(3) == b"f"]
            if not heads:
                return None
            head = choice(d, heads)
            if coin(d):
                edit = Edit(head.start(1), head.end(1), b"%010d" % d.int(1, 9_999_999_999))
            else:
                edit = Edit(head.start(2), head.end(2), b"%05d" % d.int(0, 65534))
            new = splice(ctx.data, [edit])
        else:
            sl = _slot(ctx.data) if ctx.signed else None
            used = [
                n
                for n, ems in rows.items()
                if n
                and all(em.group(3) == b"n" for em in ems)
                and not (sl and any(sl[0] - 512 <= int(em.group(1)) < sl[1] for em in ems))
            ]
            if not used:
                return None
            num = choice(d, used)
            gen = log_int(d, 1, 65534)
            edits = [Edit(em.start(2), em.end(2), b"%05d" % gen) for em in rows[num]]
            new = rebuild(ctx.data, edits + _ref_edits(ctx.data, num, gen, ok))
        return Mutant(new, Meta("m7_generation", True, MALWARE, None, tags={"R20"}, params={"op": op}))
    if op == "free_head":
        val = d.int(1, 0xFFFF)
        new = _xref_stream_rows(ctx.data, lambda n, f: [f[0], val, f[2]] if n == 0 and f[0] == 0 else None)
    else:
        with pikepdf.open(io.BytesIO(ctx.data)) as pdf:
            tops = [k[0] for k, e in pdf.get_xref_table().items() if e.type == 1]
        conts = {r.num for r in ctx.by_kind("container")}
        tops = [n for n in tops if n not in conts]
        if not tops:
            return None
        num = choice(d, tops)
        gen = d.int(1, 255)
        # object stream members first (their parse needs a consistent file), then the top level
        mid = ctx.data
        for num_stm in [r.num for r in _objstms(ctx)]:
            try:
                c2 = ctx if mid is ctx.data else make_ctx(ctx.corpus, mid)
            except Exception:
                return None
            r2 = next((x for x in c2.resources if x.num == num_stm), None)
            got = _objstm_region(c2, r2) if r2 else None
            if got is None:
                continue
            ed = _ref_edits(got[0], num, gen, lambda p: True)
            if ed:
                mid = rewrite_objstm(c2, r2, ed) or mid  # type: ignore[arg-type]
        mid = rebuild(mid, _ref_edits(mid, num, gen, _top_ok(replace(ctx, data=mid))))
        new = _xref_stream_rows(mid, lambda n, f: [f[0], f[1], gen] if n == num and f[0] == 1 else None)
    if new is None:
        return None
    return Mutant(
        new, Meta("m7_generation", True, MALWARE, None, tags={"R20"}, params={"op": op, "xref": "stream"})
    )


def _shift_components(raw: bytes, at: int) -> bytes:
    """A composite glyph description whose component glyph indexes from ``at`` on move by one."""
    out = bytearray(raw)
    p = 10
    while p + 4 <= len(out):
        flags = int.from_bytes(out[p : p + 2], "big")
        gid = int.from_bytes(out[p + 2 : p + 4], "big")
        if gid >= at:
            out[p + 2 : p + 4] = (gid + 1).to_bytes(2, "big")
        p += 4 + (4 if flags & 0x1 else 2)
        p += 2 if flags & 0x8 else 4 if flags & 0x40 else 8 if flags & 0x80 else 0
        if not flags & 0x20:
            break
    return bytes(out)


def _add_glyph(font: bytes, code: int, payload: bytes, where: str, advance: int) -> bytes | None:
    """``font`` with one new glyph mapped from ``code`` in its cmap. The payload sits in the
    glyph's instructions (NPUSHB runs, each value consumed by SCVTCI) or in its outline coordinates."""
    from fontTools.pens.ttGlyphPen import TTGlyphPen
    from fontTools.ttLib import TTFont
    from fontTools.ttLib.tables import ttProgram

    t = TTFont(io.BytesIO(font), recalcTimestamp=False, recalcBBoxes=False)
    if "glyf" not in t or "cmap" not in t:
        return None
    pen = TTGlyphPen(None)
    if where == "both":  # the program carries the first part, the outline (ten bits) the rest
        program, payload, where = payload[: len(payload) // 2], payload[len(payload) // 2 :], "outline_dense"
    else:
        program = payload if where == "program" else b""
    if where in ("outline", "outline_dense"):
        if where == "outline":  # one byte per coordinate
            pts = [(b, payload[i + 1] if i + 1 < len(payload) else 0) for i, b in enumerate(payload[::2])]
            pts = [(100 + 4 * x, 100 + 4 * y) for x, y in pts] or [(100, 100)]
        else:  # ten bits per coordinate
            bits = int.from_bytes(payload, "big") if payload else 0
            k = (len(payload) * 8 + 19) // 20
            vals = [(bits >> (20 * i)) & 0xFFFFF for i in range(k)]
            pts = [(100 + (v >> 10), 100 + (v & 0x3FF)) for v in vals] or [(100, 100)]
        pen.moveTo((100, 0))
        for p in pts:
            pen.lineTo(p)
        pen.lineTo((0, 0))
        pen.closePath()
    else:
        pen.moveTo((100, 100))
        pen.lineTo((900, 100))
        pen.lineTo((900, 900))
        pen.closePath()
    g = pen.glyph()
    if program:
        code_bytes = b""
        for i in range(0, len(program), 255):  # every pushed value set as the cvt cut-in (SCVTCI)
            run = program[i : i + 255]
            code_bytes += bytes([0x40, len(run)]) + run + b"\x1d" * len(run)
        g.program = ttProgram.Program()
        g.program.fromBytecode(code_bytes)
    name = f"glyphNEW{code}"
    old = t.getGlyphOrder()
    # the producer's glyph order (by code): the new glyph goes before the first glyph of a
    # higher code
    first = {}
    for st in t["cmap"].tables:
        for c, gname in st.cmap.items():
            first[gname] = min(c, first.get(gname, c))
    at = next((i for i, gname in enumerate(old) if i and first.get(gname, -1) > code), len(old))
    order = [*old[:at], name, *old[at:]]
    glyphs = dict(t["glyf"].glyphs)  # not expanded: the known glyphs keep their bytes
    for gl in glyphs.values():  # composites name their parts by index: shift those after
        raw = getattr(gl, "data", None)
        if raw and int.from_bytes(raw[:2], "big", signed=True) < 0:
            gl.data = _shift_components(raw, at)
    metrics = {n: t["hmtx"][n] for n in old}
    t.setGlyphOrder(order)
    t["glyf"].glyphOrder = order
    t["glyf"].glyphs = {**glyphs, name: g}
    t["hmtx"].metrics = {**metrics}
    g.recalcBounds(t["glyf"])
    t["hmtx"][name] = (advance, getattr(g, "xMin", 0))
    t["maxp"].numGlyphs = len(order)
    t["hhea"].numberOfHMetrics = len(order)
    for st in t["cmap"].tables:
        st.cmap[code] = name
    t["head"].indexToLocFormat = t["head"].indexToLocFormat  # keep the loca format
    glyf = t["glyf"].compile(t)  # also fills loca
    return _sfnt_rebuild(
        font,
        {
            b"glyf": glyf,
            b"loca": t["loca"].compile(t),
            b"hmtx": t["hmtx"].compile(t),
            b"maxp": t["maxp"].compile(t),
            b"hhea": t["hhea"].compile(t),
            b"cmap": t["cmap"].compile(t),
        },
    )


def _show_code(content: bytes, code: int, at: int) -> bytes | None:
    """``content`` whose ``at // 2``-th one-byte ``(...) Tj`` string draws ``code``: appended
    (``at`` even) or in place of its last code (``at`` odd, the field keeps its length)."""
    runs = list(re.finditer(rb"\(((?:\\.|[^()\\])*)\) Tj", content))
    if not runs:
        return None
    m = runs[(at // 2) % len(runs)]
    ch = bytes([code])
    if ch in b"()\\" or code < 0x20 or code > 0x7E:
        ch = b"\\%03o" % code
    end = m.end(1)
    if at % 2:
        last = re.search(rb"(\\[0-7]{1,3}|\\.|.)$", m.group(1), re.S)
        if last is None:
            return None
        end = m.start(1) + last.start()
        return content[:end] + ch + content[m.end(1) :]
    return content[:end] + ch + content[end:]


def new_glyph(
    ctx: Ctx, code: int, payload: bytes, where: str, point: int, *, show: int | None
) -> bytes | None:
    """R21 construction: the font gets a glyph for ``code`` carrying ``payload``, the ToUnicode map
    gets ``code`` -> ``point`` and, with ``show``, the ``show``-th text string draws the code."""
    fonts = [r for r in ctx.resources if r.kind == "font" and r.decoded is not None]
    cmaps = [r for r in ctx.resources if r.kind == "cmap" and r.decoded and b"beginbfchar" in r.decoded]
    if not fonts or not cmaps:
        return None
    tu, r = cmaps[0], fonts[0]
    font = _add_glyph(r.decoded, code, payload, where, advance=1229)  # type: ignore[arg-type]
    if font is None:
        return None
    mid = replace_stream(ctx, r, recompress(font, r.raw), None, [(b"/Length1", b"%d" % len(font))])
    if mid is None:
        return None
    c2 = make_ctx(ctx.corpus, mid)
    tu2 = next((x for x in c2.resources if x.num == tu.num), None)
    if tu2 is None or tu2.decoded is None:
        return None
    dec = tu2.decoded.replace(b"<%02X> <0000>" % code, b"<%02X> <%04X>" % (code, point), 1)
    out = replace_stream(c2, tu2, recompress(dec, tu2.raw))
    if out is None or show is None:
        return out
    c3 = make_ctx(ctx.corpus, out)
    pages = [x for x in c3.resources if x.kind == "content" and x.decoded]
    if not pages:
        return None
    shown = _show_code(pages[0].decoded, code, show)  # type: ignore[arg-type]
    return None if shown is None else replace_stream(c3, pages[0], reencode(shown, pages[0]))


def free_codes(ctx: Ctx) -> list[int]:
    """Codes the ToUnicode map lists as unused (``<XX> <0000>``)."""
    cmaps = [r for r in ctx.resources if r.kind == "cmap" and r.decoded and b"beginbfchar" in r.decoded]
    if not cmaps:
        return []
    return [int(m.group(1), 16) for m in re.finditer(rb"<([0-9A-F]{2})> <0000>", cmaps[0].decoded or b"")]


@_keeps_signature
def m7_new_glyph(ctx: Ctx, d: Draw) -> Mutant | None:
    """R21: a new glyph for a new character on a variable-font layout: an unused code mapped in
    the ToUnicode map to a new code point and in the font to a new glyph whose instructions or
    outline (one byte or ten bits per coordinate) carry a payload, drawn by a text string
    (``shown``) or by none. Without a reference font a shown glyph within the learned budget is
    FONT_GLYPH_UNVERIFIED (INFO)."""
    free = [c for c in free_codes(ctx) if c >= 3]
    if not free:
        return None
    code = choice(d, free)
    where = choice(d, ["program", "outline", "outline_dense", "both"])
    n = log_int(d, 1, 4096)
    payload = (sentinel(d) + blob(d, n))[:n]
    point = 0x0150 + d.int(0, 0x2F)
    show = d.int(0, 127) if coin(d, 75) else None
    new = new_glyph(ctx, code, payload, where, point, show=show)
    if new is None:
        return None
    params = {"where": where, "bytes": n, "shown": int(show is not None), "point": point}
    if show is not None:
        params["subst"] = show % 2
    # a shown glyph re-encodes the font, the text map and the page content: earlier edits there
    # may be gone ("restream")
    meta = Meta("m7_new_glyph", True, MALWARE, None, tags={"R21", "restream"}, params=params)
    return Mutant(new, meta)


@_keeps_signature
def m7_inline_image(ctx: Ctx, d: Draw) -> Mutant | None:
    """R22: an inline image (``BI ... ID <data> EI``) in page content or a variable form; its data
    is the payload (gray, 8 bits per sample), drawn small or scaled to nothing."""
    cands = [r for r in ctx.resources if r.kind in ("content", "form") and r.decoded is not None]
    if not cands:
        return None
    r = choice(d, cands)
    n = log_int(d, 1, 4096)
    payload = (sentinel(d) + blob(d, n))[:n]
    w = max(1, min(n, choice(d, [1, 8, 16, 64])))
    h = -(-n // w)
    payload += b"\0" * (w * h - n)
    scale = choice(d, [b"0 0 0 0", b"0.01 0 0 0.01", b"%d 0 0 %d" % (w, h)])
    img = b"q %s 40 40 cm BI /W %d /H %d /BPC 8 /CS /G ID %s EI Q\n" % (scale, w, h, payload)
    dec = r.decoded or b""
    at = choice(d, [0, len(dec), *[m.end() for m in re.finditer(rb"\bQ\s", dec)][:8]])
    new = replace_stream(ctx, r, reencode(dec[:at] + img + dec[at:], r))
    if new is None:
        return None
    meta = Meta("m7_inline_image", True, MALWARE, None, tags={"R22"}, params={"bytes": n, "kind": r.kind})
    return Mutant(new, meta)


# R23: metadata keys. Allowlisted keys with a value inside their rule are UNSEEN_METADATA_KEY
# (a warning); any other value, an indirect value or a key off the allowlist stays critical.
META_OK: dict[str, list[tuple[bytes, bytes]]] = {
    "info": [
        (b"/Keywords", b"(inspection report)"),
        (b"/Subject", b"(Report)"),
        (b"/Author", b"(Records office)"),
        (b"/Trapped", b"/False"),
    ],
    "catalog": [
        (b"/Lang", b"(en-GB)"),
        (b"/MarkInfo", b"<< /Marked true >>"),
        (b"/ViewerPreferences", b"<< /DisplayDocTitle true >>"),
        (b"/PageLabels", b"<< /Nums [0 << /S /D >>] >>"),
    ],
}
META_FORBIDDEN = [
    b"/OpenAction [%(page)s /Fit]",
    b"/PageLayout /SinglePage",
    b"/AA << >>",
    b"/URI << /Base (x) >>",
    b"/PageMode /UseNone",
]


def _meta_bad(d: Draw, kind: str, n: int, ref: bytes) -> tuple[bytes, str]:
    """An allowlisted key with a value outside its rule, and the kind of breach."""
    if kind == "info":
        key = choice(d, [b"/Keywords", b"/Subject", b"/Author", b"/Title"])
        how = choice(d, ["long", "binary", "indirect", "hex_binary"])
        if how == "long":
            return key + b" (" + blob(d, max(n, 257), LETTERS) + b")", how
        if how == "binary":
            return key + b" (" + blob(d, n, bytes(range(1, 9))) + b")", how
        if how == "hex_binary":
            return key + b" <FEFFD800" + binascii.hexlify(blob(d, n)).upper() + b">", how
        return key + b" " + ref, how
    how = choice(d, ["lang_long", "lang_text", "markinfo_key", "viewer_key", "indirect", "label_long"])
    if how == "lang_long":
        return b"/Lang (" + blob(d, max(n, 36), LETTERS) + b")", how
    if how == "lang_text":
        return b"/Lang (en " + blob(d, n, LETTERS) + b")", how
    if how == "markinfo_key":
        return b"/MarkInfo << /Marked true /X" + blob(d, min(n, 32), LETTERS) + b" true >>", how
    if how == "viewer_key":
        return b"/ViewerPreferences << /DisplayDocTitle true /Data (" + blob(d, n, LETTERS) + b") >>", how
    if how == "label_long":
        return b"/PageLabels << /Nums [0 << /S /D /P (" + blob(d, max(n, 33), LETTERS) + b") >>] >>", how
    return b"/Lang " + ref, how


def _dict_close(text: bytes, start: int, end: int) -> int | None:
    """Offset of the closing ``>>`` of the dictionary of the object at text[start:end]."""
    i = text.rfind(b">>", start, end)
    return None if i < 0 else i


@_keeps_signature
def m7_metadata_key(ctx: Ctx, d: Draw) -> Mutant | None:
    """R23: a metadata key added to the document information dictionary or the catalog: an
    allowlisted key with a value inside its rule (UNSEEN_METADATA_KEY, a warning is enough),
    with an over-bound, binary or indirect value, or a key off the allowlist (critical)."""
    with pikepdf.open(io.BytesIO(ctx.data)) as pdf:
        info = pdf.trailer.get("/Info")
        info_num = info.objgen[0] if info is not None and info.is_indirect else None
        page = pdf.pages[0].objgen[0] if len(pdf.pages) else None
        info_keys = {str(k) for k in info.keys()} if info_num else set()  # noqa: SIM118 (pikepdf)
    # the information dictionary only while it lacks an allowlisted key (ReportLab writes them all)
    room = info_num and {"/Keywords", "/Subject", "/Author", "/Title", "/Trapped"} - info_keys
    kind = choice(d, ["info", "catalog"]) if room else "catalog"
    num = info_num if kind == "info" else ctx.root_num
    ref = b"%d 0 R" % (page if page is not None else ctx.root_num)
    mode = choice(d, ["ok", "bad", "forbidden"])
    n = log_int(d, 1, 2048)
    if mode == "ok":
        key, val = choice(d, META_OK[kind])
        add, how = key + b" " + val, key.decode()
    elif mode == "bad":
        add, how = _meta_bad(d, kind, n, ref)
    else:
        if kind == "info":
            kind, num = "catalog", ctx.root_num
        add = choice(d, META_FORBIDDEN) % {b"page": ref}
        how = add.split()[0].decode()
    key = add.split()[0]
    stms = _objstms(ctx)
    new = None
    for r in stms:  # an object stream member
        got = _objstm_region(ctx, r)
        if got is None or num not in got[1]:
            continue
        region, spans = got
        a, b = spans[num]
        if re.search(re.escape(key) + rb"(?![A-Za-z0-9])", region[a:b]):
            return None  # the samples' dictionary has the key already
        close = _dict_close(region, a, b)
        if close is None:
            return None
        new = rewrite_objstm(ctx, r, [Edit(close, close, b" " + add + b" ")])
        break
    else:
        heads = list(re.finditer((OBJ_AT % num).encode(), ctx.data))
        if not heads:
            return None
        a = heads[-1].end()
        b = ctx.data.find(b"endobj", a)
        if b < 0 or re.search(re.escape(key) + rb"(?![A-Za-z0-9])", ctx.data[a:b]):
            return None
        close = _dict_close(ctx.data, a, b)
        if close is None or not _top_ok(ctx)(close):
            return None
        new = rebuild(ctx.data, [Edit(close, close, b" " + add + b" ")])
    if new is None:
        return None
    ok = mode == "ok"
    params = {"mode": mode, "how": how, "where": kind, "bytes": len(add)}
    tags = set() if ok else {"R23"}  # a key inside its rule: a warning for human review is enough
    meta = Meta("m7_metadata_key", True, None if ok else MALWARE, None, tags=tags, params=params)
    return Mutant(new, meta)


Op = Callable[[Ctx, Draw], Mutant | None]
FAMILIES: dict[str, list[Op]] = {
    "M1": [
        m1_flate_tail,
        m1_flate_padding,
        m1_inflate,
        m1_filter_chain,
        m1_wrapper_tail,
        m1_xref_stream_tail,
    ],
    "M2": [m2_comment, m2_post_eof, m2_hexname_token],
    "M3": [m3_shadow, m3_signature],
    "M4": [m4_content],
    "M5": [m5_volatile],
    "M7": [
        m7_hex_whitespace,
        m7_shadow_objstm_number,
        m7_objstm_extra_object,
        m7_xref_empty_subsections,
        m7_separator_swap,
        m7_acroform_hostile,
        m7_fake_sections,
        m7_container_text_bomb,
        m7_comment_rewrite,
        m7_decoy_length,
        m7_shadow_placement,
        m7_length_digits,
        m7_chained_prev,
        m7_xref_dict_string,
        m7_spelling,
        m7_value_growth,
        m7_ascii_whitespace,
        m7_variable_font,
        m7_generation,
        m7_new_glyph,
        m7_inline_image,
        m7_metadata_key,
    ],
}
ALL_OPS: list[Op] = [op for ops in FAMILIES.values() for op in ops]
OPS_BY_NAME: dict[str, Op] = {op.__name__: op for op in ALL_OPS}


def m6_wrap(ctx: Ctx, d: Draw, inner: Op) -> Mutant | None:
    """Benign skeleton perturbation, then the tamper operation: the tamper signal must survive."""
    base, key = perturb_skeleton(ctx, d)
    c2 = replace(make_ctx(ctx.corpus, base, ctx.key_pem, ctx.cert_pem))
    m = inner(c2, d)
    if m is None:
        return None
    m.meta.cls = "m6(" + m.meta.cls + ")"
    m.meta.tags |= {"m6"} | (set() if ctx.signed else {"rewritten"})  # unsigned: a pikepdf save
    m.meta.params["perturbation"] = key
    return m


def mutate(
    ctx: Ctx, d: Draw, *, ops: Sequence[Op] = ALL_OPS, m6_percent: int = 25, depth: int = 1
) -> Mutant | None:
    """Apply ``depth`` operators in sequence (optionally under M6). None when nothing applies."""
    wrap6 = coin(d, m6_percent)
    cur: Mutant | None = None
    c = ctx
    for i in range(depth):
        op = choice(d, list(ops))
        try:
            m = m6_wrap(c, d, op) if wrap6 and i == 0 else op(c, d)
        except (pikepdf.PdfError, ValueError, KeyError, IndexError, AttributeError, zlib.error):
            m = None
        if m is None:
            continue
        if cur is not None and "tail" in cur.meta.tags and not m.data.endswith(cur.data[-16:]):
            # bytes appended after the tail (an incremental update) or a rewrite: no tail any more
            params = {k: v for k, v in cur.meta.params.items() if not k.endswith("tailExpectsBlock")}
            cur = Mutant(
                cur.data,
                replace(cur.meta, expects_block=False, min_signal_handling=None, params=params,
                        tags=cur.meta.tags - {"tail"}),
            )  # fmt: skip
        same_kind = cur is not None and m.meta.params.get("kind") == cur.meta.params.get("kind")
        # container and xref stream edits are re-encoded by any later edit that moves offsets or
        # rewrites an object stream ("fragile")
        fragile = cur is not None and "fragile" in cur.meta.tags
        if cur is not None and (
            (m.meta.params.get("kind") and same_kind) or {"resave", "restream"} & m.meta.tags or fragile
        ):
            # the later operator rewrote a stream of the same kind, or the whole file: the earlier
            # change may be gone
            # the earlier operators are marked dropped ("~"): their gap tags and params no longer apply
            params = {
                k if k.startswith("~") else "~" + k: v
                for k, v in cur.meta.params.items()
                if not k.endswith("addedSignatures")
            }
            gone = {t for t in cur.meta.tags if re.fullmatch(r"[RFC]\d+", t)}
            cls = "+".join(c if c.startswith("~") else "~" + c for c in cur.meta.cls.split("+"))
            cur = Mutant(
                cur.data,
                replace(
                    cur.meta,
                    cls=cls,
                    expects_block=False,
                    min_signal_handling=None,
                    params=params,
                    tags=cur.meta.tags - gone,
                ),
            )
        cur = m if cur is None else Mutant(m.data, cur.meta.merge(m.meta))
        if i + 1 < depth:
            try:
                c = make_ctx(ctx.corpus, cur.data, ctx.key_pem, ctx.cert_pem)
            except pikepdf.PdfError:
                break
    return cur
