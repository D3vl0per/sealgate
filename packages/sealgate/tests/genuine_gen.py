# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Genuine documents from producers other than ReportLab, for false positive checks and as
attack bases: a Type0 font subset by fontTools.subset (cmap formats 4 and 12, post format 2),
simple TrueType fonts with /WinAnsiEncoding (the euro sign at 0x80) and with /Differences, a
page that switches fonts inside q ... Q, a symbol font with a (3,0) cmap, and a page with a
per-document inline image. Each generator takes a seed and returns the PDF bytes."""

from __future__ import annotations

import hashlib
import io
import random
import string
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pikepdf
from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.ttLib.tables._c_m_a_p import cmap_format_4
from sealgate.tools import fixtures

REGULAR = fixtures.find_font()
BOLD = REGULAR.with_name("DejaVuSans-Bold.ttf")

WORDS = ["ALPHA", "BRAVO", "DELTA", "GAMMA", "KAPPA", "OMEGA", "SIGMA", "THETA"]
ACCENTED = ["Łódź", "Forêt", "Müller", "Garçon", "Señor", "Ørsted"]


def _rng(seed: int) -> random.Random:
    return random.Random(seed)  # noqa: S311 (test data)


def _values(seed: int) -> list[str]:
    """Same-length values: the checks here are about fonts and structure, not field budgets."""
    r = _rng(seed)
    return [
        f"{r.choice(WORDS)} {r.randrange(10000, 99999)}",
        f"No. {r.randrange(100000, 999999)}",
        r.choice(ACCENTED),
    ]


def subset_font(path: Path, text: str, *, hinting: bool = True) -> Any:
    """fontTools.subset with glyph names kept (post format 2), as a fontTools producer does."""
    o = subset.Options()
    o.glyph_names = True
    o.hinting = hinting
    o.notdef_outline = True
    s = subset.Subsetter(o)
    s.populate(text=text)
    tt: Any = TTFont(str(path))
    s.subset(tt)
    return tt


def _ttf(data: bytes) -> Any:
    return TTFont(io.BytesIO(data))


def _bytes(tt: Any) -> bytes:
    b = io.BytesIO()
    tt.save(b)
    return b.getvalue()


def _tag(data: bytes) -> str:
    return "".join(chr(65 + b % 26) for b in hashlib.sha256(data).digest()[:6])


def _descriptor(pdf: Any, tt: Any, data: bytes, name: str, flags: int) -> Any:
    head, hhea = tt["head"], tt["hhea"]
    scale = 1000 / head.unitsPerEm
    return pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.FontDescriptor,
            FontName=pikepdf.Name("/" + name),
            Flags=flags,
            FontBBox=[round(v * scale) for v in (head.xMin, head.yMin, head.xMax, head.yMax)],
            ItalicAngle=0,
            Ascent=round(hhea.ascent * scale),
            Descent=round(hhea.descent * scale),
            CapHeight=round(hhea.ascent * scale),
            StemV=80,
            FontFile2=pdf.make_stream(
                zlib.compress(data, 6), Filter=pikepdf.Name.FlateDecode, Length1=len(data)
            ),
        )
    )


def _tounicode(pairs: dict[int, str], width: int) -> bytes:
    lines = [
        b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo <<\n"
        b"/Registry (Adobe)\n/Ordering (UCS)\n/Supplement 0\n>> def\n/CMapName /Adobe-Identity-UCS def\n"
        b"/CMapType 2 def\n1 begincodespacerange\n"
        + (b"<0000> <FFFF>\n" if width == 2 else b"<00> <FF>\n")
        + b"endcodespacerange\n"
    ]
    items = sorted(pairs.items())
    for i in range(0, len(items), 100):
        chunk = items[i : i + 100]
        lines.append(b"%d beginbfchar\n" % len(chunk))
        for code, text in chunk:
            u = text.encode("utf-16-be").hex().upper().encode()
            lines.append(b"<%s> <%s>\n" % (b"%0*X" % (2 * width, code), u))
        lines.append(b"endbfchar\n")
    lines.append(b"endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n")
    return b"".join(lines)


def type0_font(
    pdf: Any, path: Path, text: str, *, hinting: bool = True, edit: Callable[[Any], None] | None = None
) -> tuple[Any, dict[str, int]]:
    """A Type0 font (Identity-H, CIDToGIDMap /Identity) over a fontTools subset: returns the
    font dictionary and character -> glyph id."""
    tt = subset_font(path, text, hinting=hinting)
    if edit is not None:  # an attack base: change the program before it is embedded
        edit(tt)
    data = _bytes(tt)
    tt = _ttf(data)
    cmap = tt.getBestCmap()
    gid = {c: tt.getGlyphID(cmap[ord(c)]) for c in set(text) if ord(c) in cmap}
    name = _tag(data) + "+" + ("DejaVuSans-Bold" if "Bold" in path.name else "DejaVuSans")
    scale = 1000 / tt["head"].unitsPerEm
    widths: list[Any] = []
    for g in sorted(set(gid.values())):
        widths += [g, [round(tt["hmtx"][tt.getGlyphName(g)][0] * scale)]]
    cid = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Font,
            Subtype=pikepdf.Name.CIDFontType2,
            BaseFont=pikepdf.Name("/" + name),
            CIDSystemInfo=pikepdf.Dictionary(
                Registry=pikepdf.String("Adobe"), Ordering=pikepdf.String("Identity"), Supplement=0
            ),
            FontDescriptor=_descriptor(pdf, tt, data, name, 32),
            W=widths,
            CIDToGIDMap=pikepdf.Name.Identity,
        )
    )
    font = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Font,
            Subtype=pikepdf.Name.Type0,
            BaseFont=pikepdf.Name("/" + name),
            Encoding=pikepdf.Name("/Identity-H"),
            DescendantFonts=[cid],
            ToUnicode=pdf.make_stream(_tounicode({g: c for c, g in gid.items()}, 2)),
        )
    )
    return font, gid


def _page(pdf: Any, content: bytes, fonts: dict[str, Any]) -> None:
    pdf.add_blank_page(page_size=(595, 842))
    page = pdf.pages[-1]
    page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary({"/" + k: v for k, v in fonts.items()}))
    page.Contents = pdf.make_stream(content)


def _save(pdf: Any) -> bytes:
    out = io.BytesIO()
    pdf.save(out, deterministic_id=True, compress_streams=True)
    return out.getvalue()


def _hex(gid: dict[str, int], s: str) -> bytes:
    return b"<" + "".join(f"{gid[c]:04X}" for c in s).encode() + b">"


FIXED = "Inspection report  Page 1 of 1"


def type0_doc(seed: int, edit: Callable[[Any], None] | None = None) -> bytes:
    """One Type0 font subset by fontTools.subset (`edit` changes the program first)."""
    vals = _values(seed)
    pdf = pikepdf.new()
    font, gid = type0_font(pdf, REGULAR, FIXED + "".join(vals), edit=edit)
    body = b"BT /F1 14 Tf 72 780 Td " + _hex(gid, FIXED) + b" Tj ET\n"
    for i, v in enumerate(vals):
        body += b"BT /F1 11 Tf 72 %d Td %s Tj ET\n" % (740 - 20 * i, _hex(gid, v))
    _page(pdf, body, {"F1": font})
    return _save(pdf)


def multifont_doc(seed: int) -> bytes:
    """Two fonts; the second is set inside q ... Q, and the first draws again after Q without
    another Tf (the font is graphics state)."""
    vals = _values(seed)
    pdf = pikepdf.new()
    f1, g1 = type0_font(pdf, REGULAR, FIXED + vals[0] + vals[2])
    f2, g2 = type0_font(pdf, BOLD, vals[1])
    body = (
        b"BT /F1 12 Tf 72 780 Td " + _hex(g1, FIXED) + b" Tj ET\n"
        b"q BT /F2 12 Tf 72 760 Td " + _hex(g2, vals[1]) + b" Tj ET Q\n"
        b"BT 72 740 Td " + _hex(g1, vals[0]) + b" Tj ET\n"
        b"BT 72 720 Td " + _hex(g1, vals[2]) + b" Tj ET\n"
    )
    _page(pdf, body, {"F1": f1, "F2": f2})
    return _save(pdf)


def _simple_font(pdf: Any, tt: Any, data: bytes, codes: dict[int, str], encoding: Any) -> Any:
    """A simple TrueType font over the codes used (FirstChar..LastChar, widths through the
    encoding's characters)."""
    cmap = tt.getBestCmap() or {}
    scale = 1000 / tt["head"].unitsPerEm
    first, last = min(codes), max(codes)
    widths = []
    for c in range(first, last + 1):
        ch = codes.get(c)
        g = cmap.get(ord(ch)) if ch else None
        widths.append(round(tt["hmtx"][g][0] * scale) if g else 0)
    name = _tag(data) + "+DejaVuSans"
    d = pikepdf.Dictionary(
        Type=pikepdf.Name.Font,
        Subtype=pikepdf.Name.TrueType,
        BaseFont=pikepdf.Name("/" + name),
        FirstChar=first,
        LastChar=last,
        Widths=widths,
        FontDescriptor=_descriptor(pdf, tt, data, name, 32),
    )
    if encoding is not None:
        d.Encoding = encoding
    return pdf.make_indirect(d)


def winansi_doc(seed: int) -> bytes:
    """A simple TrueType font with /WinAnsiEncoding; the text has the euro sign (0x80)."""
    r = _rng(seed)
    vals = [f"Total {r.randrange(1000, 9999)},{r.randrange(10, 99)} €", f"Ref {r.choice(WORDS)}", "Forêt"]
    text = FIXED + "".join(vals)
    tt = subset_font(REGULAR, text)
    data = _bytes(tt)
    tt = _ttf(data)
    codes = {b: ch for ch in set(text) for b in ch.encode("cp1252")}
    pdf = pikepdf.new()
    font = _simple_font(pdf, tt, data, codes, pikepdf.Name.WinAnsiEncoding)

    def s(t: str) -> bytes:
        return pikepdf.String(t.encode("cp1252")).unparse()

    body = b"BT /F1 12 Tf 72 780 Td " + s(FIXED) + b" Tj ET\n"
    for i, v in enumerate(vals):
        body += b"BT /F1 11 Tf 72 %d Td %s Tj ET\n" % (740 - 20 * i, s(v))
    _page(pdf, body, {"F1": font})
    return _save(pdf)


DIFF = {128: ("Lslash", "Ł"), 129: ("lslash", "ł"), 130: ("zacute", "ź"), 131: ("nacute", "ń")}


def differences_doc(seed: int) -> bytes:
    """A simple TrueType font with /Differences over /WinAnsiEncoding, and a ToUnicode map."""
    r = _rng(seed)
    vals = [f"Nr {r.randrange(10000, 99999)}", "Łódź Gdańsk", r.choice(WORDS)]
    text = FIXED + "".join(vals)
    tt = subset_font(REGULAR, text)
    data = _bytes(tt)
    tt = _ttf(data)
    back = {ch: c for c, (_, ch) in DIFF.items()}

    def enc(t: str) -> bytes:
        return bytes(back[ch] if ch in back else ch.encode("cp1252")[0] for ch in t)

    codes = {b: ch for ch in set(text) for b in enc(ch)}
    encoding = pikepdf.Dictionary(
        Type=pikepdf.Name.Encoding,
        BaseEncoding=pikepdf.Name.WinAnsiEncoding,
        Differences=[128, *(pikepdf.Name("/" + n) for n, _ in DIFF.values())],
    )
    pdf = pikepdf.new()
    font = _simple_font(pdf, tt, data, codes, encoding)
    font.ToUnicode = pdf.make_stream(_tounicode(codes, 1))
    body = b"BT /F1 12 Tf 72 780 Td " + pikepdf.String(enc(FIXED)).unparse() + b" Tj ET\n"
    for i, v in enumerate(vals):
        body += b"BT /F1 11 Tf 72 %d Td %s Tj ET\n" % (740 - 20 * i, pikepdf.String(enc(v)).unparse())
    _page(pdf, body, {"F1": font})
    return _save(pdf)


def symbol_doc(seed: int) -> bytes:
    """A symbolic simple TrueType font with only a (3,0) cmap at 0xF000 + code, no /Encoding."""
    vals = _values(seed)[:2]
    text = FIXED + "".join(vals)
    tt = subset_font(REGULAR, text)
    cmap = tt.getBestCmap()
    sub = cmap_format_4(4)
    sub.platformID, sub.platEncID, sub.language = 3, 0, 0
    sub.cmap = {0xF000 + ord(ch): cmap[ord(ch)] for ch in set(text)}
    tt["cmap"].tables = [sub]
    data = _bytes(tt)
    tt = _ttf(data)
    pdf = pikepdf.new()
    codes = {ord(ch): ch for ch in set(text)}
    scale = 1000 / tt["head"].unitsPerEm
    first, last = min(codes), max(codes)
    widths = [
        round(tt["hmtx"][sub.cmap[0xF000 + c]][0] * scale) if c in codes else 0
        for c in range(first, last + 1)
    ]
    name = _tag(data) + "+DejaVuSans"
    font = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Font,
            Subtype=pikepdf.Name.TrueType,
            BaseFont=pikepdf.Name("/" + name),
            FirstChar=first,
            LastChar=last,
            Widths=widths,
            FontDescriptor=_descriptor(pdf, tt, data, name, 4),
        )
    )
    body = b"BT /F1 12 Tf 72 780 Td " + pikepdf.String(FIXED).unparse() + b" Tj ET\n"
    for i, v in enumerate(vals):
        body += b"BT /F1 11 Tf 72 %d Td %s Tj ET\n" % (740 - 20 * i, pikepdf.String(v).unparse())
    _page(pdf, body, {"F1": font})
    return _save(pdf)


def inline_doc(seed: int) -> bytes:
    """A page with a per-document inline image (an 8x8 grey stamp, Flate level 6)."""
    r = _rng(seed)
    pixels = bytes(r.choice((0, 255)) for _ in range(64))
    vals = _values(seed)
    pdf = pikepdf.new()
    font, gid = type0_font(pdf, REGULAR, FIXED + "".join(vals))
    body = b"BT /F1 14 Tf 72 780 Td " + _hex(gid, FIXED) + b" Tj ET\n"
    for i, v in enumerate(vals):
        body += b"BT /F1 11 Tf 72 %d Td %s Tj ET\n" % (740 - 20 * i, _hex(gid, v))
    body += (
        b"q 40 0 0 40 480 760 cm\nBI /W 8 /H 8 /BPC 8 /CS /G /F /Fl ID "
        + zlib.compress(pixels, 6)
        + b"\nEI\nQ\n"
    )
    _page(pdf, body, {"F1": font})
    return _save(pdf)


GENERATORS = {
    "type0-fonttools": type0_doc,
    "winansi-euro": winansi_doc,
    "differences": differences_doc,
    "q-Q-font-switch": multifont_doc,
    "symbol-3-0": symbol_doc,
    "inline-image": inline_doc,
}


def glyph_scan_docs(path: Path, per_doc: int = 400) -> list[bytes]:
    """Documents that together draw every character the font's cmap maps, per_doc to a page,
    each with its own fontTools subset (the whole glyph set through the glyph checks)."""
    full: Any = TTFont(str(path))
    chars = sorted(
        chr(c) for c in full.getBestCmap() if c > 0x20 and chr(c) not in string.whitespace and c < 0xD800
    )
    out = []
    for i in range(0, len(chars), per_doc):
        chunk = "".join(chars[i : i + per_doc])
        pdf = pikepdf.new()
        font, gid = type0_font(pdf, path, chunk)
        drawn = [c for c in chunk if c in gid]
        body = b"".join(
            b"BT /F1 9 Tf 40 %d Td %s Tj ET\n" % (800 - 12 * (j // 40), _hex(gid, "".join(drawn[j : j + 40])))
            for j in range(0, len(drawn), 40)
        )
        _page(pdf, body, {"F1": font})
        out.append(_save(pdf))
    return out
