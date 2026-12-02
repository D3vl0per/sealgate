# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
# ruff: noqa: PLR0911, PLR0912, PLR2004, PLC0415, E741, E731, RUF059, S112, B007, SIM118
"""Hardening facts, collected INSIDE the sandboxed worker (all untrusted parsing stays here).

Facts are value-free: hashes, sizes, counts, operator names, object ids.
  signatures  - ByteRange, signature slot size, CMS DER length, padding, CMS attribute OIDs
  resources   - every stream object: kind, raw SHA-256, sizes, image geometry
  fonts       - TrueType programs: family, per-glyph hashes, table hashes
  content     - content streams per page, decoded size, operator counts (pages and forms)
"""

import hashlib
import io
import itertools
import re
import zlib
from typing import Any

H = 32  # hex chars kept per hash (128 bits)

SUBSET = re.compile(r"^[A-Z]{1,6}\+")
BYTERANGE = re.compile(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]")


def _h(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()[:H]


def family(name: str) -> str:
    n = name[1:] if name.startswith("/") else name
    return "/" + SUBSET.sub("", n)


# ---------------------------------------------------------------- signatures
def _der_len(raw: bytes):
    if len(raw) < 2 or raw[0] != 0x30:
        return None
    l = raw[1]
    if l < 0x80:
        return 2 + l
    n = l & 0x7F
    if n == 0 or n > 4 or len(raw) < 2 + n:
        return None
    return 2 + n + int.from_bytes(raw[2 : 2 + n], "big")


def signature_facts(pdf, pk, data: bytes):
    out = []
    acro = pdf.Root.get("/AcroForm")
    fields = acro.get("/Fields", pk.Array()) if acro is not None else []
    for f in fields:
        if str(f.get("/FT", "")) != "/Sig":
            continue
        v = f.get("/V")
        rec = {"field": str(f.get("/T", "")), "hasValue": v is not None}
        if v is None:
            out.append(rec)
            continue
        br = [int(x) for x in v.get("/ByteRange", [])]
        rec["byteRange"] = br
        rec["subFilter"] = str(v.get("/SubFilter", ""))
        if len(br) == 4 and 0 <= br[0] + br[1] < br[2] <= len(data):
            slot = data[br[0] + br[1] : br[2]]
            rec["slotBytes"] = len(slot)
            well_formed = (
                slot[:1] == b"<" and slot[-1:] == b">" and re.fullmatch(rb"<[0-9A-Fa-f]*>", slot) is not None
            )
            rec["slotWellFormed"] = bool(well_formed)
            if well_formed:
                raw = bytes.fromhex(slot[1:-1].decode())
                der = _der_len(raw)
                rec["cmsCapacity"] = len(raw)
                rec["cmsDerBytes"] = der
                if der is not None and der <= len(raw):
                    pad = raw[der:]
                    rec["paddingBytes"] = len(pad)
                    rec["paddingNonZero"] = sum(1 for b in pad if b != 0)
                    rec.update(_cms_facts(raw[:der]))
        out.append(rec)
    return out


def _cms_facts(der: bytes):
    try:
        from asn1crypto import cms

        ci = cms.ContentInfo.load(der, strict=True)
        sd = ci["content"]
        sis = sd["signer_infos"]
        si = sis[0]
        ua = si["unsigned_attrs"]
        return {
            "cmsContentType": ci["content_type"].dotted,
            "cmsSignerInfos": len(sis),
            "cmsSignedAttrs": sorted(a["type"].dotted for a in si["signed_attrs"]),
            "cmsUnsignedAttrs": sorted(a["type"].dotted for a in ua) if ua.native else [],
            "cmsCertificates": len(sd["certificates"]) if sd["certificates"].native else 0,
            "cmsError": None,
        }
    except Exception as e:  # strict DER or structure failure
        return {"cmsError": type(e).__name__}


# ---------------------------------------------------------------- resources
def _classify(pdf, pk):
    """Map objgen -> kind for streams reachable through known roles."""
    kinds = {}
    for page in pdf.pages:
        c = page.obj.get("/Contents")
        for s in [c] if isinstance(c, pk.Stream) else list(c or []):
            kinds[s.objgen] = "content"
    for o in pdf.objects:
        if isinstance(o, pk.Dictionary) and o.get("/Type") == "/FontDescriptor":
            for k in ("/FontFile", "/FontFile2", "/FontFile3"):
                if k in o:
                    kinds[o[k].objgen] = "font" if k == "/FontFile2" else "font-other"
        if isinstance(o, pk.Dictionary) and "/ToUnicode" in o and isinstance(o.ToUnicode, pk.Stream):
            kinds[o.ToUnicode.objgen] = "cmap"
        if isinstance(o, pk.Dictionary) and isinstance(o.get("/CIDToGIDMap"), pk.Stream):
            kinds[o.CIDToGIDMap.objgen] = "cidmap"
    return kinds


def flate_trailing(raw: bytes):
    """True when bytes follow the end of the zlib data (invisible to decoders; hidden data or a
    parser differential); None when the stream does not inflate at all."""
    d = zlib.decompressobj()
    try:
        d.decompress(raw, 0)
    except zlib.error:
        return None
    return bool(d.unused_data) or not d.eof  # any byte after the zlib end counts


def flate_layer(raw: bytes, filters):
    """The zlib bytes under the stream's filter chain, plus whether bytes follow the end of the
    ASCII wrapper (data after '~>' or '>' is ignored by decoders: hidden data). None when the
    chain has no Flate layer this check understands."""
    import base64
    import binascii

    if filters == ["/FlateDecode"]:
        return raw, False
    if filters == ["/ASCII85Decode", "/FlateDecode"]:
        body, sep, rest = raw.partition(b"~>")
        try:
            return base64.a85decode(body.strip().removeprefix(b"<~"), ignorechars=b" \t\r\n\x0c"), bool(
                rest.strip()
            )
        except ValueError:
            return b"", True
    if filters == ["/ASCIIHexDecode", "/FlateDecode"]:
        body, _sep, rest = raw.partition(b">")
        hexd = bytes(c for c in body if c not in b" \t\r\n\x0c")
        try:
            return binascii.unhexlify(hexd + (b"0" if len(hexd) % 2 else b"")), bool(rest.strip())
        except (binascii.Error, ValueError):
            return b"", True
    return None, False


def flate_ratio(raw: bytes):
    """raw size / size of the same data recompressed at level 9: padding (empty stored blocks,
    filler) shows as a ratio far above what the issuer's encoder produces."""
    try:
        dec = zlib.decompress(raw)
    except zlib.error:
        return None
    return round(len(raw) / max(1, len(zlib.compress(dec, 9))), 3)


def jpeg_structure_ok(raw: bytes) -> bool:
    """JPEG marker walk: SOI, length-consistent segments, entropy data, EOI, nothing after EOI."""
    if raw[:2] != b"\xff\xd8":
        return False
    i, n = 2, len(raw)
    while i < n:
        if raw[i] != 0xFF:
            return False
        while i < n and raw[i] == 0xFF:
            i += 1
        if i >= n:
            return False
        marker = raw[i]
        i += 1
        if marker == 0xD9:  # EOI
            return not raw[i:].strip(b"\x00\r\n ")
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            continue
        if i + 2 > n:
            return False
        seg = int.from_bytes(raw[i : i + 2], "big")
        if seg < 2 or i + seg > n:
            return False
        i += seg
        if marker == 0xDA:  # SOS: entropy-coded data until the next real marker
            while i < n - 1:
                if raw[i] == 0xFF and raw[i + 1] not in (0x00,) and not (0xD0 <= raw[i + 1] <= 0xD7):
                    break
                i += 1
    return False


def reachable(pdf, pk):
    """objgens reachable from the trailer (Root, Info, ...), iteratively."""
    seen, stack = set(), [pdf.trailer]
    while stack:
        o = stack.pop()
        if isinstance(o, (pk.Dictionary, pk.Stream)):
            if o.is_indirect:
                if o.objgen in seen:
                    continue
                seen.add(o.objgen)
            for k in o.keys():
                stack.append(o[k])
        elif isinstance(o, pk.Array):
            for x in o:
                stack.append(x)
        elif isinstance(o, pk.Object) and getattr(o, "is_indirect", False):
            seen.add(o.objgen)
    return seen


def resource_facts(pdf, pk, referenced=None):
    roles = _classify(pdf, pk)
    referenced = referenced if referenced is not None else reachable(pdf, pk)
    out = []
    for o in pdf.objects:
        if not isinstance(o, pk.Stream):
            continue
        t, st = str(o.get("/Type", "")), str(o.get("/Subtype", ""))
        if t in ("/ObjStm", "/XRef"):
            # containers are accounted like any stream: count, size and whether
            # anything references them (a real container is never referenced)
            raw = o.read_raw_bytes()
            out.append(
                {
                    "obj": o.objgen[0],
                    "kind": "container",
                    "rawSha": _h(raw),
                    "rawBytes": len(raw),
                    "referenced": o.objgen in referenced,
                }
            )
            continue
        kind = roles.get(o.objgen)
        if kind is None:
            kind = {"/Image": "image", "/Form": "form"}.get(st) or (
                "metadata" if t == "/Metadata" else "other"
            )
        raw = o.read_raw_bytes()
        rec = {"obj": o.objgen[0], "kind": kind, "rawSha": _h(raw), "rawBytes": len(raw)}
        rec |= {"embedded": True} if t == "/EmbeddedFile" else {}  # for the inventory; no check reads it
        filt = o.get("/Filter")
        filters = (
            [str(x) for x in filt]
            if isinstance(filt, pk.Array)
            else ([str(filt)] if filt is not None else [])
        )
        rec["filters"] = filters
        inner, wrapper_tail = flate_layer(raw, filters)
        if inner is not None:
            rec["flateTrailing"] = bool(flate_trailing(inner)) or wrapper_tail
            rec["flateRatio"] = flate_ratio(inner)
        if filters == ["/DCTDecode"]:
            rec["jpegOk"] = jpeg_structure_ok(raw)
            rec["jpegSize"] = jpeg_size(raw)
        if kind == "image":
            cs = o.get("/ColorSpace")
            rec["profile"] = {
                "w": int(o.get("/Width", 0)),
                "h": int(o.get("/Height", 0)),
                "bpc": int(o.get("/BitsPerComponent", 0)),
                "cs": str(cs) if isinstance(cs, pk.Name) else "<complex>",
                "filter": str(o.get("/Filter", "")),
                "smask": "/SMask" in o,
            }
            if filters and filters[-1] in ("/DCTDecode", "/JPXDecode", "/JBIG2Decode", "/CCITTFaxDecode"):
                # image codecs are not decoded here (pikepdf does not, which made every DCT image a
                # false positive); geometry is checked against the JPEG frame header instead
                rec["decodedBytes"] = None
            else:
                try:
                    rec["decodedBytes"] = len(o.read_bytes())
                except Exception as e:
                    rec["decodeError"] = type(e).__name__
        if kind == "cmap":
            dec = o.read_bytes()
            rec["printable"] = all(32 <= b < 127 or b in b"\r\n\t" for b in dec)
        if kind == "cidmap":
            rec["decodedBytes"] = len(o.read_bytes())
        if kind == "form":
            # variable forms get the same sequence and size discipline as page content
            try:
                seq = [
                    ("INLINE_IMAGE" if isinstance(i, pk.ContentStreamInlineImage) else str(i.operator))
                    for i in pk.parse_content_stream(o)
                ]
                rec["formSequence"] = _h(" ".join(seq).encode())
                rec["decodedBytes"] = len(o.read_bytes())
            except Exception as e:
                rec["decodeError"] = type(e).__name__
        rec["dictBytes"] = len(o.stream_dict.unparse(resolved=True))
        out.append(rec)
    return out


def jpeg_size(raw: bytes):
    """(width, height) from the first SOFn frame header, or None."""
    i = 2
    while i + 9 < len(raw):
        if raw[i] != 0xFF:
            return None
        m = raw[i + 1]
        if m in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            return [int.from_bytes(raw[i + 7 : i + 9], "big"), int.from_bytes(raw[i + 5 : i + 7], "big")]
        i += 2 + int.from_bytes(raw[i + 2 : i + 4], "big")
    return None


def _kind_of(o, pk):
    t = o.get("/Type")
    st = o.get("/Subtype")
    if t is not None:
        return str(t)
    if st is not None:
        return "subtype:" + str(st)
    return "untyped"


def object_facts(pdf, pk, referenced):
    """Whole-file object accounting: every indirect object's kind and written size,
    and which objects nothing references."""
    kinds, unref = {}, []
    for o in pdf.objects:
        if o.objgen == (0, 0):
            continue
        is_stream = isinstance(o, pk.Stream)
        if isinstance(o, (pk.Dictionary, pk.Stream)):
            k = ("stream:" if is_stream else "dict:") + _kind_of(o, pk)
            if o.objgen == getattr(pdf.trailer.get("/Info"), "objgen", None):
                k = "dict:info"
            size = len((o.stream_dict if is_stream else o).unparse(resolved=True))
        else:
            k = "value:" + type(o).__name__
            size = len(o.unparse(resolved=True))
        e = kinds.setdefault(k, [0, 0])
        e[0] += 1
        e[1] = max(e[1], size)
        if o.objgen not in referenced:
            unref.append(k)
    return {"kinds": kinds, "count": sum(v[0] for v in kinds.values()), "unreferenced": sorted(unref)}


# ---------------------------------------------------------------- fonts
def glyph_hashes(tt):
    """Per glyph: flattened outline, flags, hinting program and horizontal metrics."""
    gl = tt["glyf"]
    hm = tt["hmtx"].metrics if "hmtx" in tt else {}
    out = []
    for name in tt.getGlyphOrder():
        g = gl[name]
        coords, ends, flags = g.getCoordinates(gl)
        prog = g.program.getBytecode() if getattr(g, "program", None) is not None else b""
        out.append(_h(repr((list(coords), list(ends), bytes(flags), hm.get(name))).encode() + prog))
    return out


def font_facts(pdf, pk):
    from fontTools.ttLib import TTFont

    out = []
    for o in pdf.objects:
        if not (isinstance(o, pk.Dictionary) and o.get("/Type") == "/FontDescriptor" and "/FontFile2" in o):
            continue
        rec = {"obj": o.FontFile2.objgen[0], "family": family(str(o.get("/FontName", "/?")))}
        try:
            tt: Any = TTFont(io.BytesIO(o.FontFile2.read_bytes()), lazy=False)
            rec["tables"] = sorted(t.strip() for t in tt.keys() if t != "GlyphOrder")
            rec["glyphs"] = glyph_hashes(tt)
            rec["tableSha"] = {
                t.strip(): _h(tt.reader[t])
                for t in tt.reader.keys()
                if t not in ("glyf", "loca", "hmtx", "head")
            }
            rec["tableBytes"] = {t.strip(): len(tt.reader[t]) for t in tt.reader.keys()}
            raw_font = o.FontFile2.read_bytes()
            tables = [(tt.reader.tables[t].offset, tt.reader.tables[t].length) for t in tt.reader.keys()]
            covered = 12 + 16 * len(tables) + sum((ln + 3) & ~3 for _, ln in tables)
            rec["sfntUnaccounted"] = max(0, len(raw_font) - covered)  # bytes no table owns
            if "loca" in tt and "glyf" in tt.reader:
                loca = list(tt["loca"])
                rec["locaOk"] = (
                    all(a <= b for a, b in itertools.pairwise(loca))
                    and loca[-1] <= len(tt.reader["glyf"])
                    and loca[0] == 0
                )
        except Exception as e:
            rec["error"] = type(e).__name__
        out.append(rec)
    return out


def glyph_bindings(pdf, pk):
    """Glyph shape -> character, from each font's ToUnicode map and its CID/code -> glyph mapping.
    Returns {family: [[glyph-hash, text], ...]}."""
    from fontTools.ttLib import TTFont
    from pdfminer.cmapdb import CMapParser, FileUnicodeMap

    out = {}
    for o in pdf.objects:
        if not (
            isinstance(o, pk.Dictionary)
            and o.get("/Type") == "/Font"
            and isinstance(o.get("/ToUnicode"), pk.Stream)
        ):
            continue
        desc, gidmap = None, None
        if o.get("/Subtype") == "/Type0":
            df = o.DescendantFonts[0]
            desc = df.get("/FontDescriptor")
            m = df.get("/CIDToGIDMap")
            if isinstance(m, pk.Stream):
                b = m.read_bytes()
                gidmap = lambda cid, b=b: (
                    int.from_bytes(b[2 * cid : 2 * cid + 2], "big") if 2 * cid + 2 <= len(b) else 0
                )
            else:
                gidmap = lambda cid: cid  # /Identity
        else:
            desc = o.get("/FontDescriptor")
        if desc is None or "/FontFile2" not in desc:
            continue
        try:
            tt: Any = TTFont(io.BytesIO(desc.FontFile2.read_bytes()), lazy=False)
            hashes = glyph_hashes(tt)
        except Exception:
            continue  # an unparseable font program is reported as FONT_ERROR by font_facts
        if gidmap is None:  # simple TrueType: code -> glyph through the font's own cmap, else identity
            cmap = None
            if "cmap" in tt:
                for sub in tt["cmap"].tables:
                    if (sub.platformID, sub.platEncID) in ((3, 0), (1, 0), (3, 1)):
                        cmap = sub.cmap
                        break
            order = tt.getGlyphOrder()
            gidmap = lambda code, cmap=cmap, order=order: (
                order.index(cmap[code]) if cmap and code in cmap else (code if not cmap else 0)
            )
        umap = FileUnicodeMap()
        try:
            CMapParser(umap, io.BytesIO(o.ToUnicode.read_bytes())).run()
        except Exception:
            continue  # a broken ToUnicode map is reported by the cmap resource check
        pairs = []
        for code, text in umap.cid2unichr.items():
            gid = gidmap(code)
            if 0 < gid < len(hashes):
                pairs.append([hashes[gid], text])
        out.setdefault(family(str(desc.get("/FontName", "/?"))), []).extend(pairs)
    return out


def reference_glyphs(path):
    from fontTools.ttLib import TTFont

    tt: Any = TTFont(path)
    return glyph_hashes(tt), {
        t.strip(): _h(tt.reader[t]) for t in tt.reader.keys() if t in ("fpgm", "prep", "cvt ")
    }


# ---------------------------------------------------------------- content
SHOW_OPS = {"Tj", "TJ", "'", '"'}


def _mul(m, n):
    """3x3 affine product m x n for PDF matrices [a b c d e f]."""
    a, b, c, d, e, f = m
    A, B, C, D, E, F = n
    return [a * A + b * C, a * B + b * D, c * A + d * C, c * B + d * D, e * A + f * C + E, e * B + f * D + F]


def _num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return 0.0


def field_marks(instructions, rects, margin=2.0):
    """For each instruction: True when it belongs to a text block (BT..ET) that starts showing text
    inside a field rectangle. Those instructions carry field values (or their layout) and must never
    be pinned by hash. Tracks the CTM (cm, q/Q) and the text matrices (Tm, Td, TD, T*, ' and ")."""
    marks = [False] * len(instructions)
    if not rects:
        return marks
    I = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    ctm, stack = list(I), []
    tm = tlm = list(I)
    leading = 0.0
    block_start, block_field = None, False

    def inside(x, y):
        return any(
            r[0] - margin <= x <= r[0] + r[2] + margin and r[1] - margin <= y <= r[1] + r[3] + margin
            for r in rects
        )

    for i, (op, operands) in enumerate(instructions):
        if op == "q":
            stack.append(list(ctm))
        elif op == "Q":
            ctm = stack.pop() if stack else list(I)
        elif op == "cm" and len(operands) == 6:
            ctm = _mul([_num(x) for x in operands], ctm)
        elif op == "BT":
            tm = tlm = list(I)
            block_start, block_field = i, False
        elif op == "ET":
            if block_start is not None and block_field:
                for j in range(block_start, i + 1):
                    marks[j] = True
            block_start, block_field = None, False
        elif op == "Tm" and len(operands) == 6:
            tm = tlm = [_num(x) for x in operands]
        elif op in ("Td", "TD") and len(operands) == 2:
            tx, ty = _num(operands[0]), _num(operands[1])
            if op == "TD":
                leading = -ty
            tm = tlm = _mul([1, 0, 0, 1, tx, ty], tlm)
        elif op == "TL" and operands:
            leading = _num(operands[0])
        elif op == "T*":
            tm = tlm = _mul([1, 0, 0, 1, 0, -leading], tlm)
        if op in ("'", '"'):
            tm = tlm = _mul([1, 0, 0, 1, 0, -leading], tlm)
        if op in SHOW_OPS:
            x, y = _mul(tm, ctm)[4:6]
            if inside(x, y):
                block_field = True
                if block_start is None:  # text shown outside BT..ET: mark the instruction itself
                    marks[i] = True
    return marks


def content_facts(pdf, pk, rects=None):
    """Operator counts (pages and forms) plus the page instruction template.

    `sequence` hashes the operator sequence of all pages; `instructions` holds, per
    instruction in order: a short hash and the byte length of the instruction as written back
    by pikepdf (operands + operator), and whether it belongs to a text block in a field area.
    Field-area instructions are never pinned (they carry field values).
    """
    ops = {}
    pages = []
    seq = []
    instr = []
    canon = [0]

    def count(target, record):
        parsed = []
        for ins in pk.parse_content_stream(target):
            inline = isinstance(ins, pk.ContentStreamInlineImage)
            op = "INLINE_IMAGE" if inline else str(ins.operator)
            ops[op] = ops.get(op, 0) + 1
            if record:
                seq.append(op)
                b = pk.unparse_content_stream([ins])
                parsed.append((op, [] if inline else list(ins.operands), b))
        if record:
            marks = field_marks([(op, operands) for op, operands, _ in parsed], rects or [])
            for (op, _, b), mark in zip(parsed, marks, strict=False):
                instr.append([hashlib.sha256(b).hexdigest()[:32], len(b), mark])
            canon[0] += sum(len(b) + 1 for _, _, b in parsed)

    for page in pdf.pages:
        c = page.obj.get("/Contents")
        streams = [c] if isinstance(c, pk.Stream) else list(c or [])
        pages.append({"streams": len(streams), "decodedBytes": sum(len(s.read_bytes()) for s in streams)})
        count(page, True)
    for o in pdf.objects:
        if isinstance(o, pk.Stream) and o.get("/Subtype") == "/Form":
            count(o, False)
    decoded = sum(p["decodedBytes"] for p in pages)
    return {
        "pages": pages,
        "ops": ops,
        "sequence": _h(" ".join(seq).encode()),
        "instructions": instr,
        "fieldInstructions": sum(1 for x in instr if x[2]),
        "canonicalBytes": canon[0],
        "nonInstructionRatio": round(decoded / max(1, canon[0]), 4),
    }


def info_keys(pdf: Any, pk: Any) -> list[str]:
    """Names of the keys in the document information dictionary (never the values)."""
    info = pdf.trailer.get("/Info")
    return sorted(str(k) for k in info.keys()) if isinstance(info, pk.Dictionary) else []


def collect(pdf: Any, pk: Any, data: bytes, rects: list[list[float]] | None = None) -> dict[str, Any]:
    referenced = reachable(pdf, pk)
    return {
        "infoKeys": info_keys(pdf, pk),
        "fileBytes": len(data),
        "signatures": signature_facts(pdf, pk, data),
        "resources": resource_facts(pdf, pk, referenced),
        "objects": object_facts(pdf, pk, referenced),
        "fonts": font_facts(pdf, pk),
        "glyphBindings": glyph_bindings(pdf, pk),
        "content": content_facts(pdf, pk, rects),
    }
