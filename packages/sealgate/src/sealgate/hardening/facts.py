# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
# ruff: noqa: PLR0911, PLR0912, PLR2004, PLC0415, E741, E731, RUF059, SIM118
"""Hardening facts, collected INSIDE the sandboxed worker (all untrusted parsing stays here).

Facts are value-free: hashes, sizes, counts, operator names, object ids.
  signatures  - ByteRange, signature slot size, CMS DER length, padding, CMS attribute OIDs
  resources   - every stream object: kind, raw SHA-256, sizes, image geometry
  fonts       - TrueType programs: family, per-glyph hashes, table hashes
  content     - content streams per page, decoded size, operator counts (pages and forms)
"""

import copy
import datetime
import hashlib
import io
import itertools
import math
import re
import struct
import time
import unicodedata
import zlib
from collections import Counter
from fractions import Fraction
from typing import Any, cast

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


MAX_FIELD_DEPTH = 32
MAX_FIELDS = 5000


class FieldTreeTooLarge(Exception):
    """The field tree is deeper or larger than the walk follows; reported, never skipped."""


def _array(v, pk) -> list:
    """The items of an array; any other type (a hostile /Fields, /Kids or /Annots) is empty."""
    return list(v) if isinstance(v, pk.Array) else []


def signature_fields(acro, pk):
    """Terminal signature fields of the AcroForm field tree: (full name, value or None).
    See `form_fields`."""
    return _field_walk(acro, pk, set())


_FIELD_KEYS = ("/T", "/Kids", "/FT", "/V")


def form_fields(acro, pk, seen):
    """Terminal fields of the AcroForm field tree: (full name, /FT or None, /V or None).

    Fields nest through /Kids; /FT and /V are inherited from the parent (PDF 32000-1, 12.7.3.1).
    A kid with any of /T, /Kids, /FT or /V is a field of its own (a kid without /T but with
    /FT /Sig and /V is still a signature to a reader); a kid with none of them is a widget of
    its parent. The walk is iterative and bounded by depth and by the number of dictionaries
    visited, direct or indirect; past a bound it raises FieldTreeTooLarge instead of
    returning part of the tree. `seen` collects the indirect nodes and widgets visited."""
    out, nodes = [], 0
    stack = [(f, "", None, None, 0) for f in reversed(_array(acro.get("/Fields"), pk))]
    while stack:
        f, prefix, ft, val, depth = stack.pop()
        if not isinstance(f, pk.Dictionary):
            continue
        nodes += 1
        if depth > MAX_FIELD_DEPTH or nodes > MAX_FIELDS:
            raise FieldTreeTooLarge
        if f.is_indirect:
            if f.objgen in seen:
                continue
            seen.add(f.objgen)
        name = str(f.get("/T", ""))
        full = f"{prefix}.{name}" if prefix and name else (prefix or name)
        ft = f.get("/FT", ft)
        val = f.get("/V", val)
        kids = [k for k in _array(f.get("/Kids"), pk) if isinstance(k, pk.Dictionary)]
        field_kids = [k for k in kids if any(key in k for key in _FIELD_KEYS)]
        if field_kids:
            stack.extend((k, full, ft, val, depth + 1) for k in reversed(field_kids))
        else:
            seen.update(k.objgen for k in kids if k.is_indirect)
            out.append((full, ft, val))
    return out


def _field_walk(acro, pk, seen):
    return [
        (name, val) for name, ft, val in form_fields(acro, pk, seen) if ft is not None and str(ft) == "/Sig"
    ]


def _widget_fields(pdf, pk, seen):
    """/Sig widgets in the page /Annots that the field tree does not reach: a reader that
    walks the pages still shows them as signatures."""
    out, nodes = [], 0
    for page in pdf.pages:
        for w in _array(page.obj.get("/Annots"), pk):
            if not isinstance(w, pk.Dictionary) or (w.is_indirect and w.objgen in seen):
                continue
            # walk up to the root field for the full name and inherited keys; a parent that
            # the field tree already visited does not make the widget visited (a widget can
            # name a parent whose /Kids leave it out)
            node, names, ft, val, depth, chain = w, [], None, None, 0, set()
            while isinstance(node, pk.Dictionary):
                nodes += 1
                if depth > MAX_FIELD_DEPTH or nodes > MAX_FIELDS:
                    raise FieldTreeTooLarge
                if node.is_indirect:
                    if node.objgen in chain:
                        raise FieldTreeTooLarge  # a /Parent cycle
                    chain.add(node.objgen)
                ft = ft if ft is not None else node.get("/FT")
                val = val if val is not None else node.get("/V")
                if "/T" in node:
                    names.append(str(node.get("/T")))
                node, depth = node.get("/Parent"), depth + 1
            if ft is not None and str(ft) == "/Sig":
                if w.is_indirect:
                    seen.add(w.objgen)
                out.append((".".join(reversed(names)), val))
    return out


def signature_facts(pdf, pk, data: bytes):
    out = []
    acro = pdf.Root.get("/AcroForm")
    seen: set = set()
    fields = _field_walk(acro, pk, seen) if isinstance(acro, pk.Dictionary) else []
    fields += _widget_fields(pdf, pk, seen)
    for name, v in fields:
        rec = {"field": name, "hasValue": v is not None}
        if not isinstance(v, pk.Dictionary):
            out.append(rec)
            continue
        br = _ints(v.get("/ByteRange"), pk)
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
                    signed = data[br[0] : br[0] + br[1]] + data[br[2] : br[2] + br[3]]
                    rec.update(_cms_facts(raw[:der], signed))
        out.append(rec)
    return out


_DERIVED_ATTRS = {"1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4", "1.2.840.113549.1.9.5"}


def _signed_attr_facts(si, ci, signed: bytes | None) -> dict[str, Any]:
    """Signed attributes: content type and message digest derived (the encapsulated type, the
    digest of the signed bytes), signing time as seconds (bounded like dates), every other
    attribute by a hash of its DER value (pinned when the samples agree)."""
    out: dict[str, Any] = {"cmsAttrValues": {}, "cmsAttrsDerivedOff": 0}
    if not si["signed_attrs"].native:
        return out
    econtent = ci["content"]["encap_content_info"]["content_type"].dotted
    for a in si["signed_attrs"]:
        oid = a["type"].dotted
        vals = a["values"]
        if oid == "1.2.840.113549.1.9.3":  # contentType
            out["cmsAttrsDerivedOff"] += vals[0].dotted != econtent
        elif oid == "1.2.840.113549.1.9.4":  # messageDigest
            if signed is not None:
                alg = si["digest_algorithm"]["algorithm"].native
                try:
                    want = hashlib.new(alg, signed).digest()
                except (ValueError, TypeError):
                    want = None
                out["cmsAttrsDerivedOff"] += want is not None and vals[0].native != want
        elif oid == "1.2.840.113549.1.9.5":  # signingTime
            t = vals[0].native
            out["cmsSigningTime"] = int(t.timestamp()) if hasattr(t, "timestamp") else None
        else:
            out["cmsAttrValues"][oid] = hashlib.sha256(vals.dump()).hexdigest()[:32]
    return out


def _cms_facts(der: bytes, signed: bytes | None = None):
    try:
        from asn1crypto import cms

        ci = cms.ContentInfo.load(der, strict=True)
        sd = ci["content"]
        sis = sd["signer_infos"]
        si = sis[0]
        ua = si["unsigned_attrs"]
        certs = list(sd["certificates"]) if sd["certificates"].native else []
        sid = si["sid"]
        signer = None
        if sid.name == "issuer_and_serial_number":
            want = (sid.chosen["issuer"].dump(), sid.chosen["serial_number"].native)
            for i, c in enumerate(certs):
                tbs = c.chosen["tbs_certificate"]
                if (tbs["issuer"].dump(), tbs["serial_number"].native) == want:
                    signer = i
        elif sid.name == "subject_key_identifier":  # the certificate's SKI extension, else its key hash
            ski = sid.chosen.native
            for i, c in enumerate(certs):
                if c.name != "certificate":
                    continue
                if ski in (c.chosen.key_identifier, c.chosen.public_key.sha1):
                    signer = i
        crls = list(sd["crls"]) if sd["crls"].native else []
        return {
            # the signer certificate may rotate: bounded by size; the others (the chain) pinned
            "cmsSignerCertBytes": len(certs[signer].dump()) if signer is not None else None,
            "cmsSignerCertSha": hashlib.sha256(certs[signer].dump()).hexdigest()[:32]
            if signer is not None
            else None,
            "cmsChainSha": sorted(
                hashlib.sha256(c.dump()).hexdigest()[:32] for i, c in enumerate(certs) if i != signer
            ),
            "cmsCertBytes": sorted(len(c.dump()) for c in certs),
            "cmsCrls": len(crls),
            "cmsCrlBytes": sum(len(c.dump()) for c in crls),
            "cmsContentType": ci["content_type"].dotted,
            "cmsSignerInfos": len(sis),
            "cmsSignedAttrs": sorted(a["type"].dotted for a in si["signed_attrs"]),
            "cmsUnsignedAttrs": sorted(a["type"].dotted for a in ua) if ua.native else [],
            "cmsCertificates": len(sd["certificates"]) if sd["certificates"].native else 0,
            "cmsError": None,
        } | _signed_attr_facts(si, ci, signed)
    except Exception as e:  # strict DER or structure failure
        return {"cmsError": type(e).__name__}


# ---------------------------------------------------------------- resources
FONT_SUBTYPES = frozenset(
    {"/Type0", "/Type1", "/MMType1", "/Type3", "/TrueType", "/CIDFontType0", "/CIDFontType2"}
)


def is_font(o) -> bool:
    """A font dictionary: /Type /Font, or a font subtype with a /BaseFont."""
    return o.get("/Type") == "/Font" or (o.get("/Subtype") in FONT_SUBTYPES and "/BaseFont" in o)


def font_descriptors(pdf, pk) -> list:
    """Font descriptors found by structure, not by /Type (which the format makes optional):
    every dictionary a font names as /FontDescriptor, and every dictionary with /FontName and
    /Flags."""
    out, seen = [], set()

    def add(d) -> None:
        if isinstance(d, pk.Dictionary):
            key = d.objgen if d.objgen != (0, 0) else id(d)
            if key not in seen:
                seen.add(key)
                out.append(d)

    fonts = list(pdf.objects)
    for page in pdf.pages:  # font dictionaries written directly in a page's resources
        res = page.obj.get("/Resources")
        fd = res.get("/Font") if isinstance(res, pk.Dictionary) else None
        fonts += list(fd.values()) if isinstance(fd, pk.Dictionary) else []
    for o in fonts:
        if not isinstance(o, pk.Dictionary):
            continue
        if "/FontName" in o and "/Flags" in o:
            add(o)
        if is_font(o):
            add(o.get("/FontDescriptor"))
            kids = o.get("/DescendantFonts")
            for df in kids if isinstance(kids, pk.Array) else []:
                if isinstance(df, pk.Dictionary):
                    add(df.get("/FontDescriptor"))
    return out


def _classify(pdf, pk):
    """Map objgen -> kind for streams reachable through known roles."""
    kinds = {}
    for page in pdf.pages:
        c = page.obj.get("/Contents")
        for s in [c] if isinstance(c, pk.Stream) else list(c or []):
            kinds[s.objgen] = "content"
    for o in font_descriptors(pdf, pk):
        for k in ("/FontFile", "/FontFile2", "/FontFile3"):
            if isinstance(o.get(k), pk.Stream):
                kinds[o[k].objgen] = "font" if k == "/FontFile2" else "font-other"
    for o in pdf.objects:
        if isinstance(o, pk.Dictionary) and "/ToUnicode" in o and isinstance(o.ToUnicode, pk.Stream):
            kinds[o.ToUnicode.objgen] = "cmap"
        if isinstance(o, pk.Dictionary) and isinstance(o.get("/CIDToGIDMap"), pk.Stream):
            kinds[o.CIDToGIDMap.objgen] = "cidmap"
    return kinds


INFLATE_CAP = 256 << 20  # decoded bytes one stream may produce here; more is reported, not decoded
CONTAINER_INFLATE_CAP = 64 << 20  # object and xref streams are small in real files
_CHUNK = 1 << 20


class DecodeOverCap(Exception):
    """A stream would decode to more bytes than the cap allows; it is not decoded."""


def inflate(raw: bytes, cap: int = INFLATE_CAP) -> dict[str, Any]:
    """Bounded zlib decode. Keys: data (None when over the cap or broken), over (more than
    `cap` bytes), error (not zlib data), trailing (bytes after the end of the zlib data)."""
    d = zlib.decompressobj()
    parts, n, buf = [], 0, raw
    try:
        while True:
            chunk = d.decompress(buf, _CHUNK)
            n += len(chunk)
            if n > cap:
                return {"data": None, "over": True, "error": False, "trailing": False}
            parts.append(chunk)
            buf = d.unconsumed_tail
            if d.eof or (not chunk and not buf):
                break
    except zlib.error:
        return {"data": None, "over": False, "error": True, "trailing": False}
    return {
        "data": b"".join(parts),
        "over": False,
        "error": False,
        "trailing": bool(d.unused_data) or not d.eof,
    }


FLATE_LEVEL_MAX_BYTES = 1 << 20  # decoded size up to which the encoder level is looked for
_LEVELS = (6, 9, 1, 2, 3, 4, 5, 7, 8, 0)


def flate_level(inner: bytes) -> int | None:
    """The zlib level that turns the decoded data back into exactly these bytes, -1 when none
    does (another encoder, or data re-encoded to carry a choice), None when the data is broken
    or decodes to more than FLATE_LEVEL_MAX_BYTES."""
    try:
        d = zlib.decompressobj()
        dec = d.decompress(inner, FLATE_LEVEL_MAX_BYTES + 1)
    except zlib.error:
        return None
    if len(dec) > FLATE_LEVEL_MAX_BYTES or d.unconsumed_tail:
        return None
    for level in _LEVELS:
        if zlib.compress(dec, level) == inner:
            return level
    return -1


def flate_stats(raw: bytes, cap: int = INFLATE_CAP) -> dict[str, Any]:
    """One streaming pass over zlib data that keeps no decoded bytes. Keys: error (not zlib
    data), over (more than `cap` decoded bytes), size (decoded bytes), trailing (bytes after
    the end of the zlib data: invisible to decoders), ratio (raw size / size of the same data
    recompressed at level 9: padding shows as a ratio far above the issuer's encoder; None
    when broken or over the cap)."""
    d, z = zlib.decompressobj(), zlib.compressobj(9)
    n, packed, buf = 0, 0, raw
    try:
        while True:
            chunk = d.decompress(buf, _CHUNK)
            n += len(chunk)
            if n > cap:
                return {"error": False, "over": True, "size": None, "trailing": False, "ratio": None}
            packed += len(z.compress(chunk))
            buf = d.unconsumed_tail
            if d.eof or (not chunk and not buf):
                break
    except zlib.error:
        return {"error": True, "over": False, "size": None, "trailing": None, "ratio": None}
    packed += len(z.flush())
    trailing = bool(d.unused_data) or not d.eof
    return {
        "error": False,
        "over": False,
        "size": n,
        "trailing": trailing,
        "ratio": round(len(raw) / max(1, packed), 3),
    }


def flate_trailing(raw: bytes):
    """True when bytes follow the end of the zlib data (invisible to decoders; hidden data or a
    parser differential); None when the stream does not inflate at all."""
    return flate_stats(raw)["trailing"]


def flate_ratio(raw: bytes, cap: int = INFLATE_CAP):
    """See `flate_stats`: the recompression ratio, or None."""
    return flate_stats(raw, cap)["ratio"]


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
            return base64.a85decode(body.translate(None, b" \t\r\n\x0c\x00")), bool(rest.strip())
        except ValueError:
            return b"", True
    if filters == ["/ASCIIHexDecode", "/FlateDecode"]:
        body, _sep, rest = raw.partition(b">")
        hexd = body.translate(None, b" \t\r\n\x0c\x00")
        try:
            return binascii.unhexlify(hexd + (b"0" if len(hexd) % 2 else b"")), bool(rest.strip())
        except (binascii.Error, ValueError):
            return b"", True
    return None, False


_EOL_RUN = re.compile(rb"[ \t\r\n\x0c\x00]+")


def wrapper_layout(raw: bytes, filters) -> tuple[int, int] | None:
    """(whitespace bytes a regular layout does not explain, line width) of an ASCII85 or
    ASCIIHex outer layer; None for other chains. Regular: lines of one width W separated by
    one end of line, the last line no longer than W, nothing after the end marker but one end
    of line. Anything else counts all its whitespace bytes."""
    if not filters or filters[0] not in ("/ASCII85Decode", "/ASCIIHexDecode"):
        return None
    end = raw.find(b"~>" if filters[0] == "/ASCII85Decode" else b">")
    body, rest = (
        (raw, b"") if end == -1 else (raw[:end], raw[end + (2 if filters[0] == "/ASCII85Decode" else 1) :])
    )
    runs = _EOL_RUN.findall(body)
    ws = sum(len(r) for r in runs) + len(rest)
    lines = _EOL_RUN.split(body)
    # one end of line, the same everywhere: the layout is learned as width x 10 + terminator
    ends = set(runs) | ({rest} if rest else set())
    eol_ok = len(ends) <= 1 and ends <= {b"\n", b"\r\n", b"\r"}
    term = {b"\n": 1, b"\r\n": 2, b"\r": 3}.get(next(iter(ends)), 0) if eol_ok and ends else 0
    if len(lines) == 1:
        return (0 if eol_ok else ws), term
    width = len(lines[0])
    regular = eol_ok and all(len(x) == width for x in lines[1:-1]) and 0 < len(lines[-1]) <= width
    return (0 if regular else ws), width * 10 + term


def chain_decode(raw: bytes, filters: list[str], cap: int) -> tuple[bytes | None, bool]:
    """The decoded chain within `cap` bytes (see `decode`): (data, over cap). Data is None
    for a filter not decoded here, broken data or over the cap."""
    from sealgate.hardening import decode

    try:
        return decode.decode(raw, filters, cap), False
    except decode.OverCap:
        return None, True
    except (decode.DecodeError, decode.Unsupported):
        return None, False


def decoded_bound(raw: bytes, filters: list[str], cap: int, parms=None) -> float:
    """The decoded size of a filter chain, measured layer by layer in chunks (see `decode`):
    the size, or more than `cap` when over the cap or broken (a broken layer is never taken
    as small: a lenient reader may still decode it), or infinity for a filter not decoded
    here."""
    from sealgate.hardening import decode

    try:
        return float(decode.measure(raw, filters, cap, parms))
    except (decode.OverCap, decode.DecodeError):
        return float(cap + 1)
    except decode.Unsupported:
        return float("inf")


def _parms(o, pk) -> list[dict]:
    p = o.get("/DecodeParms")
    items = list(p) if isinstance(p, pk.Array) else [p]
    out = []
    for x in items:
        out.append({"/EarlyChange": _int(x.get("/EarlyChange"), 1)} if isinstance(x, pk.Dictionary) else {})
    return out


def read_bounded(o, pk, cap: int = INFLATE_CAP) -> bytes:
    """o.read_bytes(), or DecodeOverCap when the chain decodes to more than `cap` bytes, is
    broken, or uses a filter that cannot be measured first. qpdf decodes only after the
    measurement passed."""
    if decoded_bound(o.read_raw_bytes(), _filters(o, pk), cap, _parms(o, pk)) > cap:
        raise DecodeOverCap
    return o.read_bytes()


def jpeg_structure_ok(raw: bytes, *, strict: bool = False) -> bool:
    """JPEG marker walk: SOI, length-consistent segments, entropy data, EOI, nothing after EOI
    (an image stream may end with whitespace or zero padding; `strict`: not one byte)."""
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
            return not raw[i:] if strict else not raw[i:].strip(b"\x00\r\n ")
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


# the markers a decoder needs: frames (SOF0 to SOF15 but DHT, JPG and DAC), DHT, DQT, SOS, DRI
JPEG_CODING_MARKERS = frozenset({*range(0xC0, 0xD0)} - {0xC4, 0xC8, 0xCC} | {0xC4, 0xDB, 0xDA, 0xDD})


def jpeg_segments(raw: bytes) -> dict[str, list] | None:
    """The marker segments of a JPEG that a decoder does not need to draw it (APPn, COM and the
    rest): per marker (two hex digits) [total bytes, keyed hash of the segments]. A comment or
    an application segment is room for data unless the producer always writes it the same.
    None when the marker walk fails."""
    if raw[:2] != b"\xff\xd8":
        return None
    out: dict[str, list] = {}
    parts: dict[str, list[bytes]] = {}
    i, n = 2, len(raw)
    while i < n:
        if raw[i] != 0xFF:
            return None
        while i < n and raw[i] == 0xFF:
            i += 1
        if i >= n:
            return None
        marker = raw[i]
        i += 1
        if marker == 0xD9:
            break
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            continue
        if i + 2 > n:
            return None
        seg = int.from_bytes(raw[i : i + 2], "big")
        if seg < 2 or i + seg > n:
            return None
        if marker not in JPEG_CODING_MARKERS:
            parts.setdefault(f"{marker:02X}", []).append(raw[i : i + seg])
        i += seg
        if marker == 0xDA:
            while i < n - 1:
                if raw[i] == 0xFF and raw[i + 1] != 0x00 and not (0xD0 <= raw[i + 1] <= 0xD7):
                    break
                i += 1
    for m, segs in parts.items():
        out[m] = [sum(len(x) for x in segs), _h(b"".join(segs))[:16]]
    return out


_REF = re.compile(rb"(?<![0-9])(\d{1,20})\s+(\d{1,10})\s+R(?![^ \t\r\n\x0c\x00()<>\[\]{}/%])")


def reachable(pdf, pk):
    """objgens reachable from the trailer (Root, Info, ...), iteratively. A reference to an
    indirect number, boolean or null resolves to a plain value without an objgen, so those
    are taken from the written bodies of the reachable containers."""
    seen, stack, bodies = set(), [pdf.trailer], []
    while stack:
        o = stack.pop()
        if isinstance(o, (pk.Dictionary, pk.Stream)):
            if o.is_indirect:
                if o.objgen in seen:
                    continue
                seen.add(o.objgen)
                bodies.append((o.stream_dict if isinstance(o, pk.Stream) else o).unparse(resolved=True))
            for k in o.keys():
                stack.append(o[k])
        elif isinstance(o, pk.Array):
            if o.is_indirect:
                if o.objgen in seen:
                    continue
                seen.add(o.objgen)
                bodies.append(o.unparse(resolved=True))
            for x in o:
                stack.append(x)
        elif isinstance(o, pk.Object) and getattr(o, "is_indirect", False):
            seen.add(o.objgen)
    bodies.append(pdf.trailer.unparse(resolved=True))
    for body in bodies:
        for m in _REF.finditer(body):
            og = (int(m.group(1)), int(m.group(2)))
            if og not in seen and not isinstance(pdf.get_object(og), pk.Object):
                seen.add(og)
    return seen


# abbreviated filter names (inline image spellings, which qpdf also accepts in a stream)
FILTER_NAMES = {
    "/Fl": "/FlateDecode",
    "/AHx": "/ASCIIHexDecode",
    "/A85": "/ASCII85Decode",
    "/LZW": "/LZWDecode",
    "/RL": "/RunLengthDecode",
    "/CCF": "/CCITTFaxDecode",
    "/DCT": "/DCTDecode",
}


def _filters(o, pk) -> list[str]:
    """The filter chain with full names: every check sees /Fl as /FlateDecode."""
    filt = o.get("/Filter")
    names = (
        [str(x) for x in filt] if isinstance(filt, pk.Array) else ([str(filt)] if filt is not None else [])
    )
    return [FILTER_NAMES.get(n, n) for n in names]


def _int(v, default=0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _ints(v, pk) -> list[int]:
    """The integers of an array; anything else (a hostile type) is an empty list."""
    return [_int(x) for x in v] if isinstance(v, pk.Array) else []


def xref_rows(o, pk, cap: int = CONTAINER_INFLATE_CAP):
    """Rows of an xref stream as (object number, type, field 2, field 3), and its /Prev.
    None when it is not a readable xref stream within the cap."""
    if not isinstance(o, pk.Stream) or o.get("/Type") != "/XRef":
        return None
    w = _ints(o.get("/W"), pk)
    if len(w) != 3 or any(x < 0 or x > 8 for x in w) or sum(w) == 0:
        return None
    try:
        dec = read_bounded(o, pk, cap)
    except Exception:
        return None
    index = _ints(o.get("/Index"), pk) or [0, _int(o.get("/Size"))]
    nums = (n for a, c in zip(index[0::2], index[1::2], strict=False) for n in range(a, a + max(0, c)))
    width, rows = sum(w), []
    for i, num in zip(range(0, len(dec) - width + 1, width), nums, strict=False):
        f = [int.from_bytes(dec[i + sum(w[:k]) : i + sum(w[: k + 1])], "big") for k in range(3)]
        rows.append((num, f[0] if w[0] else 1, f[1], f[2]))
    prev = o.get("/Prev")
    return rows, (
        [int(prev)] if isinstance(prev, int) and not isinstance(prev, bool) and int(prev) >= 0 else []
    )


def xref_stream_facts(pdf, pk) -> dict[str, Any]:
    """Xref streams: their predictor parameters (/Predictor, /Columns, /Colors, /BitsPerComponent)
    and the PNG row filter types written, both the producer's choice, and type 2 rows whose
    index is not the object's position in its object stream (`objstmIndexBad`)."""
    import zlib

    preds: set[str] = set()
    types: set[int] = set()
    members: dict[int, list[int]] = {}
    xrefs = []
    for o in pdf.objects:
        if not isinstance(o, pk.Stream):
            continue
        if o.get("/Type") == "/ObjStm":
            try:
                head = read_bounded(o, pk, CONTAINER_INFLATE_CAP)[: max(0, _int(o.get("/First")))]
                nums = [int(x) for x in head.split()]
                members[o.objgen[0]] = nums[0::2][: max(0, _int(o.get("/N")))]
            except Exception:
                members[o.objgen[0]] = []
        elif o.get("/Type") == "/XRef":
            xrefs.append(o)
    bad = 0
    for o in xrefs:
        dp = o.get("/DecodeParms")
        dp = dp[0] if isinstance(dp, pk.Array) and len(dp) else dp
        if isinstance(dp, pk.Dictionary):
            cols = _int(dp.get("/Columns"), 1)
            preds.add(
                ",".join(
                    str(_int(dp.get(k), -1))
                    for k in ("/Predictor", "/Columns", "/Colors", "/BitsPerComponent")
                )
            )
            if _int(dp.get("/Predictor"), 1) >= 10 and _filters(o, pk) == ["/FlateDecode"]:
                try:
                    dec = zlib.decompressobj().decompress(o.read_raw_bytes(), CONTAINER_INFLATE_CAP)
                    types.update(dec[0 :: cols + 1])
                except zlib.error:
                    types.add(-1)
        else:
            preds.add("none")
        got = xref_rows(o, pk)
        for num, typ, f2, f3 in got[0] if got else []:
            if typ == 2:
                m = members.get(f2)
                bad += m is None or not 0 <= f3 < len(m) or m[f3] != num
    return {"predictors": sorted(preds), "rowTypes": sorted(types), "objstmIndexBad": bad}


def container_facts(o, pk, referenced):
    """Object and xref streams: accounted like any stream (count, size, whether anything
    references them; a real container is never referenced), plus their encoding, a bounded
    decoded size, Flate trailing bytes and padding. The decoded body of an object stream is
    kept under "_body" for the gap scan, which pops it."""
    raw = o.read_raw_bytes()
    filters = _filters(o, pk)
    rec = {
        "obj": o.objgen[0],
        "kind": "container",
        "rawSha": _h(raw),
        "rawBytes": len(raw),
        "referenced": o.objgen in referenced,
        "filters": filters,
    }
    inner, wrapper_tail = flate_layer(raw, filters)
    if (lay := wrapper_layout(raw, filters)) is not None:
        rec["wrapperWhitespace"], rec["wrapperWidth"] = lay
    if inner is not None:
        info = flate_stats(inner, CONTAINER_INFLATE_CAP)
        rec["flateTrailing"] = bool(info["trailing"]) or wrapper_tail
        if info["ratio"] is not None:
            rec["flateRatio"] = info["ratio"]
        rec["flateLevel"] = flate_level(inner)
    try:  # every layer is bounded before anything is decoded: a bomb stops at the cap
        dec = read_bounded(o, pk, CONTAINER_INFLATE_CAP) if filters else raw
    except DecodeOverCap:
        rec["decodedOverCap"] = True
        rec["decodedBytes"] = None
        return rec
    except Exception as e:
        rec["decodeError"] = type(e).__name__
        rec["decodedBytes"] = None
        return rec
    rec["decodedBytes"] = len(dec)
    if o.get("/Type") == "/ObjStm":
        rec["_body"] = (dec, _int(o.get("/N")), _int(o.get("/First")))
    else:
        w = _ints(o.get("/W"), pk)
        rows = sum(_ints(o.get("/Index"), pk)[1::2]) if "/Index" in o else _int(o.get("/Size"))
        rec["gaps"] = {"strayBytes": max(0, len(dec) - max(0, rows) * sum(w))}
    return rec


_CODECS = ("/DCTDecode", "/JPXDecode", "/JBIG2Decode", "/CCITTFaxDecode")
MAX_IMAGE_SIDE = 1 << 16  # pixels per side; more is not a real image
MAX_IMAGE_PIXELS = 1 << 27  # pixels per image (an A3 page at 600 dpi has 70 million)
CODEC_RAW_FACTOR = 2  # a codec stream may be at most this many times the raw pixel data...
CODEC_RAW_SLACK = 64 << 10  # ...plus this (headers, tables, tiny images)
JPX_MAGIC = (b"\x00\x00\x00\x0cjP  \r\n\x87\n", b"\xff\x4f\xff\x51")
_COMPONENTS = {
    "/DeviceGray": 1,
    "/CalGray": 1,
    "/Indexed": 1,
    "/Separation": 1,
    "/DeviceRGB": 3,
    "/CalRGB": 3,
    "/Lab": 3,
    "/DeviceCMYK": 4,
}


def image_geometry(o, pk) -> int | None:
    """The most bytes the image can decode to: rows of width x components x bits, plus one
    predictor byte per row and a small slack. Unknown color spaces count 4 components and a
    missing bit depth 16. None when the size is not a sane image (a side of 0 or above
    MAX_IMAGE_SIDE, more than MAX_IMAGE_PIXELS, or no integer sizes)."""
    w, h = o.get("/Width"), o.get("/Height")
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in (w, h)):
        return None
    w, h = int(w), int(h)
    if not (0 < w <= MAX_IMAGE_SIDE and 0 < h <= MAX_IMAGE_SIDE) or w * h > MAX_IMAGE_PIXELS:
        return None
    if o.get("/ImageMask") is True:
        comps, bpc = 1, 1
    else:
        cs = o.get("/ColorSpace")
        if isinstance(cs, pk.Array) and len(cs) > 0:
            head = str(cs[0])
            if head == "/ICCBased" and len(cs) > 1 and isinstance(cs[1], pk.Stream):
                comps = _int(cs[1].get("/N"), 4)
            elif head == "/DeviceN" and len(cs) > 1 and isinstance(cs[1], pk.Array):
                comps = len(cs[1])
            else:
                comps = _COMPONENTS.get(head, 4)
        else:
            comps = _COMPONENTS.get(str(cs), 4) if cs is not None else 4
        b = o.get("/BitsPerComponent")
        bpc = int(b) if isinstance(b, int) and not isinstance(b, bool) and 0 < int(b) <= 16 else 16
    comps = max(1, min(comps, 32))
    return ((w * comps * bpc + 7) // 8 + 1) * h + 1024


def resource_facts(pdf, pk, referenced=None):  # noqa: PLR0915 (one record per stream, field by field)
    roles = _classify(pdf, pk)
    referenced = referenced if referenced is not None else reachable(pdf, pk)
    try:
        glyph_dependent = subset_font_objects(pdf, pk)
    except Exception:
        glyph_dependent = set()
    out = []
    for o in pdf.objects:
        if not isinstance(o, pk.Stream):
            continue
        t, st = str(o.get("/Type", "")), str(o.get("/Subtype", ""))
        if t in ("/ObjStm", "/XRef"):
            out.append(container_facts(o, pk, referenced))
            continue
        kind = roles.get(o.objgen)
        if kind is None:
            kind = {"/Image": "image", "/Form": "form"}.get(st) or (
                "metadata" if t == "/Metadata" else "other"
            )
        raw = o.read_raw_bytes()
        rec = {"obj": o.objgen[0], "kind": kind, "rawSha": _h(raw), "rawBytes": len(raw)}
        rec |= {"embedded": True} if t == "/EmbeddedFile" else {}  # for the inventory; no check reads it
        rec |= (
            {"gd": True} if o.objgen in glyph_dependent else {}
        )  # follows a subset font's glyphs  # for the inventory; no check reads it
        filters = _filters(o, pk)
        rec["filters"] = filters
        inner, wrapper_tail = flate_layer(raw, filters)
        if (lay := wrapper_layout(raw, filters)) is not None:
            rec["wrapperWhitespace"], rec["wrapperWidth"] = lay
        if inner is not None:
            info = flate_stats(inner)
            rec["flateTrailing"] = bool(info["trailing"]) or wrapper_tail
            rec["flateRatio"] = info["ratio"]
            rec["flateLevel"] = flate_level(inner)
        if filters == ["/DCTDecode"]:
            rec["jpegOk"] = jpeg_structure_ok(raw)
            rec["jpegSize"] = jpeg_size(raw)
            rec["jpegSegments"] = jpeg_segments(raw)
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
            geo = image_geometry(o, pk)
            rec["geometryBytes"] = geo
            if geo is None:
                rec["geometryBad"] = True  # no sane size: nothing bounds its data, never decoded
                rec["decodedBytes"] = None
            elif filters and filters[-1] in _CODECS:
                # image codecs are not decoded here (pikepdf does not, which made every DCT image a
                # false positive); their size is checked against the geometry instead
                rec["decodedBytes"] = None
                rec["codecOk"] = geo is not None and len(raw) <= CODEC_RAW_FACTOR * geo + CODEC_RAW_SLACK
                if filters[-1] == "/JPXDecode":
                    rec["codecOk"] = rec["codecOk"] and raw.startswith(JPX_MAGIC)
            else:
                # a decoded image is never larger than its geometry says: that is the cap
                cap = min(INFLATE_CAP, geo)
                try:
                    rec["decodedBytes"] = len(read_bounded(o, pk, cap))
                except DecodeOverCap:
                    rec["decodedOverCap"] = True
                except Exception as e:
                    rec["decodeError"] = type(e).__name__
        try:
            _decoded_facts(o, pk, kind, rec)
        except DecodeOverCap:
            rec["decodedOverCap"] = True
        rec["dictBytes"] = len(o.stream_dict.unparse(resolved=True))
        out.append(rec)
    return out


def _decoded_facts(o, pk, kind, rec):
    """Facts that need the decoded stream, bounded: the decoded size of every stream that is
    not an image (a variable stream of normal raw size can decode to far more), and per kind
    the printable check (cmap) and the operator sequence (form). Image codecs are not
    decoded here: a stream that is not an image and ends in one is over the cap."""
    if kind == "image":
        return
    try:
        dec = read_bounded(o, pk)  # an image codec on a stream that is not an image: over the cap
    except DecodeOverCap:
        raise
    except Exception as e:
        rec["decodeError"] = type(e).__name__
        return
    rec["decodedBytes"] = len(dec)
    if kind == "cmap":
        from sealgate.hardening import gaps

        rec["printable"] = all(32 <= b < 127 or b in b"\r\n\t" for b in dec)
        syn = gaps.syntax_gaps(dec)  # comments and padding inside the map
        rec["syntaxGaps"] = {k: v for k, v in syn.items() if k != "commentSha"}
        meta = cmap_metadata(dec)
        rec["cmapMetaSha"], rec["cmapMetaBytes"] = _h(meta), len(meta)
        rec["cmapBlocks"] = sorted({m.decode() for m in _CMAP_BLOCK_TYPE.findall(dec)})[:16]
    if kind == "metadata":
        rec["xmpShapeSha"] = _h(_XMP_DATE.sub(lambda m: b"D" * len(m.group()), dec))
        ts = [xmp_date_epoch(m.group()) for m in _XMP_DATE.finditer(dec) if b"-" in m.group()]
        if None in ts:  # a date that is no calendar date skips the window: refused
            rec["xmpDatesBad"] = ts.count(None)
        ts = [t for t in ts if t is not None]
        if ts:
            rec["xmpDates"] = [min(ts), max(ts)]
    if kind == "form":
        form_facts(o, pk, dec, rec)


TEXT_SHOWING_OPS = frozenset({"Tj", "TJ", "'", '"'})
# the operand of an operator that names a resource, and the resource category it names
RESOURCE_OPERAND = {
    "Tf": (0, "/Font"),
    "Do": (0, "/XObject"),
    "gs": (0, "/ExtGState"),
    "cs": (0, "/ColorSpace"),
    "CS": (0, "/ColorSpace"),
    "sh": (0, "/Shading"),
    "scn": (-1, "/Pattern"),
    "SCN": (-1, "/Pattern"),
    "BDC": (1, "/Properties"),
    "DP": (1, "/Properties"),
}
_DEVICE_SPACES = frozenset({"/DeviceGray", "/DeviceRGB", "/DeviceCMYK", "/Pattern"})


def resources_of(target, pk):
    """The resource dictionary a content stream names into: a form's own, a page's own or the
    nearest one its parents give."""
    node, seen = getattr(target, "obj", target), 0
    while isinstance(node, pk.Dictionary) and seen < 64:
        r = node.get("/Resources")
        if isinstance(r, pk.Dictionary):
            return r
        node, seen = node.get("/Parent"), seen + 1
    return None


POSITION_OPS = frozenset({"Td", "TD", "Tm", "cm", "re", "m", "l", "c", "v", "y"})


def instruction_frame(op: str, operands, res, pk) -> list | None:
    """What an instruction says apart from shown text: per operand its kind and keyed value
    hash, with the digits of a number ([n, h, integer digits, places, trailing zeros]), the
    length of a name and whether it resolves to a resource of the category the operator
    names ([N, h, length, True/False, or None for a name that is no resource]), else
    [o, h]. None for text-showing operators: their strings are field data."""
    if op in TEXT_SHOWING_OPS:
        return None
    ro = RESOURCE_OPERAND.get(op)
    out: list = []
    for k, x in enumerate(operands):
        if isinstance(x, pk.Name):
            n = str(x)
            is_res = ro is not None and (k == ro[0] or (ro[0] < 0 and k == len(operands) - 1))
            if is_res and not (op in ("cs", "CS") and n in _DEVICE_SPACES):
                cat = res.get(ro[1]) if isinstance(res, pk.Dictionary) else None
                hit: bool | None = isinstance(cat, pk.Dictionary) and n in cat
            else:
                hit = None
            out.append(["N", _h(n.encode())[:16], len(n), hit])
        elif (isinstance(x, int) and not isinstance(x, bool)) or type(x).__name__ == "Decimal":
            i, d = _num_shape(x)
            frac = str(x).partition(".")[2]
            out.append(
                ["n", _h(str(x).encode())[:16], i, d, len(frac) - len(frac.rstrip("0"))]
                + ([float(x)] if op in POSITION_OPS else [])  # for the rounding step (a pinned value)
            )
        else:
            try:
                b = bytes(x.unparse())
            except Exception:
                b = repr(x).encode()
            out.append(["o", _h(b)[:16]])
    return out


def form_facts(o, pk, dec: bytes, rec: dict) -> None:
    """A form XObject gets the discipline of page content: its operator sequence, the count of
    each operator, the digits of the operands per operator, its separators, and its comments
    and whitespace (qpdf's parser drops comments, so they are scanned on the bytes)."""
    from sealgate.hardening import gaps

    try:
        seq: list[str] = []
        shape: dict[str, list[int]] = {}
        strings = 0
        frames: list = []
        res = resources_of(o, pk)
        for ins in pk.parse_content_stream(o):
            if isinstance(ins, pk.ContentStreamInlineImage):
                seq.append("INLINE_IMAGE")
                frames.append(None)
                continue
            op = str(ins.operator)
            seq.append(op)
            frames.append(instruction_frame(op, list(ins.operands), res, pk))
            text = 0
            stack = list(ins.operands)
            while stack:  # into arrays too: TJ kerning numbers and strings
                x = stack.pop()
                if isinstance(x, pk.Array):
                    stack += list(x)
                elif isinstance(x, pk.String):
                    text += len(bytes(x))
                elif (isinstance(x, int) and not isinstance(x, bool)) or type(x).__name__ == "Decimal":
                    i, d = _num_shape(x)
                    frac = str(x).partition(".")[2]
                    z = len(frac) - len(frac.rstrip("0"))
                    cur = shape.setdefault(op, [0, 0, 0])
                    cur[0], cur[1], cur[2] = max(cur[0], i), max(cur[1], d), max(cur[2], z)
            strings = max(strings, text)
        rec["formSequence"] = _h(" ".join(seq).encode())
        rec["formOps"] = dict(Counter(seq))
        rec["formOperandShape"] = shape
        rec["formStringBytes"] = strings  # the most string bytes one instruction shows
        rec["formFrames"] = frames
        rec["formSeq"] = seq
    except Exception as e:
        rec["decodeError"] = type(e).__name__
        return
    syn = gaps.syntax_gaps(dec, content=True)
    rec["formCommentSha"], rec["formCommentBytes"] = syn["commentSha"], syn["commentBytes"]
    sep = gaps.content_separators(dec)
    rec["formSeparators"], rec["formSeparatorColumns"] = sep["separators"], sep["separatorColumns"]
    rec["formExtraBytes"] = sep["extraBytes"]


# the mapping blocks of a ToUnicode map; every other block (notdefchar, cidrange, ...) is
# part of the text around them, so it is pinned or bounded with it
_CMAP_BLOCK = re.compile(
    rb"\d+[ \t\r\n\x0c\x00]+begin(bfchar|bfrange|codespacerange)"
    rb".*?end\1",
    re.S,
)
_CMAP_BLOCK_TYPE = re.compile(rb"begin([a-z]+)")
_CMAP_TOKEN = re.compile(rb"%[^\r\n]*|[ \t\r\n\x0c\x00]+")
# an XMP date (2024-01-31T12:00:00+01:00 and shorter forms): never pinned, only its length
_XMP_DATE = re.compile(rb"\d{4}-\d\d(?:-\d\d(?:T\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:\d\d)?)?)?")


def cmap_metadata(dec: bytes) -> bytes:
    """A CMap without its mapping blocks, comments and whitespace runs: the names, strings and
    dictionaries around the mappings (/CMapName, /Registry, /Ordering, CIDSystemInfo). A
    producer writes the same ones each time."""
    return _CMAP_TOKEN.sub(b" ", _CMAP_BLOCK.sub(b" ", dec)).strip()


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


MAX_KEY_NODES = 4096  # direct dictionaries and arrays walked per object for its key names


def dict_keys(o, pk) -> set[str]:
    """Key names of a dictionary (a stream's dictionary) and of every direct dictionary
    inside it, at any depth; indirect references are not followed. Past MAX_KEY_NODES nodes
    the walk stops with the name "<too many>", which no sample has."""
    out: set[str] = set()
    stack, n = [o.stream_dict if isinstance(o, pk.Stream) else o], 0
    while stack:
        x = stack.pop()
        n += 1
        if n > MAX_KEY_NODES:
            out.add("<too many>")
            break
        if isinstance(x, pk.Dictionary):
            for k in x.keys():
                out.add(str(k))
                v = x.get(k)  # resolved: an indirect child is an object of its own, skipped
                if isinstance(v, (pk.Dictionary, pk.Array)) and not v.is_indirect:
                    stack.append(v)
        elif isinstance(x, pk.Array):
            stack += [v for v in x if isinstance(v, (pk.Dictionary, pk.Array)) and not v.is_indirect]
    return out


# numbers whose size follows the file layout (lengths, offsets, counts of the xref and object
# stream machinery): checked against the chain and qpdf elsewhere, so no digit budget
STRUCTURAL_NUMBERS = {
    "/Length",
    "/Length1",
    "/Length2",
    "/Length3",
    "/Size",
    "/Prev",
    "/XRefStm",
    "/First",
    "/N",
    "/Index",
    "/W",
    "/ByteRange",
    "/L",
    "/H",
    "/O",
    "/E",
    "/T",
}
MAX_VALUES = 32  # distinct name or string values kept per path; more is "many"


def _epoch(parts: list, off_min: int = 0) -> int | None:
    """Seconds since 1970 of [year, month, day, hour, minute, second] (missing parts as the
    start of the period) at a zone offset in minutes."""
    import calendar

    y, mo, d, h, mi, sec = [*parts, None, None, None, None, None][:6]
    try:
        dt_ = datetime.datetime(int(y or 0), mo or 1, d or 1, h or 0, mi or 0, sec or 0)
    except (ValueError, TypeError):
        return None
    return calendar.timegm(dt_.timetuple()) - off_min * 60


def pdf_date_epoch(b: bytes) -> int | None:
    """Seconds since 1970 (UTC) of a PDF date, None for one that is not a calendar date."""
    m = re.match(rb"D:(\d{4})(\d\d)?(\d\d)?(\d\d)?(\d\d)?(\d\d)?(?:([+-])(\d\d)'?(\d\d)?'?)?", b)
    if not m:
        return None
    g = [int(x) if x else None for x in m.groups()[:6]]
    off = 0
    if m.group(7):
        off = (int(m.group(8)) * 60 + int(m.group(9) or 0)) * (1 if m.group(7) == b"+" else -1)
    return _epoch(g, off)


def xmp_date_epoch(b: bytes) -> int | None:
    """Seconds since 1970 (UTC) of an XMP (ISO 8601) date."""
    m = re.match(
        rb"(\d{4})(?:-(\d\d)(?:-(\d\d)(?:T(\d\d):(\d\d)(?::(\d\d))?(?:\.\d+)?(Z|([+-])(\d\d):(\d\d))?)?)?)?",
        b,
    )
    if not m:
        return None
    g = [int(x) if x else None for x in m.groups()[:6]]
    off = 0
    if m.group(8):
        off = (int(m.group(9)) * 60 + int(m.group(10))) * (1 if m.group(8) == b"+" else -1)
    return _epoch(g, off)


# a PDF date (D:YYYYMMDDHHmmSS with an optional zone): its digits are free, its form is not
DATE = re.compile(rb"D:\d{4}(?:\d\d){0,5}(?:Z(?:00'?00'?)?|[+-]\d\d'?\d\d'?)?\Z")


def _vh(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()[:32]


def _num_shape(v) -> tuple[int, int]:
    """(integer digits, decimal places) of a number as written (qpdf keeps the spelling)."""
    s = str(v).lstrip("+-")
    whole, _, frac = s.partition(".")
    return len(whole.lstrip("0") or "0"), len(frac)


def _merge_shape(out: dict, path: str, kind: str, **kw) -> None:
    sh = out.setdefault(path + "#" + kind, {})
    for k, v in kw.items():
        if k == "v":  # a value hash
            vals = sh.setdefault("v", [])
            if vals != ["<many>"] and v not in vals:
                vals.append(v)
                if len(vals) > MAX_VALUES:
                    sh["v"] = ["<many>"]
        elif k == "n":  # array length range
            lo, hi = sh.get("n", [v, v])
            sh["n"] = [min(lo, v), max(hi, v)]
        elif k in ("D", "Z"):  # decimal place counts seen (Z: of values ending in a zero)
            if v is None:
                continue
            ds = sh.setdefault(k, [])
            if v not in ds and len(ds) < MAX_VALUES:
                ds.append(v)
                ds.sort()
        elif k == "tmin":  # the earliest date seen
            sh["tmin"] = min(sh.get("tmin", v), v)
        elif k == "cs":  # charset classes seen (bits)
            sh["cs"] = sh.get("cs", 0) | v
        elif k == "L":  # exact lengths seen
            lens = sh.setdefault("L", [])
            if v not in lens and len(lens) < MAX_VALUES:
                lens.append(v)
                lens.sort()
        else:  # maxima
            sh[k] = max(sh.get(k, 0), v)


CS_ASCII, CS_PDFDOC, CS_UTF16, CS_BINARY = 1, 2, 4, 8
# bytes PDFDocEncoding defines as text: tab, line feed, carriage return, printable ASCII and
# the upper half except its three undefined codes
_PDFDOC_TEXT = frozenset({9, 10, 13, *range(32, 127), *(set(range(128, 256)) - {0x7F, 0x9F, 0xAD})})


def charset_class(b: bytes) -> int:
    """The class of a string: UTF-16BE text with its byte order mark, printable ASCII, other
    PDFDocEncoding text, or binary (bytes no text encoding gives, or UTF-16 that does not
    decode)."""
    if b[:2] == b"\xfe\xff":
        try:
            text = b[2:].decode("utf-16-be")
        except UnicodeDecodeError:
            return CS_BINARY
        control = any(unicodedata.category(c) == "Cc" and c not in "\t\n\r" for c in text)
        return CS_BINARY if control else CS_UTF16
    if all(32 <= c < 127 for c in b):
        return CS_ASCII
    return CS_PDFDOC if all(c in _PDFDOC_TEXT for c in b) else CS_BINARY


def value_shapes(o, pk, out: dict) -> None:
    """Add the value shapes of one object to `out` (path#type -> shape), walking direct
    values only. Names and strings: value hashes ("v", at most MAX_VALUES) and the longest
    ("len"); numbers: integer digits ("i") and decimal places ("d"), except
    STRUCTURAL_NUMBERS; arrays: the length range ("n"). Past MAX_KEY_NODES nodes the walk
    records "<too many>"."""
    stack, n = [("", o.stream_dict if isinstance(o, pk.Stream) else o, "")], 0
    while stack:
        path, x, key = stack.pop()
        n += 1
        if n > MAX_KEY_NODES:
            _merge_shape(out, "<too many>", "x")
            return
        if isinstance(x, (pk.Dictionary, pk.Stream, _Wrap)):
            d = x.stream_dict if isinstance(x, pk.Stream) else x
            if n > 1 and getattr(x, "is_indirect", False):
                _merge_shape(out, path, "ref")
                continue
            for k in d.keys():
                if n == 1 and str(k) in FREE_VALUES:
                    continue
                stack.append((path + str(k), d.get(k), str(k)))
        elif isinstance(x, pk.Array):
            if x.is_indirect and (n > 2 or (n == 2 and not isinstance(o, _Wrap))):
                _merge_shape(out, path, "ref")
                continue
            _merge_shape(out, path, "arr", n=len(x))
            stack += [(path + "[]", v, key) for v in x]
        elif isinstance(x, pk.Name):
            b = str(x).encode()
            _merge_shape(out, path, "name", v=_vh(b), len=len(b))
        elif isinstance(x, pk.String):
            b = bytes(x)
            if DATE.match(b):  # a date is never pinned: its exact length and form, and a window
                t = pdf_date_epoch(b)
                _merge_shape(
                    out, path, "date", L=len(b), **({"t": t, "tmin": t} if t is not None else {"bad": 1})
                )
            else:
                _merge_shape(out, path, "str", v=_vh(b), len=len(b), cs=charset_class(b))
        elif isinstance(x, bool):
            _merge_shape(out, path, "bool")
        elif isinstance(x, int) or type(x).__name__ == "Decimal":
            if key in STRUCTURAL_NUMBERS:
                _merge_shape(out, path, "num")
            else:
                i, d = _num_shape(x)
                frac = str(x).partition(".")[2]
                z = len(frac) - len(frac.rstrip("0"))  # trailing fraction zeros
                _merge_shape(out, path, "num", i=i, d=d, D=d, z=z, Z=d if z else None)
        elif x is None or type(x).__name__ == "Null":
            _merge_shape(out, path, "null")
        elif isinstance(x, pk.Object) and getattr(x, "is_indirect", False):
            _merge_shape(out, path, "ref")
        else:
            _merge_shape(out, path, "other")


FREE_VALUES = {"/ID"}  # trailer /ID: accepted free capacity (design.md), never pinned


def canonical(o, pk) -> bytes:
    """A written form of a dictionary that does not depend on object numbers or key order:
    keys sorted, every indirect reference written as R, FREE_VALUES left out, the numbers of
    STRUCTURAL_NUMBERS written as N (the gap accounting covers them) and dates as their length.
    Past MAX_KEY_NODES nodes it ends with <too many>."""
    out: list[bytes] = []
    n = 0

    def go(x, top: bool, key: str = "") -> None:
        nonlocal n
        n += 1
        if n > MAX_KEY_NODES:
            out.append(b"<too many>")
            return
        wrapped = isinstance(o, _Wrap) and x is o.v
        if not top and not wrapped and isinstance(x, (pk.Dictionary, pk.Array, pk.Stream)) and x.is_indirect:
            out.append(b"R")
            return
        if isinstance(x, (pk.Dictionary, pk.Stream, _Wrap)):
            d = x.stream_dict if isinstance(x, pk.Stream) else x
            out.append(b"<<")
            for k in sorted(str(k) for k in d.keys()):
                if top and k in FREE_VALUES:
                    continue
                out.append(k.encode() + b" ")
                go(d.get(k), False, k)
            out.append(b">>")
        elif isinstance(x, pk.Array):
            out.append(b"[")
            for v in x:
                go(v, False, key)
            out.append(b"]")
        elif isinstance(x, pk.String):
            b = bytes(x)
            out.append(b"(date %d)" % len(b) if DATE.match(b) else b"(" + b.hex().encode() + b")")
        elif key in STRUCTURAL_NUMBERS and (isinstance(x, int) or type(x).__name__ == "Decimal"):
            out.append(b"N ")
        elif isinstance(x, pk.Object) and getattr(x, "is_indirect", False):
            out.append(b"R")
        else:
            out.append(str(x).encode() + b" ")

    go(o, True)
    return b"".join(out)


class _Wrap:
    """An indirect value that is not a dictionary, seen through value_shapes and canonical as
    the single entry of a dictionary (/V)."""

    def __init__(self, v) -> None:
        self.v = v

    def keys(self):
        return ["/V"]

    def get(self, k, default=None):
        return self.v if k == "/V" else default


def _scalar_kind(o, pk) -> str:
    if isinstance(o, pk.String):
        return "string"
    if isinstance(o, pk.Name):
        return "name"
    if isinstance(o, bool):
        return "bool"
    if isinstance(o, int) or type(o).__name__ == "Decimal":
        return "number"
    return type(o).__name__


def subset_font_objects(pdf, pk) -> set[tuple[int, int]]:
    """Objects whose content follows the glyph set of a subset font (a font whose /BaseFont or
    /FontName has a subset tag): the font dictionaries, descriptors, programs, ToUnicode maps,
    width arrays and CID maps. Their roles are never pinned whole."""
    out: set[tuple[int, int]] = set()

    def tagged(d) -> bool:
        return any(SUBSET.match(str(d.get(k, ""))[1:]) for k in ("/BaseFont", "/FontName"))

    def take(x) -> None:
        if isinstance(x, pk.Object) and getattr(x, "is_indirect", False):
            out.add(x.objgen)

    for o in pdf.objects:
        if not (isinstance(o, pk.Dictionary) and is_font(o)):
            continue
        kids = [k for k in _array(o.get("/DescendantFonts"), pk) if isinstance(k, pk.Dictionary)]
        if not (tagged(o) or any(tagged(k) for k in kids)):
            continue
        take(o)
        take(o.get("/DescendantFonts"))
        for f in [o, *kids]:
            take(f)
            for k in ("/ToUnicode", "/Widths", "/W", "/CIDToGIDMap", "/FontDescriptor"):
                take(f.get(k))
            desc = f.get("/FontDescriptor")
            if isinstance(desc, pk.Dictionary):
                for k in ("/FontFile", "/FontFile2", "/FontFile3", "/CIDSet"):
                    take(desc.get(k))
    return out


def role_of(kind: str, o, pk) -> str:
    """The structural role of an object: its kind and its sorted top-level keys."""
    d = o.stream_dict if isinstance(o, pk.Stream) else o
    if isinstance(d, pk.Dictionary):
        return kind + "{" + ",".join(sorted(str(k) for k in d.keys())) + "}"
    return kind


# Metadata keys a document may add without a sample having them: reported as a warning
# (UNSEEN_METADATA_KEY) when the value keeps to its rule, else an unseen key stays critical.
# Keys that can start actions or carry files (/OpenAction, /AA, /Names, /AcroForm, /Metadata,
# /OCProperties, /Outlines, /URI, ...) are never on it.
METADATA_ALLOWLIST: dict[str, frozenset[str]] = {
    "dict:info": frozenset({"/Title", "/Author", "/Subject", "/Keywords", "/Trapped"}),
    "dict:/Catalog": frozenset({"/Lang", "/PageLabels", "/MarkInfo", "/ViewerPreferences"}),
}
META_STRING_MAX = 256  # bytes of an Info text string
META_LANG_MAX = 35  # bytes of /Lang
META_LABEL_PREFIX_MAX = 32  # bytes of a page label prefix /P
META_LABEL_PREFIX_TOTAL = 64  # all /P prefixes of a /PageLabels tree together
META_PRINT_RANGE_MAX = 16  # entries of /PrintPageRange
META_NUMBER_DIGITS = 4  # digits of /NumCopies and /St
_LANG = re.compile(rb"[A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*")
_VIEWER_BOOL = frozenset(
    {
        "/HideToolbar",
        "/HideMenubar",
        "/HideWindowUI",
        "/FitWindow",
        "/CenterWindow",
        "/DisplayDocTitle",
        "/PickTrayByPDFSize",
    }
)
_BOXES = frozenset({"/MediaBox", "/CropBox", "/BleedBox", "/TrimBox", "/ArtBox"})
_VIEWER_NAMES: dict[str, frozenset[str]] = {
    "/NonFullScreenPageMode": frozenset({"/UseNone", "/UseOutlines", "/UseThumbs", "/UseOC"}),
    "/Direction": frozenset({"/L2R", "/R2L"}),
    "/ViewArea": _BOXES,
    "/ViewClip": _BOXES,
    "/PrintArea": _BOXES,
    "/PrintClip": _BOXES,
    "/PrintScaling": frozenset({"/None", "/AppDefault"}),
    "/Duplex": frozenset({"/Simplex", "/DuplexFlipShortEdge", "/DuplexFlipLongEdge"}),
}
_LABEL_STYLES = frozenset({"/D", "/R", "/r", "/A", "/a"})


def _direct(v) -> bool:
    return not getattr(v, "is_indirect", False)


def _small_int(v, lo: int, hi: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _meta_text(v, pk, limit: int) -> bool:
    if not isinstance(v, pk.String) or not _direct(v):
        return False
    b = bytes(v)
    return len(b) <= limit and charset_class(b) != CS_BINARY


def metadata_value_ok(key: str, v, pk, pages: int) -> bool:
    """Whether the value of an allowlisted metadata key keeps to its rule (all direct
    objects; see METADATA_ALLOWLIST)."""
    if not _direct(v):
        return False
    if key in ("/Title", "/Author", "/Subject", "/Keywords"):
        return _meta_text(v, pk, META_STRING_MAX)
    if key == "/Trapped":
        return isinstance(v, pk.Name) and str(v) in ("/True", "/False", "/Unknown")
    if key == "/Lang":
        return isinstance(v, pk.String) and len(bytes(v)) <= META_LANG_MAX and bool(_LANG.fullmatch(bytes(v)))
    if key == "/MarkInfo":
        return isinstance(v, pk.Dictionary) and all(
            str(k) in ("/Marked", "/UserProperties", "/Suspects")
            and isinstance(v.get(k), bool)
            and _direct(v.get(k))
            for k in v.keys()
        )
    if key == "/ViewerPreferences":
        if not isinstance(v, pk.Dictionary):
            return False
        for key_ in v.keys():
            x, k = v.get(key_), str(key_)
            if not _direct(x):
                return False
            if k in _VIEWER_BOOL:
                ok = isinstance(x, bool)
            elif k in _VIEWER_NAMES:
                ok = isinstance(x, pk.Name) and str(x) in _VIEWER_NAMES[k]
            elif k == "/NumCopies":
                ok = _small_int(x, 1, 10**META_NUMBER_DIGITS - 1)
            elif k == "/PrintPageRange":
                ok = (
                    isinstance(x, pk.Array)
                    and len(x) <= META_PRINT_RANGE_MAX
                    and len(x) % 2 == 0
                    and all(_direct(e) and _small_int(e, 0, pages) for e in x)
                )
            else:
                ok = False
            if not ok:
                return False
        return True
    if key == "/PageLabels":
        # a flat number tree (/Nums only): at most one label per page, in page order
        if not isinstance(v, pk.Dictionary) or [str(k) for k in v.keys()] != ["/Nums"]:
            return False
        nums = v.get("/Nums")
        if not isinstance(nums, pk.Array) or not _direct(nums) or len(nums) % 2 or len(nums) // 2 > pages:
            return False
        last, prefix = -1, 0
        for i in range(0, len(nums), 2):
            at, lab = nums[i], nums[i + 1]
            if not (_small_int(at, last + 1, pages - 1) and isinstance(lab, pk.Dictionary) and _direct(lab)):
                return False
            last = at
            for key_ in lab.keys():
                x, k = lab.get(key_), str(key_)
                if not _direct(x):
                    return False
                if k == "/S":
                    ok = isinstance(x, pk.Name) and str(x) in _LABEL_STYLES
                elif k == "/P":
                    prefix += len(bytes(x)) if isinstance(x, pk.String) else 0
                    ok = _meta_text(x, pk, META_LABEL_PREFIX_MAX) and prefix <= META_LABEL_PREFIX_TOTAL
                elif k == "/Type":
                    ok = isinstance(x, pk.Name) and str(x) == "/PageLabel"
                elif k == "/St":
                    ok = _small_int(x, 1, 10**META_NUMBER_DIGITS - 1)
                else:
                    ok = False
                if not ok:
                    return False
        return True
    return False


def _min_written(v, pk, depth: int = 0) -> int:
    """The fewest bytes a direct value takes written out (a string as a literal with only
    the escapes it needs): what an excused key may take off the size budgets, never more
    than the file can have spent on it."""
    if depth > 8:
        return 0
    if isinstance(v, bool):
        return 4 if v else 5
    if isinstance(v, pk.String):
        b = bytes(v)
        return 2 + len(b) + sum(1 for c in b if c in b"()\\")
    if isinstance(v, pk.Name):
        return len(str(v))
    if isinstance(v, pk.Dictionary):
        return 4 + sum(len(str(k)) + 1 + _min_written(v.get(k), pk, depth + 1) for k in v.keys())
    if isinstance(v, pk.Array):
        return 2 + sum(1 + _min_written(x, pk, depth + 1) for x in v)
    return len(str(v))


def metadata_keys(pdf, pk) -> dict[str, dict[str, Any]]:
    """Per allowlisted kind (Info, catalog), the allowlisted keys present: whether the value
    keeps to its rule, its written bytes and the key names inside it."""
    out: dict[str, dict[str, Any]] = {}
    pages = len(pdf.pages)
    for kind, d in (("dict:info", pdf.trailer.get("/Info")), ("dict:/Catalog", pdf.Root)):
        if not isinstance(d, pk.Dictionary):
            continue
        present = sorted(k for k in METADATA_ALLOWLIST[kind] if k in d)
        if present:
            # the dictionary's hash with each subset of these keys taken out: the check takes
            # out the ones the samples never had (at most 2^9 subsets, in practice a few)
            out.setdefault(kind, {})["<without>"] = {
                ",".join(sub): _vh(
                    canonical(pk.Dictionary({str(k): d[k] for k in d.keys() if str(k) not in sub}), pk)
                )
                for n in range(1, len(present) + 1)
                for sub in itertools.combinations(present, n)
            }
        for k in present:
            v = d.get(k)
            raw = d.get_raw(k) if hasattr(d, "get_raw") else v
            written = _min_written(v, pk) if _direct(raw) else 8
            inner = (
                sorted(dict_keys(v, pk)) if isinstance(v, (pk.Dictionary, pk.Array)) and _direct(v) else []
            )
            out.setdefault(kind, {})[k] = {
                "ok": metadata_value_ok(k, v, pk, pages) and _direct(raw),
                "bytes": len(k) + 1 + written,
                "inner": inner,
            }
    return out


def object_facts(pdf, pk, referenced):
    """Whole-file object accounting: every indirect object's kind and written size, which
    objects nothing references, the dictionary key names per kind (the trailer under
    "trailer"), and per structural role (see role_of) the count, the largest written size and
    the value shapes (see value_shapes)."""
    kinds, unref = {}, []
    keys: dict[str, set[str]] = {"trailer": dict_keys(pdf.trailer, pk)}
    roles: dict[str, dict] = {}
    try:
        glyph_dependent = subset_font_objects(pdf, pk)
    except Exception:  # a broken font tree: no pin exemption, the font checks report it
        glyph_dependent = set()

    def add_role(role: str, o, size: int, objgen=None) -> None:
        d = o.stream_dict if isinstance(o, pk.Stream) else o
        r = roles.setdefault(
            role,
            {
                "n": 0,
                "bytes": 0,
                "values": {},
                "h": [],
                "kind": role.split("{", 1)[0],
                "keys": sorted(str(k) for k in d.keys()) if isinstance(d, (pk.Dictionary, _Wrap)) else [],
            },
        )
        if objgen in glyph_dependent:
            r["gd"] = True
        r["n"] += 1
        r["bytes"] = max(r["bytes"], size)
        value_shapes(o, pk, r["values"])
        h = _vh(canonical(o, pk))
        if r["h"] != ["<many>"] and h not in r["h"]:
            r["h"] = sorted([*r["h"], h]) if len(r["h"]) < MAX_VALUES else ["<many>"]

    add_role(role_of("trailer", pdf.trailer, pk), pdf.trailer, len(pdf.trailer.unparse(resolved=True)))
    info = getattr(pdf.trailer.get("/Info"), "objgen", None)
    # by xref entry, not pdf.objects: an indirect number or boolean comes back as a plain
    # Python value there, without an objgen
    for objgen, e in sorted(pdf.get_xref_table().items()):
        if e.type not in (1, 2) or objgen == (0, 0):
            continue
        o = pdf.get_object(objgen)
        is_stream = isinstance(o, pk.Stream)
        if isinstance(o, (pk.Dictionary, pk.Stream)):
            k = ("stream:" if is_stream else "dict:") + _kind_of(o, pk)
            if objgen == info:
                k = "dict:info"
            size = len((o.stream_dict if is_stream else o).unparse(resolved=True))
            keys.setdefault(k, set()).update(dict_keys(o, pk))
            add_role(role_of(k, o, pk), o, size, objgen)
        else:
            k = "value:array" if isinstance(o, pk.Array) else "value:" + _scalar_kind(o, pk)
            size = len(pk.Object.unparse(o, resolved=True)) if isinstance(o, pk.Object) else len(str(o))
            if isinstance(o, pk.Array):  # direct dictionaries inside an indirect array
                keys.setdefault(k, set()).update(dict_keys(o, pk))
            # indirect arrays and scalars (a string, a number) get roles and value shapes too
            add_role(k, _Wrap(o), size, objgen)
        rec = kinds.setdefault(k, [0, 0])
        rec[0] += 1
        rec[1] = max(rec[1], size)
        if objgen not in referenced:
            unref.append(k)
    try:
        meta = metadata_keys(pdf, pk)
    except Exception:  # unreadable: no key is excused
        meta = {}
    return {
        "metadataKeys": meta,
        "kinds": kinds,
        "count": sum(v[0] for v in kinds.values()),
        "unreferenced": sorted(unref),
        "keys": {k: sorted(v) for k, v in sorted(keys.items())},
        "roles": roles,
    }


# ---------------------------------------------------------------- fonts
def component_glyphs(tt, hashes: list[str]) -> list[str]:
    """Hashes of the glyphs that composite glyphs draw as components (an accent, a base
    letter): no code maps them, they show only inside their composite."""
    gl, order = tt["glyf"], tt.getGlyphOrder()
    index = {n: i for i, n in enumerate(order)}
    out = set()
    for name in order:
        g = gl[name]
        if g.isComposite():
            for c in g.components:
                if c.glyphName in index:
                    out.add(hashes[index[c.glyphName]])
    return sorted(out)


def glyph_record(span: bytes) -> tuple[bytes, bool]:
    """The bytes of a glyph description (padding cut), with the glyph indexes of composite
    components zeroed (a subset renumbers them; the resolved outline binds them), and whether
    it parsed."""
    used = glyph_length(span)
    if used is None:
        return span, False
    rec = bytearray(span[:used])
    if used >= 10 and int.from_bytes(rec[0:2], "big", signed=True) < 0:
        i, more = 10, True
        while more:
            flags16 = int.from_bytes(rec[i : i + 2], "big")
            rec[i + 2 : i + 4] = b"\0\0"
            i += 4 + (4 if flags16 & 1 else 2)
            i += 2 if flags16 & 8 else 4 if flags16 & 0x40 else 8 if flags16 & 0x80 else 0
            more = bool(flags16 & 0x20)
    return bytes(rec), True


def strip_instructions(rec: bytes) -> bytes:
    """A glyph description (from glyph_record) without its hinting instructions: what a
    subsetter that drops hinting writes, every other byte kept."""
    if len(rec) < 10:
        return rec
    nc = int.from_bytes(rec[0:2], "big", signed=True)
    if nc >= 0:
        at = 10 + 2 * nc
        n = int.from_bytes(rec[at : at + 2], "big")
        return rec[:at] + b"\0\0" + rec[at + 2 + n :]
    out, i, more, has = bytearray(rec), 10, True, False
    while more:
        flags16 = int.from_bytes(out[i : i + 2], "big")
        has = has or bool(flags16 & 0x100)
        out[i : i + 2] = (flags16 & ~0x100).to_bytes(2, "big")
        i += 4 + (4 if flags16 & 1 else 2)
        i += 2 if flags16 & 8 else 4 if flags16 & 0x40 else 8 if flags16 & 0x80 else 0
        more = bool(flags16 & 0x20)
    return bytes(out[:i]) if has else bytes(out)


def _bbox(coords) -> tuple[int, int, int, int] | None:
    pts = list(coords)
    if not pts:
        return None
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    return (round(min(xs)), round(min(ys)), round(max(xs)), round(max(ys)))


def _header_bbox(rec: bytes) -> tuple[int, ...] | None:
    if len(rec) < 10:
        return None
    return tuple(int.from_bytes(rec[k : k + 2], "big", signed=True) for k in (2, 4, 6, 8))


# composite flags that change the result: ARGS_ARE_XY_VALUES, ROUND_XY_TO_GRID,
# USE_MY_METRICS, OVERLAP_COMPOUND, SCALED and UNSCALED_COMPONENT_OFFSET (the others say how
# the values are written)
COMPONENT_MEANING = 0x0002 | 0x0004 | 0x0200 | 0x0400 | 0x0800 | 0x1000


def glyph_details(tt, *, reference: bool = False, outlines: bool = True) -> dict[str, Any]:
    """Per glyph, in glyph order:

    - `glyphs`: hash of what the glyph is, whatever the byte encoding: contour count,
      points, on-curve and overlap flags, contour ends, composite flags that change the
      result with offsets and transforms (the resolved outline binds the components), the
      hinting program and the horizontal metrics (advance and left side bearing);
    - `outlines`: the same without the hinting program, for a glyph a subsetter may have
      stripped of hinting: a document glyph with instructions gets an empty entry (it must
      match in full), a `reference` font keeps every glyph's;
    - `raw`: hash of the description bytes (component indexes zeroed): the encoding, which
      must be the reference's or the samples' (`rawStripped` for a reference: the bytes
      without instructions), or fontTools' own packing for a producer that writes that;
    - `nonCanonical`: indexes of glyphs whose bytes are not what fontTools writes for them;
    - `stats`: [points, contours, instruction bytes, description bytes, outside the font box].

    Plus `bboxBad`, `bboxDev` and `boxes` (glyphs whose header box is not their points' box,
    the largest difference in units, and per such glyph a hash of its identity and its box:
    a writer that recomputes boxes stores the points' box, one that copies them stores the
    source font's), `programBad` (hinting programs that are not well-formed
    instruction streams, fpgm and prep included) and `recordBad` (descriptions that do not
    parse)."""
    gl = tt["glyf"]
    hm = tt["hmtx"].metrics if "hmtx" in tt else {}
    raw = tt.reader["glyf"] if "glyf" in tt.reader else b""  # noqa: SIM401 (the reader has no get)
    loca = list(tt["loca"]) if "loca" in tt else []
    head = tt["head"]
    box = (head.xMin, head.yMin, head.xMax, head.yMax)
    out: dict[str, Any] = {
        "glyphs": [],
        "outlines": [],
        "raw": [],
        "rawStripped": [],
        "nonCanonical": [],
        "keys": [],
        "boxes": [],
        "stats": [],
        "bboxBad": 0,
        "bboxDev": 0,
        "recordBad": 0,
    }
    out["programBad"] = sum(
        1 for t in ("fpgm", "prep") if t in tt and not program_ok(tt[t].program.getBytecode(), glyph=False)
    )
    for i, name in enumerate(tt.getGlyphOrder()):
        g = gl[name]
        span = raw[loca[i] : loca[i + 1]] if i + 1 < len(loca) else b""
        rec, ok = glyph_record(span)
        out["recordBad"] += not ok
        coords, ends, flags = g.getCoordinates(gl)
        prog = g.program.getBytecode() if getattr(g, "program", None) is not None else b""
        if prog and not program_ok(prog):
            out["programBad"] += 1
        computed, header = _bbox(coords), _header_bbox(rec)
        box_ok = computed is None or header == computed
        out["bboxBad"] += not box_ok
        if not box_ok and header is not None:
            out["bboxDev"] = max(out["bboxDev"], *(abs(a - b) for a, b in zip(header, computed, strict=True)))
        comps = [
            (c.flags & COMPONENT_MEANING, c.x, c.y, repr(getattr(c, "transform", None)))
            for c in getattr(g, "components", None) or []
        ]
        drawn = repr(
            (g.numberOfContours, list(coords), list(ends), bytes(flags), comps, hm.get(name))
        ).encode()
        # a glyph without a program is its outline: one hash for both
        out["glyphs"].append(_h(b"g3" + drawn + b"|" + prog) if prog else _h(b"o3" + drawn))
        out["outlines"].append(_h(b"o3" + drawn) if outlines and (reference or not prog) else "")
        out["keys"].append(_h(b"o3" + drawn))
        if not box_ok:  # a stored box that is not the points' box: bound to the glyph apart
            out["boxes"].append(_h(b"box|" + out["keys"][-1].encode() + repr(header).encode()))
        out["raw"].append(_h(b"raw" + rec))
        out["rawStripped"].append(_h(b"raw" + strip_instructions(rec)))
        try:
            canonical = glyph_record(g.compile(gl, recalcBBoxes=False))[0] == rec
        except Exception:
            canonical = False
        if not canonical and rec:
            out["nonCanonical"].append(i)
        outside = computed is not None and not (
            box[0] <= computed[0]
            and box[1] <= computed[1]
            and computed[2] <= box[2]
            and computed[3] <= box[3]
        )
        out["stats"].append([len(coords), len(ends), len(prog), len(rec), int(outside)])
    return out


def glyph_hashes(tt, *, outline: bool = False, reference: bool = False):
    """The `glyphs` (or with `outline`, the `outlines`) of glyph_details."""
    return glyph_details(tt, reference=reference, outlines=outline)["outlines" if outline else "glyphs"]


# TrueType instruction opcodes; NPUSHB, NPUSHW, PUSHB[n] and PUSHW[n] carry inline data
def _tt_opcodes() -> frozenset[int]:
    from fontTools.ttLib.tables import ttProgram

    return frozenset(ttProgram.opcodeDict)


def program_ok(b: bytes, *, glyph: bool = True) -> bool:
    """A well-formed TrueType instruction stream: defined opcodes only, every push complete,
    and, in a glyph program, no push whose values are dropped at once (POP or CLEAR right
    after a push: no effect, so only room for data; genuine glyph hinting never does it, while
    font programs do inside function definitions and are bound by hash)."""
    ops = _tt_opcodes()
    i, n = 0, len(b)
    pushed = False
    while i < n:
        o = b[i]
        i += 1
        was_push = pushed
        pushed = o in (0x40, 0x41) or 0xB0 <= o <= 0xBF
        if o in (0x40, 0x41):  # NPUSHB, NPUSHW
            if i >= n:
                return False
            i += 1 + b[i] * (1 if o == 0x40 else 2)
        elif 0xB0 <= o <= 0xB7:
            i += o - 0xAF
        elif 0xB8 <= o <= 0xBF:
            i += 2 * (o - 0xB7)
        elif o not in ops or (glyph and o in (0x21, 0x22) and was_push):
            return False
        if i > n:
            return False
    return True


def _width_off(w, glyph, hm, upem) -> bool:
    """A width that is not the glyph's advance x 1000 / unitsPerEm within one unit of its last
    written digit (a writer rounds or truncates)."""
    try:
        value = float(w)
    except (TypeError, ValueError):
        return True
    if glyph not in hm:
        return True
    return abs(value - hm[glyph][0] * 1000 / upem) > 10.0 ** -_num_shape(w)[1] + 1e-9


ROUNDING_MODES = ("halfup", "even", "floor", "ceil")
ROUNDING_PLACES = 5  # 0 to 4 decimal places
SIGNIFICANT = (5, 6, 7, 8)  # or a number of significant digits (printf %g)
N_FIXED = len(ROUNDING_MODES) * ROUNDING_PLACES * 2  # x (fixed places, trailing zeros stripped)
N_ROUNDING = N_FIXED + len(SIGNIFICANT)


def rounding_name(i: int) -> str:
    if i >= N_FIXED:
        return f"{SIGNIFICANT[i - N_FIXED]} significant digits"
    mode, rest = divmod(i, ROUNDING_PLACES * 2)
    places, strip = divmod(rest, 2)
    return f"{ROUNDING_MODES[mode]} {places}{' stripped' if strip else ''}"


def _spell(q: Fraction, mode: str, places: int, strip: bool) -> str:
    x = q * 10**places
    v = {
        "halfup": math.floor(x + Fraction(1, 2)),
        "even": round(x),
        "floor": math.floor(x),
        "ceil": math.ceil(x),
    }[mode]
    sign, v = ("-" if v < 0 else ""), abs(v)
    whole, frac = divmod(v, 10**places)
    txt = str(whole) + ("." + str(frac).zfill(places) if places else "")
    if strip and places:
        txt = txt.rstrip("0").rstrip(".")
    return sign + txt


def rounding_miss(w, advance: int, upem: int, miss: list[int] | None) -> None:
    """Count, per way of writing a width (ROUNDING_MODES x places x stripped), whether the
    written spelling differs from that writing of advance x 1000 / unitsPerEm. A writer uses
    one way: any other spelling (one more zero, the other rounding) is room for data."""
    if miss is None:
        return
    written = str(w)
    q = Fraction(advance * 1000, upem)
    i = 0
    for mode in ROUNDING_MODES:
        for places in range(ROUNDING_PLACES):
            for strip in (False, True):
                if _spell(q, mode, places, strip) != written:
                    miss[i] += 1
                i += 1
    for sig in SIGNIFICANT:
        if format(float(q), f".{sig}g") != written:
            miss[i] += 1
        i += 1


MAX_CID_WIDTHS = 1 << 16  # CIDs one /W array may give widths for


def _cid_widths(w_array, pk):
    """(cid, width) pairs of a CIDFont /W array: `c [w1 w2 ...]` and `c_first c_last w`."""
    items = list(w_array)
    if len(items) > MAX_CID_WIDTHS:
        raise ValueError("too many entries")
    i = 0
    while i < len(items):
        first = int(items[i])
        nxt = items[i + 1] if i + 1 < len(items) else None
        if isinstance(nxt, pk.Array):
            for k, w in enumerate(nxt):
                yield first + k, w
            i += 2
        else:
            last = int(nxt) if nxt is not None else first
            if last - first > MAX_CID_WIDTHS:
                raise ValueError("range")
            for cid in range(first, last + 1):
                yield cid, items[i + 2]
            i += 3


def cid_widths_off(pdf, pk, miss: list[int] | None = None, errors: list[int] | None = None) -> int:
    """/W entries of CIDFontType2 fonts that do not follow the embedded program (as
    `widths_off`), or name a CID that maps no glyph of the font. Some producers write /W from
    another copy of the font, so the profile enforces this only when every sample had none."""
    from fontTools.ttLib import TTFont

    off = 0
    for o in pdf.objects:
        if not (isinstance(o, pk.Dictionary) and o.get("/Subtype") == "/CIDFontType2"):
            continue
        desc, w_array, cmap = o.get("/FontDescriptor"), o.get("/W"), o.get("/CIDToGIDMap")
        if (
            not isinstance(desc, pk.Dictionary)
            or "/FontFile2" not in desc
            or not isinstance(w_array, pk.Array)
        ):
            continue
        opened = False
        try:
            tt: Any = TTFont(io.BytesIO(read_bounded(desc.FontFile2, pk)), lazy=False)
            upem, hm, order = tt["head"].unitsPerEm, tt["hmtx"].metrics, tt.getGlyphOrder()
            opened = True
            gmap = None if cmap is None or cmap == "/Identity" else read_bounded(cmap, pk)
            pairs = list(itertools.islice(_cid_widths(w_array, pk), MAX_CID_WIDTHS + 1))
            if len(pairs) > MAX_CID_WIDTHS:
                raise ValueError("too many widths")
        except Exception:
            off += 1  # an unreadable /W or map; a program that does not open is FONT_ERROR
            if errors is not None and not opened:
                errors[0] += 1
            continue
        for cid, w in pairs:
            gid = cid if gmap is None else int.from_bytes(gmap[2 * cid : 2 * cid + 2] or b"\xff\xff", "big")
            glyph = order[gid] if 0 <= gid < len(order) else None
            if glyph is None or _width_off(w, glyph, hm, upem):
                off += 1
            elif glyph in hm:
                rounding_miss(w, hm[glyph][0], upem, miss)
    return off


def widths_off(pdf, pk, miss: list[int] | None = None, errors: list[int] | None = None) -> int:
    """/Widths entries of simple TrueType fonts that do not follow the embedded program: each
    must be the glyph's advance x 1000 / unitsPerEm, within one unit of its last written digit
    (a writer rounds or truncates); 0 only for a code the font does not map. A width is room
    for data only within that rounding."""
    from fontTools.ttLib import TTFont

    off = 0
    for o in pdf.objects:
        if not (isinstance(o, pk.Dictionary) and is_font(o) and o.get("/Subtype") == "/TrueType"):
            continue
        desc, widths = o.get("/FontDescriptor"), o.get("/Widths")
        if (
            not isinstance(desc, pk.Dictionary)
            or "/FontFile2" not in desc
            or not isinstance(widths, pk.Array)
        ):
            continue
        try:
            tt: Any = TTFont(io.BytesIO(read_bounded(desc.FontFile2, pk)), lazy=False)
            upem = tt["head"].unitsPerEm
            hm = tt["hmtx"].metrics
            order = tt.getGlyphOrder()
            enc = simple_encoding(o, pk)
        except Exception:
            if errors is not None:  # an unparseable program: reported as FONT_ERROR
                errors[0] += 1
            continue
        try:
            first = int(o.get("/FirstChar", 0))
        except Exception:
            off += len(widths)  # widths for codes nobody can name
            continue
        for i, w in enumerate(widths):
            code = first + i
            glyph = _code_glyph(tt, code, enc, order)
            try:
                value = float(w)
            except (TypeError, ValueError):
                off += 1
                continue
            if glyph is None:  # an unmapped code: 0 or the width of .notdef
                if value == 0:
                    continue
                glyph = ".notdef"
            if _width_off(w, glyph, hm, upem):
                off += 1
            else:
                rounding_miss(w, hm[glyph][0], upem, miss)
    return off


def widths_span_bad(pdf, pk) -> int:
    """Simple fonts whose /Widths length is not /LastChar - /FirstChar + 1."""
    bad = 0
    for o in pdf.objects:
        if isinstance(o, pk.Dictionary) and is_font(o) and isinstance(o.get("/Widths"), pk.Array):
            try:
                bad += len(o.Widths) != int(o.get("/LastChar")) - int(o.get("/FirstChar")) + 1
            except (TypeError, ValueError):
                bad += 1
    return bad


def glyph_length(data: bytes) -> int | None:
    """Bytes a TrueType glyph description uses (simple or composite), or None when it is
    malformed. A reader ignores whatever follows inside the glyph's loca span."""
    if not data:
        return 0
    n = len(data)
    if n < 10:
        return None
    nc = int.from_bytes(data[0:2], "big", signed=True)
    i = 10
    if nc >= 0:
        if i + 2 * nc + 2 > n:
            return None
        points = int.from_bytes(data[i + 2 * nc - 2 : i + 2 * nc], "big") + 1 if nc else 0
        i += 2 * nc
        i += 2 + int.from_bytes(data[i : i + 2], "big")
        flags: list[int] = []
        while len(flags) < points:
            if i >= n:
                return None
            f = data[i]
            i += 1
            reps = 1
            if f & 8:
                if i >= n:
                    return None
                reps += data[i]
                i += 1
            flags += [f] * reps
        for f in flags[:points]:
            i += 1 if f & 2 else 0 if f & 16 else 2
        for f in flags[:points]:
            i += 1 if f & 4 else 0 if f & 32 else 2
        return i if i <= n else None
    more, instructions = True, False
    while more:
        if i + 4 > n:
            return None
        flags16 = int.from_bytes(data[i : i + 2], "big")
        i += 4 + (4 if flags16 & 1 else 2)
        i += 2 if flags16 & 8 else 4 if flags16 & 0x40 else 8 if flags16 & 0x80 else 0
        more = bool(flags16 & 0x20)
        instructions = instructions or bool(flags16 & 0x100)  # any component may set it
    if instructions:
        if i + 2 > n:
            return None
        i += 2 + int.from_bytes(data[i : i + 2], "big")
    return i if i <= n else None


def glyf_excess(glyf: bytes, loca: list[int]) -> int:
    """Bytes inside glyph spans that no glyph description uses, beyond the up to 3 zero bytes
    of alignment padding a writer may leave (a malformed glyph counts its whole span), and
    the bytes after the last glyph (loca[-1]) on the same terms."""
    tail = glyf[loca[-1] :] if loca else glyf
    out = len(tail) if len(tail) > 3 or tail.strip(b"\x00") else 0
    for a, b in itertools.pairwise(loca):
        span = glyf[a:b]
        used = glyph_length(span)
        if used is None:
            out += len(span)
            continue
        pad = span[used:]
        if len(pad) > 3 or pad.strip(b"\x00"):
            out += len(pad)
    return out


# pinnable in a subset (OS/2 and name follow the glyph set: their fields and records are checked)
GLYPH_FREE_TABLES = frozenset({"cvt", "fpgm", "prep", "gasp"})


def _sfnt_sum(b: bytes) -> int:
    b = b + b"\x00" * (-len(b) % 4)
    return sum(int.from_bytes(b[i : i + 4], "big") for i in range(0, len(b), 4)) & 0xFFFFFFFF


FIXED_TABLE_BYTES = {"head": 54, "hhea": 36, "maxp": 32, "vhea": 36}
OS2_BYTES = {0: 78, 1: 86, 2: 96, 3: 96, 4: 96, 5: 100}
POST_STANDARD_NAMES = 258


def _u16(b: bytes, at: int) -> int:
    return int.from_bytes(b[at : at + 2], "big") if at + 2 <= len(b) else -1


def _u32(b: bytes, at: int) -> int:
    return int.from_bytes(b[at : at + 4], "big") if at + 4 <= len(b) else -1


def _covered(spans: list[tuple[int, int]]) -> int:
    total, end = 0, 0
    for a, hi in sorted(spans):
        lo = max(a, end)
        if hi > lo:
            total += hi - lo
            end = hi
    return total


def _cmap_sub_size(t: bytes, off: int) -> int:
    """The size a cmap subtable's format and counts imply (-1 for an unknown format or one
    whose fields do not agree): its declared length must be exactly this."""
    fmt = _u16(t, off)
    if fmt == 0:
        return 262
    if fmt == 2:
        keys = [_u16(t, off + 6 + 2 * i) for i in range(256)]
        nsub = max(keys) // 8 + 1 if min(keys) >= 0 else -1
        end = off + 518 + 8 * nsub
        for j in range(max(0, nsub)):
            sh = off + 518 + 8 * j
            count, rng = _u16(t, sh + 2), _u16(t, sh + 6)
            if count > 0:
                end = max(end, sh + 6 + rng + 2 * count)
        return end - off
    if fmt == 4:
        seg2 = _u16(t, off + 6)
        segs = seg2 // 2
        if seg2 % 2 or segs == 0:
            return -1
        search = 2 * (1 << (segs.bit_length() - 1))
        if (_u16(t, off + 8), _u16(t, off + 10), _u16(t, off + 12)) != (
            search,
            segs.bit_length() - 1,
            seg2 - search,
        ):
            return -1  # binary search fields are derived: other values carry data
        ends, starts = off + 14, off + 16 + seg2
        ranges = off + 16 + 3 * seg2
        end = off + 16 + 4 * seg2
        for i in range(segs):
            ro = _u16(t, ranges + 2 * i)
            if ro:
                last = _u16(t, ends + 2 * i) - _u16(t, starts + 2 * i)
                end = max(end, ranges + 2 * i + ro + 2 * (last + 1))
        return end - off
    if fmt == 6:
        return 10 + 2 * _u16(t, off + 8)
    if fmt == 10:
        return 20 + 2 * _u32(t, off + 16)
    if fmt in (12, 13):
        return 16 + 12 * _u32(t, off + 12)
    if fmt == 8:
        return 16 + 8192 + 12 * _u32(t, off + 8208)
    if fmt == 14:
        n = _u32(t, off + 6)
        end = off + 10 + 11 * n
        for i in range(n):
            rec = off + 10 + 11 * i
            dflt = int.from_bytes(t[rec + 3 : rec + 7], "big")
            ndef = int.from_bytes(t[rec + 7 : rec + 11], "big")
            if dflt:
                end = max(end, off + dflt + 4 + 4 * _u32(t, off + dflt))
            if ndef:
                end = max(end, off + ndef + 4 + 5 * _u32(t, off + ndef))
        return end - off
    return -1


def _cmap_unused(t: bytes) -> int:
    """Bytes of a cmap table no encoding record reaches; -1 when a record points outside, a
    subtable has an unknown format, or its declared length is not its format's size."""
    n = _u16(t, 2)
    if n < 0 or 4 + 8 * n > len(t) or _u16(t, 0) != 0:  # version 0 is the only one
        return -1
    spans = [(0, 4 + 8 * n)]
    for i in range(n):
        off = _u32(t, 4 + 8 * i + 4)
        fmt = _u16(t, off)
        if fmt in (0, 2, 4, 6):
            length = _u16(t, off + 2)
        elif fmt in (8, 10, 12, 13):
            length = _u32(t, off + 4)
        elif fmt == 14:
            length = _u32(t, off + 2)
        else:
            return -1
        if length <= 0 or off + length > len(t) or length != _cmap_sub_size(t, off):
            return -1
        spans += _cmap_sub_spans(t, off, length)
    return len(t) - _covered(spans)


def _cmap_sub_spans(t: bytes, off: int, length: int) -> list[tuple[int, int]]:
    """The bytes of a cmap subtable a reader reaches: for formats 2, 4 and 14 the header and
    arrays plus only the glyph index ranges (and variation tables) a record points to, so a
    gap between them counts as unused; other formats are contiguous."""
    fmt = _u16(t, off)
    if fmt == 4:
        seg2 = _u16(t, off + 6)
        spans = [(off, off + 16 + 4 * seg2)]
        ends, starts, ranges = off + 14, off + 16 + seg2, off + 16 + 3 * seg2
        for i in range(seg2 // 2):
            ro = _u16(t, ranges + 2 * i)
            if ro and _u16(t, ends + 2 * i) != 0xFFFF:
                a = ranges + 2 * i + ro
                spans.append((a, a + 2 * (_u16(t, ends + 2 * i) - _u16(t, starts + 2 * i) + 1)))
        return spans
    if fmt == 2:
        keys = [_u16(t, off + 6 + 2 * i) for i in range(256)]
        nsub = max(keys) // 8 + 1
        spans = [(off, off + 518 + 8 * nsub)]
        for j in range(nsub):
            sh = off + 518 + 8 * j
            count, rng = _u16(t, sh + 2), _u16(t, sh + 6)
            if count:
                spans.append((sh + 6 + rng, sh + 6 + rng + 2 * count))
        return spans
    if fmt == 14:
        n = _u32(t, off + 6)
        spans = [(off, off + 10 + 11 * n)]
        for i in range(n):
            rec = off + 10 + 11 * i
            dflt = int.from_bytes(t[rec + 3 : rec + 7], "big")
            ndef = int.from_bytes(t[rec + 7 : rec + 11], "big")
            if dflt:
                spans.append((off + dflt, off + dflt + 4 + 4 * _u32(t, off + dflt)))
            if ndef:
                spans.append((off + ndef, off + ndef + 4 + 5 * _u32(t, off + ndef)))
        return spans
    return [(off, off + length)]


def _post_unused(t: bytes, n_glyphs: int) -> int:
    """Bytes of a post table its format does not use; -1 when it does not fit its format
    (format 2: the name indexes above the standard names must be 258, 259, ... with one
    string each, in order)."""
    version = _u32(t, 0)
    if version in (0x00010000, 0x00030000):
        return len(t) - 32
    if version == 0x00020000:
        n = _u16(t, 32)
        if n != n_glyphs or 34 + 2 * n > len(t):
            return -1
        extra = {x for x in (_u16(t, 34 + 2 * i) for i in range(n)) if x >= POST_STANDARD_NAMES}
        if extra != set(range(POST_STANDARD_NAMES, POST_STANDARD_NAMES + len(extra))):
            return -1
        at = 34 + 2 * n
        for _ in range(len(extra)):
            if at >= len(t):
                return -1
            at += 1 + t[at]
        return len(t) - at if at <= len(t) else -1
    if version == 0x00025000:
        return len(t) - (34 + n_glyphs)
    return -1


def _name_unused(t: bytes) -> int:
    count, base = _u16(t, 2), _u16(t, 4)
    if count < 0 or base < 6 + 12 * count or base > len(t):
        return -1
    spans = [(0, 6 + 12 * count)]
    for i in range(count):
        length, off = _u16(t, 6 + 12 * i + 8), _u16(t, 6 + 12 * i + 10)
        if base + off + length > len(t):
            return -1
        spans.append((base + off, base + off + length))
    if _u16(t, 0) == 1:  # language tag records follow the name records
        return -1
    # bytes no record reaches; a font writer aligns strings with NUL bytes, which carry nothing
    used = bytearray(len(t))
    for lo, hi in spans:
        used[lo:hi] = b"\x01" * (hi - lo)
    return sum(1 for i, b in enumerate(t) if b and not used[i])


def table_unused(tag: str, t: bytes, n_glyphs: int) -> int | None:
    """Bytes of an sfnt table its format does not use (a reader never sees them), -1 when it
    does not fit its format, None for a table without a known exact size."""
    if tag in FIXED_TABLE_BYTES:
        size = 6 if tag == "maxp" and _u32(t, 0) == 0x00005000 else FIXED_TABLE_BYTES[tag]
        return len(t) - size if len(t) >= size else -1
    if tag == "OS/2":
        size = OS2_BYTES.get(_u16(t, 0))
        return None if size is None else (len(t) - size if len(t) >= size else -1)
    if tag == "cmap":
        return _cmap_unused(t)
    if tag == "post":
        return _post_unused(t, n_glyphs)
    if tag == "name":
        return _name_unused(t)
    return None


def sfnt_structure(raw: bytes, tt) -> dict[str, Any]:
    """Table bytes a reader never uses and checksums a writer computes: `tableExcess` (bytes
    after the hmtx and loca entries the glyph count needs), `padNonZero` (non-zero bytes in
    the up to 3 bytes of padding after each table), `checksumBad` (table checksums that do not
    match), `headAdjustOk` (the whole-font checkSumAdjustment), and `headDates` (created,
    modified). A writer that computes these leaves no room in them."""
    out: dict[str, Any] = {"tableExcess": 0, "padNonZero": 0, "checksumBad": 0}
    rdr = tt.reader
    head_at = rdr.tables["head"].offset if "head" in rdr.tables else None
    for tag in rdr.keys():
        e = rdr.tables[tag]
        data = raw[e.offset : e.offset + e.length]
        if tag == "head" and len(data) >= 12:
            data = data[:8] + b"\x00\x00\x00\x00" + data[12:]
        if _sfnt_sum(data) != e.checkSum:
            out["checksumBad"] += 1
        pad = raw[e.offset + e.length : (e.offset + e.length + 3) & ~3]
        out["padNonZero"] += len(pad.strip(b"\x00"))
    # the directory's binary search fields follow numTables
    if len(raw) >= 12:
        nt, sr, es, rs = struct.unpack(">4H", raw[4:12])
        p2 = 1 << (nt.bit_length() - 1) if nt else 0
        out["dirBad"] = int((sr, es, rs) != (p2 * 16, max(0, p2.bit_length() - 1), nt * 16 - p2 * 16))
    if "cmap" in rdr.tables:  # subtable language fields: 0, or the samples' values
        try:
            out["cmapLanguages"] = sorted(
                {
                    f"{t.platformID}.{t.platEncID}.{t.format}.{t.language}"
                    for t in tt["cmap"].tables
                    if t.language
                }
            )
        except Exception:
            out["cmapLanguages"] = ["?"]
    n = tt["maxp"].numGlyphs if "maxp" in tt else 0
    out["numGlyphs"] = n
    for tag in rdr.keys():
        e = rdr.tables[tag]
        unused = table_unused(tag.strip(), raw[e.offset : e.offset + e.length], n)
        if unused is None:
            continue
        if unused < 0:
            out["tableBad"] = out.get("tableBad", 0) + 1
        else:
            out["tableExcess"] += unused
    if "hhea" in tt and "hmtx" in rdr.tables:
        nh = tt["hhea"].numberOfHMetrics
        out["tableExcess"] += max(0, rdr.tables["hmtx"].length - (4 * nh + 2 * max(0, n - nh)))
    if "head" in tt and "loca" in rdr.tables:
        width = 4 if tt["head"].indexToLocFormat else 2
        out["tableExcess"] += max(0, rdr.tables["loca"].length - width * (n + 1))
    # the writer's table layout: directory order and data order (glyph independent)
    out["tableLayout"] = (
        ",".join(rdr.keys()) + "|" + ",".join(sorted(rdr.keys(), key=lambda t: rdr.tables[t].offset))
    )
    if head_at is not None and "head" in tt:
        whole = bytearray(raw)
        stored = int.from_bytes(whole[head_at + 8 : head_at + 12], "big")
        whole[head_at + 8 : head_at + 12] = b"\x00\x00\x00\x00"
        out["headAdjustOk"] = (0xB1B0AFBA - _sfnt_sum(bytes(whole))) & 0xFFFFFFFF == stored
        # from the bytes: fontTools drops the top 32 bits of a date on reading
        head = tt.reader["head"]
        out["headDates"] = [int.from_bytes(head[20:28], "big"), int.from_bytes(head[28:36], "big")]
    return out


# header fields of head, hhea, maxp and post: (table, offset, size, signed, name). Dates and
# checkSumAdjustment are checked elsewhere (headDates, headAdjustOk)
HEADER_FIELDS = (
    ("head", 0, 4, False, "version"),
    ("head", 4, 4, False, "fontRevision"),
    ("head", 12, 4, False, "magic"),
    ("head", 16, 2, False, "flags"),
    ("head", 18, 2, False, "unitsPerEm"),
    ("head", 36, 2, True, "xMin"),
    ("head", 38, 2, True, "yMin"),
    ("head", 40, 2, True, "xMax"),
    ("head", 42, 2, True, "yMax"),
    ("head", 44, 2, False, "macStyle"),
    ("head", 46, 2, False, "lowestRecPPEM"),
    ("head", 48, 2, True, "fontDirectionHint"),
    ("head", 50, 2, True, "indexToLocFormat"),
    ("head", 52, 2, True, "glyphDataFormat"),
    ("hhea", 0, 4, False, "version"),
    ("hhea", 4, 2, True, "ascender"),
    ("hhea", 6, 2, True, "descender"),
    ("hhea", 8, 2, True, "lineGap"),
    ("hhea", 10, 2, False, "advanceWidthMax"),
    ("hhea", 12, 2, True, "minLeftSideBearing"),
    ("hhea", 14, 2, True, "minRightSideBearing"),
    ("hhea", 16, 2, True, "xMaxExtent"),
    ("hhea", 18, 2, True, "caretSlopeRise"),
    ("hhea", 20, 2, True, "caretSlopeRun"),
    ("hhea", 22, 2, True, "caretOffset"),
    ("hhea", 24, 8, False, "reserved"),
    ("hhea", 32, 2, True, "metricDataFormat"),
    ("hhea", 34, 2, False, "numberOfHMetrics"),
    ("maxp", 0, 4, False, "version"),
    ("maxp", 4, 2, False, "numGlyphs"),
    ("maxp", 6, 2, False, "maxPoints"),
    ("maxp", 8, 2, False, "maxContours"),
    ("maxp", 10, 2, False, "maxCompositePoints"),
    ("maxp", 12, 2, False, "maxCompositeContours"),
    ("maxp", 14, 2, False, "maxZones"),
    ("maxp", 16, 2, False, "maxTwilightPoints"),
    ("maxp", 18, 2, False, "maxStorage"),
    ("maxp", 20, 2, False, "maxFunctionDefs"),
    ("maxp", 22, 2, False, "maxInstructionDefs"),
    ("maxp", 24, 2, False, "maxStackElements"),
    ("maxp", 26, 2, False, "maxSizeOfInstructions"),
    ("maxp", 28, 2, False, "maxComponentElements"),
    ("maxp", 30, 2, False, "maxComponentDepth"),
    ("post", 0, 4, False, "format"),
    ("post", 4, 4, True, "italicAngle"),
    ("post", 8, 2, True, "underlinePosition"),
    ("post", 10, 2, True, "underlineThickness"),
    ("post", 12, 4, False, "isFixedPitch"),
    ("post", 16, 4, False, "minMemType42"),
    ("post", 20, 4, False, "maxMemType42"),
    ("post", 24, 4, False, "minMemType1"),
    ("post", 28, 4, False, "maxMemType1"),
    ("OS/2", 0, 2, False, "version"),
    ("OS/2", 2, 2, True, "xAvgCharWidth"),
    ("OS/2", 4, 2, False, "usWeightClass"),
    ("OS/2", 6, 2, False, "usWidthClass"),
    ("OS/2", 8, 2, False, "fsType"),
    ("OS/2", 10, 2, True, "ySubscriptXSize"),
    ("OS/2", 12, 2, True, "ySubscriptYSize"),
    ("OS/2", 14, 2, True, "ySubscriptXOffset"),
    ("OS/2", 16, 2, True, "ySubscriptYOffset"),
    ("OS/2", 18, 2, True, "ySuperscriptXSize"),
    ("OS/2", 20, 2, True, "ySuperscriptYSize"),
    ("OS/2", 22, 2, True, "ySuperscriptXOffset"),
    ("OS/2", 24, 2, True, "ySuperscriptYOffset"),
    ("OS/2", 26, 2, True, "yStrikeoutSize"),
    ("OS/2", 28, 2, True, "yStrikeoutPosition"),
    ("OS/2", 30, 2, True, "sFamilyClass"),
    ("OS/2", 32, 10, False, "panose"),
    ("OS/2", 42, 4, False, "ulUnicodeRange1"),
    ("OS/2", 46, 4, False, "ulUnicodeRange2"),
    ("OS/2", 50, 4, False, "ulUnicodeRange3"),
    ("OS/2", 54, 4, False, "ulUnicodeRange4"),
    ("OS/2", 58, 4, False, "achVendID"),
    ("OS/2", 62, 2, False, "fsSelection"),
    ("OS/2", 64, 2, False, "usFirstCharIndex"),
    ("OS/2", 66, 2, False, "usLastCharIndex"),
    ("OS/2", 68, 2, True, "sTypoAscender"),
    ("OS/2", 70, 2, True, "sTypoDescender"),
    ("OS/2", 72, 2, True, "sTypoLineGap"),
    ("OS/2", 74, 2, False, "usWinAscent"),
    ("OS/2", 76, 2, False, "usWinDescent"),
    ("OS/2", 78, 4, False, "ulCodePageRange1"),
    ("OS/2", 82, 4, False, "ulCodePageRange2"),
    ("OS/2", 86, 2, True, "sxHeight"),
    ("OS/2", 88, 2, True, "sCapHeight"),
    ("OS/2", 90, 2, False, "usDefaultChar"),
    ("OS/2", 92, 2, False, "usBreakChar"),
    ("OS/2", 94, 2, False, "usMaxContext"),
    ("OS/2", 96, 2, False, "usLowerOpticalPointSize"),
    ("OS/2", 98, 2, False, "usUpperOpticalPointSize"),
)
OS2_SIZE = {0: 78, 1: 86, 2: 96, 3: 96, 4: 96, 5: 100}  # bytes per OS/2 version
# fields that follow the glyph set: recomputed from the glyph data
HEADER_DERIVED = frozenset(
    {
        "head.xMin",
        "head.yMin",
        "head.xMax",
        "head.yMax",
        "hhea.advanceWidthMax",
        "hhea.minLeftSideBearing",
        "hhea.minRightSideBearing",
        "hhea.xMaxExtent",
        "hhea.numberOfHMetrics",
        "maxp.numGlyphs",
        "maxp.maxPoints",
        "maxp.maxContours",
        "maxp.maxCompositePoints",
        "maxp.maxCompositeContours",
        "maxp.maxComponentElements",
        "maxp.maxComponentDepth",
        "maxp.maxSizeOfInstructions",
        "head.indexToLocFormat",
        "head.flags.lsb",
        "OS/2.xAvgCharWidth",
        "OS/2.usFirstCharIndex",
        "OS/2.usLastCharIndex",
        "OS/2.usMaxContext",
    }
)
# bit fields a subsetter may prune to the glyph set (fontTools keeps a bit only when the cmap
# still reaches its range): within the samples' and reference's bits and the recomputed ones
HEADER_MASKED = frozenset(
    {
        "OS/2.ulUnicodeRange1",
        "OS/2.ulUnicodeRange2",
        "OS/2.ulUnicodeRange3",
        "OS/2.ulUnicodeRange4",
        "OS/2.ulCodePageRange1",
        "OS/2.ulCodePageRange2",
    }
)
# derived fields whose value grows with the glyph set (a subset has at most the full font's)
HEADER_GROWS = frozenset(
    {
        "head.xMax",
        "head.yMax",
        "hhea.advanceWidthMax",
        "hhea.xMaxExtent",
        "maxp.numGlyphs",
        "maxp.maxPoints",
        "maxp.maxContours",
        "maxp.maxCompositePoints",
        "maxp.maxCompositeContours",
        "maxp.maxComponentElements",
        "maxp.maxComponentDepth",
        "maxp.maxSizeOfInstructions",
        "hhea.numberOfHMetrics",
        "OS/2.usLastCharIndex",
        "OS/2.usMaxContext",
    }
)


def header_fields(tt) -> dict[str, int]:
    """Every field of head, hhea, maxp, the post header and OS/2 as written, by
    "table.name"; a table too short for a field leaves it out (its size is checked apart).
    `OS/2.extra` is the OS/2 length past its version's size (bytes no field holds)."""
    out = {}
    for tag, off, size, signed, name in HEADER_FIELDS:
        if tag not in tt.reader:
            continue
        b = tt.reader[tag]
        if off + size <= len(b):
            out[f"{tag}.{name}"] = int.from_bytes(b[off : off + size], "big", signed=signed)
    if "OS/2" in tt.reader:
        b = tt.reader["OS/2"]
        want = OS2_SIZE.get(out.get("OS/2.version", -1), 100)
        out["OS/2.extra"] = len(b) - want if len(b) >= want else -1
    if "head.flags" in out:  # bit 1 (left side bearings at x = xMin) follows the glyphs
        out["head.flags.lsb"] = (out["head.flags"] >> 1) & 1
        out["head.flags"] &= ~2
    return out


def header_derived(raw_font: bytes) -> dict[str, int]:
    """The glyph dependent header fields recomputed from the glyph data (fontTools' maxp and
    hhea recalculation, the font box over the glyph boxes, numberOfHMetrics as the shortest
    run that keeps every advance, maxSizeOfInstructions as the longest glyph program)."""
    from fontTools.ttLib import TTFont

    tt: Any = TTFont(io.BytesIO(raw_font), lazy=False)
    out: dict[str, int] = {}
    if "glyf" not in tt or "maxp" not in tt or "head" not in tt:
        return out
    order = tt.getGlyphOrder()
    mp, hd = tt["maxp"], tt["head"]
    mp.recalc(tt)  # also sets the head box
    out |= {f"head.{k}": int(getattr(hd, k)) for k in ("xMin", "yMin", "xMax", "yMax")}
    out["maxp.numGlyphs"] = len(order)
    # the loca entry size the table's length implies (a subsetter picks short offsets when
    # they fit, so the field follows the glyph data)
    if "loca" in tt.reader:
        out["head.indexToLocFormat"] = 0 if len(tt.reader["loca"]) == 2 * (len(order) + 1) else 1
    for k in (
        "maxPoints",
        "maxContours",
        "maxCompositePoints",
        "maxCompositeContours",
        "maxComponentElements",
        "maxComponentDepth",
    ):
        out[f"maxp.{k}"] = int(getattr(mp, k))
    gl = tt["glyf"]
    progs = [
        len(gl[n].program.getBytecode())
        for n in order
        if gl[n].numberOfContours and hasattr(gl[n], "program") and gl[n].program
    ]
    out["maxp.maxSizeOfInstructions"] = max(progs, default=0)
    if "hmtx" in tt:  # head.flags bit 1: every glyph's left side bearing is its xMin
        out["head.flags.lsb"] = int(
            all(tt["hmtx"][n][1] == getattr(gl[n], "xMin", 0) for n in order if gl[n].numberOfContours)
        )
    if "hhea" in tt and "hmtx" in tt:
        hh = tt["hhea"]
        hh.recalc(tt)
        for k in ("advanceWidthMax", "minLeftSideBearing", "minRightSideBearing", "xMaxExtent"):
            out[f"hhea.{k}"] = int(getattr(hh, k))
        adv = [tt["hmtx"][n][0] for n in order]
        n = len(adv)
        while n > 1 and adv[n - 2] == adv[-1]:
            n -= 1
        out["hhea.numberOfHMetrics"] = n
    if "OS/2" in tt and "cmap" in tt:
        out |= _os2_derived(tt)
    return out


def _os2_derived(tt) -> dict[str, int]:
    """The OS/2 fields that follow the glyph set, recomputed as fontTools does: the first
    and last character the cmap maps, the Unicode and code page ranges it reaches, the
    average advance and the longest layout context."""
    import copy

    from fontTools.otlLib.maxContextCalc import maxCtxFont

    out: dict[str, int] = {}
    cps = sorted((tt.getBestCmap() or {}).keys())
    if cps:
        out["OS/2.usFirstCharIndex"] = min(cps[0], 0xFFFF)
        out["OS/2.usLastCharIndex"] = min(cps[-1], 0xFFFF)
    os2 = copy.copy(tt["OS/2"])
    try:
        os2.recalcUnicodeRanges(tt)
        for i in range(1, 5):
            out[f"OS/2.ulUnicodeRange{i}"] = int(getattr(os2, f"ulUnicodeRange{i}"))
        if os2.version >= 1:
            os2.recalcCodePageRanges(tt)
            out["OS/2.ulCodePageRange1"] = int(os2.ulCodePageRange1)
            out["OS/2.ulCodePageRange2"] = int(os2.ulCodePageRange2)
        if "hmtx" in tt:
            out["OS/2.xAvgCharWidth"] = int(os2.recalcAvgCharWidth(tt))
        if os2.version >= 2:
            out["OS/2.usMaxContext"] = int(maxCtxFont(tt))
    except Exception:  # noqa: S110 (a field left out fails its rule)
        pass
    return out


DESCRIPTOR_KEYS = (
    "/Ascent",
    "/Descent",
    "/CapHeight",
    "/XHeight",
    "/ItalicAngle",
    "/FontBBox",
    "/Flags",
    "/StemV",
    "/StemH",
    "/MissingWidth",
    "/Leading",
    "/AvgWidth",
    "/MaxWidth",
)


def _descriptor_candidates(tt) -> dict[str, list]:
    """Values a producer may derive each FontDescriptor entry from (in 1000 units per em)."""
    upm = tt["head"].unitsPerEm or 1000
    k = 1000 / upm
    os2 = tt.get("OS/2")
    hh = tt.get("hhea")
    hd = tt["head"]

    def g(t, a):
        v = getattr(t, a, None) if t is not None else None
        return None if v is None else v * k

    box = [hd.xMin * k, hd.yMin * k, hd.xMax * k, hd.yMax * k]
    asc = [g(hh, "ascent"), g(os2, "sTypoAscender"), g(os2, "usWinAscent"), box[3]]
    desc = [g(hh, "descent"), g(os2, "sTypoDescender"), -(g(os2, "usWinDescent") or 0), box[1]]
    notdef = tt["hmtx"].metrics.get(".notdef", (None, 0))[0] if "hmtx" in tt else None
    return {
        "/Ascent": asc,
        "/Descent": desc,
        "/CapHeight": [g(os2, "sCapHeight"), *asc],
        "/XHeight": [g(os2, "sxHeight")],
        "/ItalicAngle": [tt["post"].italicAngle if "post" in tt else None],
        "/FontBBox": [box],
        "/MissingWidth": [None if notdef is None else notdef * k],
        "/AvgWidth": [g(os2, "xAvgCharWidth")],
        "/MaxWidth": [g(hh, "advanceWidthMax")],
    }


def descriptor_fit(o, tt, pk) -> tuple[dict[str, list[int]], dict[str, str]]:
    """Per FontDescriptor entry: the candidates (_descriptor_candidates) its value is (within
    one unit), and a hash of the value."""
    fit: dict[str, list[int]] = {}
    vals: dict[str, str] = {}
    try:
        cands = _descriptor_candidates(tt)
    except Exception:
        cands = {}
    for key in DESCRIPTOR_KEYS:
        v = o.get(key)
        if v is None:
            continue
        try:
            items = list(v) if isinstance(v, pk.Array) else [v]
            nums = [float(x) for x in items]
            tols = [10.0 ** -_num_shape(x)[1] + 1e-9 for x in items]  # one unit of the last digit
        except (TypeError, ValueError):
            vals[key] = _h(repr(v).encode())[:16]
            continue
        vals[key] = _h(" ".join(f"{x:g}" for x in nums).encode())[:16]
        hits = []
        for i, c in enumerate(cands.get(key, [])):
            cs = c if isinstance(c, list) else [c]
            if len(cs) == len(nums) and all(
                x is not None and abs(x - y) <= t for x, y, t in zip(cs, nums, tols, strict=True)
            ):
                hits.append(i)
        fit[key] = hits
    return fit, vals


def font_facts(pdf, pk):
    from fontTools.ttLib import TTFont

    out = []
    for o in font_descriptors(pdf, pk):
        if "/FontFile2" not in o:
            continue
        fname = str(o.get("/FontName", "/?"))
        rec = {"obj": o.FontFile2.objgen[0], "family": family(fname), "subset": bool(SUBSET.match(fname[1:]))}
        try:
            raw_font = read_bounded(o.FontFile2, pk)
            tt: Any = TTFont(io.BytesIO(raw_font), lazy=False)
            rec["tables"] = sorted(t.strip() for t in tt.keys() if t != "GlyphOrder")
            det = glyph_details(tt)
            rec["glyphs"], rec["outlines"], rec["glyphStats"] = det["glyphs"], det["outlines"], det["stats"]
            rec["bboxBad"], rec["programBad"] = det["bboxBad"], det["programBad"]
            rec["bboxDev"], rec["raw"], rec["nonCanonical"] = det["bboxDev"], det["raw"], det["nonCanonical"]
            rec["boxes"], rec["rawStripped"] = det["boxes"], det["rawStripped"]
            rec["descriptorFit"], rec["descriptorVals"] = descriptor_fit(o, tt, pk)
            mx = tt.get("maxp")
            rec["maxpLimits"] = [
                int(getattr(mx, k, 0) or 0)
                for k in ("maxPoints", "maxContours", "maxCompositePoints", "maxCompositeContours")
            ]
            rec["tableValues"], rec["roundTripBad"] = glyph_table_values(tt, det["keys"])
            rec["keys"] = det["keys"]  # the glyph identities in glyph order (no program)
            rec["roundTrip"] = round_trip_tables(raw_font)
            tag = fname[1:7] if re.match(r"^/[A-Z]{6}\+", fname) else ""
            rec["nameRecords"], rec["namePrefixBad"], rec["nameGap"] = name_records(tt, tag)
            if (names := post_names(tt)) is not None:
                rec["postNames"] = [_h(b"name|" + n.encode()) for n in names[0]]
                rec["postNamesBad"] = names[1]
                rec["postNameMax"] = max((len(n) for n in nonstandard_names(tt)), default=0)
                rec["postNamesOdd"] = odd_names(tt)
            # glyphs identical to another one: which copy sits where could carry data
            rec["duplicateGlyphs"] = len(det["glyphs"]) - len(set(det["glyphs"]))
            rec["components"] = component_glyphs(tt, rec["glyphs"])
            rec["tableSha"] = {
                t.strip(): _h(tt.reader[t])
                for t in tt.reader.keys()
                if t not in ("glyf", "loca", "hmtx", "head")
            }
            rec.update(sfnt_structure(raw_font, tt))
            rec["header"] = header_fields(tt)
            rec["headerDerived"] = header_derived(raw_font)
            rec["tableBytes"] = {t.strip(): len(tt.reader[t]) for t in tt.reader.keys()}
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
                if rec["locaOk"]:
                    rec["glyfExcess"] = glyf_excess(tt.reader["glyf"], loca)
        except Exception as e:
            rec["error"] = type(e).__name__
        out.append(rec)
    return out


_CODESPACE = re.compile(rb"begincodespacerange(.*?)endcodespacerange", re.S)
_CODESPACE_COUNTED = re.compile(rb"(\d+)[ \t\r\n\x0c\x00]+begincodespacerange(.*?)endcodespacerange", re.S)
_HEX_PAIR = re.compile(rb"<([0-9A-Fa-f\s]*)>\s*<([0-9A-Fa-f\s]*)>")


def codespace_ranges(cmap: bytes) -> list[tuple[int, int]]:
    """The (low, high) code ranges a CMap declares in its begincodespacerange blocks."""
    out = []
    for block in _CODESPACE.findall(cmap):
        for lo, hi in _HEX_PAIR.findall(block):
            try:
                out.append((int(b"".join(lo.split()) or b"0", 16), int(b"".join(hi.split()) or b"0", 16)))
            except ValueError:
                continue
    return out


def _font_dicts(res, pk) -> dict[str, Any]:
    fd = res.get("/Font") if isinstance(res, pk.Dictionary) else None
    return {str(k): v for k, v in fd.items()} if isinstance(fd, pk.Dictionary) else {}


def shown_strings(pdf, pk) -> dict[Any, list[bytes]]:
    """The string bytes each font shows, by font dictionary (objgen), from the page content
    and every form (a form without resources uses the fonts of the pages)."""
    out: dict[Any, list[bytes]] = {}
    page_fonts: dict[str, Any] = {}

    def walk(target, fonts) -> None:
        cur = None
        stack: list[Any] = []  # the font is part of the graphics state: q saves it, Q restores
        for ins in pk.parse_content_stream(target):
            if isinstance(ins, pk.ContentStreamInlineImage):
                continue
            op = str(ins.operator)
            if op == "q":
                stack.append(cur)
            elif op == "Q":
                cur = stack.pop() if stack else cur
            elif op == "Tf" and ins.operands:
                cur = fonts.get(str(ins.operands[0]))
            elif op in SHOW_OPS and cur is not None:
                items = list(ins.operands)
                if op == "TJ" and items and isinstance(items[0], pk.Array):
                    items = list(items[0])
                key = cur.objgen if cur.objgen != (0, 0) else id(cur)
                out.setdefault(key, []).extend(bytes(x) for x in items if isinstance(x, pk.String))

    for page in pdf.pages:
        fonts = _font_dicts(page.obj.get("/Resources"), pk)
        page_fonts.update(fonts)
        walk(page, fonts)
    for o in pdf.objects:
        if isinstance(o, pk.Stream) and o.get("/Subtype") == "/Form":
            fonts = _font_dicts(o.get("/Resources"), pk) or page_fonts
            try:
                read_bounded(o, pk)
            except DecodeOverCap:
                continue
            walk(o, fonts)
    return out


def simple_encoding(font, pk) -> dict[int, str] | None:
    """Code -> character of a simple font's /Encoding (a base encoding name or a dictionary
    with /BaseEncoding and /Differences); None without one (the font's built-in encoding)."""
    from pdfminer.encodingdb import EncodingDB
    from pdfminer.psparser import LIT

    enc = font.get("/Encoding")
    if enc is None:
        return None
    base, diffs = "StandardEncoding", None
    if isinstance(enc, pk.Name):
        base = str(enc)[1:]
    elif isinstance(enc, pk.Dictionary):
        if isinstance(enc.get("/BaseEncoding"), pk.Name):
            base = str(enc.BaseEncoding)[1:]
        d = enc.get("/Differences")
        if isinstance(d, pk.Array):
            diffs = [
                int(x) if isinstance(x, int) else LIT(str(x)[1:]) for x in d if isinstance(x, (int, pk.Name))
            ]
    try:
        return dict(EncodingDB.get_encoding(base, diffs))
    except Exception:
        return None


def simple_glyph(tt, code: int, encoding: dict[int, str] | None) -> str | None:
    """The glyph a simple TrueType font draws for a code (PDF 32000 9.6.6.4): with an encoding,
    the character through the (3,1) cmap; otherwise, or when that fails, the (1,0) cmap by
    code, then the (3,0) symbol cmap at 0xF000 + code (or the code itself)."""
    tables = {(t.platformID, t.platEncID): t.cmap for t in tt["cmap"].tables} if "cmap" in tt else {}
    if encoding is not None and encoding.get(code) and (3, 1) in tables:
        g = tables[(3, 1)].get(ord(encoding[code][0]))
        if g is not None:
            return g
    if (1, 0) in tables and code in tables[(1, 0)]:
        return tables[(1, 0)][code]
    if (3, 0) in tables:
        sym = tables[(3, 0)]
        return sym.get(0xF000 + code) or sym.get(0xF100 + code) or sym.get(0xF200 + code) or sym.get(code)
    if (3, 1) in tables:
        return tables[(3, 1)].get(code)
    return None


def _code_glyph(tt, code: int, enc, order: list[str]) -> str | None:
    """simple_glyph, the one shared code -> glyph rule of a simple TrueType font; a program
    without a cmap draws glyph id = code."""
    if "cmap" not in tt:
        return order[code] if 0 <= code < len(order) else None
    return simple_glyph(tt, code, enc)


def gsub_closure(tt, drawn: set[str], undrawn: list[int]) -> list[int]:
    """The undrawn glyphs a subsetter keeps for the drawn ones through the font's GSUB (a
    ligature, an alternate form): fontTools' own closure."""
    if "GSUB" not in tt or not undrawn:
        return []
    from fontTools import subset

    s = subset.Subsetter(subset.Options())
    s.populate(glyphs=sorted(drawn))
    try:
        s._closure_glyphs(tt)
    except Exception:
        return []
    keep = set(getattr(s, "glyphs_retained", ()))
    order = tt.getGlyphOrder()
    return [i for i in undrawn if order[i] in keep]


def _ascending(gids: list[int]) -> bool:
    """Whether the glyphs (.notdef and repeats left out) come in increasing glyph order."""
    seen = [g for g in dict.fromkeys(gids) if g]
    return all(a < b for a, b in itertools.pairwise(seen))


def unused_glyphs(pdf, pk) -> dict[int, list]:  # noqa: PLR0915 (one pass per font)
    """Per TrueType font program (FontFile2 object number): [glyphs, bytes, indexes] of the glyphs no
    shown string draws, directly or as a component of a drawn glyph (.notdef excepted). A
    subsetter keeps only the glyphs a document uses; another glyph is room for data. A font
    whose codes cannot be followed (a CMap other than Identity) is left out."""
    from fontTools.ttLib import TTFont

    shown = shown_strings(pdf, pk)
    used_by: dict[int, set[Any]] = {}
    encodings: dict[int, dict[int, str] | None] = {}
    sequence: dict[int, list[Any]] = {}  # codes or glyphs in the order the text shows them
    cid_gid: dict[int, dict[int, int]] = {}  # a Type0 program's CID -> glyph, for the CID order
    identity: set[int] = set()  # Type0 programs mapped by /Identity: CID order is glyph order
    fonts: dict[int, Any] = {}
    for o in pdf.objects:
        if not (isinstance(o, pk.Dictionary) and is_font(o)):
            continue
        strings = shown.get(o.objgen, [])
        if o.get("/Subtype") == "/Type0":
            kids = o.get("/DescendantFonts")
            df = kids[0] if isinstance(kids, pk.Array) and len(kids) else None
            if not isinstance(df, pk.Dictionary):
                continue
            desc = df.get("/FontDescriptor")
            if not isinstance(desc, pk.Dictionary) or not isinstance(desc.get("/FontFile2"), pk.Stream):
                continue
            if str(o.get("/Encoding")) not in ("/Identity-H", "/Identity-V"):
                continue
            m = df.get("/CIDToGIDMap")
            gm = read_bounded(m, pk) if isinstance(m, pk.Stream) else None
            cids = {int.from_bytes(b[i : i + 2], "big") for b in strings for i in range(0, len(b) - 1, 2)}
            gids = (
                {
                    int.from_bytes(gm[2 * c : 2 * c + 2], "big")
                    if gm is not None and 2 * c + 2 <= len(gm)
                    else c
                    for c in cids
                }
                if gm is not None or m is None or str(m) == "/Identity"
                else set()
            )
            ff = desc.FontFile2
            used_by.setdefault(ff.objgen[0], set()).update(gids)
            fonts[ff.objgen[0]] = ff
            if gm is None and (m is None or str(m) == "/Identity"):
                identity.add(ff.objgen[0])
            if gm is not None or m is None or str(m) == "/Identity":
                cid_gid.setdefault(ff.objgen[0], {}).update(
                    (
                        c,
                        int.from_bytes(gm[2 * c : 2 * c + 2], "big")
                        if gm is not None and 2 * c + 2 <= len(gm)
                        else c,
                    )
                    for c in cids
                )
            first = sequence.setdefault(ff.objgen[0], [])
            for b in strings:
                for i in range(0, len(b) - 1, 2):
                    c = int.from_bytes(b[i : i + 2], "big")
                    first.append(int.from_bytes(gm[2 * c : 2 * c + 2], "big") if gm is not None else c)
            continue
        if o.get("/Subtype") in ("/CIDFontType2", "/CIDFontType0"):
            continue  # a descendant: its codes are the Type0 font's CIDs, handled above
        desc = o.get("/FontDescriptor")
        if not isinstance(desc, pk.Dictionary) or not isinstance(desc.get("/FontFile2"), pk.Stream):
            continue
        ff = desc.FontFile2
        fonts[ff.objgen[0]] = ff
        encodings[ff.objgen[0]] = simple_encoding(o, pk)
        codes = {c for b in strings for c in b}
        used_by.setdefault(ff.objgen[0], set()).update(("code", c) for c in codes)
        sequence.setdefault(ff.objgen[0], []).extend(("code", c) for b in strings for c in b)
    out: dict[int, list] = {}
    for num, ff in fonts.items():
        try:
            tt: Any = TTFont(io.BytesIO(read_bounded(ff, pk)), lazy=False)
            order = tt.getGlyphOrder()
            index = {n: i for i, n in enumerate(order)}
            used = set()
            for u in used_by.get(num, set()):
                if isinstance(u, tuple):  # a simple font's code, through the program's cmap
                    name = simple_glyph(tt, u[1], encodings.get(num))
                    used.add(index.get(name, 0))
                else:
                    used.add(u)
            gl = tt["glyf"]
            todo = [order[g] for g in used if 0 <= g < len(order)]
            seen = set(todo)
            while todo:
                g = gl[todo.pop()]
                if g.isComposite():
                    for c in g.components:
                        if c.glyphName not in seen:
                            seen.add(c.glyphName)
                            todo.append(c.glyphName)
            raw, loca = tt.reader["glyf"], list(tt["loca"])
            idx = [i for i, name in enumerate(order) if i and name not in seen]
            # GSUB closure glyphs (a ligature, an alternate of a drawn glyph) are kept by the
            # subsetter for the text: counted apart, they are excused where the GSUB is verified
            closure = gsub_closure(tt, {order[g] for g in used if 0 <= g < len(order)}, idx)
            n = size = nc = sc = 0
            for i in idx:
                span = loca[i + 1] - loca[i] if i + 1 < len(loca) else 0
                if span:
                    b = glyph_length(raw[loca[i] : loca[i + 1]]) or span
                    n, size = n + 1, size + b
                    if i in closure:
                        nc, sc = nc + 1, sc + b
            # glyph order: by code (a simple font's code, a CID) and by first use in the text
            if num in encodings:
                by_code = [index.get(simple_glyph(tt, c, encodings.get(num)), 0) for c in range(256)]
            else:  # a Type0 program: its glyphs in the order of their CIDs (never sorted)
                cg = cid_gid.get(num, {})
                by_code = [g for g in dict.fromkeys(cg[c] for c in sorted(cg)) if g]
            seq = [
                index.get(simple_glyph(tt, u[1], encodings.get(num)), 0) if isinstance(u, tuple) else u
                for u in sequence.get(num, [])
            ]
            out[num] = [
                n,
                size,
                idx,
                _ascending(by_code) and num not in identity,  # Identity: CID order says nothing
                _ascending(list(dict.fromkeys(seq))),
                closure,
                [nc, sc],
            ]
        except Exception:
            out[num] = [-1, -1, [], False, False, []]  # a program that does not open: FONT_ERROR elsewhere
    return out


def glyph_bindings(pdf, pk, stats: dict | None = None):  # noqa: PLR0915 (one pass per font)
    """Glyph shape -> character, from each font's ToUnicode map and its CID/code -> glyph mapping.
    Returns {family: [[glyph-hash, text], ...]}. `stats["unmapped"]` counts ToUnicode codes
    that map no glyph of the font or lie outside the map's declared codespace (an entry no
    text uses: room for data)."""
    stats = stats if stats is not None else {}
    stats.setdefault("unmapped", 0)
    stats.setdefault("outside", 0)  # entries outside the declared codespace: never needed
    stats.setdefault("errors", 0)  # ToUnicode maps the parser refused
    stats.setdefault("unusedTargets", {})  # target -> count, for codes that map no glyph
    from fontTools.ttLib import TTFont
    from pdfminer.cmapdb import CMapParser, FileUnicodeMap

    from sealgate.worker import _pdfminer_whitespace

    _pdfminer_whitespace()

    out = {}
    for o in pdf.objects:
        if not (isinstance(o, pk.Dictionary) and is_font(o)):
            continue
        if not isinstance(o.get("/ToUnicode"), pk.Stream):
            simple = _simple_bindings(o, pk)
            if simple is not None:
                out.setdefault(simple[0], []).extend(simple[1])
            continue
        desc, gidmap = None, None
        if o.get("/Subtype") == "/Type0":
            df = o.DescendantFonts[0]
            desc = df.get("/FontDescriptor")
            m = df.get("/CIDToGIDMap")
            if isinstance(m, pk.Stream):
                b = read_bounded(m, pk)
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
            tt: Any = TTFont(io.BytesIO(read_bounded(desc.FontFile2, pk)), lazy=False)
            hashes = glyph_hashes(tt)
        except Exception:
            stats["programErrors"] = stats.get("programErrors", 0) + 1  # reported as FONT_ERROR
            continue
        if gidmap is None:  # simple TrueType: code -> glyph as simple_glyph finds it
            order = tt.getGlyphOrder()
            at = {n: i for i, n in enumerate(order)}
            enc = simple_encoding(o, pk)
            gidmap = lambda code, tt=tt, enc=enc, order=order, at=at: at.get(
                _code_glyph(tt, code, enc, order) or "", 0
            )
        umap = FileUnicodeMap()
        try:
            cmap_bytes = read_bounded(o.ToUnicode, pk)
            CMapParser(umap, io.BytesIO(cmap_bytes)).run()
        except Exception:
            stats["errors"] += 1  # a map the parser refuses binds nothing: a finding of its own
            continue
        spaces = codespace_ranges(cmap_bytes)
        stats.setdefault("codespaces", set()).add(" ".join(f"{lo:X}-{hi:X}" for lo, hi in spaces))
        stats["entriesBad"] = stats.get("entriesBad", 0) + tounicode_entries_bad(cmap_bytes)
        pairs = []
        unused_codes = set()
        for code, text in umap.cid2unichr.items():
            gid = gidmap(code)
            if not spaces or not any(lo <= code <= hi for lo, hi in spaces):
                stats["outside"] += 1  # outside the declared codespace: no text shows it
            elif 0 < gid < len(hashes):
                pairs.append([hashes[gid], text])
            else:
                stats["unmapped"] += 1
                unused_codes.add(code)
                t = str(text).encode("utf-16-be", "surrogatepass").hex()
                stats["unusedTargets"][t] = stats["unusedTargets"].get(t, 0) + 1
        # a producer that writes entries for codes no glyph has writes them for all of them
        # (a one byte codespace): the codes are then derived, not chosen
        if unused_codes and spaces and sum(hi - lo + 1 for lo, hi in spaces) <= 256:
            implied = {c for lo, hi in spaces for c in range(lo, hi + 1) if not 0 < gidmap(c) < len(hashes)}
            stats["unusedCodesOff"] = stats.get("unusedCodesOff", 0) + len(unused_codes ^ implied)
        out.setdefault(family(str(desc.get("/FontName", "/?"))), []).extend(pairs)
    return out


_BF_BLOCK = re.compile(rb"(\d+)[ \t\r\n\x0c\x00]+begin(bfchar|bfrange)(.*?)end\2", re.S)
_BF_CHAR = re.compile(rb"<([0-9A-Fa-f\s]*)>\s*<[0-9A-Fa-f\s]*>")
_BF_RANGE = re.compile(rb"<([0-9A-Fa-f\s]*)>\s*<([0-9A-Fa-f\s]*)>\s*(?:<[0-9A-Fa-f\s]*>|\[[^\]]*\])")


def tounicode_entries_bad(cmap: bytes) -> int:
    """Blocks whose declared count is not their number of entries (codespace ranges too),
    plus codes written more than once (a later entry wins: the earlier one is room for data)."""
    bad = sum(
        int(m.group(1)) != len(_HEX_PAIR.findall(m.group(2))) for m in _CODESPACE_COUNTED.finditer(cmap)
    )
    seen: set[int] = set()
    for m in _BF_BLOCK.finditer(cmap):
        body = m.group(3)
        if m.group(2) == b"bfchar":
            codes = [int(b"".join(c.split()) or b"0", 16) for c in _BF_CHAR.findall(body)]
            n = len(codes)
        else:
            rows = _BF_RANGE.findall(body)
            n = len(rows)
            codes = []
            for lo, hi in rows:
                a, z = int(b"".join(lo.split()) or b"0", 16), int(b"".join(hi.split()) or b"0", 16)
                codes += range(a, min(z, a + 65535) + 1)
        bad += int(m.group(1)) != n
        dup = len(codes) - len(set(codes)) + len(seen & set(codes))
        bad += dup
        seen.update(codes)
    return bad


def _simple_bindings(o, pk) -> tuple[str, list[list[str]]] | None:
    """For a simple TrueType font without a ToUnicode map: glyph -> character through its
    encoding (the code itself for a symbolic font without one), for every code that draws a
    glyph: the text a reader extracts."""
    from fontTools.ttLib import TTFont

    if o.get("/Subtype") != "/TrueType":
        return None
    desc = o.get("/FontDescriptor")
    if not isinstance(desc, pk.Dictionary) or not isinstance(desc.get("/FontFile2"), pk.Stream):
        return None
    try:
        tt: Any = TTFont(io.BytesIO(read_bounded(desc.FontFile2, pk)), lazy=False)
        hashes = glyph_hashes(tt)
        enc = simple_encoding(o, pk)
        index = {n: i for i, n in enumerate(tt.getGlyphOrder())}
        pairs = []
        for code in range(256):
            gid = index.get(simple_glyph(tt, code, enc) or "", 0)
            ch = (enc or {}).get(code) if enc is not None else chr(code)
            if gid and ch:
                pairs.append([hashes[gid], ch])
    except Exception:
        return None
    return family(str(desc.get("/FontName", "/?"))), pairs


def reference_glyphs(path):
    from fontTools.ttLib import TTFont

    tt: Any = TTFont(path)
    # both forms: a glyph matches the reference by its full hash or by its outline alone.
    # Glyphs the font's cmap maps are listed per character (a document glyph shown for a
    # character must be the reference's glyph for it), the others (accents, variants) as a set.
    det = glyph_details(tt, reference=True)
    index = {n: i for i, n in enumerate(tt.getGlyphOrder())}

    def pair(i: int) -> list[str]:  # full and outline hash, one when they are the same
        return list(dict.fromkeys((det["glyphs"][i], det["outlines"][i])))

    by_char = {f"{cp:x}": pair(index[n]) for cp, n in (tt.getBestCmap() or {}).items() if n in index}
    mapped = {index[n] for n in (tt.getBestCmap() or {}).values() if n in index}
    rest = sorted({h for i in range(len(det["glyphs"])) if i not in mapped for h in pair(i)})
    hint = {t.strip(): _h(tt.reader[t]) for t in tt.reader.keys() if t in ("fpgm", "prep", "cvt ")}
    # ligatures: a glyph GSUB draws for a character sequence, listed under the sequence
    for chars, n in ligatures(tt).items():
        if n in index:
            by_char["-".join(f"{ord(c):x}" for c in chars)] = pair(index[n])
    extras, _ = glyph_table_values(tt, det["keys"])
    names = post_names(tt)
    return (
        rest,
        hint,
        by_char,
        header_fields(tt),
        sorted(set(det["rawStripped"])),  # encodings, hinting left out (the identity binds it)
        extras,
        [_h(b"name|" + n.encode()) for n in names[0]] if names is not None else [],  # by glyph id
        det["keys"],  # glyph order
        det["boxes"],
        sorted(g for g, n in Counter(det["glyphs"]).items() if n > 1),
        name_records(tt, "")[0],
        sorted({det["keys"][index[g]] for g in gsub_outputs(tt) if g in index}),  # GSUB closure glyphs
        {t: len(tt.reader[t]) for t in ("GDEF", "GPOS", "GSUB", "MATH", "BASE", "JSTF") if t in tt.reader},
    )


_NAME_PREFIX = re.compile(rb"^[A-Z]{6}\+")
NAME_PREFIXED = (1, 4, 6)  # name records a subsetter may prefix with the subset tag


def name_records(tt, tag: str) -> tuple[list[str], int, int]:
    """The name table as records: per record a hash of its platform, encoding, language,
    name id and string, a subset tag prefix ("ABCDEF+", only on name ids 1, 4 and 6, and
    only the font's own tag when its PDF name has one) taken off; the count of prefixes that
    are not allowed; and the string storage bytes no record reaches (with the bytes past the
    records and the language tags: room for data, hashed as one more record)."""
    raw = tt.reader["name"] if "name" in tt.reader else b""  # noqa: SIM401 (the reader has no get)
    if len(raw) < 6:
        return [], 0, 0
    fmt, count, start = struct.unpack(">HHH", raw[:6])
    head = 6 + 12 * count
    recs = []
    if fmt == 1 and head + 2 <= len(raw):
        nlang = struct.unpack(">H", raw[head : head + 2])[0]
        recs += [struct.unpack(">HH", raw[head + 2 + 4 * i : head + 6 + 4 * i]) for i in range(nlang)]
        head += 2 + 4 * nlang
    covered = set()
    out, bad = [], 0
    for i in range(count):
        at = 6 + 12 * i
        if at + 12 > len(raw):
            return out, bad + 1, len(raw)
        pid, eid, lid, nid, ln, off = struct.unpack(">HHHHHH", raw[at : at + 12])
        text = raw[start + off : start + off + ln]
        covered.update(range(start + off, start + off + ln))
        m = _NAME_PREFIX.match(text) or (
            _NAME_PREFIX.match(text.decode("utf-16-be", "replace").encode()) if pid in (0, 3) else None
        )
        if m:
            got = text.decode("utf-16-be", "replace")[:6] if pid in (0, 3) else text[:6].decode("latin-1")
            if nid not in NAME_PREFIXED or (tag and got != tag):
                bad += 1
            text = text[14:] if pid in (0, 3) else text[7:]
        out.append(_h(f"{pid}|{eid}|{lid}|{nid}|".encode() + text))
    for ln, off in recs:  # language tag strings
        covered.update(range(start + off, start + off + ln))
    # bytes between the records and the storage, and storage bytes no string uses
    used = len({c for c in covered if start <= c < len(raw)})
    gap = (start - head if start >= head else len(raw)) + max(len(raw) - start, 0) - used
    if gap:  # what those bytes hold is bound like a record: the samples' or the reference's
        rest = bytes(raw[c] for c in range(min(head, len(raw)), len(raw)) if c not in covered)
        out.append(_h(b"gap|" + rest))
    return out, bad, gap


_GLYPH_NAME = re.compile(r"[A-Za-z._][A-Za-z0-9._]{0,62}")


def nonstandard_names(tt) -> list[str]:
    """Glyph names that are neither the standard name of a character the font's cmap maps to
    the glyph (the Adobe Glyph List name, uniXXXX or uXXXX[XX]) nor a name the Adobe Glyph
    List rules read as characters (an accent kept as a component, a ligature): free text."""
    from fontTools import agl

    std: dict[str, set[str]] = {}
    for cp, n in (tt.getBestCmap() or {}).items():
        names = {f"uni{cp:04X}", f"u{cp:04X}", f"u{cp:05X}", f"u{cp:06X}"}
        if cp in agl.UV2AGL:
            names.add(agl.UV2AGL[cp])
        std.setdefault(n, set()).update(names)
    return [
        n
        for i, n in enumerate(tt.getGlyphOrder())
        if i and n not in std.get(n, set()) and not agl.toUnicode(n)
    ]


LIGATURE_PARTS_MAX = 4  # characters an unmapped glyph's name may read as (a ligature)


def name_reads(n: str) -> str:
    """The text the Adobe Glyph List rules read a glyph name as, "" for a name with a dot
    suffix (free text) or one the rules do not read."""
    from fontTools import agl

    return "" if "." in n or not n else agl.toUnicode(n)


def canonical_name(n: str) -> bool:
    """A name that reads as a character or a short sequence (a ligature) with no dot suffix."""
    return 0 < len(name_reads(n)) <= LIGATURE_PARTS_MAX


_GLYPH_NUM = re.compile(r"glyph[0-9]{5}")


def odd_names(tt) -> list[int]:
    """Glyph ids whose name is not a canonical name for the glyph: a glyph the cmap maps has a
    name the Adobe Glyph List rules read as one of its own characters (for a symbol cmap the
    code at 0xF000 + code also as the code); glyph 0 is .notdef; another glyph (a component,
    a ligature) has a name read as some character or a sequence of at most 4, or glyphNNNNN.
    No dot suffixes, no free text: a name the samples or the reference did not give a glyph
    must be one of these."""
    own: dict[str, set[str]] = {}  # glyph -> the characters the cmap maps to it
    for cp, n in (tt.getBestCmap() or {}).items():
        own.setdefault(n, set()).add(chr(cp))
    if "cmap" in tt:  # a symbol cmap getBestCmap does not read: the code at 0xF000 + code too
        for sub in tt["cmap"].tables:
            if (sub.platformID, sub.platEncID) == (3, 0):
                for cp, n in sub.cmap.items():
                    own.setdefault(n, set()).update({chr(cp), chr(cp & 0xFF)})
    out = []
    for i, n in enumerate(tt.getGlyphOrder()):
        if i == 0:
            ok = n == ".notdef"
        elif n in own:
            ok = name_reads(n) in own[n]
        else:
            ok = canonical_name(n) or bool(_GLYPH_NUM.fullmatch(n))
        if not ok:
            out.append(i)
    return out


def post_names(tt) -> tuple[list[str], int] | None:
    """For a post table of format 2: the glyph names (in glyph order) and how many are not
    valid glyph names ([A-Za-z0-9._], 1 to 63 characters, not starting with a
    digit); None for other formats."""
    if "post" not in tt.reader or _u32(tt.reader["post"], 0) != 0x00020000:
        return None
    order = tt.getGlyphOrder()
    return list(order), sum(1 for n in order if not _GLYPH_NAME.fullmatch(n))


EXTRA_GLYPH_TABLES = ("hdmx", "LTSH", "vmtx", "kern", "VDMX")


def round_trip_tables(raw_font: bytes) -> list[str]:
    """The tables a fontTools decompile and compile gives back byte for byte. A producer whose
    tables all do (fontTools.subset) leaves no byte outside a field: the profile learns the
    set every sample had, and a document table of that set that does not come back is
    critical."""
    from fontTools.ttLib import TTFont

    # an instance of its own: compiling glyf rewrites loca, which the other checks read
    tt: Any = TTFont(io.BytesIO(raw_font), lazy=False, recalcTimestamp=False)
    out = []
    for tag in sorted(tt.reader.keys()):
        try:
            if tt[tag].compile(tt) == tt.reader[tag]:
                out.append(tag.strip())
        except Exception:  # noqa: S112 (a table fontTools cannot compile is simply not in the set)
            continue
    return out


def glyph_table_values(tt, keys: list[str]) -> tuple[list[str], list[str]]:
    """The values of hdmx, LTSH, vmtx and kern (format 0 pairs) per glyph as hashes over the
    glyph's outline key and the value, of VDMX per record (ratio ranges and per pixel height
    yMax and yMin), plus each table's header fields (versions, kern subtable formats and
    coverage, other kern formats whole); and the tables among those five that a fontTools
    decompile and compile does not give back byte for byte (bytes no field holds)."""
    order = tt.getGlyphOrder()
    key = dict(zip(order, keys, strict=False))
    vals: list[str] = []
    bad: list[str] = []
    for tag in EXTRA_GLYPH_TABLES:
        if tag not in tt.reader:
            continue
        try:
            t = tt[tag]
            if t.compile(tt) != tt.reader[tag]:
                bad.append(tag)
        except Exception:
            bad.append(tag)
            continue
        vals.append(_h(f"{tag}|header|{getattr(t, 'version', '')}".encode()))
        if tag == "VDMX":
            for r in getattr(t, "ratRanges", []):
                vals.append(_h(f"VDMX|range|{sorted(r.items())}".encode()))
            for gi, group in enumerate(getattr(t, "groups", [])):
                vals += [_h(f"VDMX|{gi}|{h}|{y}".encode()) for h, y in sorted(group.items())]
        elif tag == "hdmx":
            for ppem, row in sorted(t.hdmx.items()):
                vals += [_h(f"hdmx|{ppem}|{key[n]}|{w}".encode()) for n, w in row.items() if n in key]
        elif tag == "LTSH":
            vals += [_h(f"LTSH|{key[n]}|{v}".encode()) for n, v in t.yPels.items() if n in key]
        elif tag == "vmtx":
            vals += [_h(f"vmtx|{key[n]}|{v}".encode()) for n, v in t.metrics.items() if n in key]
        elif tag == "kern":
            for sub in getattr(t, "kernTables", []):
                head = (
                    getattr(sub, "format", None),
                    getattr(sub, "coverage", None),
                    getattr(sub, "tupleIndex", None),
                )
                vals.append(_h(f"kern|sub|{head}".encode()))
                if not hasattr(sub, "kernTable"):  # a format fontTools keeps as bytes
                    vals.append(_h(b"kern|data|" + bytes(getattr(sub, "data", b""))))
                for (a, b), v in getattr(sub, "kernTable", {}).items():
                    if a in key and b in key:
                        vals.append(_h(f"kern|{key[a]}|{key[b]}|{v}".encode()))
    return vals, bad


def ligatures(tt) -> dict[str, str]:
    """Character sequence -> glyph name of the GSUB ligature substitutions whose components
    the font's cmap maps."""
    out: dict[str, str] = {}
    if "GSUB" not in tt or tt["GSUB"].table.LookupList is None:
        return out
    rev: dict[str, str] = {}
    for cp, n in (tt.getBestCmap() or {}).items():
        rev.setdefault(n, chr(cp))
    for lookup in tt["GSUB"].table.LookupList.Lookup:
        for sub in lookup.SubTable:
            st = getattr(sub, "ExtSubTable", sub)
            for first, ligs in (getattr(st, "ligatures", None) or {}).items():
                for lig in ligs:
                    names = [first, *lig.Component]
                    if all(x in rev for x in names):
                        out.setdefault("".join(rev[x] for x in names), lig.LigGlyph)
    return out


def gsub_outputs(tt) -> set[str]:
    """Glyph names a GSUB lookup of the font substitutes in (single, multiple, alternate and
    ligature substitutions) and their components: the glyphs a subsetter keeps through the
    closure."""
    out: set[str] = set()
    if "GSUB" not in tt or tt["GSUB"].table.LookupList is None:
        return out
    for lookup in tt["GSUB"].table.LookupList.Lookup:
        for sub in lookup.SubTable:
            st = getattr(sub, "ExtSubTable", sub)
            for v in (getattr(st, "mapping", None) or {}).values():  # a list: multiple substitution
                out.update(v if isinstance(v, list) else [v])
            for seq in (getattr(st, "alternates", None) or {}).values():
                out.update(seq)
            for ligs in (getattr(st, "ligatures", None) or {}).values():
                out.update(lig.LigGlyph for lig in ligs)
    out = {x for x in out if isinstance(x, str)}
    # a substituted composite keeps its components (the subsetter's glyf closure)
    glyf = tt.get("glyf")
    todo = list(out)
    while glyf is not None and todo:
        g = todo.pop()
        comps = glyf[g].getComponentNames(glyf) if g in glyf else []
        for c in comps:
            if c not in out:
                out.add(c)
                todo.append(c)
    return out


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
    """For each instruction: the width of the field rectangle (at least 1, so true) when it
    belongs to a text block (BT..ET) that starts showing text inside one, else False. Those
    instructions carry field values (or their layout) and must never be pinned by hash. Tracks
    the CTM (cm, q/Q) and the text matrices (Tm, Td, TD, T*, ' and ")."""
    marks: list[Any] = [False] * len(instructions)
    if not rects:
        return marks
    I = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    ctm, stack = list(I), []
    tm = tlm = list(I)
    leading = 0.0
    block_start, block_field = None, False

    def inside(x, y):
        hits = [
            max(1.0, float(r[2]))
            for r in rects
            if r[0] - margin <= x <= r[0] + r[2] + margin and r[1] - margin <= y <= r[1] + r[3] + margin
        ]
        return max(hits) if hits else False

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
                    marks[j] = block_field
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
            w = inside(x, y)
            if w:
                block_field = max(block_field or 0, w)
                if block_start is None:  # text shown outside BT..ET: mark the instruction itself
                    marks[i] = w
    return marks


# operand signatures of the content operators (ISO 32000-1 Annex A): n number, s string,
# a array, N name, D dictionary or name; "n*" is one to four numbers (a colour), "N?" an
# optional trailing name (SCN/scn: up to 32 numbers)
_OPERANDS: dict[str, str] = {
    **dict.fromkeys(["b", "B", "b*", "B*", "BT", "BX", "EMC", "ET", "EX", "f", "F", "f*", "h"], ""),
    **dict.fromkeys(["n", "q", "Q", "s", "S", "T*", "W", "W*", "BI", "ID", "EI"], ""),
    **dict.fromkeys(["c", "cm", "d1", "Tm"], "nnnnnn"),
    **dict.fromkeys(["re", "v", "y", "K", "k"], "nnnn"),
    **dict.fromkeys(["RG", "rg"], "nnn"),
    **dict.fromkeys(["d0", "l", "m", "Td", "TD"], "nn"),
    **dict.fromkeys(["G", "g", "i", "j", "J", "M", "Tc", "TL", "Tr", "Ts", "Tw", "Tz", "w"], "n"),
    **dict.fromkeys(["CS", "cs", "Do", "gs", "MP", "ri", "sh", "BMC"], "N"),
    **dict.fromkeys(["BDC", "DP"], "ND"),
    "d": "an",
    "Tf": "Nn",
    "Tj": "s",
    "'": "s",
    '"': "nns",
    "TJ": "a",
    "SC": "n*",
    "sc": "n*",
    "SCN": "N?",
    "scn": "N?",
}


def _operand_kind(x, pk) -> str:
    if isinstance(x, bool):
        return "?"
    if isinstance(x, int) or type(x).__name__ == "Decimal":
        return "n"
    if isinstance(x, pk.String):
        return "s"
    if isinstance(x, pk.Name):
        return "N"
    if isinstance(x, pk.Array):
        return "a"
    if isinstance(x, pk.Dictionary):
        return "d"
    return "?"


MAX_SCN_NUMBERS = 32


def operands_misfit(op: str, operands: list, pk) -> bool:
    """An operator with operands its definition does not take (count or type). Operators
    the table does not know are left to CONTENT_OPS. A TJ array holds strings and numbers,
    and no more numbers than one per string byte plus one (a kerning between each glyph)."""
    sig = _OPERANDS.get(op)
    if sig is None:
        return False
    kinds = "".join(_operand_kind(x, pk) for x in operands)
    if sig == "n*":
        return not (1 <= len(kinds) <= 4 and set(kinds) == {"n"})
    if sig == "N?":
        body = kinds[:-1] if kinds.endswith("N") else kinds
        return not (kinds and len(body) <= MAX_SCN_NUMBERS and set(body) <= {"n"})
    if sig == "ND":
        return not (len(kinds) == 2 and kinds[0] == "N" and kinds[1] in "dN")
    if kinds != sig:
        return True
    if op == "TJ":
        items = list(operands[0])
        chars = sum(len(bytes(x)) for x in items if isinstance(x, pk.String))
        nums = sum(1 for x in items if _operand_kind(x, pk) == "n")
        return any(_operand_kind(x, pk) not in "sn" for x in items) or nums > chars + 1
    if op == "d":
        return any(_operand_kind(x, pk) != "n" for x in operands[0])
    return False


def content_facts(pdf, pk, rects=None):  # noqa: PLR0915 (one pass over the pages)
    """Operator counts (pages and forms) plus the page instruction template.

    `sequence` hashes the operator sequence of all pages; `instructions` holds, per
    instruction in order: a short hash and the byte length of the instruction as written back
    by pikepdf (operands + operator), and whether it belongs to a text block in a field area.
    Field-area instructions are never pinned (they carry field values).
    """
    from sealgate.hardening import gaps

    ops = {}
    pages = []
    seq = []
    instr = []
    canon = [0]
    field_shape: dict[str, list[int]] = {}  # operator -> [integer digits, decimal places], field text
    comments = hashlib.sha256()  # comment contents of the page content, in order
    seps: dict[str, dict[str, int]] = {}  # separator spellings of the page content
    cols: dict[str, dict[str, list[int]]] = {}  # and the columns where each is written
    extra: list[int] = [0]  # whitespace beyond one byte per run and comments: never instructions
    misfit: list[int] = [0]  # instructions whose operands do not fit the operator (pages and forms)
    inline_images: list[dict] = []  # pages and forms
    property_shapes: set[str] = set()  # BDC / DP property dictionaries inside field blocks
    property_string = [0]  # their longest string
    frames: list = []  # instruction frames of the stream being parsed (instruction_frame)

    def numbers(xs):
        for x in xs:
            if isinstance(x, pk.Array):
                yield from numbers(list(x))
            elif (isinstance(x, int) and not isinstance(x, bool)) or type(x).__name__ == "Decimal":
                yield x

    def count(target, record, body: bytes = b""):
        parsed = []
        res = resources_of(target, pk)
        dicts = iter(m.group(1) for m in _BI_DICT.finditer(body))
        for ins in pk.parse_content_stream(target):
            inline = isinstance(ins, pk.ContentStreamInlineImage)
            op = "INLINE_IMAGE" if inline else str(ins.operator)
            if inline:
                try:
                    inline_images.append(inline_image_fact(ins, pk, next(dicts, None)) | {"page": record})
                except Exception as e:  # a broken image is reported, never skipped
                    inline_images.append({"error": type(e).__name__, "page": record})
            ops[op] = ops.get(op, 0) + 1
            if not inline and operands_misfit(op, list(ins.operands), pk):
                misfit[0] += 1
            if record:
                seq.append(op)
                b = pk.unparse_content_stream([ins])
                parsed.append((op, [] if inline else list(ins.operands), b))
                frames.append(None if inline else instruction_frame(op, list(ins.operands), res, pk))
        if record:
            marks = field_marks([(op, operands) for op, operands, _ in parsed], rects or [])
            for (op, operands, b), mark, frame in zip(parsed, marks, frames, strict=False):
                fr = frame
                if mark and op in ("BDC", "DP") and fr is not None:
                    # a field's property list (/ActualText of the value) is checked by its shape
                    fr = [e if e[0] != "o" else ["p", ""] for e in fr]
                instr.append(
                    [hashlib.sha256(b).hexdigest()[:32], len(b), round(mark, 1) if mark else False, op, fr]
                )
                if mark and op in ("BDC", "DP"):
                    sig, longest = _property_shape(operands, pk)
                    property_shapes.add(sig)
                    property_string[0] = max(property_string[0], longest)
                if mark:
                    sh = field_shape.setdefault(op, [0, 0])
                    for x in numbers(operands):
                        i, d = _num_shape(x)
                        sh[0], sh[1] = max(sh[0], i), max(sh[1], d)
            canon[0] += sum(len(b) + 1 for _, _, b in parsed)
            frames.clear()

    for page in pdf.pages:
        c = page.obj.get("/Contents")
        streams = [c] if isinstance(c, pk.Stream) else list(c or [])
        streams = [s for s in streams if isinstance(s, pk.Stream)]
        bodies = [read_bounded(s, pk) for s in streams]
        for b in bodies:
            comments.update(gaps.syntax_gaps(b, content=True)["commentSha"].encode() + b"\n")
            got = gaps.content_separators(b)
            seps = gaps.merge_separators(seps, got["separators"])
            cols = gaps.merge_columns(cols, got["separatorColumns"])
            extra[0] += got["extraBytes"]
        pages.append({"streams": len(streams), "decodedBytes": sum(len(b) for b in bodies)})
        count(page, True, b"\n".join(bodies))
    for o in pdf.objects:
        if isinstance(o, pk.Stream) and o.get("/Subtype") == "/Form":
            try:  # bounded like page content: a form over the cap is never parsed (resource_facts
                body = read_bounded(o, pk)  # reports it as decodedOverCap)
            except DecodeOverCap:
                continue
            count(o, False, body)
    decoded = sum(p["decodedBytes"] for p in pages)
    return {
        "pages": pages,
        "ops": ops,
        "sequence": _h(" ".join(seq).encode()),
        "instructions": instr,
        "fieldInstructions": sum(1 for x in instr if x[2]),
        "canonicalBytes": canon[0],
        "nonInstructionRatio": round(decoded / max(1, canon[0]), 4),
        "fieldOperandShape": dict(sorted(field_shape.items())),
        "commentSha": comments.hexdigest()[:32],
        "separators": seps,
        "separatorColumns": cols,
        "extraBytes": extra[0],
        "operandMisfit": misfit[0],
        "inlineImages": inline_images,
        "propertyShapes": sorted(property_shapes),
        "propertyStringBytes": property_string[0],
    }


_BI_DICT = re.compile(
    rb"(?<![^ \t\r\n\x0c\x00\[\]<>(){}/%])BI[ \t\r\n\x0c\x00](.*?)ID[ \t\r\n\x0c\x00]", re.S
)
_NUM_TOKEN = re.compile(rb"[+-]?\d*\.?\d+")
_CS_COMPONENTS = {"/DeviceGray": 1, "/G": 1, "/DeviceRGB": 3, "/RGB": 3, "/DeviceCMYK": 4, "/CMYK": 4}
INLINE_SLACK = 1024  # decoded bytes beyond the geometry a layer may produce before it is cut


def _property_shape(operands, pk) -> tuple[str, int]:
    """The shape of a marked-content property list (a hash: values are text): its tag, and per
    key the kind of the value with the length of a name and the digits of a number; strings
    (an /ActualText follows the value) by kind, with the longest string apart."""
    longest = [0]

    def shape(x) -> str:
        if isinstance(x, pk.Dictionary):
            return "{" + ",".join(f"{k}:{shape(v)}" for k, v in sorted(x.items())) + "}"
        if isinstance(x, pk.Array):
            return "[" + ",".join(shape(v) for v in x) + "]"
        if isinstance(x, pk.Name):
            return f"n{len(str(x))}"
        if isinstance(x, pk.String):
            longest[0] = max(longest[0], len(bytes(x)))
            return "s"
        if isinstance(x, bool):
            return "b"
        if isinstance(x, int) or type(x).__name__ == "Decimal":
            i, d = _num_shape(x)
            return f"#{i}.{d}"
        return type(x).__name__

    tag = str(operands[0]) if operands else ""
    sig = _h((tag + "|" + "".join(shape(x) for x in operands[1:])).encode())
    return sig, longest[0]


def inline_geometry(d, pk) -> int | None:
    """The decoded size an inline image's geometry gives (rows times bytes per row), None when
    the colour space is a named resource or the values make no sense."""
    w, h = _int(d.get("/Width")), _int(d.get("/Height"))
    mask = bool(d.get("/ImageMask"))
    bpc = 1 if mask else _int(d.get("/BitsPerComponent"))
    cs = d.get("/ColorSpace")
    if mask or (isinstance(cs, pk.Array) and len(cs) and str(cs[0]) in ("/Indexed", "/I")):
        comps = 1
    else:
        comps = _CS_COMPONENTS.get(str(cs)) if cs is not None else None
    if comps is None or w <= 0 or h <= 0 or bpc not in (1, 2, 4, 8, 16):
        return None
    return h * ((w * comps * bpc + 7) // 8)


def _rl_end(data: bytes) -> int:
    """Where RunLength data ends: just after its end of data byte (128); -1 without one."""
    i, n = 0, len(data)
    while i < n:
        b = data[i]
        if b == 128:
            return i + 1
        i += b + 2 if b < 128 else 2
    return -1


def _lzw_end(data: bytes, early: int = 1) -> int:
    """Where LZW data ends: the byte holding the last bit of its end of data code (257), the
    rest of that byte zero; -1 without one or with other bits after it."""
    size, width, pos, total, prev = 258, 9, 0, len(data) * 8, False
    while pos + width <= total:
        chunk = int.from_bytes(data[pos // 8 : pos // 8 + 3].ljust(3, b"\0"), "big")
        code = (chunk >> (24 - pos % 8 - width)) & ((1 << width) - 1)
        pos += width
        if code == 257:
            pad = data[pos // 8] & ((1 << (8 - pos % 8)) - 1) if pos % 8 else 0
            return -1 if pad else (pos + 7) // 8
        if code == 256:
            size, width, prev = 258, 9, False
            continue
        if prev and size < 4096:
            size += 1
        prev = True
        if size + early >= (1 << width) and width < 12:
            width += 1
    return -1


# inline image filters and how their data ends exactly (the test suite walks this table):
# each end rule leaves no byte after the encoded data, or the image is FLATE_TRAILING
INLINE_FILTER_END = {
    "/ASCII85Decode": "the ~> marker, nothing after",
    "/ASCIIHexDecode": "the > marker, nothing after",
    "/FlateDecode": "the end of the zlib stream, nothing after",
    "/RunLengthDecode": "the end of data byte 128, nothing after",
    "/LZWDecode": "the end of data code 257, zero bits to the byte, nothing after",
    "/DCTDecode": "the JPEG EOI marker after a well-formed marker walk, nothing after",
    "/CCITTFaxDecode": "no end rule (no decoder here): refused",
}


def inline_image_fact(ins, pk, spelling: bytes | None) -> dict[str, Any]:  # noqa: PLR0915
    """An inline image like an image XObject: its dictionary as written (keyed hash of the
    tokens with numbers as their digit counts), its geometry, and its data decoded layer by
    layer with nothing left over (INLINE_FILTER_END: each filter's exact end), and the
    result has the size the geometry gives (`exact`; a JPEG its frame's width and height).
    Also the zlib level that reproduces the data and the wrapper layout."""
    import base64
    import binascii

    from sealgate.hardening import decode

    ii = ins.iimage
    d = ii.obj
    whole = bytes(ii.read_raw_bytes())
    filters = _filters(d, pk)
    want = inline_geometry(d, pk)
    dp = d.get("/DecodeParms")
    pred = _int(dp.get("/Predictor"), 1) if isinstance(dp, pk.Dictionary) else 1
    if want is not None and pred >= 10:
        want += _int(d.get("/Height"))
    early = _int(dp.get("/EarlyChange"), 1) if isinstance(dp, pk.Dictionary) else 1

    jpeg: dict[str, Any] = {}

    def run(data: bytes) -> tuple[bool | None, bytes, int | None]:
        """(exact end, decoded, zlib level) of the chain over `data`; None: no end rule."""
        ok, level = True, None
        for k, f in enumerate(filters):
            if f == "/ASCII85Decode":
                body, mark, rest = data.partition(b"~>")
                try:
                    data = base64.a85decode(body.translate(None, b" \t\r\n\x0c\x00"))
                except ValueError:
                    ok, data = False, b""
                ok = ok and bool(mark) and not rest
            elif f == "/ASCIIHexDecode":
                body, mark, rest = data.partition(b">")
                hexd = body.translate(None, b" \t\r\n\x0c\x00")
                try:
                    data = binascii.unhexlify(hexd + (b"0" if len(hexd) % 2 else b""))
                except (binascii.Error, ValueError):
                    ok, data = False, b""
                ok = ok and bool(mark) and not rest
            elif f == "/FlateDecode":
                info = inflate(data, (want or 0) + INLINE_SLACK)
                ok = ok and info["data"] is not None and not info["trailing"]
                level = flate_level(data)
                data = info["data"] or b""
            elif f in ("/RunLengthDecode", "/LZWDecode"):
                end = _rl_end(data) if f == "/RunLengthDecode" else _lzw_end(data, 1 if early else 0)
                ok = ok and end == len(data)
                try:
                    data = decode.decode(data, [f], (want or 0) + INLINE_SLACK, [{"/EarlyChange": early}])
                except (decode.OverCap, decode.DecodeError):
                    ok, data = False, b""
            elif f == "/DCTDecode":
                # the last layer: a JPEG whose marker walk ends at EOI with nothing after,
                # and whose frame is the dictionary's width and height
                size = jpeg_size(data)
                fits = size == [_int(d.get("/Width")), _int(d.get("/Height"))]
                jpeg["segments"] = jpeg_segments(data)
                return (
                    ok and k == len(filters) - 1 and jpeg_structure_ok(data, strict=True) and fits,
                    b"",
                    level,
                )
            else:
                return False, b"", level  # no exact end rule for this filter: refused
        return ok and want is not None and len(data) == want, data, level

    # the data ends with the one whitespace delimiter before EI (an end of line or a space).
    # Which bytes are the delimiter is the split at which the data ends exactly: a last data
    # byte 0x0D before the end of line belongs to the data
    seps = [b"\r\n", whole[-1:], b""] if whole.endswith(b"\r\n") else [whole[-1:], b""]
    seps = [x for x in seps if x == b"" or x in (b"\r\n", b" ", b"\t", b"\r", b"\n", b"\x0c")]
    tried = [(sep, run(whole[: len(whole) - len(sep)])) for sep in seps]
    sep, (exact, _, level) = next(((x, r) for x, r in tried if r[0]), tried[0])
    raw = whole[: len(whole) - len(sep)]
    rec: dict[str, Any] = {
        "spell": _h(_NUM_TOKEN.sub(lambda m: b"#%d" % len(m.group(0)), spelling or b"?") + b"|" + sep),
        "filters": filters,
        "W": _int(d.get("/Width")),
        "H": _int(d.get("/Height")),
        "BPC": _int(d.get("/BitsPerComponent")),
        "rawBytes": len(raw),
        "exact": bool(exact),
    }
    if level is not None:
        rec["level"] = level
    if (lay := wrapper_layout(raw, filters)) is not None:
        rec["wrapper"] = list(lay)
    if "/DCTDecode" in filters:
        jpeg.clear()
        run(raw)  # the JPEG layer of the split that was chosen
        rec["jpegSegments"] = jpeg.get("segments")
    return rec


GAP_CPU_SHARE = 0.5  # the gap scan stops when the worker has used this share of its CPU limit
GAP_CPU_DEFAULT = 30.0  # seconds, when the process has no CPU limit


def gap_budget():
    """A CPU deadline for the gap scan, below the worker's own CPU limit, so that running out
    of time is reported as a finding instead of the worker being killed."""
    import resource

    from sealgate.hardening import gaps

    soft, _ = resource.getrlimit(resource.RLIMIT_CPU)
    if soft == resource.RLIM_INFINITY:
        return gaps.Budget(GAP_CPU_DEFAULT)
    # a share of what is left, never negative: with a small limit the start-up (imports,
    # parsing) may already have used most of it
    return gaps.Budget(max(0.0, soft - time.process_time()) * GAP_CPU_SHARE)


_STARTXREF = re.compile(rb"startxref[ \t\r\n\x0c\x00]+(\d{1,20})(?![0-9])")


class XrefUnresolved(Exception):
    """The startxref -> /Prev chain leads to no readable xref section."""


def _startxref(data: bytes, end: int) -> int | None:
    """The value of the last "startxref" keyword before `end`, with any whitespace."""
    at = data.rfind(b"startxref", 0, end)
    m = _STARTXREF.match(data, at, end) if at != -1 else None
    return int(m.group(1)) if m else None


def xref_of(pdf, pk, data: bytes, end: int, budget):
    """What the xref chain says (see gaps.xref_chain) and what the reader uses per object
    (qpdf's own table, see gaps.Effective). Raises XrefUnresolved when no section of the chain
    could be read: the gap checks cannot run without it, which is a finding of its own
    (HARDENING_INCOMPLETE)."""
    from sealgate.hardening import gaps

    def read_stream(num: int, gen: int):
        try:
            return xref_rows(pdf.get_object((num, gen)), pk)
        except Exception:
            return None

    start = _startxref(data, end)
    xref = gaps.xref_chain(data, start, read_stream, budget) if start is not None else gaps.Xref()
    if not xref.sections:
        raise XrefUnresolved
    effective: dict[int, tuple[int, int, int]] = {}
    for (num, _gen), e in pdf.get_xref_table().items():
        if e.type == 1:
            effective[num] = (1, e.offset, 0)
        elif e.type == 2:
            effective[num] = (2, e.obj_stream_number, e.obj_stream_index)
    return xref, effective


def gap_facts(pdf: Any, pk: Any, data: bytes, resources: list[dict[str, Any]]) -> dict[str, Any]:
    """Comment, stray, extra whitespace, spelling and superseded bytes outside objects (file
    syntax up to the last %%EOF) and inside object and xref streams, checked against the xref
    chain and qpdf's view of it. Counts only. Raises gaps.BudgetExceeded when the scan runs
    out of CPU time."""
    from sealgate.checks.intake import eof_positions
    from sealgate.hardening import gaps

    budget = gap_budget()
    eofs = eof_positions(data)
    end = eofs[-1] + 5 if eofs else len(data)

    def length_of(num: int, gen: int) -> int | None:
        try:
            v = pdf.get_object((num, gen))
            return int(v) if isinstance(v, int) and not isinstance(v, bool) else None
        except Exception:
            return None

    def stream_len(num: int, gen: int) -> int | None:
        """The raw length qpdf reads for the stream object: where the reader ends it."""
        try:
            o = pdf.get_object((num, gen))
            return len(o.read_raw_bytes()) if isinstance(o, pk.Stream) else None
        except Exception:
            return None

    xref, effective = xref_of(pdf, pk, data, end, budget)
    out = gaps.walk(data, end, length_of, xref, budget, effective=effective, stream_len=stream_len)
    comment_sha = out.pop("commentSha")
    placed = gaps.place(data, xref, effective, end)
    for r in resources:
        if r["kind"] != "container":
            continue
        body = r.pop("_body", None)
        if body is not None:
            out = gaps.add(
                out,
                gaps.objstm_gaps(
                    *body,
                    members=placed.members.get(r["obj"], set()),
                    old=placed.old_members.get(r["obj"], set()),
                    budget=budget,
                ),
            )
        if "gaps" in r:
            out = gaps.add(out, r.pop("gaps"))
    out["wrapperWhitespace"] = sum(r.get("wrapperWhitespace", 0) for r in resources)
    out["strayBytes"] = int(cast(int, out.get("strayBytes", 0))) + placed.lead
    # generation numbers the rows give (in-use rows) and the free rows as written
    out["generations"] = sorted({r[4] for r in xref.rows if r[2] == 1})
    out["freeRowsSha"] = hashlib.sha256(
        repr(sorted((r[1], r[3], r[4]) for r in xref.rows if r[2] == 0)).encode()
    ).hexdigest()[:32]
    out["commentSha"] = comment_sha  # keyed in the profile, like every content hash
    m = _HEADER_LINE.search(data, 0, 1024)
    out["header"] = m.group().decode("latin-1") if m else ""
    out["idForms"] = id_forms(data)
    return out


_HEADER_LINE = re.compile(rb"%PDF-\d\.\d")
# /ID, also spelled with #xx escapes (/I#44): the escape itself is a finding (nameEscapes)
_ID_ARRAY = re.compile(rb"/(?:I|#49)(?:D|#44)[ \t\r\n\x0c\x00]*\[([^\]]{0,600})\]")
_ID_ITEM = re.compile(rb"<([0-9A-Fa-f]*)>|\(")


def id_forms(data: bytes) -> list[str]:
    """How each /ID array is written: "h32,h32" for two hex strings of 32 digits, "lit" when an
    entry is a literal string (a writer chooses its bytes and escapes freely)."""
    out = set()
    for m in _ID_ARRAY.finditer(data):
        body = m.group(1)
        items = list(_ID_ITEM.finditer(body))
        if any(x.group(1) is None for x in items):
            out.add("lit")
        else:
            rest = _ID_ITEM.sub(b"", body).strip(b" \t\r\n\x0c\x00")
            out.add(",".join(f"h{len(x.group(1))}" for x in items) + ("+" if rest else ""))
        if len(out) > 8:
            break
    return sorted(out)


def info_keys(pdf: Any, pk: Any) -> list[str]:
    """Names of the keys in the document information dictionary (never the values)."""
    info = pdf.trailer.get("/Info")
    return sorted(str(k) for k in info.keys()) if isinstance(info, pk.Dictionary) else []


# collectors in order; a failing collector leaves its default and is named under "incomplete"
_DEFAULTS: dict[str, Any] = {
    "infoKeys": [],
    "signatures": [],
    "resources": [],
    "gaps": None,
    "objects": {},
    "fonts": [],
    "glyphBindings": {},
    "unusedGlyphs": {},
    "content": {},
    "widthsOff": 0,
    "cidWidthsOff": 0,
}


def collect(pdf: Any, pk: Any, data: bytes, rects: list[list[float]] | None = None) -> dict[str, Any]:  # noqa: PLR0915
    """Every hardening fact. Each collector runs on its own: one that fails (a hostile type,
    a decode over the cap, the CPU budget) is named under "incomplete" with the exception
    name, and the others still run, so a failure never hides what they find."""
    from sealgate.hardening import decode, gaps

    decode.reset_work()
    out: dict[str, Any] = {"fileBytes": len(data)}
    incomplete: dict[str, str] = {}

    def run(name: str, fn: Any, *args: Any) -> None:
        try:
            out[name] = fn(*args)
        except (Exception, gaps.BudgetExceeded) as e:
            out[name] = copy.deepcopy(_DEFAULTS[name])
            incomplete[name] = "CpuBudget" if isinstance(e, gaps.BudgetExceeded) else type(e).__name__

    try:
        referenced = reachable(pdf, pk)
    except Exception as e:
        referenced = set()
        incomplete["references"] = type(e).__name__
    try:  # resource_facts and object_facts fall back to no exemption when this fails: named here
        subset_font_objects(pdf, pk)
    except Exception as e:
        incomplete["fontTree"] = type(e).__name__
    run("infoKeys", info_keys, pdf, pk)
    run("signatures", signature_facts, pdf, pk, data)
    run("resources", resource_facts, pdf, pk, referenced)
    run("gaps", gap_facts, pdf, pk, data, out["resources"])
    for r in out["resources"]:
        r.pop("_body", None)
        r.pop("gaps", None)
    run("objects", object_facts, pdf, pk, referenced)
    run("xrefStreams", xref_stream_facts, pdf, pk)
    run("fonts", font_facts, pdf, pk)
    miss = [0] * N_ROUNDING
    program_errors = [0]
    run("widthsOff", widths_off, pdf, pk, miss, program_errors)
    run("widthsSpanBad", widths_span_bad, pdf, pk)
    run("cidWidthsOff", cid_widths_off, pdf, pk, miss, program_errors)
    out["widthsMiss"] = miss
    binding_stats: dict[str, Any] = {}
    run("glyphBindings", glyph_bindings, pdf, pk, binding_stats)
    run("unusedGlyphs", unused_glyphs, pdf, pk)
    for ft in out.get("fonts") or []:  # which glyphs of a program no text draws
        u = (out.get("unusedGlyphs") or {}).get(ft.get("obj"))
        if u is not None:
            ft["unused"] = u[2]
            ft["orderByCode"], ft["orderByFirstUse"] = u[3], u[4]
            ft["closure"] = u[5] if len(u) > 5 else []
    # [glyphs, bytes, of them GSUB closure glyphs, their bytes]
    out["unusedGlyphs"] = {
        str(k): [*v[:2], *(v[6] if len(v) > 6 else [0, 0])]
        for k, v in (out.get("unusedGlyphs") or {}).items()
    }
    out["toUnicodeUnmapped"] = binding_stats.get("unmapped", 0)
    out["toUnicodeOutside"] = binding_stats.get("outside", 0)
    out["toUnicodeErrors"] = binding_stats.get("errors", 0)
    # font programs the width and binding checks could not open (FONT_ERROR)
    out["fontProgramErrors"] = program_errors[0] + binding_stats.get("programErrors", 0)
    out["toUnicodeUnusedTargets"] = binding_stats.get("unusedTargets", {})
    out["toUnicodeUnusedCodesOff"] = binding_stats.get("unusedCodesOff", 0)
    out["toUnicodeEntriesBad"] = binding_stats.get("entriesBad", 0)
    out["toUnicodeCodespaces"] = sorted(binding_stats.get("codespaces", set()))
    run("content", content_facts, pdf, pk, rects)
    if incomplete:
        out["incomplete"] = incomplete
    return out
