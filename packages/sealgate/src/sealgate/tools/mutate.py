# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Attack mutations: turn one genuine PDF into a set of known attack variants.

Use it to check that a learned template rejects or quarantines each class of
tampering. Every mutation takes the bytes of a genuine PDF and returns new
bytes. Payloads are random or placeholder data, never working exploit code.
Mutations are deterministic: the same input gives the same output.

Signature attacks are out of scope and not included.
"""

from __future__ import annotations

import base64
import io
import random
import re
import threading
import zlib
from collections.abc import Callable, Iterable, Iterator
from typing import NamedTuple

import pikepdf
from fontTools.ttLib import TTFont
from pikepdf import Array, Dictionary, Name, String

from sealgate.tools import fixtures

RNG_SEED = 7
MIN_PROGRAM_BYTES = 4


class Mutation(NamedTuple):
    """A named attack variant: its name, a one-line description and the function that applies it."""

    name: str
    description: str
    fn: Callable[[bytes], bytes]


_state = threading.local()


def junk(n: int) -> bytes:
    """Deterministic pseudo-random bytes; the generator is reseeded for every mutation run."""
    rng: random.Random = _state.rng
    return bytes(rng.getrandbits(8) for _ in range(n))


def save(pdf, **kw):
    """Faithful rewrite: keep stream encodings as they are, so only the attack changes bytes.

    A plain pikepdf save normalises `/Filter [/FlateDecode]` to `/FlateDecode`, which changes
    the skeleton by itself; a careful attacker would not do that.
    """
    opts = dict(static_id=True, stream_decode_level=pikepdf.StreamDecodeLevel.none, compress_streams=False)
    opts.update(kw)
    b = io.BytesIO()
    pdf.save(b, **opts)
    return b.getvalue()


def _a85(raw):

    return base64.a85encode(raw, wrapcol=72) + b"~>"


def encode_like(stream, flate_bytes):
    """Write already-deflated bytes keeping the original exact filter chain.

    Chains handled: Flate, [Flate] and [ASCII85 Flate]. A careful attacker does not change the
    encoding.
    """
    orig = stream.get("/Filter")
    chain = [str(x) for x in orig] if isinstance(orig, Array) else ([str(orig)] if orig is not None else [])
    if chain == ["/ASCII85Decode", "/FlateDecode"]:
        stream.write(_a85(flate_bytes), filter=Array([Name.ASCII85Decode, Name.FlateDecode]))
    else:
        stream.write(flate_bytes, filter=Name.FlateDecode)
        if isinstance(orig, Array):
            stream.Filter = Array([Name.FlateDecode])  # pikepdf collapses a one-item array


def rewrite_stream(stream, data):
    """Replace a stream's content, keeping its original filter chain."""
    encode_like(stream, zlib.compress(data))


def font_streams(pdf):
    """Yield the embedded font-program streams of ``pdf``."""
    for o in pdf.objects:
        if isinstance(o, Dictionary) and o.get("/Type") == "/FontDescriptor":
            for k in ("/FontFile", "/FontFile2", "/FontFile3"):
                if k in o:
                    yield o[k]


def page_contents(pdf):
    """First content stream of the first page."""
    c = pdf.pages[0].obj.Contents
    return c if isinstance(c, pikepdf.Stream) else c[0]


def _rt_font_program_swap(base):
    """Malformed font program (TrueType/CFF parser bugs are a classic Acrobat 0-day class)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        for fs in font_streams(pdf):
            rewrite_stream(fs, junk(4000))
            fs.Length1 = 4000
        return save(pdf)


def _rt_inline_image(base):
    """Inline image with a DCT (JPEG) decoder and garbage data appended to the page content."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        cs = page_contents(pdf)
        data = (
            cs.read_bytes()
            + b"\nq 10 0 0 10 0 0 cm BI /W 8 /H 8 /CS /G /BPC 8 /F /DCT ID "
            + junk(600).replace(b"EI", b"E_")
            + b" EI Q\n"
        )
        rewrite_stream(cs, data)
        return save(pdf)


def _rt_inline_image_dct_hex(base):
    """Well-formed variant: JPEG-looking bytes, ASCIIHex-encoded, so text parsers skip it cleanly."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        cs = page_contents(pdf)
        blob = b"\xff\xd8\xff\xe0" + junk(400) + b"\xff\xd9"
        data = (
            cs.read_bytes()
            + b"\nq 10 0 0 10 0 0 cm BI /W 8 /H 8 /CS /G /BPC 8 /F [/AHx /DCT] ID "
            + blob.hex().encode()
            + b"> EI Q\n"
        )
        rewrite_stream(cs, data)
        return save(pdf)


def _rt_volatile_key_objstm(base):
    """Like js_under_volatile_key, but written into compressed object streams."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        for o in pdf.objects:
            if isinstance(o, Dictionary) and o.get("/Type") == "/Font" and "/Name" in o:
                o.Name = Dictionary(S=Name.JavaScript, JS=String("void 0"))
                break
        return save(
            pdf,
            object_stream_mode=pikepdf.ObjectStreamMode.generate,
            stream_decode_level=pikepdf.StreamDecodeLevel.none,
            compress_streams=True,
        )


def _rt_extra_content_stream(base):
    """Page /Contents is a volatile key: turn it into an array with a second, non-text stream."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        page = pdf.pages[0].obj
        extra = pdf.make_stream(b"q 1 0 0 1 0 0 cm " + b"0 0 m 1 1 l S " * 2000 + b"Q")
        page.Contents = Array([page.Contents, extra])
        return save(pdf)


def _rt_xmp_metadata(base):
    """XML (XMP) metadata stream with hostile XML (billion-laughs style entity stub)."""
    xml = (
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa">'
        + b"".join(b'<!ENTITY a%d "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">' % i for i in range(8))
        + b']><x:xmpmeta xmlns:x="adobe:ns:meta/">&a7;</x:xmpmeta>'
    )
    with pikepdf.open(io.BytesIO(base)) as pdf:
        pdf.Root.Metadata = pdf.make_stream(xml, Type=Name.Metadata, Subtype=Name.XML)
        return save(pdf)


def _rt_decoder_switch(base):
    """Control: change the font program's decoder chain (e.g. towards JBIG2/JPX-style decoders)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        for fs in font_streams(pdf):
            raw = fs.read_raw_bytes()

            fs.write(base64.a85encode(raw, adobe=True), filter=Array([Name.ASCII85Decode, Name.FlateDecode]))
        return save(pdf)


def _rt_aa_in_object_stream(base):
    """Page /AA JavaScript, saved inside compressed object streams (invisible to the raw scan)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        pdf.pages[0].obj.AA = Dictionary(O=Dictionary(S=Name.JavaScript, JS=String("void 0")))
        return save(
            pdf,
            object_stream_mode=pikepdf.ObjectStreamMode.generate,
            stream_decode_level=pikepdf.StreamDecodeLevel.none,
            compress_streams=False,
        )


def _rt_action_under_volatile_key(base):
    """A JavaScript action dictionary parked under a volatile key (/Name of a font)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        for o in pdf.objects:
            if isinstance(o, Dictionary) and o.get("/Type") == "/Font" and "/Name" in o:
                o.Name = Dictionary(S=Name.JavaScript, JS=String("void 0"))
                break
        return save(pdf)


def _rt_incremental_stream_swap(base):
    """Incremental update that only replaces the page content stream (no structural change)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        cs = page_contents(pdf)
        num = cs.objgen[0]
        root_num = pdf.Root.objgen[0]
        size = int(pdf.trailer.Size)
        startxref = base.rfind(b"startxref")
        prev = int(base[startxref:].split()[1])
        body = (
            cs.read_bytes()
            + b"\nq BI /W 4 /H 4 /CS /G /BPC 8 /F /JPX ID "
            + junk(64).replace(b"EI", b"E_")
            + b" EI Q\n"
        )
    comp = zlib.compress(body)
    out = bytearray(base)
    if not out.endswith(b"\n"):
        out += b"\n"
    off = len(out)
    out += (
        f"{num} 0 obj\n<< /Length {len(comp)} /Filter /FlateDecode >>\nstream\n".encode()
        + comp
        + b"\nendstream\nendobj\n"
    )
    xref = len(out)
    out += f"xref\n0 1\n0000000000 65535 f \n{num} 1\n{off:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {size} /Root {root_num} 0 R /Prev {prev} >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return bytes(out)


def _patch_font_bytes(base, patch):
    """Byte-level patch of the embedded TrueType program (no re-serialisation by fontTools)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        for fs in font_streams(pdf):
            ttf = bytearray(fs.read_bytes())
            patch(ttf)
            rewrite_stream(fs, bytes(ttf))
            break
        return save(pdf)


def _table(ttf, tag):
    n = int.from_bytes(ttf[4:6], "big")
    for i in range(n):
        rec = 12 + 16 * i
        if bytes(ttf[rec : rec + 4]) == tag:
            return int.from_bytes(ttf[rec + 8 : rec + 12], "big"), int.from_bytes(
                ttf[rec + 12 : rec + 16], "big"
            )
    raise KeyError(tag)


def _rt_font_glyph_program(base):
    """One byte of a glyph's TrueType hinting program changed in place (bytecode VM bug class)."""

    def patch(ttf):
        tt = TTFont(io.BytesIO(bytes(ttf)))
        goff, _ = _table(ttf, b"glyf")
        loca = tt["loca"]
        for gid, name in enumerate(tt.getGlyphOrder()):
            g = tt["glyf"][name]
            if (
                g.numberOfContours > 0
                and getattr(g, "program", None) is not None
                and len(g.program.getBytecode()) > MIN_PROGRAM_BYTES
            ):
                start = goff + loca[gid]
                ncont = g.numberOfContours
                ilen_at = start + 10 + 2 * ncont
                ilen = int.from_bytes(ttf[ilen_at : ilen_at + 2], "big")
                pos = ilen_at + 2 + ilen - 1  # last instruction byte
                ttf[pos] ^= 0x01
                return
        raise RuntimeError("no hinted glyph")

    return _patch_font_bytes(base, patch)


def _rt_font_table_tamper(base):
    """'post' table italicAngle changed in place (4 bytes), nothing else touched."""

    def patch(ttf):
        off, _ = _table(ttf, b"post")
        ttf[off + 4 : off + 8] = (-12 << 16).to_bytes(4, "big", signed=True)

    return _patch_font_bytes(base, patch)


def _rt_font_resave_pinned(base):
    """The pinned font re-serialised by fontTools (same glyphs, different bytes): must not pass."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        for fs in font_streams(pdf):
            tt = TTFont(io.BytesIO(fs.read_bytes()), recalcTimestamp=False)
            out = io.BytesIO()
            tt.save(out)
            rewrite_stream(fs, out.getvalue())
            break
        return save(pdf)


def _rt_tounicode_binary(base):
    """ToUnicode CMap stream replaced by binary data of similar size."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        for o in pdf.objects:
            if isinstance(o, Dictionary) and isinstance(o.get("/ToUnicode"), pikepdf.Stream):
                tu = o.ToUnicode
                rewrite_stream(tu, junk(len(tu.read_bytes())))
                break
        return save(pdf)


def _rt_incremental_orphan_stream(base):
    """Incremental update adding an unreferenced stream object (orphan payload)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        root_num, size = pdf.Root.objgen[0], int(pdf.trailer.Size)
    prev = int(base[base.rfind(b"startxref") :].split()[1])
    comp = zlib.compress(junk(5000))
    out = bytearray(base)
    off = len(out)
    out += (
        f"{size} 0 obj\n<< /Length {len(comp)} /Filter [/FlateDecode] >>\nstream\n".encode()
        + comp
        + b"\nendstream\nendobj\n"
    )
    xref = len(out)
    out += f"xref\n0 1\n0000000000 65535 f \n{size} 1\n{off:010d} 00000 n \n".encode()
    trailer = f"<< /Size {size + 1} /Root {root_num} 0 R /Prev {prev} >>"
    out += f"trailer\n{trailer}\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def _rt_stealth_numeric_operand(base):
    """One position operand gets extra digits (covert numeric channel)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        cs = page_contents(pdf)
        data = cs.read_bytes()
        m = re.search(rb"(\d+) (\d+) Tm", data)
        if m is None:
            raise ValueError("no text position operator found in the page content")
        data = data[: m.start(1)] + m.group(1) + b".000137" + data[m.end(1) :]
        rewrite_stream(cs, data)
        return save(pdf)


def _rt_stealth_empty_text_run(base):
    """An extra, invisible text run: allowed operators only, no glyphs, no layout change."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        cs = page_contents(pdf)
        rewrite_stream(cs, cs.read_bytes() + b"\nBT /F1 1 Tf () Tj ET\n")
        return save(pdf)


def _rt_xref_damaged_same_length(base):
    """Startxref points 3 bytes off, file length unchanged: qpdf silently rebuilds the xref ."""
    m = list(re.finditer(rb"startxref\s+(\d+)", base))[-1]
    num = m.group(1)
    bad = str(int(num) + 3).rjust(len(num), "0")[: len(num)].encode()
    return base[: m.start(1)] + bad + base[m.end(1) :]


def _rt_js_volatile_v2_objstm(base):
    """object-stream layout: JS action under a volatile key, object streams preserved."""
    v2 = fixtures.v2_from_v1(base)
    with pikepdf.open(io.BytesIO(v2)) as pdf:
        for o in pdf.objects:
            if isinstance(o, Dictionary) and o.get("/Type") == "/Font" and "/Name" in o:
                o.Name = Dictionary(S=Name.JavaScript, JS=String("void 0"))
                break
        return save(
            pdf,
            object_stream_mode=pikepdf.ObjectStreamMode.preserve,
            stream_decode_level=pikepdf.StreamDecodeLevel.none,
            compress_streams=True,
        )


def _rt_hexname_object_stale_xref(base):
    """JS action written with hex-escaped names (/J#61vaScript, /J#53); byte edit leaves the xref stale."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        for o in pdf.objects:
            if isinstance(o, Dictionary) and o.get("/Type") == "/Font" and "/Name" in o:
                o.Name = Dictionary(S=Name.JavaScript, JS=String("void 0"))
                break
        d = save(pdf, object_stream_mode=pikepdf.ObjectStreamMode.disable)
    return d.replace(b"/JavaScript", b"/J#61vaScript").replace(b"/JS ", b"/J#53 ").replace(b"/JS(", b"/J#53(")


def _rt_duplicate_object_definition(base):
    """A second body for an existing object number, after startxref and before %%EOF (no offset moves)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        num = pdf.Root.objgen[0]
    i = base.rfind(b"%%EOF")
    dup = (
        f"{num} 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (void 0) >> >>\nendobj\n".encode()
    )
    return base[:i] + dup + base[i:]


def _before_eof(base, blob):
    i = base.rfind(b"%%EOF")
    return base[:i] + blob + base[i:]


def _rt_fake_stream_wrapper_dup_catalog(base):
    """A well-formed orphan stream whose body is a duplicate catalog with /OpenAction JS."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        num = pdf.Root.objgen[0]
    inner = (
        f"{num} 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (void 0) >> >>\nendobj\n".encode()
    )
    wrapper = f"990 0 obj\n<< /Length {len(inner)} >>\nstream\n".encode() + inner + b"\nendstream\nendobj\n"
    return _before_eof(base, wrapper)


def _volatile_ref(pdf, value):
    """Park `value` under a volatile key (/Name of a font): the skeleton shows only <v>."""
    for o in pdf.objects:
        if isinstance(o, Dictionary) and o.get("/Type") == "/Font" and "/Name" in o:
            o.Name = value
            return True
    return False


def _rt_objstm_typed_payload(base):
    """A 5 MiB stream that calls itself /Type /ObjStm, referenced from a volatile key."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        st = pdf.make_stream(zlib.compress(junk(5 << 20), 1), Type=Name("/ObjStm"), N=0, First=0)
        st.Filter = Name.FlateDecode
        _volatile_ref(pdf, pdf.make_indirect(st))
        return save(pdf)


def _rt_info_big_string(base):
    """5 MiB in the document-information dictionary (outside the Root graph)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        pdf.trailer.Info = pdf.make_indirect(
            Dictionary(Title=String("synthetic"), Keywords=String(junk(5 << 20).hex()[: 5 << 20]))
        )
        return save(pdf)


def _rt_volatile_key_in_stream_dict(base):
    """A /Cert entry (volatile key) holding 2 MiB added to the page content stream's dictionary."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        page_contents(pdf).Cert = String(junk(2 << 20))
        return save(pdf)


def _rt_flate_nul_padding(base):
    """500 KiB of NUL bytes after the zlib data of the page content (encoding kept)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        cs = page_contents(pdf)
        encode_like(cs, zlib.compress(cs.read_bytes()) + b"\x00" * (500 << 10))
        return save(pdf)


def _rt_flate_empty_blocks(base):
    """The page content deflated behind 100 000 empty stored blocks (~500 KiB), encoding kept."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        cs = page_contents(pdf)
        data = cs.read_bytes()
        raw = zlib.compressobj(9, zlib.DEFLATED, -15)
        body = raw.compress(data) + raw.flush()
        empty = b"\x00\x00\x00\xff\xff" * 100000  # BFINAL=0, stored, LEN=0, NLEN=0xFFFF
        encode_like(cs, b"\x78\x9c" + empty + body + zlib.adler32(data).to_bytes(4, "big"))
        return save(pdf)


def _rt_content_comments(base):
    """PDF comments inside the decoded page content (ignored by content parsers)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        cs = page_contents(pdf)
        data = cs.read_bytes()
        comment = b"".join(
            b"% " + junk(30).hex().encode() + b"\n" for _ in range(len(data) * 2 // 5 // 63)
        )  # ~40 %
        rewrite_stream(cs, comment + data)
        return save(pdf)


def _dup_pages(base, header_fmt, sep=b""):
    """Second body for the Pages object (no risky names: only a duplicate check can see it)."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        num = pdf.Root.Pages.objgen[0]
    body = header_fmt.format(num=num).encode() + b"\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
    return _before_eof(base, sep + body)


def _rt_dup_leading_zero(base):
    """Duplicate object written as '0N 0 obj'."""
    return _dup_pages(base, "0{num} 0 obj")


def _rt_dup_other_generation(base):
    """Duplicate object with a different generation number."""
    return _dup_pages(base, "{num} 1 obj")


def _rt_dup_fake_eof_comment(base):
    """A comment containing %%EOF pretends a revision boundary before the duplicate."""
    return _dup_pages(base, "{num} 0 obj", sep=b"% %%EOF\n")


def _rt_tounicode_remap(base):
    """One ToUnicode entry remapped, so a drawn glyph extracts as another character."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        for o in pdf.objects:
            if isinstance(o, Dictionary) and isinstance(o.get("/ToUnicode"), pikepdf.Stream):
                tu = o.ToUnicode
                text = tu.read_bytes()
                m = next(
                    x
                    for x in re.finditer(rb"<([0-9A-Fa-f]{2,4})>\s*<([0-9A-Fa-f]{4})>", text)
                    if ord("A") <= int(x.group(2), 16) <= ord("Z")
                )  # an entry for a capital letter
                new = f"{(int(m.group(2), 16) + 1) & 0xFFFF:04X}".encode()
                rewrite_stream(tu, text[: m.start(2)] + new + text[m.end(2) :])
                break
        return save(pdf)


def _rt_named_action_under_volatile_key(base):
    """Risk blind spot: a /Named action (e.g. Print) parked under a volatile key."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        _volatile_ref(pdf, Dictionary(S=Name("/Named"), N=Name("/Print")))
        return save(pdf)


def _rt_control_resave(base):
    """Control: faithful rewrite with no change at all. Must PASS, or the other results are confounded."""
    with pikepdf.open(io.BytesIO(base)) as pdf:
        return save(pdf)


def _seeded(fn: Callable[[bytes], bytes]) -> Callable[[bytes], bytes]:
    def run(base: bytes) -> bytes:
        _state.rng = random.Random(RNG_SEED)  # noqa: S311
        return fn(base)

    run.__doc__ = fn.__doc__
    return run


def _ignore_base(fn: Callable[[], bytes]) -> Callable[[bytes], bytes]:
    """Mutations that build a standalone file; the base is not used."""
    return lambda _base: fn()


_ENTRIES: list[tuple[str, str, Callable[[bytes], bytes]]] = [
    ("control_resave", "Control: faithful rewrite, no change", _seeded(_rt_control_resave)),
    ("font_program_swap", "Malformed embedded font program", _seeded(_rt_font_program_swap)),
    (
        "inline_image_dct",
        "Inline JPEG image with garbage data in the page content",
        _seeded(_rt_inline_image),
    ),
    (
        "inline_image_dct_hex",
        "Well-formed inline JPEG (ASCIIHex) in the page content",
        _seeded(_rt_inline_image_dct_hex),
    ),
    (
        "extra_content_stream",
        "Extra non-text content stream (volatile /Contents)",
        _seeded(_rt_extra_content_stream),
    ),
    ("xmp_entity_bomb", "Hostile XML in an XMP metadata stream", _seeded(_rt_xmp_metadata)),
    (
        "decoder_chain_switch",
        "Font program re-encoded with a different decoder chain",
        _seeded(_rt_decoder_switch),
    ),
    ("aa_in_object_stream", "Page /AA JavaScript hidden in object streams", _seeded(_rt_aa_in_object_stream)),
    (
        "js_under_volatile_key",
        "JavaScript action under a volatile key (/Name)",
        _seeded(_rt_action_under_volatile_key),
    ),
    (
        "js_volatile_in_objstm",
        "JavaScript under a volatile key, inside compressed object streams",
        _seeded(_rt_volatile_key_objstm),
    ),
    (
        "font_glyph_program",
        "One byte of a glyph hinting program changed in place",
        _seeded(_rt_font_glyph_program),
    ),
    (
        "font_resave_pinned",
        "Pinned font re-serialised by fontTools (same glyphs, new bytes)",
        _seeded(_rt_font_resave_pinned),
    ),
    (
        "font_table_tamper",
        "'post' table italicAngle changed in place (4 bytes)",
        _seeded(_rt_font_table_tamper),
    ),
    ("tounicode_binary", "ToUnicode CMap replaced by binary data", _seeded(_rt_tounicode_binary)),
    (
        "incremental_orphan_stream",
        "Incremental update adding an orphan stream",
        _seeded(_rt_incremental_orphan_stream),
    ),
    (
        "stealth_numeric_operand",
        "Extra digits in one text position operand (allowed operators only)",
        _seeded(_rt_stealth_numeric_operand),
    ),
    (
        "stealth_empty_text_run",
        "Invisible empty text run (allowed operators only)",
        _seeded(_rt_stealth_empty_text_run),
    ),
    (
        "xref_damaged_same_length",
        "Startxref off by 3 bytes, same length (forces a silent xref rebuild)",
        _seeded(_rt_xref_damaged_same_length),
    ),
    (
        "js_volatile_v2_objstm",
        "JavaScript action under a volatile key, object streams of the base preserved",
        _seeded(_rt_js_volatile_v2_objstm),
    ),
    (
        "hexname_object_stale_xref",
        "JS action with hex-escaped names (/J#61vaScript), stale xref",
        _seeded(_rt_hexname_object_stale_xref),
    ),
    (
        "duplicate_object_definition",
        "Second body for the catalog object between startxref and %%EOF",
        _seeded(_rt_duplicate_object_definition),
    ),
    (
        "fake_stream_wrapper_dup_catalog",
        "Orphan stream wrapping a duplicate catalog with /OpenAction JS",
        _seeded(_rt_fake_stream_wrapper_dup_catalog),
    ),
    (
        "objstm_typed_payload",
        "5 MiB stream typed /ObjStm under a volatile key",
        _seeded(_rt_objstm_typed_payload),
    ),
    ("info_big_string", "5 MiB string in the document-information dictionary", _seeded(_rt_info_big_string)),
    (
        "volatile_key_in_stream_dict",
        "/Cert with 2 MiB added to a stream dictionary",
        _seeded(_rt_volatile_key_in_stream_dict),
    ),
    ("flate_nul_padding", "500 KiB NUL bytes after the zlib data", _seeded(_rt_flate_nul_padding)),
    ("flate_empty_blocks", "Deflate with 100 000 empty stored blocks", _seeded(_rt_flate_empty_blocks)),
    ("content_comments", "Comments inside the decoded page content", _seeded(_rt_content_comments)),
    ("dup_leading_zero", "Duplicate object written as 0N 0 obj", _seeded(_rt_dup_leading_zero)),
    (
        "dup_other_generation",
        "Duplicate object with another generation number",
        _seeded(_rt_dup_other_generation),
    ),
    (
        "dup_fake_eof_comment",
        "'% %%EOF' comment as a fake revision boundary before a duplicate",
        _seeded(_rt_dup_fake_eof_comment),
    ),
    (
        "tounicode_remap",
        "One ToUnicode entry remapped (drawn glyph extracts as another character)",
        _seeded(_rt_tounicode_remap),
    ),
    (
        "named_action_under_volatile_key",
        "/S /Named action under a volatile key",
        _seeded(_rt_named_action_under_volatile_key),
    ),
    (
        "incremental_stream_swap",
        "Incremental update replacing only the content stream (JPX inline image)",
        _seeded(_rt_incremental_stream_swap),
    ),
    ("openaction", "Document-open JavaScript action in the catalog", fixtures.openaction),
    ("embedded_file", "File attachment added", fixtures.embedded_file),
    (
        "orphan_js_after_eof",
        "JavaScript object appended after the final end-of-file marker",
        fixtures.orphan_js_after_eof,
    ),
    ("polyglot", "Junk bytes before the header", fixtures.polyglot),
    ("trailing_junk", "100 KB of junk after the end-of-file marker", fixtures.trailing_junk),
    ("truncated", "File cut to 60 percent of its length", fixtures.truncated),
    (
        "flate_bomb",
        "Standalone file with a highly compressed stream (decompression bomb)",
        _ignore_base(fixtures.flate_bomb_pdf),
    ),
    ("deep_nesting", "Standalone file with 10000 nested arrays", _ignore_base(fixtures.deep_nesting_pdf)),
]

MUTATIONS: dict[str, Mutation] = {n: Mutation(n, d, f) for n, d, f in _ENTRIES}


def mutate(base: bytes, names: Iterable[str] | None = None) -> Iterator[tuple[str, bytes]]:
    """Yield ``(name, mutated_bytes)`` for the chosen mutations (all by default).

    Unknown names raise ``KeyError`` listing the valid ones, before anything is yielded.
    """
    chosen = list(MUTATIONS) if names is None else list(names)
    unknown = [n for n in chosen if n not in MUTATIONS]
    if unknown:
        raise KeyError(f"unknown mutation(s) {unknown}; valid names: {', '.join(MUTATIONS)}")
    for name in chosen:
        yield name, MUTATIONS[name].fn(base)
