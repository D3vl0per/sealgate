# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
# ruff: noqa: PLR2004 (the filter formats are made of fixed byte values)
"""Bounded, streaming stream decoders, run INSIDE the sandboxed worker.

Every layer of a filter chain is decoded in chunks of at most CHUNK bytes and the output of
the last layer is counted, so the decoded size of a stream is measured, not guessed, and no
more than one chunk per layer is held at once. Supported: FlateDecode, ASCII85Decode,
ASCIIHexDecode, RunLengthDecode, LZWDecode (and their short names) and Crypt (identity
here; encrypted files are refused elsewhere). Predictors are not applied: they only shrink
the data, so the count stays an upper bound.

A broken layer raises DecodeError and an unsupported filter raises Unsupported. Callers
must treat both as "not measured", never as "small".
"""

import base64
import binascii
import re
import zlib
from collections.abc import Iterator
from typing import Any

CHUNK = 1 << 20
_WS = b" \t\r\n\x0c\x00"
_A85_GROUPS = re.compile(rb"(?:z|[!-u]{5})*")
_HEX = re.compile(rb"[0-9A-Fa-f]*")

Chunks = Iterator[bytes]


class DecodeError(Exception):
    """A layer's data is broken."""


class Unsupported(Exception):
    """A filter this module does not decode (an image codec, an unknown name)."""


class OverCap(Exception):
    """The chain decodes to more bytes than the cap."""


def _chunks(raw: bytes) -> Chunks:
    for i in range(0, len(raw), CHUNK):
        yield raw[i : i + CHUNK]


def _flate(src: Chunks, _parms: dict[str, Any]) -> Chunks:
    d = zlib.decompressobj()
    try:
        for c in src:
            buf = c
            while buf and not d.eof:
                out = d.decompress(buf, CHUNK)
                if out:
                    yield out
                buf = d.unconsumed_tail
            if d.eof:
                return  # bytes after the end of the zlib data: decoders ignore them
        while not d.eof:
            out = d.decompress(d.unconsumed_tail, CHUNK)
            if not out:
                return  # truncated: readers keep what was decoded
            yield out
    except zlib.error as e:
        raise DecodeError("flate") from e


def _hex(src: Chunks, _parms: dict[str, Any]) -> Chunks:
    carry = b""
    for c in src:
        body, end, _ = c.partition(b">")
        body = carry + body.translate(None, _WS)
        if _HEX.fullmatch(body) is None:
            raise DecodeError("hex")
        keep = len(body) - len(body) % 2
        if keep:
            yield binascii.unhexlify(body[:keep])
        carry = body[keep:]
        if end:
            break
    if carry:
        yield binascii.unhexlify(carry + b"0")


def _a85(src: Chunks, _parms: dict[str, Any]) -> Chunks:
    """Base-85 groups up to "~>", the only end marker: a "~" before anything else is broken
    data, and "<~" is not a prefix in a PDF stream ("<" is a base-85 digit)."""
    carry, tilde = b"", False
    try:
        for c in src:
            body = (b"~" if tilde else b"") + c.translate(None, _WS)
            tilde = False
            at = body.find(b"~")
            end = False
            if at != -1:
                if at + 1 == len(body):  # the next chunk must start with ">"
                    tilde, body = True, body[:at]
                elif body[at + 1 : at + 2] == b">":
                    body, end = body[:at], True
                else:
                    raise DecodeError("a85")
            body = carry + body
            m = _A85_GROUPS.match(body)
            done = m.end() if m is not None else 0  # the pattern matches the empty string
            if done:
                yield base64.a85decode(body[:done])
            carry = body[done:]
            if len(carry) >= 5 or b"z" in carry:  # a character that is not base-85
                raise DecodeError("a85")
            if end:
                break
        if tilde:
            raise DecodeError("a85")
        if len(carry) == 1:
            raise DecodeError("a85")
        if carry:
            yield base64.a85decode(carry)
    except ValueError as e:
        raise DecodeError("a85") from e


def _run_length(src: Chunks, _parms: dict[str, Any]) -> Chunks:
    carry = b""
    out = bytearray()
    for c in src:
        buf, i = carry + c, 0
        n = len(buf)
        while i < n:
            L = buf[i]
            if L == 128:
                if out:
                    yield bytes(out)
                return
            if L < 128:
                if i + 1 + L + 1 > n:
                    break
                out += buf[i + 1 : i + L + 2]
                i += L + 2
            else:
                if i + 1 >= n:
                    break
                out += buf[i + 1 : i + 2] * (257 - L)
                i += 2
            if len(out) >= CHUNK:
                yield bytes(out)
                out.clear()
        carry = buf[i:]
    if out:
        yield bytes(out)


LZW_WORK_MAX = 4 << 20  # decoded LZW bytes per document: the pure-Python decoder is slow
_lzw_left = [LZW_WORK_MAX]


def reset_work() -> None:
    """Start the per-document work budget of the slow decoders afresh."""
    _lzw_left[0] = LZW_WORK_MAX


def _lzw(src: Chunks, parms: dict[str, Any]) -> Chunks:  # noqa: PLR0912 (one decoder loop)
    """LZW, within the per-document work budget: more raises OverCap (the CPU a document may
    make the decoder spend is bounded, like its output)."""
    early = 1 if parms.get("/EarlyChange", 1) != 0 else 0
    table: list[bytes] = [bytes([i]) for i in range(256)] + [b"", b""]
    width, bits, nbits, prev = 9, 0, 0, None
    out = bytearray()
    for c in src:
        for byte in c:
            bits, nbits = (bits << 8) | byte, nbits + 8
            while nbits >= width:
                nbits -= width
                code = (bits >> nbits) & ((1 << width) - 1)
                bits &= (1 << nbits) - 1
                _lzw_left[0] -= 1  # every code is work, a clear code too (it emits nothing)
                if code == 256:  # clear
                    if _lzw_left[0] < 0:
                        raise OverCap
                    del table[258:]
                    width, prev = 9, None
                    continue
                if code == 257:  # end of data
                    if out:
                        yield bytes(out)
                    return
                if code < len(table):
                    entry = table[code]
                elif code == len(table) and prev is not None:
                    entry = prev + prev[:1]
                else:
                    raise DecodeError("lzw")
                out += entry
                _lzw_left[0] -= len(entry)
                if _lzw_left[0] < 0:
                    raise OverCap
                if prev is not None and len(table) < 4096:
                    table.append(prev + entry[:1])
                prev = entry
                if len(table) + early >= (1 << width) and width < 12:
                    width += 1
                if len(out) >= CHUNK:
                    yield bytes(out)
                    out.clear()
    if out:
        yield bytes(out)


def _identity(src: Chunks, _parms: dict[str, Any]) -> Chunks:
    yield from src


DECODERS = {
    "/FlateDecode": _flate,
    "/Fl": _flate,
    "/ASCIIHexDecode": _hex,
    "/AHx": _hex,
    "/ASCII85Decode": _a85,
    "/A85": _a85,
    "/RunLengthDecode": _run_length,
    "/RL": _run_length,
    "/LZWDecode": _lzw,
    "/LZW": _lzw,
    "/Crypt": _identity,
}


def _pipeline(raw: bytes, filters: list[str], parms: list[dict[str, Any]] | None) -> Chunks:
    src = _chunks(raw)
    for i, f in enumerate(filters):
        dec = DECODERS.get(f)
        if dec is None:
            raise Unsupported(f)
        src = dec(src, (parms[i] if parms and i < len(parms) else None) or {})
    return src


def measure(raw: bytes, filters: list[str], cap: int, parms: list[dict[str, Any]] | None = None) -> int:
    """Decoded size of the chain, counted chunk by chunk. Raises OverCap past `cap`,
    DecodeError on broken data, Unsupported for a filter not decoded here."""
    n = 0
    for c in _pipeline(raw, filters, parms):
        n += len(c)
        if n > cap:
            raise OverCap
    return n


def decode(raw: bytes, filters: list[str], cap: int, parms: list[dict[str, Any]] | None = None) -> bytes:
    """The decoded chain, kept only while it stays within `cap` (same errors as `measure`)."""
    parts, n = [], 0
    for c in _pipeline(raw, filters, parms):
        n += len(c)
        if n > cap:
            raise OverCap
        parts.append(c)
    return b"".join(parts)
