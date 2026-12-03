# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Intake: size, header, %%EOF and trailing data."""

import itertools
import re

from sealgate.types import Finding, finding

MAX_TRAILING_JUNK = 2
MAX_TRAILING_WS = 32  # whitespace after the last %%EOF; real files have one or two bytes
WS = b" \t\r\n\x0c\x00"
TAIL_WS = b" \t\r\n\x0c"  # NUL is not whitespace after the end: it is data
EOF_MARKER = re.compile(rb"(?:^|(?<=[\r\n]))%%EOF")
_REVISION_END = re.compile(rb"startxref[ \t\r\n\x0c\x00]+(\d{1,20})[ \t\r\n\x0c\x00]*\Z")
_SECTION_AT = re.compile(rb"[ \t\r\n\x0c\x00]*(?:xref|\d+[ \t\r\n\x0c\x00]+\d+[ \t\r\n\x0c\x00]+obj)")


def _revision_start(data: bytes, start: int, eof: int) -> tuple[int, int] | None:
    """(N, offset of the keyword) for the "startxref N" that ends data[start:eof]."""
    m = _REVISION_END.search(data, start, eof)
    return (int(m.group(1)), m.start()) if m is not None else None


def _unclosed_revision(data: bytes, eofs: list[int]) -> bool:
    """True when an %%EOF after the first does not close a revision. The bytes before it must
    end with "startxref N"; N must point at an xref table or an object inside the revision
    (after the previous %%EOF, before its own startxref) and be larger than the previous
    revision's N. A first section ending in "startxref 0" is the first-page section of a
    linearized file: the next revision's N then points back at that section."""
    first = _revision_start(data, 0, eofs[0])
    prev_n = first[0] if first is not None else -1
    for prev, eof in itertools.pairwise(eofs):
        got = _revision_start(data, prev + 5, eof)
        if got is None:
            return True
        at, kw = got
        if at == 0 and eof != eofs[-1]:
            prev_n = 0
            continue
        if not (at < len(data) and _SECTION_AT.match(data, at)):
            return True
        inside = prev + 5 <= at < kw
        linearized = prev_n == 0 and at > 0  # the main section points back at the first page
        if not (at > prev_n and (inside or linearized)):
            return True
        prev_n = at
    return False


_WS_CLASS = rb"[ \t\r\n\x0c\x00]"
# the tokens the scan stops at: comments, strings, dictionary brackets, stream and object keywords
_KEYWORDS = rb"(?<![A-Za-z])(?:stream(?:\r\n|\n|\r)|(?:endobj|obj|trailer|startxref)(?![A-Za-z]))"
# outside objects (or once a string was left open): comments and keywords only
_SCAN_LITE = re.compile(rb"%|" + _KEYWORDS)
# inside objects: strings too ("<<" is a token of its own so that "<" is a hex string)
_SCAN = re.compile(rb"%|\(|<<+|<|" + _KEYWORDS)
_COMMENTS = re.compile(rb"(?:%[^\r\n]*(?:\r\n|\r|\n|\Z)[ \t\r\n\x0c\x00]*)+")  # comment lines in a row
_LITERAL = re.compile(rb"[()\\]")
_LENGTH = re.compile(
    rb"/Length" + _WS_CLASS + rb"*(\d{1,12})(?!" + _WS_CLASS + rb"+\d+" + _WS_CLASS + rb"+R)"
)
_EOL = re.compile(rb"\r\n|\r|\n")
_ENDSTREAM_AT = re.compile(_WS_CLASS + rb"*endstream")


def _after_dict(data: bytes, at: int) -> bool:
    """True when only whitespace separates `at` from a preceding ">>"."""
    i = at - 1
    while i >= 0 and data[i] in WS:
        i -= 1
    return i >= 1 and data[i - 1 : i + 1] == b">>"


_LITERAL_FLAT = re.compile(rb"\((?:[^()\\]|\\.)*\)", re.S)  # no nested parentheses: one match
LITERAL_MAX = 1 << 20  # a literal string longer than this is taken as left open
# flat strings in a row with the bytes between them (none that starts a comment, a string or
# a keyword the scan stops at: stream, endobj, obj, trailer, startxref)
_LITERAL_RUN = re.compile(rb"(?:\((?:[^()\\]|\\.)*\)[^%(<eost]*)+", re.S)


def _literal_end(data: bytes, at: int) -> int:
    """End of the literal string that opens at `at` (after its closing parenthesis), -1 when
    nothing closes it within LITERAL_MAX bytes."""
    m = _LITERAL_FLAT.match(data, at, at + LITERAL_MAX)
    if m is not None:
        return m.end()
    depth, pos, stop = 0, at, min(len(data), at + LITERAL_MAX)
    while (m := _LITERAL.search(data, pos, stop)) is not None:
        c = m.group()
        if c == b"\\":
            pos = m.end() + 1
            continue
        depth += 1 if c == b"(" else -1
        pos = m.end()
        if depth == 0:
            return pos
    return -1


def _stream_end(data: bytes, dict_start: int, kw: int, body: int) -> int:
    """Where the stream body that starts at `body` ends: after the declared direct /Length
    when "endstream" follows there (the reader's view), else at the next "endstream"; -1 when
    nothing closes it."""
    found = list(_LENGTH.finditer(data, dict_start, kw))
    m = found[-1] if found else None
    if m is not None:
        at = body + int(m.group(1))
        if at <= len(data) and _ENDSTREAM_AT.match(data, at):
            return at
    return data.find(b"endstream", body)


def eof_positions(data: bytes) -> list[int]:  # noqa: PLR0912 (one branch per token kind)
    """Offsets of real %%EOF markers: at the start of the file or of a line, and not inside a
    stream body or a string. One token pass: comments are skipped to the end of the line,
    literal and hex strings inside objects and trailers are skipped whole, a stream body is
    skipped by its declared /Length when "endstream" follows it, else to the next "endstream"
    (a stream nothing closes hides nothing, and neither does a string nothing closes)."""
    out: list[int] = []
    pos, n = 0, len(data)
    in_obj, strings, streams = False, True, True
    dict_start = 0
    while (m := (_SCAN if in_obj and strings else _SCAN_LITE).search(data, pos)) is not None:
        t, at = m.group(), m.start()
        pos = m.end()
        if t == b"%":
            run = _COMMENTS.match(data, at)
            end = run.end() if run is not None else n
            out += [e.start() for e in EOF_MARKER.finditer(data, at, end)]
            pos = end
        elif t in (b"obj", b"trailer"):
            in_obj, dict_start = True, pos
        elif t in (b"endobj", b"startxref"):
            in_obj = False
        elif t == b"(" and in_obj and strings:
            run = _LITERAL_RUN.match(data, at, at + LITERAL_MAX)
            end = run.end() if run is not None else _literal_end(data, at)
            if end == -1:
                strings = False  # nothing closes it: no later string is skipped either
            else:
                pos = end
        elif t == b"<" and in_obj and strings:
            end = data.find(b">", pos)
            if end == -1:
                strings = False  # nothing closes it: no later string is skipped either
            else:
                pos = end + 1
        elif t.startswith(b"stream") and streams and _after_dict(data, at):
            end = _stream_end(data, dict_start, at, pos)
            if end == -1:
                streams = False  # no later stream is closed either
            else:
                pos = end
    return out


def intake(data: bytes, *, max_bytes: int) -> list[Finding]:  # noqa: PLR0911 (one return per intake rule)
    if len(data) == 0:
        return [finding("EMPTY", "REJECT", "intake")]
    if len(data) > max_bytes:
        return [finding("TOO_LARGE", "REJECT", "intake", f"size>{max_bytes}")]
    if not data.startswith(b"%PDF-"):
        return [finding("BAD_HEADER", "REJECT", "intake", "header not at offset 0")]
    eofs = eof_positions(data)
    if not eofs:
        return [finding("NO_EOF", "REJECT", "intake")]
    last = eofs[-1]
    tail = data[last + 5 :]
    junk = sum(1 for b in tail if b not in TAIL_WS)
    if junk > MAX_TRAILING_JUNK or (junk and b"\x00" in tail):
        return [
            finding("TRAILING_DATA", "QUARANTINE", "intake", f"{junk} non-whitespace bytes after last %%EOF")
        ]
    if len(tail) > MAX_TRAILING_WS:
        return [
            finding("TRAILING_DATA", "QUARANTINE", "intake", f"{len(tail)} whitespace bytes after last %%EOF")
        ]
    if _unclosed_revision(data, eofs):
        return [finding("TRAILING_DATA", "QUARANTINE", "intake", "an %%EOF marker that closes no revision")]
    return []
