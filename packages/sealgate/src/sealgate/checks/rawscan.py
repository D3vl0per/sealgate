# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Raw keyword scan over the file syntax.

Stream bodies are skipped: compressed bytes are near-random and contain tokens such as
"/JS" by chance. A body is skipped only when it is proven: the stream keyword closes a
dictionary (">>"), that dictionary (after the nearest "N G obj" header) carries a direct
/Length, and "endstream" follows exactly there. A string such as (stream\\n) ... (endstream)
therefore cannot hide names from the scan. #xx escapes in names are decoded before matching.
Objects inside object streams are covered by the worker's object-level scan.
"""

import re
from collections.abc import Collection

from sealgate.types import Finding, finding

RAW_TOKEN = re.compile(
    rb"/(JavaScript|JS|OpenAction|AA|Launch|EmbeddedFiles|EmbeddedFile|XFA|RichMedia"
    rb"|SubmitForm|ImportData|GoToR|GoToE)(?![A-Za-z0-9])"
)
STREAM_START = re.compile(rb">>\s*stream(?:\r\n|\n)")
# numbers are at most 20 digits (int() refuses more than 4300; no reader takes such numbers)
OBJ_HEADER = re.compile(rb"(?<![0-9])(\d{1,20})\s+(\d{1,10})\s+obj\b")
# (?![0-9]) stops backtracking into a shorter number: "/Length 12 0 R" must not yield "/Length 1".
DIRECT_LENGTH = re.compile(rb"/Length\s+(\d{1,20})(?![0-9])(?!\s+\d+\s+R)")
HEX_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
HEADER_WINDOW = 65536


class _LastMatch:
    """The last match of ``pattern`` that ends at or before a position, for rising positions.

    One lazy forward pass over ``data``: memory stays constant and the total cost is linear.
    Matches of these patterns never overlap, so a global scan sees the same matches as a scan
    of any window.
    """

    def __init__(self, pattern: re.Pattern[bytes], data: bytes) -> None:
        self._it = pattern.finditer(data)
        self._next = next(self._it, None)
        self.last: re.Match[bytes] | None = None

    def upto(self, pos: int) -> re.Match[bytes] | None:
        while self._next is not None and self._next.end() <= pos:
            self.last, self._next = self._next, next(self._it, None)
        return self.last


def _stream_bodies(data: bytes) -> list[tuple[int, int]]:
    """(start, end) of stream bodies proven by a direct /Length followed by endstream.

    Markers are visited in file order, so the nearest header and /Length before each one come
    from one forward pass each: linear in the file size however many "stream" markers it holds.
    """
    headers, lengths = _LastMatch(OBJ_HEADER, data), _LastMatch(DIRECT_LENGTH, data)
    spans: list[tuple[int, int]] = []
    pos = 0
    while True:
        m = STREAM_START.search(data, pos)
        if not m:
            return spans
        # the dictionary runs from the nearest object header (at most 64 KiB back) to ">>"
        hdr, length = headers.upto(m.start()), lengths.upto(m.start())
        if hdr is not None and hdr.start() < m.start() - HEADER_WINDOW:
            hdr = None
        if hdr is not None and length is not None and length.start() >= hdr.end():
            end = m.end() + int(length.group(1))
            tail = re.match(rb"\s*endstream", data[end : end + 32])
            if end <= len(data) and tail:
                spans.append((m.end(), end))
                pos = end + tail.end()
                continue
        pos = m.end()  # unproven: the bytes stay in the scan


def syntax_bytes(data: bytes) -> bytes:
    out: list[bytes] = []
    last = 0
    for a, b in _stream_bodies(data):
        out.append(data[last:a])
        last = b
    out.append(data[last:])
    return b"".join(out)


def rawscan(
    data: bytes, allowed: Collection[str], skip_streams: bool = True, *, syntax: bytes | None = None
) -> list[Finding]:
    """``syntax`` is ``syntax_bytes(data)`` when the caller has it already (computed once per run)."""
    scan = (syntax if syntax is not None else syntax_bytes(data)) if skip_streams else data
    scan = HEX_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), scan)
    tokens = sorted({m.decode() for m in RAW_TOKEN.findall(scan)})
    bad = [t for t in tokens if t not in allowed]
    if bad:
        return [finding("RAW_KEYWORD", "QUARANTINE", "rawscan", "tokens=" + ",".join(bad))]
    return []
