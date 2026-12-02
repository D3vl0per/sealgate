# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Intake: size, header, %%EOF and trailing data."""

import re

from sealgate.types import Finding, finding

MAX_TRAILING_JUNK = 2
WS = b" \t\r\n\x0c\x00"
EOF_MARKER = re.compile(rb"(?:^|(?<=[\r\n]))%%EOF")


def eof_positions(data: bytes) -> list[int]:
    """Offsets of real %%EOF markers: at the start of the file or of a line."""
    return [m.start() for m in EOF_MARKER.finditer(data)]


def intake(data: bytes, *, max_bytes: int) -> list[Finding]:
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
    junk = sum(1 for b in data[last + 5 :] if b not in WS)
    if junk > MAX_TRAILING_JUNK:
        return [
            finding("TRAILING_DATA", "QUARANTINE", "intake", f"{junk} non-whitespace bytes after last %%EOF")
        ]
    return []
