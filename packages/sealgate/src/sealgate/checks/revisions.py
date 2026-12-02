# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Revision-level object checks (duplicate and orphan objects)."""

from sealgate.checks.intake import eof_positions
from sealgate.checks.rawscan import OBJ_HEADER, syntax_bytes
from sealgate.types import Finding, finding


def _revisions(data: bytes) -> list[bytes]:
    cuts = [p + 5 for p in eof_positions(data)]
    starts = [0, *cuts]
    return [data[a:b] for a, b in zip(starts, [*cuts, len(data)], strict=True)]


def duplicate_objects(data: bytes, *, syntax: bytes | None = None) -> list[Finding]:
    """Two bodies for the same object number inside one revision.

    Different parsers may pick different ones. Later revisions legitimately redefine
    objects. Numbers are compared numerically ('01 0 obj' == '1 0 obj') and by number
    only; only real %%EOF markers separate revisions. ``syntax`` is ``syntax_bytes(data)``
    when the caller has it already.
    """
    dups = 0
    for seg in _revisions(syntax if syntax is not None else syntax_bytes(data)):
        seen: dict[int, int] = {}
        for m in OBJ_HEADER.finditer(seg):
            key = int(m.group(1))
            seen[key] = seen.get(key, 0) + 1
        dups += sum(1 for n in seen.values() if n > 1)
    if dups:
        return [finding("DUPLICATE_OBJECT", "QUARANTINE", "rawscan", f"{dups} object numbers defined twice")]
    return []


def orphan_objects(data: bytes, known_numbers: set[int], *, syntax: bytes | None = None) -> list[Finding]:
    """Object bodies the parser does not know (not in any cross-reference section).

    Stream bodies proven by /Length are excluded from the header scan.
    """
    scan = syntax if syntax is not None else syntax_bytes(data)
    orphans = {int(m.group(1)) for m in OBJ_HEADER.finditer(scan)} - set(known_numbers)
    if orphans:
        return [
            finding(
                "ORPHAN_OBJECT",
                "QUARANTINE",
                "rawscan",
                f"{len(orphans)} object(s) outside the cross-reference",
            )
        ]
    return []
