# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Coverage-guided harness: rawscan / syntax_bytes / duplicate_objects / hardening.gaps differential.

Per input:
  - ``syntax_bytes``, ``rawscan``, ``duplicate_objects`` must not raise;
  - when pikepdf opens the input, every span ``_stream_bodies`` skips must equal the raw bytes of a
    real stream (a crafted ``>> stream`` plus /Length decoy must not hide a risky token);
  - ``hardening.gaps`` (when the tree has it): in a file the reader opens without warnings, a
    top-level comment of k bytes inserted between objects must raise the counted gap bytes by at
    least k - 2 (gap bytes are never under-counted);
  - an input under 64 KiB must take at most 50 ms (regex backtracking, quadratic scans).

Usage: ``uv run --group fuzz python fuzz/fuzz_rawscan_diff.py .fuzz_out/corpus_rawscan -max_total_time=60``
"""

from __future__ import annotations

import contextlib
import io
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _driver

with _driver.instrumented():
    import pikepdf
    from sealgate.checks import rawscan as rs
    from sealgate.checks.revisions import duplicate_objects

    try:
        from sealgate.hardening import gaps
    except ImportError:
        gaps = None

SLOW_S = 0.050
if gaps is None:
    print(
        "[fuzz_rawscan_diff] sealgate.hardening.gaps is absent in this tree: gap target skipped",
        file=sys.stderr,
    )


def _gap_counts(data: bytes) -> dict[str, object] | None:
    from sealgate.checks.intake import eof_positions

    e = eof_positions(data)
    if gaps is None or not e:
        return None
    return gaps.walk(data, e[-1] + 5, lambda num, gen: None)


def _gap_check(data: bytes, spans: list[tuple[int, int]]) -> None:
    sites = [m.start() for m in re.finditer(rb"(?:^|(?<=[\r\n]))\d+ \d+ obj\b", data)]
    # not inside a stream body: what rawscan skips, and anything between "stream" and "endstream"
    spans = spans + [
        (m.end(), data.find(b"endstream", m.end()) % (len(data) + 1))
        for m in re.finditer(rb"stream\r?\n", data)
    ]
    sites = [p for p in sites if not any(a <= p < b for a, b in spans)]
    if not sites or len(data) > 200_000:
        return
    pos = sites[len(data) % len(sites)]
    k = 40 + len(data) % 200
    ins = b"%" + b"G" * (k - 2) + b"\n"
    before, after = _gap_counts(data), _gap_counts(data[:pos] + ins + data[pos:])
    if before is None or after is None:
        return
    # an inserted comment in a region the walker cannot parse is counted as stray: either counts
    keys = ("commentBytes", "strayBytes", "whitespaceBytes")
    grew = sum(int(after.get(x, 0)) for x in keys) - sum(int(before.get(x, 0)) for x in keys)  # type: ignore[call-overload]
    if grew < k - 2:
        _driver.record("gaps_undercount", data, f"inserted {k} comment bytes, counted +{grew}")


def target(data: bytes) -> None:
    t = time.perf_counter()
    syntax = rs.syntax_bytes(data)
    rs.rawscan(data, set(), syntax=syntax)
    duplicate_objects(data, syntax=syntax)
    spans = rs._stream_bodies(data)
    el = time.perf_counter() - t
    if len(data) < 65536 and el > SLOW_S:
        _driver.record("slow_rawscan", data, f"{len(data)} bytes took {el * 1000:.0f} ms")
    if gaps is not None:
        t = time.perf_counter()
        try:
            _gap_counts(data)
        except RecursionError:
            _driver.record("gaps_recursion", data, "RecursionError")
        el = time.perf_counter() - t
        if len(data) < 65536 and el > SLOW_S:
            _driver.record("slow_gaps", data, f"{len(data)} bytes took {el * 1000:.0f} ms")
    if not spans or not data.startswith(b"%PDF-"):
        return
    try:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            clean = not pdf.get_warnings()
            real = set()
            for o in pdf.objects:
                if isinstance(o, pikepdf.Stream):
                    with contextlib.suppress(pikepdf.PdfError):
                        real.add(o.read_raw_bytes())
    except Exception:
        return
    for a, b in spans:
        hidden = data[a:b]
        if hidden in real:
            continue
        scan = rs.HEX_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), hidden)
        if rs.RAW_TOKEN.search(scan):
            _driver.record(
                "rawscan_decoy_span", data, f"skipped span {b - a} bytes is no real stream, holds a token"
            )
    if gaps is not None and clean:  # a damaged file is flagged by the reader check already
        _gap_check(data, spans)


def _seeds() -> list[bytes]:
    import seeds

    s = seeds.build()
    out = [c.holdout[0].data for c in s.corpora.values()]
    # a decoy: a /Length-proven "stream" inside a string, then a risky token the parser sees
    out.append(
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /X (<< /Length 30 >> stream\n) /OpenAction"
        b" << /S /JavaScript /JS (x) >> (endstream) >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\n"
        b"endobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
    )
    return out


if __name__ == "__main__":
    _driver.run(target, _seeds())
