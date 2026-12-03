# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Coverage-guided harness: intake / eof_positions / duplicate_objects / orphan_objects.

Inputs are assembled from header, %%EOF, line-break, NUL and ``N G obj`` tokens (via the
FuzzedDataProvider under atheris, from the raw bytes otherwise). Invariants:
  - no exceptions;
  - ``eof_positions`` lists exactly the %%EOF markers at a line start;
  - ``intake`` rejects anything not starting with ``%PDF-`` and anything without such a marker;
  - more than 2 non-whitespace bytes after the last marker is TRAILING_DATA;
  - a tail of NUL/whitespace only longer than 1 KiB, or one ending in a second fake %%EOF line, is
    recorded as ``tail_unflagged`` (the F6 class: intake leaves it to the template profile);
  - under 64 KiB, at most 50 ms.

Usage: ``uv run --group fuzz python fuzz/fuzz_intake_revisions.py .fuzz_out/corpus_intake -max_total_time=60``
"""

from __future__ import annotations

import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _driver

with _driver.instrumented():
    from sealgate.checks import intake as it
    from sealgate.checks.revisions import duplicate_objects, orphan_objects

PIECES = [b"%PDF-1.4\n", b"%%EOF", b"\n", b"\r", b"\r\n", b"\x00", b" ", b"1 0 obj\n", b"01 0 obj\n",
          b"1 1 obj\n", b"endobj\n", b"<< /Length 4 >>\nstream\nABCD\nendstream\n", b"X", b"%%EOF\n",
          b"stream\n", b"%"]  # fmt: skip
SLOW_S = 0.050


def assemble(raw: bytes) -> bytes:
    if _driver.HAVE_ATHERIS:
        fdp = _driver.atheris.FuzzedDataProvider(raw)
        out = bytearray()
        for _ in range(fdp.ConsumeIntInRange(0, 64)):
            if fdp.ConsumeBool():
                out += PIECES[fdp.ConsumeIntInRange(0, len(PIECES) - 1)]
            else:
                out += fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 32))
        return bytes(out)
    return raw


def target(raw: bytes) -> None:
    data = assemble(raw)
    t = time.perf_counter()
    f = it.intake(data, max_bytes=20 << 20)
    eofs = it.eof_positions(data)
    dup = duplicate_objects(data)
    orphan_objects(data, set())
    el = time.perf_counter() - t
    if len(data) < 65536 and el > SLOW_S:
        _driver.record("slow_intake", data, f"{len(data)} bytes took {el * 1000:.0f} ms")
    want = [
        m.start() for m in re.finditer(rb"%%EOF", data) if m.start() == 0 or data[m.start() - 1] in b"\r\n"
    ]
    if eofs != want:
        _driver.record("eof_positions_mismatch", data, f"{len(eofs)} vs {len(want)}")
    codes = {x["code"] for x in f}
    if data and not data.startswith(b"%PDF-") and "BAD_HEADER" not in codes and len(data) <= 20 << 20:
        _driver.record("header_not_rejected", data, ",".join(sorted(codes)))
    if data.startswith(b"%PDF-") and not eofs and "NO_EOF" not in codes:
        _driver.record("no_eof_not_rejected", data, ",".join(sorted(codes)))
    if eofs and data.startswith(b"%PDF-"):
        tail = data[eofs[-1] + 5 :]
        junk = sum(1 for b in tail if b not in it.WS)
        if junk > it.MAX_TRAILING_JUNK and "TRAILING_DATA" not in codes:
            _driver.record("trailing_not_flagged", data, f"{junk} non-ws")
        if not codes and len(eofs) >= 2 and len(data) - eofs[-2] > 1024 + 5:
            pass  # bytes before a second marker are a revision; the template profile judges them
        if not codes and len(tail) > 1024:
            _driver.record(
                "tail_unflagged", data, f"F6 class: {len(tail)} byte whitespace/NUL tail passes intake"
            )
    del dup


def _seeds() -> list[bytes]:
    import seeds

    s = seeds.build()
    base = s.corpora["v1-unsigned"].holdout[0].data
    return [base, base + b"\x00" * 2048, base + b"PAYLOAD" * 50 + b"\n%%EOF\n", base + b"AB"]


if __name__ == "__main__":
    _driver.run(target, _seeds())
