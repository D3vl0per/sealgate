# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Coverage-guided harness: the pure binary parsers in sealgate.hardening.facts.

``flate_layer``, ``flate_trailing``, ``flate_ratio``, ``jpeg_structure_ok``, ``jpeg_size``,
``_der_len``, ``_cms_facts`` and ``field_marks``. Checks:
  - no exception escapes (``_cms_facts`` maps errors itself, the others must cope with any bytes);
  - ``flate_ratio``/``flate_trailing`` decompress without a bound: an input that inflates more than
    1000x is recorded (``unbounded_inflate``), with the time it took;
  - ``jpeg_structure_ok`` True while Pillow cannot decode the image is recorded (``jpeg_diff``);
  - ``field_marks`` returns one mark per instruction;
  - every call under 50 ms for inputs under 64 KiB.

Usage:
``uv run --group fuzz python fuzz/fuzz_hardening_helpers.py .fuzz_out/corpus_helpers -max_total_time=60``
"""

from __future__ import annotations

import io
import sys
import time
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _driver

with _driver.instrumented():
    from sealgate.hardening import facts as hf

CHAINS = [
    ["/FlateDecode"],
    ["/ASCII85Decode", "/FlateDecode"],
    ["/ASCIIHexDecode", "/FlateDecode"],
    ["/DCTDecode"],
]
OPS = ["q", "Q", "cm", "BT", "ET", "Tm", "Td", "TD", "TL", "T*", "Tj", "TJ", "'", '"', "re", "f"]
SLOW_S = 0.050


def _pil_ok(raw: bytes) -> bool:
    from PIL import Image

    try:
        with Image.open(io.BytesIO(raw)) as im:
            im.load()
        return True
    except Exception:
        return False


def _instructions(data: bytes) -> list[tuple[str, list[float]]]:
    out = []
    for i in range(0, len(data) - 1, 2):
        op = OPS[data[i] % len(OPS)]
        n = data[i + 1] % 7
        out.append(
            (op, [float(int.from_bytes(data[j : j + 1] or b"\0", "big") - 64) for j in range(i, i + n)])
        )
    return out


def target(data: bytes) -> None:
    sel = data[0] % 6 if data else 0
    body = data[1:]
    t = time.perf_counter()
    if sel == 0:
        inner, _tail = hf.flate_layer(body, CHAINS[len(body) % 3])
        if inner is not None:
            t2 = time.perf_counter()
            r = hf.flate_ratio(inner)
            hf.flate_trailing(inner)
            d = zlib.decompressobj()
            try:
                n = len(d.decompress(inner, 1 << 26))
            except zlib.error:
                n = 0
            if n > 1000 * max(1, len(inner)) and n > 1 << 20:
                _driver.record(
                    "unbounded_inflate", data, f"{len(inner)} B -> {n} B, {time.perf_counter() - t2:.2f} s"
                )
            del r
    elif sel == 1:
        ok = hf.jpeg_structure_ok(body)
        hf.jpeg_size(body)
        if ok and not _pil_ok(body):
            _driver.record("jpeg_diff", data, "jpeg_structure_ok True, Pillow cannot decode")
    elif sel == 2:
        n = hf._der_len(body)
        if n is not None and n < 2:
            _driver.record("der_len_small", data, f"{n}")
    elif sel == 3:
        r = hf._cms_facts(body)
        if not isinstance(r, dict):
            _driver.record("cms_facts_type", data, type(r).__name__)
    elif sel == 4:
        ins = _instructions(body)
        rects = [[body[i % len(body)] if body else 0, 0, 100, 100] for i in range(len(body) % 3)]
        marks = hf.field_marks(ins, rects)
        if len(marks) != len(ins):
            _driver.record("field_marks_len", data, f"{len(marks)} != {len(ins)}")
    else:
        hf.flate_trailing(body)
        hf.flate_ratio(body)
    el = time.perf_counter() - t
    if len(data) < 65536 and el > SLOW_S:
        _driver.record(f"slow_helper_{sel}", data, f"{len(data)} bytes took {el * 1000:.0f} ms")


def _seeds() -> list[bytes]:
    import seeds as S

    s = S.build()
    out = [b"\x00" + zlib.compress(b"q 1 0 0 1 0 0 cm Q" * 50), b"\x05" + zlib.compress(b" " * (1 << 22), 9)]
    out.append(b"\x01" + S._jpeg(__import__("random").Random(1)))
    data = s.corpora["v1-signed-cms"].holdout[0].data
    m = hf.BYTERANGE.search(data)
    if m:
        a, b = int(m.group(1)) + int(m.group(2)), int(m.group(3))
        raw = bytes.fromhex(data[a + 1 : b - 1].decode())
        out += [b"\x02" + raw[:64], b"\x03" + raw[: hf._der_len(raw) or 0]]
    out.append(b"\x04" + bytes(range(64)))
    return out


if __name__ == "__main__":
    _driver.run(target, _seeds())
