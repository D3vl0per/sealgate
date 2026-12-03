# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Shared driver for the coverage-guided harnesses (fuzz_*.py).

With atheris (x86_64 Linux wheels) the harness runs under libFuzzer with sealgate's bytecode
instrumented; libFuzzer flags apply (``-max_total_time=60``, ``-runs=N``, corpus directories,
``-artifact_prefix=``). Without atheris, or with ``FUZZ_PURE=1``, a pure-Python driver feeds the
same target with corpus inputs and simple byte mutations (flips, token inserts, splices, cuts)
and understands ``-max_total_time=`` and ``-runs=``; it prints exec/s at the end.

Targets report non-crashing findings (differentials, slow inputs) through ``record``: each is
stored once under ``.fuzz_out/atheris/<harness>/`` and the run goes on. Set ``FUZZ_RAISE=1`` to
turn them into crashes instead (libFuzzer then stops and writes its own artifact).
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import random
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / ".fuzz_out" / "atheris"

try:
    if os.environ.get("FUZZ_PURE"):
        raise ImportError("FUZZ_PURE set")
    import atheris

    HAVE_ATHERIS = True
except ImportError as _e:
    atheris = None
    HAVE_ATHERIS = False
    _WHY = str(_e)

TOKENS = [
    b"%PDF-1.7\n", b"%%EOF", b"\n%%EOF\n", b"\r", b"\n", b"\r\n", b"\x00", b" 0 obj", b"1 0 obj\n",
    b"endobj\n", b"stream\n", b"stream\r\n", b"endstream", b">>", b"<<", b"/Length 10", b"/Length 1 0 R",
    b"/JavaScript", b"/J#61vaScript", b"/JS", b"/AA", b"xref\n", b"trailer", b"startxref\n", b"%",
    b"(", b")", b"\\", b"<", b">", b"[", b"]", b"0000000000 65535 f \n", b"/Type /ObjStm", b"/Type /XRef",
]  # fmt: skip


def name() -> str:
    return Path(sys.argv[0]).stem


@contextlib.contextmanager
def instrumented() -> Iterator[None]:
    """Instrument sealgate imports for coverage when atheris is present."""
    if HAVE_ATHERIS:
        with atheris.instrument_imports(include=["sealgate"]):
            yield
    else:
        yield


_seen: set[str] = set()
_counts: dict[str, int] = {}


def record(kind: str, data: bytes, detail: str = "") -> None:
    """Store a non-crashing finding once per (kind, input hash); value-free detail only."""
    _counts[kind] = _counts.get(kind, 0) + 1
    if os.environ.get("FUZZ_RAISE"):
        raise AssertionError(f"{kind}: {detail}")
    h = hashlib.sha256(data).hexdigest()[:16]
    key = f"{kind}-{h}"
    if key in _seen:
        return
    _seen.add(key)
    d = OUT / name()
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{key}.bin").write_bytes(data)
    (d / f"{key}.txt").write_text(f"{kind}\n{detail}\n")
    if len([k for k in _seen if k.startswith(kind + "-")]) <= 3:
        print(f"[{name()}] finding {kind}: {detail} -> {d / key}.bin", file=sys.stderr)


def _flag(args: list[str], key: str, default: float) -> float:
    for a in args:
        if a.startswith(f"-{key}="):
            return float(a.split("=", 1)[1])
    return default


def _mutate(rng: random.Random, data: bytes, pool: list[bytes]) -> bytes:
    b = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(6)
        pos = rng.randint(0, len(b)) if b else 0
        if op == 0 and b:
            b[min(pos, len(b) - 1)] ^= 1 << rng.randrange(8)
        elif op == 1:
            b[pos:pos] = rng.choice(TOKENS)
        elif op == 2 and b:
            del b[pos : pos + rng.randint(1, 64)]
        elif op == 3 and pool:
            o = rng.choice(pool)
            s = rng.randint(0, len(o))
            b[pos:pos] = o[s : s + rng.randint(1, 256)]
        elif op == 4:
            b[pos:pos] = rng.randbytes(rng.randint(1, 32))
        elif b:
            b = b[: rng.randint(0, len(b))]
    return bytes(b)


def run(target: Callable[[bytes], None], seed_inputs: list[bytes]) -> None:
    """Fuzz ``target`` with atheris, or with the pure-Python fallback."""
    args = sys.argv[1:]
    dirs = [Path(a) for a in args if not a.startswith("-")]
    for d in dirs:  # seed empty corpus directories with the structured inputs
        d.mkdir(parents=True, exist_ok=True)
        if not any(d.iterdir()):
            for i, s in enumerate(seed_inputs):
                (d / f"seed-{i:03d}").write_bytes(s)
    if HAVE_ATHERIS:
        atheris.Setup([sys.argv[0], *args], target)
        atheris.Fuzz()
        return
    print(f"[{name()}] atheris unavailable ({_WHY}); pure-Python fallback driver", file=sys.stderr)
    pool = list(seed_inputs) + [p.read_bytes() for d in dirs for p in d.iterdir() if p.is_file()]
    pool = pool or [b""]
    budget = _flag(args, "max_total_time", 60.0)
    runs = int(_flag(args, "runs", -1))
    rng = random.Random(int(_flag(args, "seed", 1)))
    t0, n, crashes = time.time(), 0, 0
    for s in pool:  # every corpus input once, unmutated
        target(s)
        n += 1
    while time.time() - t0 < budget and (runs < 0 or n < runs):
        data = (
            _mutate(rng, rng.choice(pool), pool)
            if rng.random() < 0.9
            else rng.randbytes(rng.randint(0, 4096))
        )
        try:
            target(data)
        except Exception as e:
            crashes += 1
            record("crash-" + type(e).__name__, data, type(e).__name__)
        n += 1
    el = time.time() - t0
    print(
        f"[{name()}] pure driver: {n} execs in {el:.1f} s = {n / max(el, 1e-9):.0f} exec/s; "
        f"crashes={crashes} "
        f"findings={_counts}",
        file=sys.stderr,
    )


def report() -> dict[str, int]:
    return dict(_counts)
