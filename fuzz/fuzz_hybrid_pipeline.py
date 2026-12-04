# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Coverage-guided hybrid harness: the fuzz input chooses a seed and 1..4 structural mutators.

The input bytes drive every choice through ``mutators.FDPDraw`` (atheris) or are hashed into a
``RandomDraw`` seed (fallback). The mutant runs through the in-process pipeline (real worker
code, see oracles.py) and oracles 1 to 4. Violations are recorded under
``.fuzz_out/atheris/fuzz_hybrid_pipeline/`` together with the mutant as ``.pdf``; confirm them
with simulate.py/confirm_sandbox.py.

Usage: ``uv run --group fuzz python fuzz/fuzz_hybrid_pipeline.py .fuzz_out/corpus_hybrid -max_total_time=60``
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _driver

with _driver.instrumented():
    import sealgate.hardening.facts
    import sealgate.hardening.profile
    import sealgate.pipeline
    import sealgate.worker  # noqa: F401

import mutators as M
import oracles as O
import seeds as S

M.MAX_INFLATE = 4 << 20  # libFuzzer runs one input at a time: keep each under a second
M.MAX_CONTAINER_BOMB = 4 << 20
SEEDS = S.build()
RUNNER = O.Runner(SEEDS, observatory=True)
CORPORA = list(S.CORPORA)


def target(raw: bytes) -> None:
    if _driver.HAVE_ATHERIS:
        d: M.Draw = M.FDPDraw(_driver.atheris.FuzzedDataProvider(raw))
    else:
        d = M.RandomDraw(hashlib.sha256(raw).hexdigest())
    corpus = M.choice(d, CORPORA)
    doc = M.choice(d, SEEDS.corpora[corpus].holdout)
    ctx = M.make_ctx(corpus, doc.data, SEEDS.signer_key_pem, SEEDS.signer_cert_pem)
    m = M.mutate(ctx, d, depth=d.int(1, 4))
    if m is None:
        return
    out = RUNNER.check(corpus, doc, m.data, m.meta)
    for v in out.violations:
        gap = ",".join(sorted(v.gap)) or "-"
        _driver.record(
            f"{v.severity.replace(' ', '_')}-{v.oracle}-{gap}",
            m.data,
            f"{corpus} {m.meta.cls} {m.meta.params} -> {out.status}/{out.handling} {out.codes}",
        )


if __name__ == "__main__":
    _driver.run(target, [bytes([i]) * 16 for i in range(32)])
