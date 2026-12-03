# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""False-positive oracle: fresh genuine documents per corpus must PASS.

Each corpus is learned from its seed documents (seeds.py). This script renders new genuine
documents the same way, with values the corpus never saw, and counts those that do not PASS.

Tiers:
  in       the seed generator with another random stream (new codes, sites, dates, names)
  length   names from 3 to 28 letters (ASCII), other values from the generator
  glyphs   names with letters outside ASCII (other font subsets and ToUnicode maps)

Producers (--producers): the genuine generators of the test suite (tests/genuine_gen.py:
fontTools Type0 subsets, WinAnsi with the euro, /Differences, two fonts under q/Q, a (3,0)
symbol cmap, inline images). Their hardening profile is learned from --train documents, with
and without reference fonts, and --n fresh documents per producer are checked against it: any
finding above INFO counts, and those with a critical (non profile deviation) finding apart.

Only finding codes and counts are printed, never field values.

  uv run --group fuzz python fuzz/fp_oracle.py --n 20
  uv run --group fuzz python fuzz/fp_oracle.py --n 20 --train 2   # templates learned from 2 samples
  uv run --group fuzz python fuzz/fp_oracle.py --n 20 --producers --tiers
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import random
import sys
from pathlib import Path

import oracles as O
import seeds as S
from sealgate.tools import fixtures as fx

KEY = b"k" * 32

ASCII = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ACCENTED = "ÁÉÍÓÚÜÖŐŰÇÑØÅÆŒŠŽČĘĄŁŃŚŹŻĞŞİĐÞ"
VAR = S.VAR_CORPORA


def _name(rng: random.Random, n: int, letters: str) -> str:
    first = max(1, min(n - 2, rng.randint(1, n)))
    a = "".join(rng.choice(letters) for _ in range(first))
    b = "".join(rng.choice(letters) for _ in range(max(1, n - first - 1)))
    return f"{a} {b}"


def values(tier: str, corpus: str, rng: random.Random, i: int) -> dict[str, str]:
    over: dict[str, str] = {}
    if tier == "in":
        if corpus in VAR:
            over["inspector"] = _name(rng, rng.randint(8, 16), ASCII[:20] + ACCENTED[:12])
    elif tier == "length":
        over["inspector"] = _name(rng, 3 + i % 26, ASCII)
    else:
        over["inspector"] = _name(rng, rng.randint(6, 18), ACCENTED + ASCII[:6])
    vals = fx.genuine_values(rng, S.TODAY, **over)
    if tier == "in" and i % 4 == 0:  # the oldest and newest accepted dates
        age = 0 if i % 8 == 0 else fx.GENUINE_MAX_AGE_DAYS
        vals["inspection_date"] = (S.TODAY - dt.timedelta(days=age)).isoformat()
    return vals


def producers(n: int, train: int, out: Path) -> dict[str, dict[str, object]]:
    """Fresh documents of each test-suite producer against a profile learned from ``train``."""
    import io

    import pikepdf
    from sealgate.hardening import facts as hf
    from sealgate.hardening import profile as hp
    from sealgate.signals import CATEGORY

    sys.path.insert(0, str(S.REPO / "packages" / "sealgate" / "tests"))
    import genuine_gen as gg

    def facts(data: bytes) -> tuple[bytes, dict[str, object]]:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            return data, hf.collect(pdf, pikepdf, data)

    refs = {"/DejaVuSans": hf.reference_glyphs(gg.REGULAR), "/DejaVuSans-Bold": hf.reference_glyphs(gg.BOLD)}
    report: dict[str, dict[str, object]] = {}
    for name, gen in sorted(gg.GENERATORS.items()):
        learned = [facts(gen(seed)) for seed in range(train)]
        fresh = [facts(gen(seed)) for seed in range(500, 500 + n)]
        for with_ref in (False, True):
            prof = hp.learn(learned, refs if with_ref else None, KEY)
            bad: collections.Counter[str] = collections.Counter()
            fails = crit = 0
            for i, (data, f) in enumerate(fresh):
                found = [x for x in hp.check(data, f, prof, KEY) if x["severity"] != "INFO"]
                if found:
                    fails += 1
                    crit += any(x["code"] not in CATEGORY["profile_deviation"] for x in found)
                    bad[",".join(sorted({x["code"] for x in found}))] += 1
                    d = out / "fp" / f"t{train}" / "producers" / name
                    d.mkdir(parents=True, exist_ok=True)
                    (d / f"fp{i:02d}.pdf").write_bytes(data)
            label = f"{name}{'+ref' if with_ref else ''}"
            report[f"producers/{label}"] = {"n": n, "notPass": fails, "critical": crit, "codes": dict(bad)}
            print(
                f"{'prod':7} {label:24} not PASS {fails:3}/{n} critical {crit}  {dict(bad) if bad else ''}",
                flush=True,
            )
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=S.REPO / ".fuzz_out")
    ap.add_argument("--n", type=int, default=20, help="documents per corpus and tier")
    ap.add_argument("--tiers", nargs="*", default=["in", "length", "glyphs"])
    ap.add_argument("--corpora", nargs="*", default=[c for c in S.CORPORA if c not in S.UNHARDENED])
    ap.add_argument("--save", action="store_true", help="keep the documents that do not PASS")
    ap.add_argument("--train", type=int, default=S.TRAIN, help="samples each template learns from")
    ap.add_argument("--producers", action="store_true", help="also the test suite's genuine producers")
    args = ap.parse_args()
    seeds = S.build(args.out, only=tuple(args.corpora), train=args.train)
    runner = O.Runner(seeds, observatory=False)
    report: dict[str, dict[str, object]] = {}
    for tier in args.tiers:
        for corpus in args.corpora:
            rng = random.Random(f"fp-{tier}-{corpus}")
            bad: collections.Counter[str] = collections.Counter()
            fails = 0
            for i in range(args.n):
                vals = values(tier, corpus, rng, i)
                data = S.render(
                    corpus, vals, rng, 1000 + i, key_pem=seeds.signer_key_pem, cert_pem=seeds.signer_cert_pem
                )
                doc = S.Doc(f"{corpus}/fp{i:02d}", data, fx.requested(vals), vals)
                verdict, _, _ = runner.verify(corpus, data, doc)
                if verdict["status"] != "PASS":
                    fails += 1
                    codes = sorted({f["code"] for f in verdict["findings"] if f["severity"] != "INFO"})
                    bad[",".join(codes)] += 1
                    if args.save:
                        d = args.out / "fp" / f"t{args.train}" / tier / corpus
                        d.mkdir(parents=True, exist_ok=True)
                        (d / f"fp{i:02d}.pdf").write_bytes(data)
                        (d / f"fp{i:02d}.expected.json").write_text(json.dumps(doc.expected))
                        (d / f"fp{i:02d}.findings.json").write_text(
                            json.dumps([[f["code"], f["detail"]] for f in verdict["findings"]], indent=1)
                        )
            report[f"{tier}/{corpus}"] = {"n": args.n, "notPass": fails, "codes": dict(bad)}
            print(f"{tier:7} {corpus:24} not PASS {fails:3}/{args.n}  {dict(bad) if bad else ''}", flush=True)
    if args.producers:
        report |= producers(args.n, args.train, args.out)
    (args.out / f"fp_report_t{args.train}.json").write_text(json.dumps(report, indent=1))
    return 1 if any(r["notPass"] for r in report.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
