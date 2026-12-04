# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Local simulation campaign: Tier 1 metamorphic fuzzing over the six seed corpora.

Each example picks a corpus, a held-out genuine document and 1..N structure-aware mutators
(M1 to M5, a quarter of them under the M6 downgrade wrapper), runs the in-process pipeline and
the oracles. A violation is shrunk (replaying its recorded choices with smaller values) and
saved once per class under ``<out>/findings/<id>/``:

  repro.pdf      the minimised reproducer
  expected.json  the caller's expected values for that seed document (synthetic)
  finding.json   value-free: oracle, severity, gap class, mutator, sizes, verdict codes

``<out>/summary-<time>.json`` holds the value-free campaign summary, including the time to the
first rediscovery of each known gap class (``--calibrate`` prints it as a table).

Usage: ``uv run --group fuzz python fuzz/simulate.py --out .fuzz_out --time 180 --jobs 16``
"""

from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing as mp
import os
import resource
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mutators as M
import oracles as O
import seeds as S

GAPS = (
    "F1",
    "F2",
    "F3",
    "F4",
    "F5",
    "F6",
    "R1",
    "R2",
    "R3",
    "R4",
    "R5",
    "R6",
    "R7",
    "R8",
    "R9",
    "R10",
    "C1",
    "R11",
    "R12",
    "R13",
    "R14",
    "R15",
    "R16",
    "R17",
    "R18",
    "R19",
    "R20",
    "R21",
    "R22",
    "R23",
)
SHRINK_BUDGET = 16
_state: dict[str, Any] = {}


def _init(out: str, observatory: bool, mem_gb: int) -> None:
    if mem_gb > 0:
        lim = mem_gb << 30
        resource.setrlimit(resource.RLIMIT_AS, (lim, lim))
    _state["seeds"] = S.build(out)
    _state["runner"] = O.Runner(_state["seeds"], observatory=observatory)


def _example(values: list[int] | None, seed: str, corpora: list[str], max_depth: int, ops: list[M.Op]):
    """Build one example from a seed string (fresh) or a value list (replay)."""
    d: Any = M.RandomDraw(seed) if values is None else M.ReplayDraw(values)
    corpus = M.choice(d, corpora)
    c = _state["seeds"].corpora[corpus]
    doc = M.choice(d, c.holdout)
    depth = 1 if M.coin(d, 70) else d.int(2, max(2, max_depth))
    ctx = M.make_ctx(corpus, doc.data, _state["seeds"].signer_key_pem, _state["seeds"].signer_cert_pem)
    mutant = M.mutate(ctx, d, ops=ops, depth=depth)
    return d, corpus, doc, mutant


def _sig(v: O.Violation) -> tuple[str, str, tuple[str, ...]]:
    return (v.oracle, v.severity, tuple(sorted(v.gap)))


def _shrink(log: list[tuple[int, int, int]], target: tuple[str, str, tuple[str, ...]], cfg: dict[str, Any]):
    """Greedy shrink of the recorded choices; keeps the smallest variant still hitting ``target``."""
    values = [v for _, _, v in log]
    best: tuple[bytes, Any, Any, Any, Any] | None = None
    tries = 0

    def hits(vals: list[int]):
        _, corpus, doc, m = _example(vals, "", cfg["corpora"], cfg["max_depth"], cfg["ops"])
        if m is None:
            return None
        out = _state["runner"].check(corpus, doc, m.data, m.meta)
        return (m, corpus, doc, out) if any(_sig(v) == target for v in out.violations) else None

    for i in range(1, len(values)):  # draw 0 picks the corpus: a finding keeps its corpus
        lo = log[i][0]
        for cand in (lo, (lo + values[i]) // 2):
            if tries >= SHRINK_BUDGET or cand >= values[i]:
                break
            tries += 1
            trial = [*values[:i], cand, *values[i + 1 :]]
            try:
                r = hits(trial)
            except Exception:
                r = None
            if r is not None and (best is None or len(r[0].data) <= len(best[0])):
                # the shrunk choices may pick another corpus or seed document: keep them
                values, best = trial, (r[0].data, r[0], r[1], r[3], r[2])
                break
    return values, best


def _save(out: Path, key: str, rec: dict[str, Any], data: bytes, expected: dict[str, Any]) -> bool:
    d = out / "findings" / key
    try:
        d.mkdir(parents=True)
    except FileExistsError:
        return False
    (d / "repro.pdf").write_bytes(data)
    (d / "expected.json").write_text(json.dumps(expected, ensure_ascii=False))
    (d / "finding.json").write_text(json.dumps(rec, indent=1))
    return True


def _job(args: tuple[int, dict[str, Any]]) -> dict[str, Any]:
    job, cfg = args
    out = Path(cfg["out"])
    t0, deadline = time.time(), time.time() + cfg["time"]
    stats: dict[str, Any] = {
        "examples": 0,
        "mutants": 0,
        "status": {},
        "first": {},
        "findings": [],
        "seen": {},
    }
    i = 0
    while time.time() < deadline and (cfg["examples"] <= 0 or i < cfg["examples"]):
        seed = f"{cfg['seed']}-{job}-{i}"
        i += 1
        try:
            d, corpus, doc, m = _example(None, seed, cfg["corpora"], cfg["max_depth"], cfg["ops"])
        except Exception:
            stats["errors"] = stats.get("errors", 0) + 1
            continue
        stats["examples"] += 1
        if m is None:
            continue
        stats["mutants"] += 1
        res = _state["runner"].check(corpus, doc, m.data, m.meta)
        stats["status"][res.status] = stats["status"].get(res.status, 0) + 1
        for v in res.violations:
            for g in v.gap:
                stats["first"].setdefault(g, round(time.time() - cfg["t_start"], 2))
            ops_key = m.meta.cls.split("+")[0]
            p = m.meta.params
            sub = p.get("kind") or p.get("op") or p.get("where") or p.get("tail") or ""
            key_src = f"{v.oracle}|{v.severity}|{','.join(sorted(v.gap))}|{ops_key}|{sub}"
            stats["seen"][key_src] = stats["seen"].get(key_src, 0) + 1
            if stats["seen"][key_src] > 1:
                continue
            key = hashlib.sha256(key_src.encode()).hexdigest()[:12]
            if (out / "findings" / key).exists():
                continue
            ts = time.time()
            values, best = _shrink(d.log, _sig(v), cfg) if cfg["shrink"] else ([], None)
            stats["shrinkS"] = stats.get("shrinkS", 0.0) + time.time() - ts
            if best:
                data, meta, out_res, corpus_f, doc_f = best[0], best[1].meta, best[3], best[2], best[4]
            else:
                data, meta, out_res, corpus_f, doc_f = m.data, m.meta, res, corpus, doc
            rec = {
                "id": key,
                "class": key_src,
                "corpus": corpus_f,
                "templateDir": str(_state["seeds"].corpora[corpus_f].store_dir),
                "oracle": v.oracle,
                "severity": v.severity,
                "gap": sorted(v.gap),
                "detail": v.detail,
                "mutator": meta.cls,
                "params": meta.params,
                "expectsBlock": meta.expects_block,
                "minSignalHandling": meta.min_signal_handling,
                "status": out_res.status,
                "handling": out_res.handling,
                "codes": out_res.codes,
                "bytes": len(data),
                "originalBytes": len(m.data),
                "shrunk": best is not None,
                "draws": values or [x for _, _, x in d.log],
                "foundAfterS": round(time.time() - cfg["t_start"], 2),
                "job": job,
            }
            if _save(out, key, rec, data, doc_f.expected):
                stats["findings"].append(rec)
    stats["elapsed"] = time.time() - t0
    return stats


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=S.REPO / ".fuzz_out")
    ap.add_argument("--time", type=float, default=120.0, help="seconds per job")
    ap.add_argument("--examples", type=int, default=0, help="examples per job (0: until --time)")
    ap.add_argument("--jobs", type=int, default=max(1, min(16, (os.cpu_count() or 2) - 2)))
    ap.add_argument("--seed", default="20261202")
    ap.add_argument("--corpora", nargs="*", default=list(S.CORPORA))
    ap.add_argument("--families", nargs="*", default=list(M.FAMILIES))
    ap.add_argument("--ops", nargs="*", default=None, help="operator names (default: all in --families)")
    ap.add_argument("--max-depth", type=int, default=3)
    ap.add_argument("--observatory", action="store_true", help="pypdfium2 diff on every PASS (oracle 3)")
    ap.add_argument("--no-shrink", action="store_true")
    ap.add_argument("--mem-gb", type=int, default=6, help="address-space limit per job (0: none)")
    ap.add_argument(
        "--calibrate", action="store_true", help="print time to first rediscovery of F1..F6, R1..R10"
    )
    args = ap.parse_args()
    t_start = time.time()
    seedset = S.build(args.out)  # build once before forking
    seed_s = time.time() - t_start
    ops = [op for f in args.families for op in M.FAMILIES[f]]
    if args.ops:
        ops = [M.OPS_BY_NAME[n] for n in args.ops]
    cfg = {
        "out": str(args.out),
        "time": args.time,
        "examples": args.examples,
        "seed": args.seed,
        "corpora": args.corpora,
        "ops": ops,
        "max_depth": args.max_depth,
        "shrink": not args.no_shrink,
        "t_start": t_start,
    }
    with mp.get_context("fork").Pool(
        args.jobs, _init, (str(args.out), args.observatory, args.mem_gb)
    ) as pool:
        results = pool.map(_job, [(j, cfg) for j in range(args.jobs)])
    wall = time.time() - t_start
    first: dict[str, float] = {}
    for c in seedset.corpora.values():
        if any(f.get("oracle") == "learn_invariant" for f in c.learn_findings):
            first["F5"] = round(seed_s, 2)
    for r in results:
        for g, t in r["first"].items():
            first[g] = min(first.get(g, 1e9), t)
    examples = sum(r["examples"] for r in results)
    status: dict[str, int] = {}
    seen: dict[str, int] = {}
    for r in results:
        for k, n in r["status"].items():
            status[k] = status.get(k, 0) + n
        for k, n in r["seen"].items():
            seen[k] = seen.get(k, 0) + n
    findings = [f for r in results for f in r["findings"]]
    fuzz_s = sum(r["elapsed"] - r.get("shrinkS", 0.0) for r in results) / len(results)
    summary = {
        "treeDigest": S.tree_digest(),
        "jobs": args.jobs,
        "wallS": round(wall, 1),
        "seedBuildS": round(seed_s, 1),
        "examples": examples,
        "mutants": sum(r["mutants"] for r in results),
        "execPerS": round(examples / max(1e-9, fuzz_s), 1),
        "execPerSPerJob": round(examples / max(1e-9, fuzz_s) / args.jobs, 2),
        "status": status,
        "firstRediscoveryS": {g: first.get(g) for g in GAPS},
        "learnFindings": {n: c.learn_findings for n, c in seedset.corpora.items()},
        "violationClasses": dict(sorted(seen.items(), key=lambda kv: -kv[1])),
        "newFindings": [
            {
                k: f[k]
                for k in ("id", "class", "severity", "gap", "mutator", "status", "handling", "codes", "bytes")
            }
            for f in findings
        ],
    }
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"summary-{time.strftime('%Y%m%d-%H%M%S')}.json"
    path.write_text(json.dumps(summary, indent=1))
    print(
        f"examples={examples} exec/s={summary['execPerS']} ({summary['execPerSPerJob']}/job) status={status}"
    )
    print(f"saved {len(findings)} new finding class(es) under {args.out / 'findings'}; summary {path}")
    if args.calibrate:
        for g in GAPS:
            t = first.get(g)
            print(f"  {g}: " + (f"rediscovered after {t:.1f} s" if t is not None else "NOT rediscovered"))
    by_sev: dict[str, int] = {}
    for k, n in seen.items():
        sev = k.split("|")[1]
        by_sev[sev] = by_sev.get(sev, 0) + n
    print("violations by severity:", by_sev)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
