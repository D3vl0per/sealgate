# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Tier 4: re-verify fuzz findings through the real sandbox and the real CLI.

For every ``<findings>/<id>/`` (repro.pdf, expected.json, finding.json from simulate.py):

  1. ``Engine.verify()`` with the default ``SandboxLimits`` (child process, prlimit, namespace)
  2. ``sealgate verify`` as a subprocess (exit 0 PASS, 10 QUARANTINE, 20 REJECT, 2 error)
  3. wall time within ``timeout_s + 2``, no ``sealgate.worker`` process left over, parent RSS

A finding is confirmed when the sandboxed status and handling match what the in-process run
saw (so the oracle verdict holds for the real deployment path). Results go to
``<id>/confirm.json`` and a value-free table on stdout.

Usage: ``uv run --group fuzz python fuzz/confirm_sandbox.py .fuzz_out/findings/``
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import resource
import subprocess
import sys
import time
from pathlib import Path

from sealgate import Engine, Settings
from sealgate.matchers import load_library
from sealgate.templates import TemplateStore

sys.path.insert(0, str(Path(__file__).resolve().parent))
import seeds as S

EXIT = {"PASS": 0, "QUARANTINE": 10, "REJECT": 20}


def lingering_workers() -> int:
    # only workers of this interpreter: other checkouts on the host run their own
    pat = f"{sys.executable} -I -m sealgate.worker"
    r = subprocess.run(["pgrep", "-f", "-x", pat], capture_output=True, text=True, check=False)
    return len([x for x in r.stdout.split() if x.strip()])


def confirm(d: Path, key_path: Path, today: dt.date) -> dict:
    f = json.loads((d / "finding.json").read_text())
    data = (d / "repro.pdf").read_bytes()
    expected = json.loads((d / "expected.json").read_text())
    tdir = Path(f["templateDir"])
    settings = Settings(profile_key_path=key_path)
    eng = Engine(TemplateStore(tdir, load_library()), settings)
    t = time.perf_counter()
    try:
        v = eng.verify(data, expected=expected, today=today)
        err = None
    except Exception as e:  # oracle 5: must never happen
        v, err = None, type(e).__name__
    engine_s = time.perf_counter() - t
    cmd = [
        sys.executable, "-m", "sealgate", "verify", str(d / "repro.pdf"),
        "--templates", str(tdir), "--profile-key", str(key_path),
        "--expected", str(d / "expected.json"), "--today", today.isoformat(), "--jsonl",
    ]  # fmt: skip
    t = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=120)
    cli_s = time.perf_counter() - t
    try:
        cli = json.loads(p.stdout)
    except ValueError:
        cli = {}
    status = v["status"] if v else "EXCEPTION"
    handling = v["signal"]["handling"] if v else None
    limit = settings.sandbox.timeout_s + 2.0
    out = {
        "id": f["id"],
        "class": f["class"],
        "severity": f["severity"],
        "inProcess": {"status": f["status"], "handling": f["handling"]},
        "engine": {
            "status": status,
            "handling": handling,
            "codes": sorted({x["code"] for x in v["findings"]}) if v else [],
            "seconds": round(engine_s, 2),
            "exception": err,
        },
        "cli": {
            "exit": p.returncode,
            "status": cli.get("status"),
            "seconds": round(cli_s, 2),
            "exitMatches": EXIT.get(cli.get("status", ""), -1) == p.returncode,
        },
        "withinTimeout": engine_s <= limit and cli_s <= limit + 5,
        "lingeringWorkers": lingering_workers(),
        "parentMaxRssMiB": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024,
    }
    out["confirmed"] = (
        err is None
        and status == f["status"]
        and handling == f["handling"]
        and cli.get("status") == status
        and out["cli"]["exitMatches"]
    )
    (d / "confirm.json").write_text(json.dumps(out, indent=1))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("findings", type=Path, nargs="?", default=S.REPO / ".fuzz_out" / "findings")
    ap.add_argument("--out", type=Path, default=S.REPO / ".fuzz_out")
    ap.add_argument("--severity", nargs="*", default=None, help="only these severities (e.g. 'P0 bypass')")
    args = ap.parse_args()
    seedset = S.build(args.out)
    key_path = seedset.settings.profile_key_path
    assert key_path is not None
    dirs = sorted(p.parent for p in args.findings.glob("*/finding.json"))
    rows, bad = [], 0
    for d in dirs:
        sev = json.loads((d / "finding.json").read_text())["severity"]
        if args.severity and sev not in args.severity:
            continue
        r = confirm(d, key_path, S.TODAY)
        rows.append(r)
        ok = r["confirmed"] and r["withinTimeout"] and r["lingeringWorkers"] == 0
        bad += 0 if ok else 1
        print(
            f"{r['id']} {'CONFIRMED' if r['confirmed'] else 'NOT-CONFIRMED':13} {r['severity']:13} "
            f"engine={r['engine']['status']}/{r['engine']['handling']} cli_exit={r['cli']['exit']} "
            f"t={r['engine']['seconds']}s workers_left={r['lingeringWorkers']} {r['class']}"
        )
    print(
        f"{len(rows)} finding(s), {sum(r['confirmed'] for r in rows)} confirmed through the sandbox and CLI"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
