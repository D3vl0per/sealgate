# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Batch evaluation: run labelled PDFs through the Engine and report detection results.

Reports hold file ids (caller-provided relative paths), status counts, finding codes and
timings. They never hold field values or document text.
"""

import datetime as dt
import json
import math
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Literal, NotRequired, TypedDict

import yaml

from sealgate.api import Engine
from sealgate.types import Expected

Label = Literal["genuine", "attack"]


class Case(TypedDict):
    """One labelled document for ``evaluate``."""

    id: str
    data: bytes
    expected: Expected | None
    expect_status: str | None
    label: Label
    expect_codes: NotRequired[list[str]]  # finding codes the verdict must contain


class EvalReport(TypedDict):
    """Counts, mismatches, finding-code totals and timings of one evaluation run."""

    total: int
    confusion: dict[str, dict[str, int]]
    false_pass: list[str]
    false_block: list[str]
    mismatch: list[str]  # ids whose status differs from expect_status or that miss expect_codes
    by_code: dict[str, int]
    durations_ms: dict[str, dict[str, float]]


def _load_manifest(root: Path) -> dict[str, dict[str, Any]] | None:
    """Manifest entries keyed by relative id; None when there is no manifest file.

    A manifest file that is malformed or has no usable entries raises ValueError.
    """
    for name in ("manifest.yaml", "manifest.json"):
        p = root / name
        if not p.is_file():
            continue
        try:
            doc = yaml.safe_load(p.read_text())  # YAML reads JSON too
        except yaml.YAMLError as exc:
            raise ValueError(f"{name}: malformed manifest") from exc
        items = doc.get("fixtures") if isinstance(doc, dict) else None
        if not isinstance(items, list):
            raise ValueError(f"{name}: manifest needs a 'fixtures' list")
        entries = {str(e["id"]): e for e in items if isinstance(e, dict) and "id" in e}
        if not entries:
            raise ValueError(f"{name}: manifest has no usable entries")
        return entries
    return None


KNOWN_ATTACK_CLASSES = frozenset(
    {
        "orphan_js_after_eof",
        "openaction",
        "embedded_file",
        "status_unseen",
        "date_old",
        "boilerplate_altered",
        "polyglot",
        "trailing_junk",
        "deep_nesting",
        "flate_bomb",
        "truncated",
        "unknown_layout",
        "mutation",
        "expected_mismatch",
        "field_missing",
        "field_pattern",
    }
)


def _label(rel: str, entry: dict[str, Any]) -> Label:
    cls = entry.get("cls", entry.get("class"))
    if cls == "genuine":
        return "genuine"
    if isinstance(cls, str) and (cls in KNOWN_ATTACK_CLASSES or entry.get("expect_status", "PASS") != "PASS"):
        return "attack"
    raise ValueError(f"{rel}: unknown or missing class {cls!r} in manifest")


def _inside(root: Path, p: Path) -> bool:
    return p.resolve().is_relative_to(root)


def cases_from_dir(path: Path) -> list[Case]:
    """Read every ``*.pdf`` under ``path`` (recursive, sorted). Read-only.

    Files (and expected files) that resolve outside ``path``, such as symlinks, are skipped.
    With a manifest, every PDF needs an entry with a known class (ValueError otherwise).
    """
    root = Path(path).resolve()
    manifest = _load_manifest(root)
    cases: list[Case] = []
    for pdf in sorted(root.rglob("*.pdf")):
        if not _inside(root, pdf):
            continue
        rel = pdf.relative_to(root).as_posix()
        expected: Expected | None = None
        exp_file = pdf.with_name(pdf.name + ".expected.json")
        if exp_file.is_file() and _inside(root, exp_file):
            expected = json.loads(exp_file.read_text())
        if manifest is not None:
            entry = manifest.get(rel)
            if entry is None:
                raise ValueError(f"{rel}: not listed in the manifest")
            label = _label(rel, entry)
            status = entry.get("expect_status")
        else:
            label = "genuine" if "genuine" in pdf.relative_to(root).parent.parts else "attack"
            status = None
        case: Case = {
            "id": rel,
            "data": pdf.read_bytes(),
            "expected": expected,
            "expect_status": status,
            "label": label,
        }
        if manifest is not None and isinstance(manifest[rel].get("expect_codes"), list):
            case["expect_codes"] = [str(c) for c in manifest[rel]["expect_codes"]]
        cases.append(case)
    return cases


def _percentile(values: list[float], q: float) -> float:
    s = sorted(values)
    return s[max(0, math.ceil(q * len(s)) - 1)]


def evaluate(engine: Engine, cases: Iterable[Case], today: dt.date | None = None) -> EvalReport:
    """Verify every case. false_pass: attack with PASS. false_block: genuine without PASS."""
    total = 0
    confusion: dict[str, Counter[str]] = {}
    false_pass: list[str] = []
    false_block: list[str] = []
    mismatch: list[str] = []
    codes: Counter[str] = Counter()
    times: dict[str, list[float]] = {}
    for case in cases:
        verdict = engine.verify(case["data"], expected=case["expected"], today=today)
        status = verdict["status"]
        total += 1
        row = case["expect_status"] or case["label"]
        confusion.setdefault(row, Counter())[status] += 1
        if case["label"] == "attack" and status == "PASS":
            false_pass.append(case["id"])
        if case["label"] == "genuine" and status != "PASS":
            false_block.append(case["id"])
        got = {f["code"] for f in verdict["findings"]}
        if (case["expect_status"] is not None and status != case["expect_status"]) or not set(
            case.get("expect_codes", [])
        ) <= got:
            mismatch.append(case["id"])
        codes.update(f["code"] for f in verdict["findings"])
        for check, ms in verdict["durationsMs"].items():
            times.setdefault(check, []).append(ms)
    return {
        "total": total,
        "confusion": {k: dict(sorted(v.items())) for k, v in sorted(confusion.items())},
        "false_pass": false_pass,
        "false_block": false_block,
        "mismatch": mismatch,
        "by_code": dict(sorted(codes.items())),
        "durations_ms": {
            c: {"p50": _percentile(v, 0.5), "p95": _percentile(v, 0.95), "max": max(v)}
            for c, v in sorted(times.items())
        },
    }


def _table(header: list[str], rows: list[list[str]]) -> list[str]:
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return out


def render_markdown(report: EvalReport) -> str:
    """Compact tables: ids, codes, counts and timings only."""
    statuses = sorted({s for row in report["confusion"].values() for s in row})
    lines = [
        "# Evaluation report",
        "",
        f"Cases: {report['total']}. False passes: {len(report['false_pass'])}. "
        f"False blocks: {len(report['false_block'])}. "
        f"Status or code mismatches: {len(report['mismatch'])}.",
        "",
        "## Confusion (expected vs actual status)",
        "",
        *_table(
            ["expected", *statuses],
            [[k, *(str(row.get(s, 0)) for s in statuses)] for k, row in report["confusion"].items()],
        ),
        "",
        "## False passes",
        "",
        *([f"- {i}" for i in report["false_pass"]] or ["None."]),
        "",
        "## False blocks",
        "",
        *([f"- {i}" for i in report["false_block"]] or ["None."]),
        "",
        "## Mismatches (status or expected codes)",
        "",
        *([f"- {i}" for i in report["mismatch"]] or ["None."]),
        "",
        "## Findings by code",
        "",
        *_table(["code", "count"], [[c, str(n)] for c, n in report["by_code"].items()]),
        "",
        "## Durations (ms)",
        "",
        *_table(
            ["check", "p50", "p95", "max"],
            [[c, *(f"{s[k]:.2f}" for k in ("p50", "p95", "max"))] for c, s in report["durations_ms"].items()],
        ),
        "",
    ]
    return "\n".join(lines)
