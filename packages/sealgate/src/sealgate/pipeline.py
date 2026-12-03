# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Verification pipeline (orchestration only; the checks live in sealgate.checks).

Order: intake -> raw scan -> structure (sandboxed worker) -> template -> fields
(boilerplate, expectations) -> hardening -> similarity (TLSH, informational).

Every check adds findings; only an intake REJECT stops the run early. A sandbox failure
or any internal error becomes CHECK_ERROR (QUARANTINE): an error never yields a PASS.
Findings never include field values or document text.
"""

import datetime as dt
import hashlib
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib.metadata import version
from typing import Any, Literal, cast

from sealgate.canonical import sha256_json
from sealgate.checks import fields, objects, similarity
from sealgate.checks.intake import intake
from sealgate.checks.rawscan import rawscan, syntax_bytes
from sealgate.checks.revisions import duplicate_objects, orphan_objects
from sealgate.hardening import profile
from sealgate.inventory import keyed_hash
from sealgate.matchers import MatcherLibrary
from sealgate.observer import Observer, notify_check, notify_verdict
from sealgate.sandbox import SandboxError, run_worker
from sealgate.settings import SandboxLimits
from sealgate.signals import WORKER_CHECK, SignalConfig, classify
from sealgate.types import Expected, Finding, RulesSource, Template, Verdict, Version, finding

SCHEMA_VERSION = 1
SEALGATE_VERSION = version("sealgate")
SEV_ORDER = {"INFO": 0, "WARN": 1, "QUARANTINE": 2, "REJECT": 3}


@dataclass(frozen=True)
class RunConfig:
    """Everything a run needs besides the document and the rules. Immutable, shared by threads."""

    lib: MatcherLibrary
    signals: SignalConfig
    limits: SandboxLimits
    max_bytes: int
    key: bytes | None
    observers: Sequence[Observer] = ()


@dataclass(frozen=True)
class Request:
    templates: list[Template]
    rules_source: RulesSource
    expected: Expected
    template_id: str | None
    today: dt.date | None
    cancel: threading.Event | None = None


@dataclass
class _Run:
    """Mutable state of one run (never shared)."""

    data: bytes
    cfg: RunConfig
    req: Request
    findings: list[Finding]
    durations: dict[str, float]
    tlsh: str | None = None
    policy: Template | None = None
    matched: Version | None = None
    skeleton: str | None = None
    facts: dict[str, Any] | None = None

    def timed[T](self, key: str, fn: Callable[..., T], *a: Any, **kw: Any) -> T:
        t = time.perf_counter()
        start_ns = time.time_ns()
        try:
            out = fn(*a, **kw)
        finally:
            notify_check(self.cfg.observers, key, start_ns, time.time_ns())
        self.durations[key] = round((time.perf_counter() - t) * 1000, 2)
        return out


def _bound(req: Request) -> bool:
    """The request targets a known document type: it names a template id, brings inline
    rules with at least one field, or only one template is considered. Taken from the
    request, not from the match (a worker that fails gives no skeleton to match). An unknown
    template id still counts: the caller expected a known type."""
    if req.template_id is not None:
        return True
    if req.rules_source == "inline":
        return any(t.get("fields") for t in req.templates)
    return len(req.templates) == 1


def _facts(run: _Run) -> dict[str, Any] | None:
    """Worker facts, or None after a sandbox failure or a parse error (both reported)."""
    req = {
        "fieldSets": {
            t["id"]: [{"name": f["name"], "rect": f["rect"]} for f in t.get("fields", [])]
            for t in run.req.templates
        }
    }
    try:
        facts = run.timed("sandbox", run_worker, run.data, req, run.cfg.limits, run.req.cancel)
    except SandboxError as e:
        run.findings.append(finding("CHECK_ERROR", "QUARANTINE", WORKER_CHECK, str(e)))
        return None
    err = objects.parse_error(facts)
    if err:
        run.findings += err
        return None
    return facts


def _inventory_facts(facts: dict[str, Any], key: bytes | None) -> dict[str, Any]:
    """The part of the worker facts the inventory reads, as an allow-list.

    Value-free by construction: no text, no per-instruction or per-glyph hashes, no table hashes,
    no parser warnings. Hashes of stream contents are keyed here (``hmac``), so no plain hash of
    an inner part ever leaves the run; without a profile key they are left out.
    """
    hard = facts.get("hardening") or {}
    skel = facts["skeleton"]
    out: dict[str, Any] = {"pageCount": skel.get("pageCount"), "pdfVersion": skel.get("version")}
    if not hard or "error" in hard:
        out["hardening"] = None
        return out

    def keyed(plain: str | None) -> str | None:
        return keyed_hash(key, plain) if key is not None and plain else None

    objects = hard.get("objects") or {}
    content = hard.get("content") or {}
    out["infoKeys"] = list(hard.get("infoKeys", []))
    out["objects"] = {
        "count": objects.get("count", 0),
        "kinds": {k: [v[0]] for k, v in objects.get("kinds", {}).items()},
        "unreferenced": len(objects.get("unreferenced", [])),
    }
    out["resources"] = [
        {
            "obj": r["obj"],
            "kind": r["kind"],
            "rawBytes": r["rawBytes"],
            "filters": list(r.get("filters", [])),
            "profile": dict(r["profile"]) if "profile" in r else None,
            "embedded": bool(r.get("embedded")),
            "hmac": keyed(r["rawSha"]),
        }
        for r in hard.get("resources", [])
    ]
    out["fonts"] = [
        {
            "obj": f["obj"],
            "family": f["family"],
            "tables": list(f.get("tables", [])),
            "glyphCount": len(f["glyphs"]) if "glyphs" in f else None,
        }
        for f in hard.get("fonts", [])
    ]
    out["content"] = (
        {
            "pages": [
                {"streams": p["streams"], "decodedBytes": p["decodedBytes"]} for p in content.get("pages", [])
            ],
            "ops": dict(content.get("ops", {})),
            "hmac": keyed(content.get("sequence")),
        }
        if content
        else None
    )
    return out


def _policy_checks(run: _Run, facts: dict[str, Any], policy: Template) -> None:
    # field texts extracted with this template's own rectangles
    per = (facts.get("textBySet") or {}).get(policy["id"])
    texts = per if per is not None else facts
    approved = [v for v in policy.get("versions", []) if v["status"] == "approved"]
    if policy.get("fieldChecks", True):
        candidates = [run.matched] if run.matched else approved
        run.findings += run.timed(
            "fields",
            fields.check_fields,
            policy,
            texts["fieldTexts"],
            texts["boilerplateText"],
            expected=run.req.expected,
            candidates=candidates,
            lib=run.cfg.lib,
            today=run.req.today,
        )
    hard = facts.get("hardening")
    run.findings += profile.signature_presence(hard, cast(list[dict[str, Any]], approved))
    if run.matched is not None and run.matched.get("hardening"):
        if run.cfg.key is None:  # a configuration problem: the checks that need no profile still run
            run.findings.append(finding("HARDENING_ERROR", "QUARANTINE", "hardening", "no profile key"))
            run.findings += profile.check_layout_free(run.data, hard)
        else:
            run.findings += run.timed(
                "hardening",
                profile.check,
                run.data,
                hard,
                run.matched["hardening"],
                run.cfg.key,
                run.req.today,
            )
    elif run.matched is not None:
        run.findings += profile.check_layout_free(run.data, hard)


def _unmatched_checks(run: _Run, facts: dict[str, Any]) -> list[Finding]:
    """Layout-independent hardening for a skeleton no approved version has, so that changing the
    structure cannot hide content findings: against the nearest approved profile, else the
    checks that need none. Findings carry the check name ``hardening-nearest``."""
    hard = facts.get("hardening")
    ref = similarity.nearest_profiled(run.req.templates, run.tlsh, run.policy)
    if ref is None:
        out = profile.check_layout_free(run.data, hard)
    elif run.cfg.key is None:
        out = [finding("HARDENING_ERROR", "QUARANTINE", "hardening", "no profile key")]
        out += profile.check_layout_free(run.data, hard)
    else:
        out = run.timed(
            "hardening", profile.check_unmatched, run.data, hard, ref["hardening"], run.cfg.key, run.req.today
        )
    return [{**f, "check": "hardening-nearest"} for f in out]


def _raw_scan(data: bytes, allowed: set[str]) -> tuple[bytes, list[Finding]]:
    """Cut out proven stream bodies once; the result is shared by the three raw checks."""
    syntax = syntax_bytes(data)
    return syntax, rawscan(data, allowed, syntax=syntax)


def _evaluate(run: _Run) -> None:
    facts = _facts(run)
    if facts is not None:
        run.skeleton = sha256_json(facts["skeleton"])
        run.facts = _inventory_facts(facts, run.cfg.key)
        run.policy, run.matched = similarity.resolve_policy(
            run.req.templates, run.skeleton, run.req.template_id
        )
    policy = run.policy or {}
    allowed_raw = set(policy.get("allowedRawKeywords", []))
    if facts is not None:
        run.findings += objects.structure(
            facts, set(policy.get("allowedRiskPaths", [])), bool(policy.get("allowEncrypted", False))
        )
    syntax, raw = run.timed("rawscan", _raw_scan, run.data, allowed_raw)
    run.findings += raw
    run.findings += duplicate_objects(run.data, syntax=syntax)
    if facts is None or run.skeleton is None:
        return
    run.findings += orphan_objects(run.data, set(facts.get("objectNumbers", [])), syntax=syntax)
    run.findings += objects.object_keywords(facts, allowed_raw)
    run.findings += similarity.template_findings(
        run.req.templates, run.policy, run.matched, run.skeleton, run.tlsh
    )
    if run.policy is not None:
        _policy_checks(run, facts, run.policy)
    if run.matched is None:
        run.findings += _unmatched_checks(run, facts)


def _status(findings: list[Finding]) -> Literal["PASS", "QUARANTINE", "REJECT"]:
    worst = max((SEV_ORDER[f["severity"]] for f in findings), default=0)
    return (
        "REJECT"
        if worst >= SEV_ORDER["REJECT"]
        else "QUARANTINE"
        if worst >= SEV_ORDER["QUARANTINE"]
        else "PASS"
    )


def _internal_error(r: _Run, e: Exception) -> None:
    r.findings.append(finding("CHECK_ERROR", "QUARANTINE", "pipeline", f"internal error: {type(e).__name__}"))


def run(data: bytes, cfg: RunConfig, req: Request) -> Verdict:
    return run_detailed(data, cfg, req)[0]


def run_detailed(
    data: bytes, cfg: RunConfig, req: Request
) -> tuple[Verdict, Template | None, dict[str, Any] | None]:
    """The verdict, the matched template (an element of ``req.templates``, None without a match)
    and the inventory facts (None when the parse failed). The facts hold no text or values."""
    t0 = time.perf_counter()
    r = _Run(data=data, cfg=cfg, req=req, findings=[], durations={})
    distance: int | None = None
    intake_f = r.timed("intake", intake, data, max_bytes=cfg.max_bytes)
    r.findings += intake_f
    if not any(f["severity"] == "REJECT" for f in intake_f):
        # fail closed: an internal error never produces a PASS, nor a template match
        try:
            r.tlsh = r.timed("tlsh", similarity.tlsh_hash, data)
            _evaluate(r)
        except Exception as e:
            r.policy = r.matched = r.skeleton = r.facts = None
            _internal_error(r, e)
        try:
            distance = similarity.distance(req.templates, r.matched, r.tlsh)
        except Exception as e:
            _internal_error(r, e)
    r.durations["total"] = round((time.perf_counter() - t0) * 1000, 2)
    verdict: Verdict = {
        "verdictId": str(uuid.uuid4()),
        "requestId": req.expected.get("requestId"),
        "status": _status(r.findings),
        "templateId": r.policy["id"] if r.policy is not None and r.matched is not None else None,
        "templateVersion": r.matched["id"] if r.matched is not None else None,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "skeletonSha256": r.skeleton,
        "tlshDistance": distance,
        "findings": r.findings,
        "signal": classify(r.findings, cfg.signals, bound=_bound(req)),
        "rulesSource": req.rules_source,
        "rulesDigest": sha256_json(req.templates),
        "durationsMs": r.durations,
        "sealgateVersion": SEALGATE_VERSION,
        "schemaVersion": SCHEMA_VERSION,
    }
    notify_verdict(cfg.observers, verdict)
    return verdict, (r.policy if r.policy is not None and r.matched is not None else None), r.facts
