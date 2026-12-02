# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Learn pending template versions from genuine samples.

Samples are screened (intake), parsed by the sandboxed worker and grouped by skeleton hash.
Each group becomes a pending candidate with a boilerplate hash, a TLSH reference taken from
the group's first file and, when hardening is on, a learned hardening profile. Nothing here
approves a candidate or writes a file; the caller saves the returned template.
"""

import copy
from typing import Any, TypedDict

from sealgate.canonical import sha256_json, sha256_text
from sealgate.checks.fields import collapse
from sealgate.checks.intake import intake
from sealgate.checks.similarity import tlsh_hash
from sealgate.hardening import learn as learn_profile
from sealgate.hardening import load_key
from sealgate.matchers import load_library
from sealgate.sandbox import SandboxError, run_worker
from sealgate.settings import Settings
from sealgate.templates.approval import add_candidates
from sealgate.templates.induce import FieldReport, induce
from sealgate.types import Template


class LearnError(ValueError):
    """Bad learn request (for example hardening without a profile key)."""


class LearnResult(TypedDict):
    """Result of ``learn``: the template, new candidate ids, skipped sample count, field report."""

    template: Template
    added_candidates: list[str]
    skipped: int
    report: list[FieldReport]


def _parse(data: bytes, rects: list[dict[str, Any]], settings: Settings) -> dict[str, Any] | None:
    """Worker facts for one sample, or None when intake rejects it or the worker fails."""
    if any(f["severity"] == "REJECT" for f in intake(data, max_bytes=settings.max_bytes)):
        return None
    try:
        facts = run_worker(data, {"fields": rects}, settings.sandbox)
    except SandboxError:
        return None
    return facts if facts.get("ok") else None


def learn(  # noqa: PLR0913 (keyword-only options of the public API)
    samples: list[bytes],
    *,
    template: Template | None,
    template_id: str,
    settings: Settings,
    reference_fonts: dict[str, Any] | None = None,
    harden: bool = True,
) -> LearnResult:
    """Return a new template holding pending candidates for the layouts found in ``samples``.

    With ``template=None`` the fields are induced first (InduceError on failure) and the
    report describes them; a given template keeps its fields unchanged and the report is
    empty. Samples that intake rejects or the worker cannot parse are counted as skipped.
    """
    key: bytes | None = None
    if harden:
        if settings.profile_key_path is None:
            raise LearnError("hardening needs a profile key: set profile_key_path or pass harden=False")
        key = load_key(settings.profile_key_path)

    report: list[FieldReport] = []
    if template is None:
        lib = load_library(settings.matchers_path) if settings.matchers_path else load_library()
        res = induce(samples, template_id=template_id, lib=lib, limits=settings.sandbox)
        tpl = res["template"]
        report = res["report"]
    else:
        tpl = copy.deepcopy(template)

    rects = [{"name": f["name"], "rect": f["rect"]} for f in tpl.get("fields", [])]
    groups: dict[str, dict[str, Any]] = {}
    members: dict[str, list[tuple[bytes, dict[str, Any]]]] = {}
    unhardenable: set[str] = set()
    skipped = 0
    for data in samples:
        facts = _parse(data, rects, settings)
        if facts is None:
            skipped += 1
            continue
        skel = sha256_json(facts["skeleton"])
        g = groups.setdefault(
            skel,
            {
                "skeletonSha256": skel,
                "boilerplateSha256": sha256_text(collapse(facts["boilerplateText"])),
                "tlshReference": tlsh_hash(data),
                "count": 0,
            },
        )
        g["count"] += 1
        hf = facts.get("hardening")
        if not hf or "error" in hf:
            unhardenable.add(skel)
        else:
            members.setdefault(skel, []).append((data, hf))

    if key is not None:
        for skel, g in groups.items():
            if skel not in unhardenable:
                g["hardening"] = learn_profile(members[skel], reference_fonts, key)

    added = add_candidates(tpl, list(groups.values()))
    return {"template": tpl, "added_candidates": added, "skipped": skipped, "report": report}
