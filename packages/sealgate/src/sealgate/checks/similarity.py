# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Template resolution and similarity.

A document matches an approved version by its skeleton hash. The field policy is the
matched template, else the one the caller named, else the only template considered.
TLSH distance to the matched (else nearest) version is informational only.
"""

from typing import Any

import tlsh  # ty: ignore[import-not-found]  # C extension without type information

from sealgate.types import Finding, Template, Version, finding

Nearest = tuple[int, Template, Version]


def tlsh_hash(data: bytes) -> str | None:
    h = tlsh.hash(data)
    return None if (not h or h == "TNULL") else h


def tlsh_distance(a: str | None, b: str | None) -> int | None:
    if not a or not b:
        return None
    return int(tlsh.diff(a, b))


def _all_versions(templates: list[Template]) -> list[tuple[Template, Version]]:
    return [(t, v) for t in templates for v in t.get("versions", [])]


def nearest(templates: list[Template], h: str | None) -> Nearest | None:
    best: Nearest | None = None
    for t, v in _all_versions(templates):
        d = tlsh_distance(h, v.get("tlshReference"))
        if d is not None and (best is None or d < best[0]):
            best = (d, t, v)
    return best


def nearest_profiled(templates: list[Template], h: str | None, policy: Template | None) -> Version | None:
    """The approved version with a hardening profile nearest by TLSH, among the policy
    template's own versions only (without distances, the first one). None when there is no
    policy template or it has no profiled version: another template's profile is never used,
    since a document could be shaped toward the most lenient one, and a genuine document
    would be judged by a profile of another document type."""
    if policy is None:
        return None
    pool = [v for v in policy.get("versions", []) if v["status"] == "approved" and v.get("hardening")]
    best: tuple[int, Version] | None = None
    for v in pool:
        d = tlsh_distance(h, v.get("tlshReference"))
        if d is not None and (best is None or d < best[0]):
            best = (d, v)
    if best is not None:
        return best[1]
    return pool[0] if pool else None


def resolve_policy(
    templates: list[Template], skel_sha: str, expected_id: str | None
) -> tuple[Template | None, Version | None]:
    """(policy template or None, matched approved version or None)."""
    for t, v in _all_versions(templates):
        if v["status"] == "approved" and v["skeletonSha256"] == skel_sha:
            return t, v
    if expected_id:
        for t in templates:
            if t["id"] == expected_id:
                return t, None
        return None, None
    if len(templates) == 1:
        return templates[0], None
    return None, None


def template_findings(
    templates: list[Template],
    policy: Template | None,
    matched: Version | None,
    skel_sha: str,
    h: str | None,
) -> list[Finding]:
    out: list[Finding] = []
    if matched is None:
        out.append(finding("UNKNOWN_TEMPLATE", "QUARANTINE", "template", f"skeleton={skel_sha[:12]}"))
        near = nearest(templates, h) if h else None
        if near:
            d, t, v = near
            out.append(
                finding(
                    "TEMPLATE_HINT",
                    "INFO",
                    "template",
                    f"nearest={t['id']}/{v['id']}({v['status']}) distance={d}",
                )
            )
    if policy is None:
        out.append(finding("NO_POLICY", "QUARANTINE", "template"))
    return out


def distance(templates: list[Template], matched: Version | None, h: str | None) -> int | None:
    """Distance to the matched version, else to the nearest one."""
    if not h:
        return None
    ref: Any = matched
    if ref is None:
        near = nearest(templates, h)
        ref = near[2] if near else None
    return tlsh_distance(h, ref.get("tlshReference")) if ref is not None else None
