# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Candidate creation and approval of template versions.

Only "pending" candidates are ever created automatically and they have no effect on
verdicts. `approve` turns one candidate into "approved" and stores a digest over the
version body and the template policy. Loading a template re-computes the digest and
refuses a mismatch, so editing any rule after approval invalidates every approved version.
"""

import copy
import datetime as dt
from typing import Any

from sealgate.canonical import sha256_json
from sealgate.types import Approval, Template, Version


class TemplateError(Exception):
    """Bad, tampered or unsafe template."""


POLICY_KEYS = (
    "fields",
    "matchers",
    "matcherDefaults",
    "allowedRawKeywords",
    "allowedRiskPaths",
    "allowEncrypted",
    "fieldChecks",
)


def approval_digest(tpl: Template, version: Version) -> str:
    """Digest over the version body and the template policy.

    The policy is the keys in ``POLICY_KEYS``: field rules, matchers, allowlists and flags.

    Args:
        tpl: The template.
        version: The version, with or without an ``approval`` block (ignored).

    Returns:
        A hex SHA-256 over the canonical JSON of both parts.
    """
    body = {k: v for k, v in version.items() if k not in ("status", "approval")}
    raw: dict[str, Any] = dict(tpl)
    policy = {k: raw[k] for k in POLICY_KEYS if k in raw}
    return sha256_json({"version": body, "policy": policy})


def add_candidates(tpl: Template, groups: list[dict[str, Any]]) -> list[str]:
    """groups: [{skeletonSha256, boilerplateSha256, tlshReference, count, hardening?}].

    Returns the ids of the candidates added; skeletons already present are kept as they are.
    """
    versions = tpl.setdefault("versions", [])
    known = {v["skeletonSha256"] for v in versions}
    added: list[str] = []
    for g in groups:
        if g["skeletonSha256"] in known:
            continue
        vid = "cand-" + g["skeletonSha256"][:8]
        cand: Version = {
            "id": vid,
            "status": "pending",
            "skeletonSha256": g["skeletonSha256"],
            "boilerplateSha256": g["boilerplateSha256"],
            "tlshReference": g["tlshReference"],
            "sampleCount": g["count"],
        }
        if g.get("hardening") is not None:
            cand["hardening"] = g["hardening"]
        versions.append(cand)
        known.add(g["skeletonSha256"])
        added.append(vid)
    return added


def approve(
    tpl: Template, candidate_id: str, new_id: str, by: str, *, token_id: str | None = None
) -> Version:
    """Turn a pending candidate into an approved version, in place.

    Args:
        tpl: The template that holds the candidate. It is modified.
        candidate_id: Id of the pending candidate.
        new_id: The id the approved version gets. It must not be in use.
        by: Name of the approver. It must not be blank.
        token_id: Id of the credential that approved (recorded as ``approval.tokenId``). The
            digest covers the version body without ``approval``, so it does not change it.

    Returns:
        The approved version, with its ``approval`` block (by, [tokenId,] at, digest).

    Raises:
        TemplateError: Unknown or non-pending candidate, id in use, or blank approver.
    """
    if not by.strip():
        raise TemplateError("approver name is required")
    versions = tpl.get("versions", [])
    for v in versions:
        if v["id"] == candidate_id:
            if v["status"] != "pending":
                raise TemplateError("only pending candidates can be approved")
            if any(o["id"] == new_id for o in versions):
                raise TemplateError(f"version id already in use: {new_id}")
            # digest is computed on a copy with the final id, then recorded
            v["id"] = new_id
            v["status"] = "approved"
            at = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            probe = copy.deepcopy(v)
            probe.pop("approval", None)
            digest = approval_digest(tpl, probe)
            approval: Approval = (
                {"by": by, "tokenId": token_id, "at": at, "digest": digest}
                if token_id is not None
                else {"by": by, "at": at, "digest": digest}
            )
            v["approval"] = approval
            return v
    raise TemplateError(f"no such candidate: {candidate_id}")
