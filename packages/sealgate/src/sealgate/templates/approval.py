# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Candidate creation and approval of template versions.

Only "pending" candidates are ever created automatically and they have no effect on
verdicts. `approve` turns one candidate into "approved" and stores a digest over the
version body and the template policy. Loading a template re-computes the digest and
refuses a mismatch, so editing any rule after approval invalidates every approved version.
"""

import copy
import datetime as dt
import json
from collections.abc import Callable
from typing import Any

from sealgate.canonical import sha256_json
from sealgate.hardening.profile import PROFILE_VERSION_CURRENT, REQUIRED_KEYS, profile_version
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


def add_candidates(
    tpl: Template, groups: list[dict[str, Any]], *, refresh: Callable[[Version], bool] | None = None
) -> list[str]:
    """groups: [{skeletonSha256, boilerplateSha256, tlshReference, count, hardening?}].

    Returns the ids of the candidates added. A skeleton that already has a version is kept as
    it is, unless `refresh(version)` is true for its approved version: then a candidate that
    supersedes it is added (once; approving it replaces the old version).
    """
    versions = tpl.setdefault("versions", [])
    known = {v["skeletonSha256"] for v in versions}
    pending = {v["skeletonSha256"] for v in versions if v["status"] == "pending"}
    added: list[str] = []
    for g in groups:
        old = None
        if g["skeletonSha256"] in known:
            old = next(
                (
                    v
                    for v in versions
                    if v["skeletonSha256"] == g["skeletonSha256"] and v["status"] == "approved"
                ),
                None,
            )
            if old is None or refresh is None or not refresh(old) or g["skeletonSha256"] in pending:
                continue
            if old.get("hardening") and g.get("hardening") is None:
                continue  # never replace a profiled version with one that has none
        vid = "cand-" + g["skeletonSha256"][:8] + ("-refresh" if old is not None else "")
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
        if old is not None:
            cand["supersedes"] = old["id"]
        versions.append(cand)
        known.add(g["skeletonSha256"])
        pending.add(g["skeletonSha256"])
        added.append(vid)
    return added


# profile keys no decision reads, left out of the diff
_INFORMATIONAL = {"learnedWith", "samples", "profileVersion", "hashKeyId"}
# lists of allowed hashes or values that mean "not pinned" when empty
_PIN_LISTS = {"commentSha", "supersededSha", "freeRowsSha", "pin", "fixed"}
# lists where any change loosens: a removed entry turns a pin into a bound, an added one
# exempts a stream from the resource, font and stream checks
_ANY_CHANGE_LOOSENS = {"fixed"}
# map keys whose new entries add a pin (stricter), not an allowance
_ADD_TIGHTENS = {"pin", "flateLevels", "contentCommentSha"}
# [low, high] ranges: a lower low or a higher high loosens
_RANGES = {"fileBytes", "n"}
DIFF_MAX = 500  # entries listed; the counts cover all
# a number that loosens by at most this much (both) is listed but needs no acceptance
MINOR_SHARE, MINOR_BYTES = 0.02, 64


PAIR = 2  # a [low, high] range has two numbers


def _range_parent(path: list[str]) -> bool:
    return bool(path) and (path[-1] in _RANGES or (len(path) >= PAIR and path[-2] == "counts"))


def _entry(path: list[str], old: Any, new: Any, loosens: bool) -> dict[str, Any]:
    return {"path": "/".join(path), "old": old, "new": new, "loosens": loosens}


def _is_num(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _dict_diff(old: dict[str, Any], new: dict[str, Any], path: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    key = path[-1] if path else ""
    for k in sorted(set(old) | set(new), key=str):
        if not path and k in _INFORMATIONAL:
            continue
        if k not in new:
            out.append(_entry([*path, str(k)], old[k], None, True))
        elif k not in old:
            tight = k in _ADD_TIGHTENS or key in _ADD_TIGHTENS
            out.append(_entry([*path, str(k)], None, new[k], not tight))
        else:
            out += profile_diff(old[k], new[k], [*path, str(k)])
    return out


def _list_diff(old: list[Any], new: list[Any], path: list[str]) -> list[dict[str, Any]]:
    key = path[-1] if path else ""
    if len(old) == len(new) == PAIR and _range_parent(path) and all(_is_num(x) for x in old + new):
        return [*profile_diff(old[0], new[0], [*path, "0"]), *profile_diff(old[1], new[1], [*path, "1"])]
    a = {json.dumps(x, sort_keys=True) for x in old}
    b = {json.dumps(x, sort_keys=True) for x in new}
    grows = bool(b - a) or (key in _PIN_LISTS and bool(a) and not b)
    loosens = a != b if key in _ANY_CHANGE_LOOSENS else grows
    return [_entry(path, f"{len(a)} entries", f"{len(b)} entries, +{len(b - a)} -{len(a - b)}", loosens)]


def profile_diff(old: Any, new: Any, path: list[str] | None = None) -> list[dict[str, Any]]:
    """Every budget that differs between two profiles, as {"path", "old", "new", "loosens"}.

    A number loosens when it grows (a range's low end when it falls); a list loosens when it
    gains entries (pinned resources and hash pins: when they lose entries or become empty);
    a removed key loosens, an added one too unless it adds a pin. Anything else that differs
    is counted as loosening: a reviewer must look.
    """
    path = path or []
    key = path[-1] if path else ""
    if isinstance(old, dict) and isinstance(new, dict):
        return _dict_diff(old, new, path)
    if old == new:
        return []
    if _is_num(old) and _is_num(new):
        low_end = len(path) >= PAIR and _range_parent(path[:-1]) and key == "0"
        return [_entry(path, old, new, new < old if low_end else new > old)]
    if isinstance(old, list) and isinstance(new, list):
        return _list_diff(old, new, path)
    tighter = key in _ADD_TIGHTENS and old in ("", None) and bool(new)
    return [_entry(path, old, new, not tighter)]


def check_refresh(versions: list[Version], cand: Version) -> Version:
    """The approved version a refresh candidate replaces.

    A refresh only renews the profile of one layout: the skeleton must be the same, a
    hardened version is never replaced by one without a profile, and the new profile must be
    complete for this sealgate (current profile version, every required key) and learned with
    the key of the profile it replaces. Raises TemplateError otherwise.
    """
    prev = next((o for o in versions if o["id"] == cand.get("supersedes")), None)
    if prev is None or prev.get("status") != "approved":
        raise TemplateError(f"the version this refresh replaces is not approved: {cand.get('supersedes')}")
    if prev.get("skeletonSha256") != cand.get("skeletonSha256"):
        raise TemplateError("a refresh must keep the skeleton of the version it replaces")
    old, new = prev.get("hardening"), cand.get("hardening")
    if old and not new:
        raise TemplateError("a refresh cannot drop the hardening profile")
    if new:
        if profile_version(new) != PROFILE_VERSION_CURRENT:
            raise TemplateError(f"a refresh profile must be version {PROFILE_VERSION_CURRENT}")
        missing = [k for k in REQUIRED_KEYS if k not in new]
        if missing:
            raise TemplateError("a refresh profile lacks " + ",".join(missing))
        if old and old.get("hashKeyId") != new.get("hashKeyId"):
            raise TemplateError("a refresh profile must be learned with the same key")
    return prev


def refresh_summary(tpl: Template, candidate_id: str) -> dict[str, Any] | None:
    """What approving a refresh candidate changes.

    The version it removes and the profile keys added, removed or changed. None for a
    candidate that is not a refresh.
    """
    versions = tpl.get("versions", [])
    cand = next((v for v in versions if v["id"] == candidate_id), None)
    if cand is None or "supersedes" not in cand:
        return None
    prev = next((o for o in versions if o["id"] == cand["supersedes"]), None)
    a, b = (prev or {}).get("hardening") or {}, cand.get("hardening") or {}
    diff = profile_diff(a, b)
    upgrade = (a.get("profileVersion") or 0) < (b.get("profileVersion") or 0)
    for d in diff:
        top = d["path"].split("/", 1)[0]
        if upgrade and "/" not in d["path"] and (top not in a or top not in b):
            d["loosens"] = False  # a key the other profile version does not have: not a budget change
            d["versionChange"] = True
        elif d["loosens"] and _is_num(d["old"]) and _is_num(d["new"]):
            step = abs(d["new"] - d["old"])
            d["minor"] = step <= MINOR_BYTES and step <= MINOR_SHARE * max(abs(d["old"]), 1)
    # the version's own identity: another boilerplate or TLSH reference is looser matching
    for k in ("boilerplateSha256", "tlshReference"):
        if (prev or {}).get(k) != cand.get(k):
            diff.append(_entry([k], (prev or {}).get(k), cand.get(k), True))
    loose = [d for d in diff if d["loosens"] and not d.get("minor")]
    minor = [d for d in diff if d["loosens"] and d.get("minor")]
    return {
        "removes": cand["supersedes"],
        "sameSkeleton": prev is not None and prev.get("skeletonSha256") == cand.get("skeletonSha256"),
        "profileVersion": [a.get("profileVersion"), b.get("profileVersion")],
        "added": sorted(set(b) - set(a)),
        "removed": sorted(set(a) - set(b)),
        "changed": sorted(k for k in set(a) & set(b) if a[k] != b[k]),
        "loosens": len(loose),
        "minorLoosens": len(minor),
        "tightens": len(diff) - len(loose) - len(minor),
        "loosening": (loose + minor)[:DIFF_MAX],
    }


def approve(  # noqa: PLR0913 (the approval options are keywords)
    tpl: Template,
    candidate_id: str,
    new_id: str,
    by: str,
    *,
    token_id: str | None = None,
    accept_loosening: bool = False,
) -> Version:
    """Turn a pending candidate into an approved version, in place.

    Args:
        tpl: The template that holds the candidate. It is modified.
        candidate_id: Id of the pending candidate.
        new_id: The id the approved version gets. It must not be in use.
        by: Name of the approver. It must not be blank.
        token_id: Id of the credential that approved (recorded as ``approval.tokenId``). The
            digest covers the version body without ``approval``, so it does not change it.
        accept_loosening: Required for a refresh whose profile loosens any budget (see
            `refresh_summary`).

    Returns:
        The approved version, with its ``approval`` block (by, [tokenId,] at, digest).

    Raises:
        TemplateError: Unknown or non-pending candidate, id in use, blank approver, or a
            refresh that changes the skeleton or drops the hardening profile (see
            `check_refresh`), or one that loosens a budget without ``accept_loosening``.
            An approved refresh records the replaced version under
            ``superseded`` (id and approval digest).
    """
    if not by.strip():
        raise TemplateError("approver name is required")
    versions = tpl.get("versions", [])
    for v in versions:
        if v["id"] == candidate_id:
            if v["status"] != "pending":
                raise TemplateError("only pending candidates can be approved")
            old = v.get("supersedes")
            if any(o["id"] == new_id for o in versions if o["id"] != old):
                raise TemplateError(f"version id already in use: {new_id}")
            if old is not None:  # a refresh: the new profile replaces the old version
                prev = check_refresh(versions, v)
                summary = refresh_summary(tpl, candidate_id) or {}
                if summary.get("loosens") and not accept_loosening:
                    n = summary["loosens"]
                    raise TemplateError(
                        f"the refresh loosens {n} budget(s): review the diff and accept the loosening"
                    )
                del v["supersedes"]
                v["superseded"] = {"id": prev["id"], "digest": prev.get("approval", {}).get("digest", "")}
                tpl["versions"] = versions = [o for o in versions if o["id"] != old]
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
