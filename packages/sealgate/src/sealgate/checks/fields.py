# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Field rules, boilerplate and caller expectations.

Findings name the field only, never its value. Rules come from the matcher library and
the template (see sealgate.matchers).
"""

import datetime as dt
import re

from sealgate import matchers
from sealgate.canonical import sha256_text
from sealgate.matchers import MatcherLibrary
from sealgate.types import Expected, Finding, Template, Version, finding


def collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _field_rules(
    policy: Template, values: dict[str, str], lib: MatcherLibrary, today: dt.date | None
) -> tuple[dict[str, matchers.ResolvedRule], list[Finding]]:
    out: list[Finding] = []
    rules = {f["name"]: matchers.resolve(f, policy, lib) for f in policy.get("fields", [])}
    for f in policy.get("fields", []):
        name = f["name"]
        v = collapse(values.get(name, "") or "")
        if v == "":
            if f.get("required"):
                out.append(finding("FIELD_MISSING", "QUARANTINE", "fields", name))
            continue
        for reason in matchers.check(rules[name], v, today):
            code, _, why = reason.partition(":")
            out.append(finding(code, "QUARANTINE", "fields", f"{name} ({why})" if why else name))
    return rules, out


def _expectations(
    policy: Template, values: dict[str, str], expected: Expected, rules: dict[str, matchers.ResolvedRule]
) -> list[Finding]:
    out: list[Finding] = []
    supplied = expected.get("fields") or {}
    # mandatory for fields marked `expected`: without them a signer could put any
    # pattern-conforming text into those fields
    missing = [
        f["name"]
        for f in policy.get("fields", [])
        if f.get("expected") and (supplied.get(f["name"]) is None or not str(supplied[f["name"]]).strip())
    ]
    if missing:
        out.append(finding("EXPECTED_MISSING", "QUARANTINE", "fields", ",".join(missing)))
    for name, want in supplied.items():
        if want is None:
            continue  # reported as EXPECTED_MISSING above when the field is cross-checked
        rule = rules.get(name) or {"normalize": matchers.DEFAULT_NORMALIZE}
        if not matchers.same(rule, values.get(name, ""), want):
            out.append(finding("EXPECTED_MISMATCH", "QUARANTINE", "fields", name))
    return out


def check_fields(  # noqa: PLR0913
    policy: Template,
    field_texts: dict[str, str],
    boilerplate_text: str,
    *,
    expected: Expected,
    candidates: list[Version],
    lib: MatcherLibrary,
    today: dt.date | None = None,
) -> list[Finding]:
    """Field rules, boilerplate against `candidates` (the matched version, else every
    approved one) and caller expectations."""
    rules, out = _field_rules(policy, field_texts, lib, today)
    bp_sha = sha256_text(collapse(boilerplate_text))
    if not any(v.get("boilerplateSha256") == bp_sha for v in candidates):
        out.append(finding("BOILERPLATE_MISMATCH", "QUARANTINE", "fields"))
    out += _expectations(policy, field_texts, expected, rules)
    return out
