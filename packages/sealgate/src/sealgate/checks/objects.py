# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Structure findings from the sandboxed worker's facts (parse result, risky keys, objects).

Details carry fixed wording, key paths, token names and counts only: parser messages can
quote document bytes, so they never reach a finding.
"""

from collections.abc import Collection
from typing import Any

from sealgate.signals import WORKER_CHECK
from sealgate.types import Finding, finding

REPAIR_MARKERS = ("damaged", "reconstruct", "xref not found", "recover", "invalid xref", "bad xref")


def parse_error(facts: dict[str, Any]) -> list[Finding]:
    """PARSE_ERROR when the worker could not parse the document (reason is an exception name)."""
    if facts.get("ok"):
        return []
    return [finding("PARSE_ERROR", "QUARANTINE", WORKER_CHECK, str(facts.get("reason", "")))]


def structure(facts: dict[str, Any], allowed_risk: Collection[str], allow_encrypted: bool) -> list[Finding]:
    out = [
        finding("RISK_KEY", "QUARANTINE", "structure", r) for r in facts["riskPaths"] if r not in allowed_risk
    ]
    if facts["encrypted"] and not allow_encrypted:
        out.append(finding("ENCRYPTED", "QUARANTINE", "structure"))
    warnings = facts.get("parserWarnings", [])
    repairs = [w for w in warnings if any(k in w.lower() for k in REPAIR_MARKERS)]
    if repairs:
        out.append(
            finding(
                "PARSER_REPAIR",
                "QUARANTINE",
                "structure",
                f"{len(repairs)} repair warning type(s) (xref/structure reconstructed)",
            )
        )
    return out


def object_keywords(facts: dict[str, Any], allowed_raw: Collection[str]) -> list[Finding]:
    """Risky names found at object level (also inside object streams) by the worker."""
    bad = [t for t in facts.get("objectTokens", []) if t not in allowed_raw]
    if bad:
        return [finding("OBJECT_KEYWORD", "QUARANTINE", "structure", "tokens=" + ",".join(bad))]
    return []
