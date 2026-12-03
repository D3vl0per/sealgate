# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Shared typed dictionaries."""

from typing import Any, Literal, NotRequired, TypedDict

Severity = Literal["INFO", "WARN", "QUARANTINE", "REJECT"]
Level = Literal["none", "warning", "critical"]


class Finding(TypedDict):
    """One result of one check. It names a code and a place, never a document value.

    Attributes:
        code: Finding code, see docs/findings.md.
        severity: ``INFO``, ``WARN``, ``QUARANTINE`` or ``REJECT``.
        check: The check that produced it, for example ``fields`` or ``hardening``.
        detail: Fixed wording, field names, counts. Never field values or document text.
    """

    code: str
    severity: Severity
    check: str
    detail: str


def finding(code: str, severity: Severity, check: str, detail: str = "") -> Finding:
    return {"code": code, "severity": severity, "check": check, "detail": detail}


class FieldRule(TypedDict, total=False):
    """One field of a template: a name, a rectangle and the rule keys (see the template format)."""

    name: str
    rect: list[float]
    required: bool
    matcher: str | dict[str, Any]
    pattern: str
    maxLength: int
    enum: list[str]
    hosts: list[str]
    maxAgeDays: int
    date: str
    expected: bool | dict[str, Any]
    scripts: list[str] | Literal["any"]
    mixedScripts: bool
    allowedScriptMixes: list[list[str]]
    joiners: bool


class Approval(TypedDict):
    by: str
    at: str
    digest: str
    tokenId: NotRequired[str]


class Superseded(TypedDict):
    """Lineage of an approved refresh: the replaced version's id and approval digest."""

    id: str
    digest: str


class Version(TypedDict, total=False):
    """A template version: "pending" candidates have no effect, "approved" ones carry a digest."""

    id: str
    status: Literal["pending", "approved"]
    skeletonSha256: str
    boilerplateSha256: str
    tlshReference: str
    sampleCount: int
    hardening: dict[str, Any]
    supersedes: str  # a pending refresh: approving it replaces this version
    superseded: Superseded  # an approved refresh: the version it replaced
    approval: Approval


class Template(TypedDict, total=False):
    """A template: fields, matchers, policy keys and layout versions."""

    id: str
    fields: list[FieldRule]
    matchers: dict[str, dict[str, Any]]
    matcherDefaults: dict[str, Any]
    description: str
    allowEncrypted: bool
    allowedRawKeywords: list[str]
    allowedRiskPaths: list[str]
    fieldChecks: bool
    pinSignerCerts: bool
    versions: list[Version]


class Signal(TypedDict):
    """Attack signal for a consuming service; see sealgate.signals.

    Attributes:
        level: ``critical``, ``warning`` or ``none``.
        handling: ``malware_analysis``, ``human_review``, ``caller_error`` or ``none``.
        categories: Attack classes the findings point to.
        codes: Finding codes behind the signal (INFO findings excluded).
        suggested: ``halt_releases``, ``watch_rate`` or ``none``.
    """

    level: Level
    handling: str
    categories: list[str]
    codes: list[str]
    suggested: str


RulesSource = Literal["store", "inline"]


class Expected(TypedDict, total=False):
    """What the caller expects of the document: its own request id and field values."""

    requestId: str | None
    fields: dict[str, str]


class Verdict(TypedDict, total=False):
    """The verdict contract (schemaVersion 1). Every key is set by the pipeline.

    It never holds field values or document text: only codes, field names, hashes,
    sizes, counts and template ids.
    """

    verdictId: str
    requestId: str | None
    status: Literal["PASS", "QUARANTINE", "REJECT"]
    templateId: str | None
    templateVersion: str | None
    sha256: str
    size: int
    skeletonSha256: str | None
    tlshDistance: int | None
    findings: list[Finding]
    signal: Signal
    rulesSource: RulesSource
    rulesDigest: str
    durationsMs: dict[str, float]
    sealgateVersion: str
    schemaVersion: int
