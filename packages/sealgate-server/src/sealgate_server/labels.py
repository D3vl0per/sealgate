# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Closed label sets shared by Prometheus and OpenTelemetry. Anything unknown becomes ``other``.

No label is ever derived from a document, a filename, a field value or a parser message.
"""

from __future__ import annotations

from collections.abc import Collection
from typing import Protocol

from sealgate.signals import CODE_CATEGORY

OTHER = "other"
STATUSES = frozenset({"PASS", "QUARANTINE", "REJECT"})
SEVERITIES = frozenset({"INFO", "WARN", "QUARANTINE", "REJECT"})
LEVELS = frozenset({"none", "warning", "critical"})
CHECKS = frozenset({"intake", "tlsh", "sandbox", "rawscan", "fields", "hardening"})
CODES = frozenset(CODE_CATEGORY)
SANDBOX_REASONS = frozenset(
    {
        "timeout",
        "output_limit",
        "bad_output",
        "spawn_failed",
        "isolation_unavailable",
        "io_error",
        "cancelled",
        "exit",
    }
)


class HttpSink(Protocol):
    def http_done(self, route: str, status: int, token_id: str | None) -> None: ...


def pick(value: object, allowed: Collection[str]) -> str:
    return value if isinstance(value, str) and value in allowed else OTHER


def reason(detail: object) -> str:
    """Sandbox reason from a CHECK_ERROR detail; ``exit_<n>`` maps to ``exit``."""
    if isinstance(detail, str) and detail.startswith("exit_"):
        detail = "exit"
    return pick(detail, SANDBOX_REASONS)


def status_label(status: int) -> str:
    return str(status) if 100 <= status <= 599 else OTHER  # noqa: PLR2004


def sandbox_error_reason(finding: dict[str, object]) -> str | None:
    """The reason when this finding reports a sandbox failure, else None."""
    if finding.get("code") == "CHECK_ERROR" and finding.get("check") == "structure":
        return reason(finding.get("detail"))
    return None
