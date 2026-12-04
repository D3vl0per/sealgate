# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Template store and approval."""

from sealgate.templates.approval import POLICY_KEYS, add_candidates, approval_digest, approve, refresh_summary
from sealgate.templates.learn import LearnError, LearnResult, learn
from sealgate.templates.store import TemplateError, TemplateStore, load_template

__all__ = [
    "POLICY_KEYS",
    "LearnError",
    "LearnResult",
    "TemplateError",
    "TemplateStore",
    "add_candidates",
    "approval_digest",
    "approve",
    "learn",
    "load_template",
    "refresh_summary",
]
