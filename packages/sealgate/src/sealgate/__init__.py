# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""sealgate: check PDFs against learned layouts and report findings."""

from importlib.metadata import version

from sealgate.api import Engine, VerifyResult, verify
from sealgate.observer import Observer
from sealgate.settings import SandboxLimits, Settings
from sealgate.types import Expected, Finding, Signal, Template, Verdict

__version__: str = version("sealgate")

__all__ = [
    "Engine",
    "Expected",
    "Finding",
    "Observer",
    "SandboxLimits",
    "Settings",
    "Signal",
    "Template",
    "Verdict",
    "VerifyResult",
    "__version__",
    "verify",
]
