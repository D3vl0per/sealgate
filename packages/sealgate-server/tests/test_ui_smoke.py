# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Runs scripts/ui_smoke.py (real browser). Skipped when Playwright or Chromium is missing."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "ui_smoke.py"


@pytest.mark.slow
def test_ui_smoke() -> None:
    r = subprocess.run(  # noqa: S603
        [sys.executable, str(SCRIPT)], capture_output=True, text=True, timeout=120, check=False
    )
    if r.returncode == 77:
        pytest.skip(r.stdout.strip())
    assert r.returncode == 0, r.stdout
