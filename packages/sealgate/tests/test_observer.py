# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""The optional observer hook: calls, isolation from the verdict, and a clean core import."""

import datetime as dt
import json
import logging
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from sealgate import observer
from sealgate.api import Engine
from sealgate.settings import Settings
from sealgate.templates import TemplateStore
from sealgate.types import Expected, Verdict


class Recorder:
    def __init__(self) -> None:
        self.checks: list[tuple[str, int, int]] = []
        self.verdicts: list[Verdict] = []

    def check_done(self, check: str, start_ns: int, end_ns: int) -> None:
        self.checks.append((check, start_ns, end_ns))

    def verdict(self, v: Verdict) -> None:
        self.verdicts.append(v)


class Broken:
    def check_done(self, check: str, start_ns: int, end_ns: int) -> None:
        raise RuntimeError("secret value 12345")

    def verdict(self, v: Verdict) -> None:
        raise RuntimeError("secret value 12345")


@pytest.fixture(scope="module")
def sample(corpus: Path) -> tuple[bytes, Expected]:
    manifest = json.loads((corpus / "manifest.json").read_text())
    e = next(e for e in manifest["fixtures"] if e["id"] == "genuine/v1_g12.pdf")
    expected: Expected = json.loads((corpus / e["expected_file"]).read_text())
    return (corpus / e["id"]).read_bytes(), expected


def _engine(store: TemplateStore, key: Path, *obs: Any) -> Engine:
    return Engine(store, Settings(profile_key_path=key), observers=obs)


def test_observer_exception_does_not_change_verdict(
    golden_store: TemplateStore,
    golden_key_file: Path,
    sample: tuple[bytes, Expected],
    corpus_today: dt.date,
    caplog: pytest.LogCaptureFixture,
) -> None:
    observer._reported.clear()
    data, expected = sample
    plain = _engine(golden_store, golden_key_file).verify(data, expected=expected, today=corpus_today)
    with caplog.at_level(logging.ERROR, logger="sealgate.observer"):
        v = _engine(golden_store, golden_key_file, Broken()).verify(
            data, expected=expected, today=corpus_today
        )
    assert v["status"] == plain["status"] == "PASS"
    assert v["findings"] == plain["findings"]
    msgs = [r.getMessage() for r in caplog.records]
    assert len(msgs) == 1  # once per observer type, not per call
    assert "12345" not in msgs[0]
    assert "Broken" in msgs[0]


def test_two_observers_both_called(
    golden_store: TemplateStore,
    golden_key_file: Path,
    sample: tuple[bytes, Expected],
    corpus_today: dt.date,
) -> None:
    a, b = Recorder(), Recorder()
    data, expected = sample
    # a failing observer in front must not stop the later ones
    v = _engine(golden_store, golden_key_file, Broken(), a, b).verify(
        data, expected=expected, today=corpus_today
    )
    for r in (a, b):
        assert r.verdicts == [v]
        names = [c for c, _, _ in r.checks]
        assert {"intake", "sandbox"} <= set(names)
        assert all(0 <= s <= e for _, s, e in r.checks)


def test_observer_sees_intake_reject(golden_store: TemplateStore, golden_key_file: Path) -> None:
    rec = Recorder()
    v = _engine(golden_store, golden_key_file, rec).verify(b"not a pdf")
    assert v["status"] == "REJECT"
    assert rec.verdicts == [v]
    assert [c for c, _, _ in rec.checks] == ["intake"]


def test_core_has_no_observability_imports() -> None:
    code = (
        "import sys, sealgate\n"
        "bad = [m for m in sys.modules if m.split('.')[0] in ('opentelemetry', 'prometheus_client')]\n"
        "print(bad)\n"
        "sys.exit(1 if bad else 0)\n"
    )
    r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=False)  # noqa: S603
    assert r.returncode == 0, r.stdout


def test_observer_gets_a_copy_of_the_verdict(
    golden_store: TemplateStore,
    golden_key_file: Path,
    sample: tuple[bytes, Expected],
    corpus_today: dt.date,
) -> None:
    class Mutator(Recorder):
        def verdict(self, v: Verdict) -> None:
            v["status"] = "REJECT"
            v["findings"].clear()

    data, expected = sample
    v = _engine(golden_store, golden_key_file, Mutator()).verify(data, expected=expected, today=corpus_today)
    assert v["status"] == "PASS"
    plain = _engine(golden_store, golden_key_file).verify(data, expected=expected, today=corpus_today)
    assert v["findings"] == plain["findings"]
