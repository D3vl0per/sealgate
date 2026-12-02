# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Mutation tool: every attack mutation must be detected against a learned template."""

import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest
from sealgate.api import Engine
from sealgate.tools.mutate import MUTATIONS, mutate

CONTROL = "control_resave"


@pytest.fixture(scope="module")
def held_out_entry(corpus: Path) -> dict[str, Any]:
    """A v1 genuine file the golden template was not trained on."""
    manifest = json.loads((corpus / "manifest.json").read_text())
    return [e for e in manifest["fixtures"] if e["cls"] == "genuine" and e["layout"] == "v1"][-1]


@pytest.fixture(scope="module")
def held_out(corpus: Path, held_out_entry: dict[str, Any]) -> bytes:
    return (corpus / held_out_entry["id"]).read_bytes()


@pytest.fixture(scope="module")
def expected(corpus: Path, held_out_entry: dict[str, Any]) -> Any:
    """The caller's requested data for the base file (mandatory cross-check)."""
    return json.loads((corpus / held_out_entry["expected_file"]).read_text())


@pytest.fixture(scope="module")
def mutated(held_out: bytes) -> dict[str, bytes]:
    return dict(mutate(held_out))


def test_registry_shape() -> None:
    assert CONTROL in MUTATIONS
    for name, m in MUTATIONS.items():
        assert m.name == name
        assert m.description
        assert name.replace("_", "").isalnum()
        assert name == name.lower()


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_every_mutation_is_detected(
    name: str, mutated: dict[str, bytes], golden_engine: Engine, corpus_today: dt.date, expected: Any
) -> None:
    v = golden_engine.verify(mutated[name], expected=expected, today=corpus_today)
    if name == CONTROL:
        assert v["status"] == "PASS", v["findings"]
    else:
        assert v["status"] != "PASS", name


def test_baseline_is_genuine(
    held_out: bytes, golden_engine: Engine, corpus_today: dt.date, expected: Any
) -> None:
    assert golden_engine.verify(held_out, expected=expected, today=corpus_today)["status"] == "PASS"


def test_mutations_are_deterministic(held_out: bytes) -> None:
    first = {n: b for n, b in mutate(held_out)}
    second = {n: b for n, b in mutate(held_out)}
    assert first == second


def test_mutations_change_bytes(held_out: bytes, mutated: dict[str, bytes]) -> None:
    for name, data in mutated.items():
        if name != CONTROL:
            assert data != held_out, name


def test_names_filter_and_unknown(held_out: bytes) -> None:
    got = [n for n, _ in mutate(held_out, ["truncated", CONTROL])]
    assert got == ["truncated", CONTROL]
    with pytest.raises(KeyError) as exc:
        list(mutate(held_out, ["nope"]))
    assert "truncated" in str(exc.value)
