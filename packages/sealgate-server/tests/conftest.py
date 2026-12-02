# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Shared server test fixtures: synthetic corpus, an approved golden template, tokens and apps."""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sealgate.hardening.facts import reference_glyphs
from sealgate.matchers import load_library
from sealgate.settings import Settings
from sealgate.templates import TemplateStore, approve, learn, load_template
from sealgate.tools import fixtures
from sealgate.types import Template
from sealgate_server.config import ServerConfig
from server_helpers import write_tokens

EXAMPLE_TEMPLATE = Path(__file__).resolve().parents[3] / "examples" / "templates" / "inspection-report.yaml"
TRAIN_PER_LAYOUT = 10
GOLDEN_KEY = bytes(range(32))


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(scope="session")
def corpus_today() -> dt.date:
    return dt.date(2026, 12, 1)


@pytest.fixture(scope="session")
def corpus(tmp_path_factory: pytest.TempPathFactory, corpus_today: dt.date) -> Path:
    out = tmp_path_factory.mktemp("corpus")
    fixtures.build_corpus(out, today=corpus_today)
    return out


@pytest.fixture(scope="session")
def manifest(corpus: Path) -> list[dict[str, Any]]:
    return json.loads((corpus / "manifest.json").read_text())["fixtures"]


@pytest.fixture(scope="session")
def golden_key_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    p = tmp_path_factory.mktemp("key") / "profile.key"
    p.write_text(GOLDEN_KEY.hex())
    return p


@pytest.fixture(scope="session")
def golden_template(corpus: Path, manifest: list[dict[str, Any]], golden_key_file: Path) -> Template:
    """Learn from genuine training files of both layouts, then approve every candidate."""
    files: list[Path] = []
    for layout in ("v1", "v2"):
        ids = [e["id"] for e in manifest if e["cls"] == "genuine" and e["layout"] == layout]
        files += [corpus / i for i in ids[:TRAIN_PER_LAYOUT]]
    tpl = load_template(EXAMPLE_TEMPLATE, load_library())
    res = learn(
        [p.read_bytes() for p in files],
        template=tpl,
        template_id=tpl["id"],
        settings=Settings(profile_key_path=golden_key_file),
        reference_fonts={"/DejaVuSans": reference_glyphs(fixtures.find_font())},
    )
    tpl = res["template"]
    for n, cand in enumerate(res["added_candidates"], start=1):
        approve(tpl, cand, f"layout-{n}", "test-suite")
    return tpl


@pytest.fixture(scope="session")
def templates_dir(tmp_path_factory: pytest.TempPathFactory, golden_template: Template) -> Path:
    root = tmp_path_factory.mktemp("templates")
    TemplateStore(root, load_library()).put(golden_template)
    return root


@pytest.fixture
def tokens_file(tmp_path: Path) -> Path:
    return write_tokens(tmp_path / "tokens")


@pytest.fixture
def make_cfg(templates_dir: Path, golden_key_file: Path, tokens_file: Path) -> Callable[..., ServerConfig]:
    """ServerConfig for tests; keyword sections are merged over the defaults (``http={...}``)."""

    def build(**sections: dict[str, Any]) -> ServerConfig:
        data: dict[str, Any] = {
            "auth": {"tokens_file": str(tokens_file)},
            "engine": {"templates_dir": str(templates_dir), "profile_key_file": str(golden_key_file)},
        }
        for name, values in sections.items():
            data[name] = {**data.get(name, {}), **values}
        return ServerConfig.model_validate(data)

    return build


@pytest.fixture
def fixed_today(monkeypatch: pytest.MonkeyPatch, corpus_today: dt.date) -> dt.date:
    """Anchor the server's date rules to the corpus date."""
    monkeypatch.setattr("sealgate_server.routes_verify.today", lambda: corpus_today)
    return corpus_today
