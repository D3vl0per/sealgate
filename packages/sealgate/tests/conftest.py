# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
import datetime as dt
import json
from pathlib import Path

import pytest
from sealgate.api import Engine
from sealgate.hardening.facts import reference_glyphs
from sealgate.matchers import load_library
from sealgate.settings import Settings
from sealgate.templates import TemplateStore, approve, learn, load_template
from sealgate.tools import fixtures
from sealgate.types import Template


@pytest.fixture(scope="session")
def corpus_today() -> dt.date:
    """Fixed anchor date for the corpus, independent of the wall clock."""
    return dt.date(2026, 12, 1)


@pytest.fixture(scope="session")
def corpus(tmp_path_factory: pytest.TempPathFactory, corpus_today: dt.date) -> Path:
    """The synthetic corpus, built once per test session."""
    out = tmp_path_factory.mktemp("corpus")
    fixtures.build_corpus(out, today=corpus_today)
    return out


# ---------------------------------------------------------------- golden templates
# Learn from the training files with sealgate.templates.learn, then approve every group.
EXAMPLE_TEMPLATE = Path(__file__).resolve().parents[3] / "examples" / "templates" / "inspection-report.yaml"
TRAIN_PER_LAYOUT = 10
GOLDEN_KEY = bytes(range(32))


def _training_files(corpus: Path) -> list[Path]:
    manifest = json.loads((corpus / "manifest.json").read_text())
    out: list[Path] = []
    for layout in ("v1", "v2"):
        ids = [e["id"] for e in manifest["fixtures"] if e["cls"] == "genuine" and e["layout"] == layout]
        out += [corpus / i for i in ids[:TRAIN_PER_LAYOUT]]
    return out


def build_golden_template(corpus: Path, key: bytes, key_file: Path) -> Template:
    tpl = load_template(EXAMPLE_TEMPLATE, load_library())
    res = learn(
        [p.read_bytes() for p in _training_files(corpus)],
        template=tpl,
        template_id=tpl["id"],
        settings=Settings(profile_key_path=key_file),
        reference_fonts={"/DejaVuSans": reference_glyphs(fixtures.find_font())},
    )
    assert res["skipped"] == 0
    added = res["added_candidates"]
    assert len(added) == len(("v1", "v2")), "one skeleton per layout"
    tpl = res["template"]
    for n, cand in enumerate(added, start=1):
        approve(tpl, cand, f"layout-{n}", "test-suite")
    return tpl


@pytest.fixture(scope="session")
def golden_key_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    p = tmp_path_factory.mktemp("key") / "profile.key"
    p.write_text(GOLDEN_KEY.hex())
    return p


@pytest.fixture(scope="session")
def golden_template(corpus: Path, golden_key_file: Path) -> Template:
    return build_golden_template(corpus, GOLDEN_KEY, golden_key_file)


@pytest.fixture(scope="session")
def golden_store(tmp_path_factory: pytest.TempPathFactory, golden_template: Template) -> TemplateStore:
    store = TemplateStore(tmp_path_factory.mktemp("templates"), load_library())
    store.put(golden_template)
    return store


@pytest.fixture(scope="session")
def golden_engine(golden_store: TemplateStore, golden_key_file: Path) -> Engine:
    return Engine(golden_store, Settings(profile_key_path=golden_key_file))
