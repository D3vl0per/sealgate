# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
import copy
import datetime as dt
import json
from pathlib import Path

import pytest
from sealgate.api import Engine
from sealgate.hardening.facts import reference_glyphs
from sealgate.matchers import load_library
from sealgate.settings import Settings
from sealgate.templates import LearnError, TemplateStore, approve, learn, load_template
from sealgate.tools import fixtures

EXAMPLE_TEMPLATE = Path(__file__).resolve().parents[3] / "examples" / "templates" / "inspection-report.yaml"
N_KEEP = 5
BAD = [b"", b"not a pdf"]


def _genuine(corpus: Path, layout: str) -> list[bytes]:
    manifest = json.loads((corpus / "manifest.json").read_text())
    ids = [e["id"] for e in manifest["fixtures"] if e["cls"] == "genuine" and e["layout"] == layout]
    return [(corpus / i).read_bytes() for i in ids]


@pytest.fixture(scope="module")
def settings(golden_key_file: Path) -> Settings:
    return Settings(profile_key_path=golden_key_file)


@pytest.fixture(scope="module")
def refs() -> dict:
    return {"/DejaVuSans": reference_glyphs(fixtures.find_font())}


def test_learn_then_approve_then_verify_pass(
    corpus: Path, corpus_today: dt.date, settings: Settings, refs: dict
) -> None:
    v1 = _genuine(corpus, "v1")
    res = learn(v1[:20], template=None, template_id="learned", settings=settings, reference_fonts=refs)
    assert res["report"] and res["skipped"] == 0
    assert len(res["added_candidates"]) == 1
    tpl = res["template"]
    approve(tpl, res["added_candidates"][0], "layout-1", "test-suite")
    engine = Engine(TemplateStore(corpus / "_unused", load_library()), settings)
    for data in v1[20:30]:
        v = engine.verify(data, templates=[tpl], today=corpus_today)
        assert v["status"] == "PASS", v["findings"]


def test_learn_keeps_existing_fields(corpus: Path, settings: Settings, refs: dict) -> None:
    tpl = load_template(EXAMPLE_TEMPLATE, load_library())
    before = copy.deepcopy(tpl)
    res = learn(
        _genuine(corpus, "v1")[:N_KEEP],
        template=tpl,
        template_id="ignored",
        settings=settings,
        reference_fonts=refs,
    )
    assert tpl == before, "caller's template is not mutated"
    assert res["template"]["fields"] == before["fields"]
    assert res["report"] == []
    assert len(res["added_candidates"]) == 1
    cand = res["template"]["versions"][-1]
    assert cand["status"] == "pending" and cand["sampleCount"] == N_KEEP and cand["hardening"]


def test_learn_skips_bad_samples_and_needs_key(corpus: Path, settings: Settings) -> None:
    tpl = load_template(EXAMPLE_TEMPLATE, load_library())
    good = _genuine(corpus, "v1")[:3]
    res = learn([*good, *BAD], template=tpl, template_id="x", settings=settings, harden=False)
    assert res["skipped"] == len(BAD)
    assert "hardening" not in res["template"]["versions"][-1]
    with pytest.raises(LearnError):
        learn(good, template=tpl, template_id="x", settings=Settings())
