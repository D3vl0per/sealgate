# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Hypothesis properties over the structure-aware mutators (run by hand, never by ``make test``).

``uv run --group fuzz pytest fuzz/test_fuzz_properties.py --hypothesis-seed=20261202``

A failing property is a finding: Hypothesis shrinks the choices and prints the falsifying
example (mutator, sizes, verdict codes; no document values). The file sits outside
``testpaths``, so the regular suite and CI never collect it.
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pikepdf
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from hypothesis.database import DirectoryBasedExampleDatabase

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mutators as M
import oracles as O
import seeds as S

settings.register_profile(
    "fuzz",
    max_examples=30,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much, HealthCheck.data_too_large],
    database=DirectoryBasedExampleDatabase(str(S.REPO / ".fuzz_out" / "hypothesis")),
)
settings.load_profile("fuzz")


@pytest.fixture(scope="module")
def seedset() -> S.SeedSet:
    return S.build()


@pytest.fixture(scope="module")
def runner(seedset: S.SeedSet) -> O.Runner:
    return O.Runner(seedset, observatory=True)


def _ctx(seedset: S.SeedSet, data: st.DataObject, corpora: list[str] | None = None):
    corpus = data.draw(st.sampled_from(corpora or list(S.CORPORA)), label="corpus")
    doc = data.draw(st.sampled_from(seedset.corpora[corpus].holdout), label="doc")
    return corpus, doc, M.make_ctx(corpus, doc.data, seedset.signer_key_pem, seedset.signer_cert_pem)


def _assert_clean(runner: O.Runner, corpus: str, doc: S.Doc, m: M.Mutant | None) -> None:
    if m is None:
        return
    out = runner.check(corpus, doc, m.data, m.meta)
    assert not out.violations, (
        f"{corpus} {m.meta.cls} {m.meta.params}: {out.status}/{out.handling} {out.codes} "
        f"{[(v.severity, v.oracle, sorted(v.gap), v.detail) for v in out.violations]}"
    )


# ---------------------------------------------------------------- harness self-checks
@pytest.mark.parametrize("corpus", ["v1-unsigned", "v2-objstm-xref", "v1-signed-cms"])
def test_surgery_keeps_qpdf_clean(seedset: S.SeedSet, corpus: str) -> None:
    """A comment inserted by ``rebuild`` leaves every offset valid (qpdf has no warning)."""
    data = seedset.corpora[corpus].holdout[0].data
    for where, sites in M.comment_sites(data).items():
        for pos in sites[:3]:
            new = M.rebuild(data, [M.Edit(pos, pos, b"% surgery check\n")])
            with pikepdf.open(io.BytesIO(new)) as pdf:
                assert pdf.get_warnings() == [], where


def test_genuine_holdouts_pass(seedset: S.SeedSet, runner: O.Runner) -> None:
    """Control: every held-out genuine document passes its own learned template."""
    bad = []
    for name, c in seedset.corpora.items():
        for d in c.holdout:
            v, _, _ = runner.verify(name, d.data, d)
            if v["status"] != "PASS":
                bad.append((name, v["status"], sorted({f["code"] for f in v["findings"]})))
    assert not bad


def test_learning_invariant(seedset: S.SeedSet) -> None:
    """Oracle 6: signed corpora learn signatures.count == [1] (also with /Kids nesting)."""
    assert {n: c.learn_findings for n, c in seedset.corpora.items() if c.learn_findings} == {}


# ---------------------------------------------------------------- oracles 1 to 4 per family
@pytest.mark.parametrize("family", sorted(M.FAMILIES))
@given(data=st.data())
def test_family_oracles(seedset: S.SeedSet, runner: O.Runner, family: str, data: st.DataObject) -> None:
    corpus, doc, ctx = _ctx(seedset, data)
    m = M.mutate(ctx, M.HypothesisDraw(data), ops=M.FAMILIES[family], m6_percent=0)
    _assert_clean(runner, corpus, doc, m)


@given(data=st.data())
def test_m6_no_signal_downgrade(seedset: S.SeedSet, runner: O.Runner, data: st.DataObject) -> None:
    """M6: a benign skeleton change must not lower the handling of a tamper signal."""
    corpus, doc, ctx = _ctx(seedset, data)
    m = M.mutate(ctx, M.HypothesisDraw(data), m6_percent=100)
    _assert_clean(runner, corpus, doc, m)


@given(data=st.data())
def test_containers_v2(seedset: S.SeedSet, runner: O.Runner, data: st.DataObject) -> None:
    """Object and cross-reference streams get the stream discipline (F1, R2, R3 classes)."""
    ops = [M.m1_flate_tail, M.m1_flate_padding, M.m1_inflate, M.m1_xref_stream_tail,
           M.m7_shadow_objstm_number, M.m7_objstm_extra_object, M.m7_hex_whitespace]  # fmt: skip
    corpus, doc, ctx = _ctx(seedset, data, ["v2-objstm-xref"])
    m = M.mutate(ctx, M.HypothesisDraw(data), ops=ops, m6_percent=0)
    _assert_clean(runner, corpus, doc, m)
