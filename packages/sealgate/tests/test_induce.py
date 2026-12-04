# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
import datetime as dt
import io
import json
import random
import re
from pathlib import Path
from typing import Any

import pytest
from sealgate.canonical import dumps
from sealgate.matchers import load_library
from sealgate.sandbox import SandboxError, run_worker
from sealgate.settings import SandboxLimits
from sealgate.templates import induce as induce_mod
from sealgate.templates.induce import InduceError, InduceResult, induce
from sealgate.templates.store import validate
from sealgate.tools import fixtures

N_SAMPLES = 10
LIB = load_library()


def _genuine(corpus: Path, layout: str, n: int = N_SAMPLES) -> list[bytes]:
    manifest = json.loads((corpus / "manifest.json").read_text())
    ids = [e["id"] for e in manifest["fixtures"] if e["cls"] == "genuine" and e["layout"] == layout]
    return [(corpus / i).read_bytes() for i in ids[:n]]


@pytest.fixture(scope="module")
def v1_result(corpus: Path) -> InduceResult:
    return induce(_genuine(corpus, "v1"), template_id="induced", lib=LIB, limits=SandboxLimits())


def _inside(rect: list[float], x: float, y: float) -> bool:
    rx, ry, rw, rh = rect
    return rx <= x <= rx + rw and ry <= y <= ry + rh


def _draw_position(name: str) -> tuple[float, float]:
    # draw_template draws each value at (x, y)
    _, _, x, y = next(f for f in fixtures.FIELDS if f[0] == name)
    return x, y


# Induced name -> generator name. The generator's constant "result" value is boilerplate;
# the other fields are induced under the slug of their label ("Inspected on:", "Site:").
VARYING = {
    "report_no": "report_no",
    "inspected_on": "inspection_date",
    "site": "site_code",
    "asset_tag": "asset_tag",
    "inspector": "inspector",
}


def test_induce_finds_all_variable_fields(v1_result: InduceResult) -> None:
    tpl = v1_result["template"]
    names = [f["name"] for f in tpl["fields"]]
    assert sorted(names) == sorted(VARYING)
    assert len(v1_result["report"]) == len(VARYING)
    assert v1_result["groups"] == 1
    for f in tpl["fields"]:
        x, y = _draw_position(VARYING[f["name"]])
        assert _inside(f["rect"], x, y), f["name"]
        assert f["required"] is True
        assert f["expected"] is False
    # the constant result value is not a field
    sx, sy = _draw_position("result")
    assert not any(_inside(f["rect"], sx, sy) for f in tpl["fields"])
    assert tpl["versions"] == []
    validate(tpl, LIB)


def test_suggested_matchers(v1_result: InduceResult) -> None:
    by_name = {r["name"]: r["matcher"] for r in v1_result["report"]}
    assert by_name["inspected_on"] == "date_iso"
    assert by_name["inspector"] == "name_upper"
    assert by_name["report_no"] == "alnum_id"
    fields = {f["name"]: f for f in v1_result["template"]["fields"]}
    assert fields["inspected_on"].get("matcher") == "date_iso"


def test_single_sample_errors(corpus: Path) -> None:
    with pytest.raises(InduceError) as ei:
        induce(_genuine(corpus, "v1", 1), template_id="induced", lib=LIB, limits=SandboxLimits())
    assert ei.value.code == "too_few_samples"


def test_mixed_layouts_errors(corpus: Path) -> None:
    samples = _genuine(corpus, "v1", 4) + _genuine(corpus, "v2", 3)
    with pytest.raises(InduceError) as ei:
        induce(samples, template_id="induced", lib=LIB, limits=SandboxLimits())
    assert ei.value.code == "mixed_layouts"
    assert (
        "sizes 4, 3" in str(ei.value)
        and "largest-group option" in str(ei.value)
        and "--" not in str(ei.value)  # the same text is shown by the CLI and the API
    )
    res = induce(samples, template_id="induced", lib=LIB, limits=SandboxLimits(), largest_group=True)
    assert res["groups"] == len(("v1", "v2"))
    assert len(res["template"]["fields"]) == len(VARYING)


def _optional_samples(corpus_today: dt.date, n: int = 6) -> list[bytes]:
    """v1 samples where asset_tag is drawn in half of the files only."""
    rng = random.Random(7)  # noqa: S311 (test data)
    out = []
    for i in range(n):
        vals = fixtures.genuine_values(rng, corpus_today)
        if i % 2:
            vals["asset_tag"] = ""
        out.append(fixtures.draw_template(vals))
    return out


def test_optional_field(corpus_today: dt.date) -> None:
    res = induce(_optional_samples(corpus_today), template_id="induced", lib=LIB, limits=SandboxLimits())
    rep = {r["name"]: r for r in res["report"]}
    assert rep["asset_tag"]["required"] is False
    assert rep["asset_tag"]["coverage"] == pytest.approx(0.5)
    assert rep["inspector"]["required"] is True
    assert rep["inspector"]["coverage"] == 1.0
    fields = {f["name"]: f for f in res["template"]["fields"]}
    assert fields["asset_tag"]["required"] is False
    validate(res["template"], LIB)


def test_report_contains_no_values(corpus: Path, v1_result: InduceResult) -> None:
    text = dumps({"template": v1_result["template"], "report": v1_result["report"]})
    manifest = json.loads((corpus / "manifest.json").read_text())
    values: set[str] = set()
    for e in manifest["fixtures"]:
        if e["cls"] == "genuine" and e["layout"] == "v1":
            exp = json.loads((corpus / e["expected_file"]).read_text())
            values |= set(exp["fields"].values())
    for data in _genuine(corpus, "v1"):
        res = run_worker(data, {"mode": "lines"}, SandboxLimits())
        values |= {ln["text"].strip() for ln in res["lines"]}
    values |= {label for _, label, _, _ in fixtures.FIELDS}
    values |= set(fixtures.BOILER) | {fixtures.RESULT_OK}
    assert values
    for v in values:
        assert v not in text, "document text leaked into the induced template or report"
    assert "enum" not in text


def test_no_variable_regions(corpus: Path) -> None:
    same = _genuine(corpus, "v1", 1) * 3
    with pytest.raises(InduceError) as ei:
        induce(same, template_id="induced", lib=LIB, limits=SandboxLimits())
    assert ei.value.code == "no_variable_regions"


def test_lines_mode(corpus: Path) -> None:
    res: dict[str, Any] = run_worker(_genuine(corpus, "v1", 1)[0], {"mode": "lines"}, SandboxLimits())
    assert res["ok"] is True
    assert res["skeleton"]["alg"] == "skeleton-v2"
    labels = [ln for ln in res["lines"] if ln["text"].strip() == "Inspector:"]
    assert len(labels) == 1
    ln = labels[0]
    assert ln["page"] == 0
    x0, y0, x1, y1 = ln["origin"]
    _, _, _, row_y = next(f for f in fixtures.FIELDS if f[0] == "inspector")
    assert x0 == pytest.approx(fixtures.LABEL_X[0]) and y0 == y1 == pytest.approx(row_y)
    assert ln["x0"] <= x0 <= x1 <= ln["x1"]
    assert len(ln["ox"]) == len(ln["text"])


def _inline_samples(n: int = 4) -> list[bytes]:
    """Label and value on one line, a value without any label, and a repeated label."""
    canvas = fixtures._canvas_mod()
    out = []
    for i in range(n):
        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=(600, 800), invariant=1)
        c.setFont("DejaVuSans", 12)
        c.drawString(50, 700, f"Code: X{i}{i}{i}")
        c.drawString(50, 600, "Amount")
        c.drawString(50, 580, f"{100 + i}")
        c.drawString(300, 600, "Amount")
        c.drawString(300, 580, f"{200 + i}")
        c.drawString(50, 400, f"1{i}/0{i + 1}/2020")
        c.showPage()
        c.save()
        out.append(buf.getvalue())
    return out


def test_inline_label_split_and_naming() -> None:
    res = induce(_inline_samples(), template_id="induced", lib=LIB, limits=SandboxLimits())
    rep = {r["name"]: r for r in res["report"]}
    assert set(rep) == {"code", "amount", "amount_2", "field_4"}
    assert rep["code"]["matcher"] == "alnum_id"
    assert rep["code"]["rect"][0] > 50 + 20  # the value tail only, not the label
    assert rep["amount"]["matcher"] == "integer"
    assert rep["field_4"]["matcher"] == "date_dmy"


# ---------------------------------------------------------------- held-out round trip
ASSET_RE = re.compile(r"AT-[0-9]{6}")
DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def _collapse(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _extract(data: bytes, rects: list[dict[str, Any]]) -> tuple[dict[str, str], str]:
    res = run_worker(data, {"fields": rects}, SandboxLimits())
    assert res["ok"] is True
    return {k: _collapse(v) for k, v in res["fieldTexts"].items()}, _collapse(res["boilerplateText"])


def _rects(res: InduceResult) -> list[dict[str, Any]]:
    return [{"name": f["name"], "rect": f["rect"]} for f in res["template"]["fields"]]


def _v1_entries(corpus: Path) -> list[dict[str, Any]]:
    manifest = json.loads((corpus / "manifest.json").read_text())
    return [e for e in manifest["fixtures"] if e["cls"] == "genuine" and e["layout"] == "v1"]


def _assert_values(texts: dict[str, str], expected: dict[str, str], where: str) -> None:
    for name, gen in VARYING.items():
        if gen in expected:
            assert texts[name] == expected[gen], f"{where}: {name}"
    assert ASSET_RE.fullmatch(texts["asset_tag"]), f"{where}: asset_tag"
    assert DATE_RE.fullmatch(texts["inspected_on"]), f"{where}: inspected_on"


@pytest.mark.parametrize("window", [(0, 10), (5, 15), (10, 20), (20, 30)])
def test_held_out_round_trip(corpus: Path, window: tuple[int, int]) -> None:
    entries = _v1_entries(corpus)
    lo, hi = window
    train = entries[lo:hi]
    held = entries[:lo] + entries[hi:]
    res = induce(
        [(corpus / e["id"]).read_bytes() for e in train],
        template_id="induced",
        lib=LIB,
        limits=SandboxLimits(),
    )
    rects = _rects(res)
    _, boiler = _extract((corpus / train[0]["id"]).read_bytes(), rects)
    assert fixtures.RESULT_OK in boiler
    for e in held:
        texts, b = _extract((corpus / e["id"]).read_bytes(), rects)
        assert b == boiler, f"{e['id']}: boilerplate changed"
        expected = json.loads((corpus / e["expected_file"]).read_text())["fields"]
        _assert_values(texts, expected, e["id"])


def test_longest_value_fits(corpus_today: dt.date) -> None:
    longest_name = max(fixtures.NAMES, key=len)
    longest_site = max(fixtures.SITES, key=len)
    names = [n for n in fixtures.NAMES if n != longest_name]
    sites = [p for p in fixtures.SITES if p != longest_site]
    rng = random.Random(11)  # noqa: S311 (test data)

    def sample(name: str, site: str) -> tuple[bytes, dict[str, str]]:
        vals = fixtures.genuine_values(rng, corpus_today, inspector=name)
        vals["site_code"] = site + vals["site_code"][-3:]
        return fixtures.draw_template(vals), vals

    train = [sample(rng.choice(names), rng.choice(sites))[0] for _ in range(8)]
    res = induce(train, template_id="induced", lib=LIB, limits=SandboxLimits())
    rects = _rects(res)
    _, boiler = _extract(train[0], rects)
    data, vals = sample(longest_name, longest_site)
    texts, b = _extract(data, rects)
    assert b == boiler
    _assert_values(texts, vals, "longest")


# ---------------------------------------------------------------- label split (rule 4)
def _doc(rows: list[tuple[float, float, str]]) -> bytes:
    canvas = fixtures._canvas_mod()
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(600, 800), invariant=1)
    c.setFont("DejaVuSans", 12)
    for x, y, text in rows:
        c.drawString(x, y, text)
    c.showPage()
    c.save()
    return buf.getvalue()


@pytest.mark.parametrize(
    "values",
    [
        ["https://a.example", "https://b.example", "https://c.example"],
        ["12:30", "12:45", "12:50"],
        ["NORTH A", "NORTH B", "NORTH C"],
    ],
)
def test_no_split_without_label(values: list[str]) -> None:
    samples = [_doc([(50, 700, "Header"), (50, 500, v)]) for v in values]
    res = induce(samples, template_id="induced", lib=LIB, limits=SandboxLimits())
    assert [r["name"] for r in res["report"]] == ["header"]  # named from the line above
    rect = res["report"][0]["rect"]
    assert _inside(rect, 50, 500), "the whole line is the field"
    for v in values:
        texts, _ = _extract(_doc([(50, 700, "Header"), (50, 500, v)]), _rects(res))
        assert texts["header"] == v


def test_split_at_visible_gap() -> None:
    samples = [_doc([(50, 500, f"Ref       X{i}{i}")]) for i in range(3)]
    res = induce(samples, template_id="induced", lib=LIB, limits=SandboxLimits())
    assert [r["name"] for r in res["report"]] == ["ref"]
    assert not _inside(res["report"][0]["rect"], 50, 500)


# ---------------------------------------------------------------- right-aligned values
def _right_doc(value: str, label: str | None) -> bytes:
    canvas = fixtures._canvas_mod()
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(600, 800), invariant=1)
    c.setFont("DejaVuSans", 12)
    c.drawString(50, 700, "Header")
    if label is not None:
        c.drawString(50, 650, label)
    c.drawRightString(500, 650, value)
    c.showPage()
    c.save()
    return buf.getvalue()


@pytest.mark.parametrize("label", ["Total", None])
def test_right_aligned_value_grows_left(label: str | None) -> None:
    train = [_right_doc(v, label) for v in ("12.00", "7.50", "130.25")]
    res = induce(train, template_id="induced", lib=LIB, limits=SandboxLimits())
    assert len(res["report"]) == 1
    rects = _rects(res)
    name = rects[0]["name"]
    _, boiler = _extract(train[0], rects)
    texts, b = _extract(_right_doc("123456.78", label), rects)
    assert texts[name] == "123456.78"
    assert b == boiler


def _pt(x: float, y: float, owner: int = -1) -> induce_mod._Point:
    return induce_mod._Point(0, x, y, owner)


def test_exclude_shrinks_every_side_and_keeps_the_values() -> None:
    box = [100.0, 500.0, 150.0, 501.0]
    rect = [0.0, 480.0, 300.0, 520.0]
    pts = [
        _pt(90, 500),  # same line, left
        _pt(200, 501),  # same line, right
        _pt(120, 510),  # above
        _pt(120, 490),  # below
        _pt(120, 500.5),  # inside the observed values: cannot be excluded
        _pt(400, 500),  # outside the rect
    ]
    left, bottom, right, top = induce_mod._exclude(rect, box, pts)
    assert 90 < left <= 100 and 150 <= right < 200
    assert 501 <= top < 510 and 490 < bottom <= 500
    for p in pts[:4]:
        assert not (left <= p.x <= right and bottom <= p.y <= top)


def test_exclude_clamps_to_observed_box() -> None:
    box = [100.0, 500.0, 150.0, 501.0]
    # a point just above the observed baseline range and off the same-line band edge
    left, bottom, right, top = induce_mod._exclude([0.0, 480.0, 300.0, 520.0], box, [_pt(160, 503.2)])
    assert top >= box[3] and bottom <= box[1] and left <= box[0] and right >= box[2]
    # a point in the same-line band but close to the values keeps the values covered
    left, _, right, _ = induce_mod._exclude([0.0, 480.0, 300.0, 520.0], box, [_pt(150.2, 500)])
    assert right >= box[2]


def test_grow_mirrors_edges() -> None:
    f = induce_mod._Field(
        cluster=1, cut=0, page=0, base=500, box=[100, 500, 150, 500], height=14, values=[], coverage=1.0
    )
    page = induce_mod._Page(0, 600, 50)
    # nothing around: page margins on both sides, half a line height up and down
    assert induce_mod._grow(f, [], page) == [50, 493, 550, 507]
    # fixed glyph left, other field's glyph right
    rect = induce_mod._grow(f, [_pt(60, 500), _pt(200, 500, owner=2)], page)
    assert rect[0] == 61 and rect[2] == 200 - 3
    # other field's glyph left, fixed glyph right
    rect = induce_mod._grow(f, [_pt(60, 500, owner=2), _pt(200, 500)], page)
    assert rect[0] == 63 and rect[2] == 199


def test_sandbox_failure_is_unreadable_sample(corpus: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*a: Any, **k: Any) -> Any:
        raise SandboxError("worker timed out")

    monkeypatch.setattr(induce_mod, "run_worker", fail)
    with pytest.raises(InduceError) as ei:
        induce(_genuine(corpus, "v1", 3), template_id="induced", lib=LIB, limits=SandboxLimits())
    assert ei.value.code == "unreadable_sample"
