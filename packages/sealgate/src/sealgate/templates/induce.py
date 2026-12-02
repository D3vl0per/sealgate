# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Template induction from genuine samples of one layout.

Each sample is parsed by the sandboxed worker (lines mode). Lines are clustered across
samples by page, baseline and horizontal overlap. A cluster with the same text in every
sample is boilerplate; one whose text differs is a field (required when present in every
sample, optional when present in at least ``OPTIONAL_COVERAGE`` of them). The result is a
draft template: field names, rects and suggested matchers. It never holds document text or
field values; error messages hold counts only.

Rects are grown into the free space around the observed values: up to the next glyph on the
same baseline (or the page's right margin), from just right of a label on the left, and up to
half the distance to neighbouring lines (at most half a line height). A grown rect never
contains a glyph origin of boilerplate or of another field in any sample.
"""

from __future__ import annotations

import os
import re
import unicodedata
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, TypedDict

from sealgate.canonical import sha256_json
from sealgate.matchers import MatcherLibrary, check, resolve
from sealgate.sandbox import SandboxError, run_worker
from sealgate.settings import SandboxLimits
from sealgate.types import FieldRule, Template

BASELINE_TOL = 2.0
OVERLAP_MIN = 0.5
OPTIONAL_COVERAGE = 0.2
PAD = 2.0
SAME_LINE_TOL = 2.0
EDGE_GAP = 1.0  # distance kept from a neighbouring glyph origin
GAP_EM = 0.5  # a label/value gap wider than this (about two spaces) splits without a colon
HALF_PITCH = 0.5  # vertical growth cap as a fraction of the field's line height
MATCHER_ORDER = (
    "date_iso",
    "date_dmy",
    "integer",
    "email",
    "phone_e164",
    "url",
    "alnum_id",
    "name_upper",
    "name",
    "place",
    "free_text",
)
MAX_PARALLEL = 4


# named in the mixed-layouts message; the server swaps it for its form field name
LARGEST_GROUP_HINT = "the largest-group option"


class InduceError(ValueError):
    """Induction failed.

    Attributes:
        code: One of ``too_few_samples``, ``mixed_layouts``, ``no_variable_regions``,
            ``unreadable_sample``.
    """

    def __init__(self, code: str, message: str) -> None:
        """Store the machine-readable code next to the message."""
        super().__init__(message)
        self.code = code


class FieldReport(TypedDict):
    """What induction found for one field: name, rect, sample coverage, matcher, required."""

    name: str
    rect: list[float]
    coverage: float
    matcher: str | None
    required: bool


class InduceResult(TypedDict):
    """Draft template, per-field report and the number of layout groups found."""

    template: Template
    report: list[FieldReport]
    groups: int


@dataclass
class _Line:
    sample: int
    page: int
    text: str
    x0: float
    x1: float
    base: float
    height: float
    size: float
    ox: list[float | None]
    ex: list[float | None]


@dataclass
class _Cluster:
    page: int
    base: float
    x0: float
    x1: float
    lines: dict[int, _Line] = field(default_factory=dict)

    def add(self, ln: _Line) -> None:
        self.lines[ln.sample] = ln
        self.x0 = min(self.x0, ln.x0)
        self.x1 = max(self.x1, ln.x1)


@dataclass
class _Label:
    page: int
    base: float
    x0: float
    x1: float
    last: float  # glyph origin of the label's last glyph
    slug: str


@dataclass
class _Field:
    cluster: int
    cut: int
    page: int
    base: float
    box: list[float]  # glyph-origin box of the variable part [x0, y0, x1, y1]
    height: float
    values: list[str]
    coverage: float


@dataclass(frozen=True)
class _Point:
    page: int
    x: float
    y: float
    owner: int  # cluster index of a field value, -1 for labels and other fixed text


@dataclass
class _Page:
    x0: float
    x1: float
    margin: float  # smallest left margin seen on the page


def _parse_one(data: bytes, limits: SandboxLimits) -> dict[str, Any]:
    """Worker facts; a sandbox failure (timeout, crash, limits) counts as an unreadable sample."""
    try:
        return run_worker(data, {"mode": "lines"}, limits)
    except SandboxError:
        return {"ok": False}


def _parse(samples: Sequence[bytes], limits: SandboxLimits) -> list[dict[str, Any]]:
    workers = max(1, min(MAX_PARALLEL, os.cpu_count() or 1, len(samples)))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(lambda d: _parse_one(d, limits), samples))
    for i, r in enumerate(results):
        if r.get("ok") is not True or not isinstance(r.get("lines"), list):
            raise InduceError("unreadable_sample", f"sample {i + 1} of {len(samples)} could not be parsed")
    return results


def _select_group(results: list[dict[str, Any]], largest_group: bool) -> tuple[list[int], int]:
    groups: dict[str, list[int]] = {}
    for i, r in enumerate(results):
        groups.setdefault(sha256_json(r["skeleton"]), []).append(i)
    ordered = sorted(groups.values(), key=len, reverse=True)
    if len(ordered) > 1 and not largest_group:
        sizes = ", ".join(str(len(g)) for g in ordered)
        raise InduceError(
            "mixed_layouts",
            f"samples form {len(ordered)} layout groups (sizes {sizes}); "
            f"induce each layout separately or keep the largest group with {LARGEST_GROUP_HINT}",
        )
    return ordered[0], len(ordered)


def _overlaps(a0: float, a1: float, b0: float, b1: float) -> bool:
    shorter = min(a1 - a0, b1 - b0)
    inter = min(a1, b1) - max(a0, b0)
    if shorter <= 0:
        return inter >= 0
    return inter > OVERLAP_MIN * shorter


def _cluster(lines: list[_Line]) -> list[_Cluster]:
    clusters: list[_Cluster] = []
    for ln in sorted(lines, key=lambda x: (x.sample, x.page, -x.base, x.x0)):
        for c in clusters:
            if (
                c.page == ln.page
                and ln.sample not in c.lines
                and abs(c.base - ln.base) <= BASELINE_TOL
                and _overlaps(c.x0, c.x1, ln.x0, ln.x1)
            ):
                c.add(ln)
                break
        else:
            c = _Cluster(ln.page, ln.base, ln.x0, ln.x1)
            c.add(ln)
            clusters.append(c)
    return clusters


def _visible_gap(ln: _Line, cut: int) -> bool:
    glyphs = list(zip(ln.text, ln.ox, ln.ex, strict=True))
    ends = [e for ch, _, e in glyphs[:cut] if e is not None and not ch.isspace()]
    starts = [o for ch, o, _ in glyphs[cut:] if o is not None and not ch.isspace()]
    return bool(ends and starts) and min(starts) - max(ends) > GAP_EM * max(ln.size, 1.0)


def _label_prefix(lines: list[_Line]) -> int:
    """Where a constant label ends and the value starts (0: no label on the line).

    The cut is the longest common prefix ending in whitespace whose text ends with ":"
    (label, colon, space) or that is followed by a visible gap in every sample. A bare colon
    ("https:", "12:") or a shared first word ("NORTH A", "NORTH B") does not split.
    """
    texts = [ln.text for ln in lines]
    common = os.path.commonprefix(texts)  # noqa: RUF071 (a character prefix is wanted)
    for i in range(len(common), 0, -1):
        if not common[i - 1].isspace():
            continue
        head = common[:i].rstrip()
        if head and (head.endswith(":") or all(_visible_gap(ln, i) for ln in lines)):
            return i
    return 0


def slug(text: str) -> str:
    """Lower-case ASCII slug of a label, words joined by underscores."""
    ascii_text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-z0-9]+", "_", ascii_text.lower()).strip("_")


def _origins(ln: _Line, start: int = 0, end: int | None = None) -> list[float]:
    return [x for x in ln.ox[start:end] if x is not None]


def _classify(clusters: list[_Cluster], n: int) -> tuple[list[_Label], list[_Field]]:
    labels: list[_Label] = []
    fields: list[_Field] = []
    for ci, c in enumerate(clusters):
        present = [c.lines[i] for i in sorted(c.lines)]
        coverage = len(present) / n
        texts = [ln.text for ln in present]
        first = present[0]
        if len(present) == n and len(set(texts)) == 1:
            labels.append(_Label(c.page, c.base, first.x0, first.x1, max(_origins(first)), slug(first.text)))
            continue
        if coverage < OPTIONAL_COVERAGE:
            continue
        cut = _label_prefix(present) if len(present) > 1 else 0
        if cut and _origins(first, 0, cut):
            xs = _origins(first, 0, cut)
            labels.append(_Label(c.page, c.base, min(xs), max(xs), max(xs), slug(first.text[:cut])))
        xs = [x for ln in present for x in _origins(ln, cut)]
        if not xs:
            continue
        ys = [ln.base for ln in present if _origins(ln, cut)]
        values = [re.sub(r"\s+", " ", ln.text[cut:]).strip() for ln in present]
        box = [min(xs), min(ys), max(xs), max(ys)]
        height = max(ln.height for ln in present)
        fields.append(_Field(ci, cut, c.page, c.base, box, height, values, coverage))
    return labels, fields


def _points(clusters: list[_Cluster], fields: list[_Field]) -> list[_Point]:
    """Every glyph origin of every sample; value glyphs are owned by their field cluster."""
    cuts = {f.cluster: f.cut for f in fields}
    out: list[_Point] = []
    for ci, c in enumerate(clusters):
        cut = cuts.get(ci)
        for ln in c.lines.values():
            for k, x in enumerate(ln.ox):
                if x is not None:
                    owner = ci if cut is not None and k >= cut else -1
                    out.append(_Point(c.page, x, ln.base, owner))
    return out


def _same_line(box: list[float], p: _Point) -> bool:
    return box[1] - BASELINE_TOL <= p.y <= box[3] + BASELINE_TOL


def _exclude(rect: list[float], box: list[float], others: list[_Point]) -> list[float]:
    """Shrink ``rect`` until it holds none of ``others``.

    It always keeps ``box`` (the observed value origins). A point inside ``box`` itself cannot
    be excluded and is left.
    """
    left, bottom, right, top = rect
    xmin, ymin, xmax, ymax = box
    changed = True
    while changed:
        changed = False
        for p in others:
            if not (left <= p.x <= right and bottom <= p.y <= top):
                continue
            if _same_line(box, p) and p.x < xmin:
                new = ("left", min(xmin, p.x + EDGE_GAP / 2))
            elif _same_line(box, p) and p.x > xmax:
                new = ("right", max(xmax, p.x - EDGE_GAP / 2))
            elif p.y > ymax:
                new = ("top", max(ymax, p.y - EDGE_GAP / 2))
            elif p.y < ymin:
                new = ("bottom", min(ymin, p.y + EDGE_GAP / 2))
            else:
                continue
            edge, v = new
            before = (left, bottom, right, top)
            if edge == "left":
                left = v
            elif edge == "right":
                right = v
            elif edge == "top":
                top = v
            else:
                bottom = v
            changed = changed or before != (left, bottom, right, top)
    return [left, bottom, right, top]


def _grow(f: _Field, points: list[_Point], page: _Page) -> list[float]:
    """The free-space rect around a field's observed glyph origins, [x0, y0, x1, y1].

    Left and right are symmetric: 1 pt short of the nearest fixed glyph origin on the same
    line, 3 pt short of another field's glyph, else the page margins (the smallest left
    margin seen, mirrored on the right).
    """
    xmin, ymin, xmax, ymax = f.box
    others = [p for p in points if p.page == f.page and p.owner != f.cluster]
    line = [p for p in others if _same_line(f.box, p)]
    left_of = [p for p in line if p.x < xmin]
    right_of = [p for p in line if p.x > xmax]
    if left_of:
        near = max(left_of, key=lambda p: p.x)
        left = near.x + EDGE_GAP + (PAD if near.owner != -1 else 0.0)
    else:
        left = page.x0 + page.margin
    if right_of:
        near = min(right_of, key=lambda p: p.x)
        right = near.x - EDGE_GAP - (PAD if near.owner != -1 else 0.0)
    else:
        right = page.x1 - page.margin
    left, right = min(left, xmin), max(right, xmax)
    cap = HALF_PITCH * f.height
    above = [p.y - ymax for p in others if p.y > ymax + BASELINE_TOL]
    below = [ymin - p.y for p in others if p.y < ymin - BASELINE_TOL]
    top = ymax + max(0.0, min(cap, min(above) / 2 - EDGE_GAP / 2) if above else cap)
    bottom = ymin - max(0.0, min(cap, min(below) / 2 - EDGE_GAP / 2) if below else cap)
    # never take in a foreign glyph origin of any sample
    return _exclude([left, bottom, right, top], f.box, others)


def _pages(results: list[dict[str, Any]], lines: list[_Line]) -> dict[int, _Page]:
    out: dict[int, _Page] = {}
    for r in results:
        for i, bbox in enumerate(r.get("pages") or []):
            out.setdefault(i, _Page(float(bbox[0]), float(bbox[2]), float("inf")))
    for ln in lines:
        pg = out.setdefault(ln.page, _Page(0.0, ln.x1, float("inf")))
        pg.margin = min(pg.margin, max(0.0, ln.x0 - pg.x0))
    return out


def _name(f: _Field, labels: list[_Label], fields: list[_Field]) -> str:
    """Slug of the nearest label on the same baseline to the left.

    Else the slug of the nearest line directly above when that line is a label. Empty when
    neither exists.
    """
    left = [
        lb
        for lb in labels
        if lb.page == f.page and abs(lb.base - f.base) <= SAME_LINE_TOL and lb.last < f.box[0] and lb.slug
    ]
    if left:
        return max(left, key=lambda lb: lb.last).slug
    fx0, fx1 = f.box[0], max(f.box[2], f.box[0] + 1)
    above: list[tuple[float, str]] = [
        (lb.base, lb.slug)
        for lb in labels
        if lb.page == f.page and lb.base > f.base + SAME_LINE_TOL and _overlaps(lb.x0, lb.x1, fx0, fx1)
    ]
    above += [
        (o.base, "")
        for o in fields
        if o.page == f.page
        and o.base > f.base + SAME_LINE_TOL
        and _overlaps(o.box[0], max(o.box[2], o.box[0] + 1), fx0, fx1)
    ]
    return min(above)[1] if above else ""


def _suggest(values: list[str], lib: MatcherLibrary) -> str | None:
    """First library matcher that accepts every observed value.

    Date-window reasons are ignored: a suggestion is about the format, not about the age of
    the samples.
    """
    observed = [v for v in values if v]
    if not observed:
        return None
    for m in MATCHER_ORDER:
        if m not in lib.matchers:
            continue
        rule = resolve({"name": "candidate", "matcher": m}, {}, lib)
        if all(not [r for r in check(rule, v) if r != "FIELD_DATE_RANGE"] for v in observed):
            return m
    return None


def induce(  # noqa: PLR0913
    samples: list[bytes],
    *,
    template_id: str,
    lib: MatcherLibrary,
    limits: SandboxLimits,
    min_samples: int = 3,
    largest_group: bool = False,
) -> InduceResult:
    """Draft a template from genuine samples of one layout. Raises InduceError."""
    if len(samples) < min_samples:
        raise InduceError("too_few_samples", f"{len(samples)} samples given, at least {min_samples} needed")
    results = _parse(samples, limits)
    members, n_groups = _select_group(results, largest_group)
    if len(members) < min_samples:
        raise InduceError(
            "too_few_samples",
            f"largest layout group has {len(members)} samples, at least {min_samples} needed",
        )
    lines = [
        _Line(
            sample=k,
            page=int(r["page"]),
            text=str(r["text"]),
            x0=float(r["x0"]),
            x1=float(r["x1"]),
            base=float(r["origin"][1]),
            height=float(r["y1"]) - float(r["y0"]),
            size=float(r.get("size") or 0.0),
            ox=list(r["ox"]),
            ex=list(r.get("ex") or [None] * len(r["ox"])),
        )
        for k, idx in enumerate(members)
        for r in results[idx]["lines"]
    ]
    clusters = _cluster(lines)
    labels, found = _classify(clusters, len(members))
    if not found:
        raise InduceError("no_variable_regions", f"no varying text in {len(members)} samples")
    found.sort(key=lambda f: (f.page, -f.base, f.box[0]))
    points = _points(clusters, found)
    pages = _pages([results[i] for i in members], lines)
    seen: dict[str, int] = {}
    tpl_fields: list[FieldRule] = []
    report: list[FieldReport] = []
    for n, f in enumerate(found, start=1):
        base = _name(f, labels, found) or f"field_{n}"
        seen[base] = seen.get(base, 0) + 1
        name = base if seen[base] == 1 else f"{base}_{seen[base]}"
        x0, y0, x1, y1 = _grow(f, points, pages[f.page])
        rect = [round(x0, 3), round(y0, 3), round(x1 - x0, 3), round(y1 - y0, 3)]
        matcher = _suggest(f.values, lib)
        required = f.coverage >= 1.0
        rule: FieldRule = {"name": name, "rect": rect, "required": required, "expected": False}
        if matcher is not None:
            rule["matcher"] = matcher
        tpl_fields.append(rule)
        report.append(
            {
                "name": name,
                "rect": rect,
                "coverage": round(f.coverage, 4),
                "matcher": matcher,
                "required": required,
            }
        )
    template: Template = {
        "id": template_id,
        "allowEncrypted": False,
        "allowedRawKeywords": [],
        "allowedRiskPaths": [],
        "fields": tpl_fields,
        "versions": [],
    }
    return {"template": template, "report": report, "groups": n_groups}
