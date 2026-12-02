# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
# ruff: noqa: PLR0912, PLR0915, PLR2004, B007
"""Hardening checks (parent side): compare worker facts with the learned profile.

The profile is learned by `learn` from approved sample documents, stored inside the
template version, and therefore covered by the approval digest. Checks only run when the
document matched an approved version that carries a profile.

Codes (all QUARANTINE):
  EOF_COUNT, TAIL_MISMATCH                      bytes outside the last revision
  SIG_COUNT, SIG_COVERAGE, SIG_SLOT, SIG_PADDING, SIG_CMS
                                                 the unsigned signature container
  RESOURCE_UNKNOWN, RESOURCE_COUNT, IMAGE_PROFILE embedded streams
  FONT_GLYPH, FONT_TABLES, FONT_ERROR            TrueType font programs
  CONTENT_OPS, CONTENT_SIZE, CONTENT_LAYOUT      page and form content
  CONTENT_SEQUENCE, CONTENT_OPERANDS             page instruction template (sequence, pinned operands)
  FLATE_TRAILING                                 bytes after the end of a stream's zlib data
  FLATE_PADDING                                  compressed far larger than the data needs (padding blocks)
  FILE_SIZE, OBJECT_BUDGET, UNREFERENCED_OBJECT  whole-file accounting: size, every object's kind,
                                                 count and written size, objects nothing references
  GLYPH_MAPPING                                  a glyph shape mapped to another character than in the
                                                 approved samples (drawn text differs from extracted text)
  PARSER_REPAIR                                  a qpdf warning the approved samples never produced
  SIG_MISSING                                    fewer signature values than every approved version
                                                 expects; runs even when the layout is unknown
  HARDENING_ERROR                                facts could not be collected (fail closed)
"""

import copy
import hashlib
import hmac
from collections import Counter
from pathlib import Path
from typing import Any

from sealgate.checks.intake import eof_positions
from sealgate.types import Finding, finding

HARDENING_CODES = {
    "EOF_COUNT",
    "TAIL_MISMATCH",
    "SIG_COUNT",
    "SIG_COVERAGE",
    "SIG_SLOT",
    "SIG_PADDING",
    "SIG_CMS",
    "RESOURCE_UNKNOWN",
    "RESOURCE_COUNT",
    "IMAGE_PROFILE",
    "FONT_GLYPH",
    "FONT_TABLES",
    "FONT_ERROR",
    "CONTENT_OPS",
    "CONTENT_SIZE",
    "CONTENT_LAYOUT",
    "CONTENT_SEQUENCE",
    "CONTENT_OPERANDS",
    "SIG_MISSING",
    "HARDENING_ERROR",
    "FLATE_TRAILING",
    "PARSER_REPAIR",
    "FILE_SIZE",
    "OBJECT_BUDGET",
    "UNREFERENCED_OBJECT",
    "FLATE_PADDING",
    "GLYPH_MAPPING",
}
BUDGET = 1.5  # size headroom over the largest baseline value for variable resources
CHECKED_KINDS = (
    "image",
    "form",
    "metadata",
    "font",
    "font-other",
    "cmap",
    "cidmap",
    "other",
)  # "container": accounting
MIN_PIN = 5  # font tables are pinned only when learned from at least this many samples


# ---------------------------------------------------------------- keyed hashes (protect field values)
# The worker returns plain hashes of document content. Before a profile is learned or compared,
# the parent re-keys every content hash with HMAC-SHA256 under a secret that exists only on the
# deployment host, so a profile cannot be tested against guessed field values (e.g. names).
# The key never enters the sandboxed worker.


class ProfileKeyError(Exception):
    pass


def load_key(path: Path) -> bytes:
    """Read the deployment key: 32 or more bytes written as hex."""
    try:
        key = bytes.fromhex(Path(path).read_text().strip())
    except (OSError, ValueError):
        raise ProfileKeyError("profile key not readable") from None
    if len(key) < 32:
        raise ProfileKeyError("profile key must be at least 32 bytes (64 hex characters)")
    return key


def key_id(key):
    return hashlib.sha256(b"sealgate-profile-key-id" + key).hexdigest()[:16]


def _k(key, h):
    return hmac.new(key, h.encode(), hashlib.sha256).hexdigest()[:32]


def keyed(facts, key):
    """Copy of the hardening facts with every content-derived hash keyed."""
    f = copy.deepcopy(facts)
    for r in f.get("resources", []):
        r["rawSha"] = _k(key, r["rawSha"])
    for ft in f.get("fonts", []):
        if "glyphs" in ft:
            ft["glyphs"] = [_k(key, g) for g in ft["glyphs"]]
        if "tableSha" in ft:
            ft["tableSha"] = {t: _k(key, h) for t, h in ft["tableSha"].items()}
    f["glyphBindings"] = {
        fam: [[_k(key, h), t] for h, t in pairs] for fam, pairs in f.get("glyphBindings", {}).items()
    }
    c = f.get("content") or {}
    if c.get("sequence"):
        c["sequence"] = _k(key, c["sequence"])
    if c.get("instructions"):
        c["instructions"] = [[_k(key, x[0]), *list(x[1:])] for x in c["instructions"]]
    return f


def _f(code: str, detail: str = "") -> Finding:
    return finding(code, "QUARANTINE", "hardening", detail)


def _eofs(data: bytes) -> list[int]:
    return eof_positions(data)


def tail_of(data: bytes) -> bytes:
    e = _eofs(data)
    return data[e[-1] + 5 :] if e else b""


def _profile_key(p):
    return f"{p['w']}x{p['h']}/{p['bpc']}/{p['cs']}/{p['filter']}/{int(p['smask'])}"


# ---------------------------------------------------------------- learning
def learn(samples: list[tuple[bytes, dict]], reference_fonts: dict | None, key: bytes) -> dict:
    """samples: list of (raw bytes, hardening facts). Returns the profile dict (hashes keyed)."""
    n = len(samples)
    facts = [keyed(f, key) for _, f in samples]
    samples = [(d, f) for (d, _), f in zip(samples, facts, strict=False)]
    reference_fonts = {
        fam: ([_k(key, g) for g in glyphs], {t: _k(key, h) for t, h in hint.items()})
        for fam, (glyphs, hint) in (reference_fonts or {}).items()
    }
    prof = {"samples": n, "hashKeyId": key_id(key)}
    prof["eofCount"] = sorted({len(_eofs(d)) for d, _ in samples})
    prof["parserWarnings"] = sorted({w for f in facts for w in f.get("parserWarnings", [])})
    prof["tails"] = sorted({tail_of(d).hex() for d, _ in samples})

    sigs = [f["signatures"] for f in facts]
    prof["signatures"] = {
        "count": sorted({len(s) for s in sigs}),
        "slotBytes": sorted({r.get("slotBytes") for s in sigs for r in s if "slotBytes" in r}),
        "subFilter": sorted({r.get("subFilter") for s in sigs for r in s if "subFilter" in r}),
        "signedAttrs": sorted(
            {tuple(r.get("cmsSignedAttrs", [])) for s in sigs for r in s if r.get("hasValue")}
        ),
        "unsignedAttrs": sorted({a for s in sigs for r in s for a in r.get("cmsUnsignedAttrs", [])}),
    }
    prof["signatures"]["signedAttrs"] = [list(x) for x in prof["signatures"]["signedAttrs"]]

    # resources present in every sample are pinned by hash; the rest get a variable profile
    per_doc = [
        Counter((r["kind"], r["rawSha"]) for r in f["resources"] if r["kind"] in CHECKED_KINDS) for f in facts
    ]
    common = set(per_doc[0])
    for c in per_doc[1:]:
        common &= set(c)
    prof["fixed"] = sorted(f"{k}:{h}" for k, h in common)
    counts = {}
    for f in facts:
        c = Counter(r["kind"] for r in f["resources"] if r["kind"] in CHECKED_KINDS)
        for k in CHECKED_KINDS:
            counts.setdefault(k, set()).add(c.get(k, 0))
    prof["counts"] = {k: [min(v), max(v)] for k, v in counts.items()}
    var_images, var_cmap, var_cid, var_other = {}, 0, 0, {}
    for f in facts:
        for r in f["resources"]:
            if f"{r['kind']}:{r['rawSha']}" in prof["fixed"]:
                continue
            if r["kind"] == "image":
                key = _profile_key(r["profile"])
                e = var_images.setdefault(key, {"maxRawBytes": 0, "decodedBytes": set()})
                e["maxRawBytes"] = max(e["maxRawBytes"], r["rawBytes"])
                e["decodedBytes"].add(r.get("decodedBytes"))
            elif r["kind"] == "cmap":
                var_cmap = max(var_cmap, r["rawBytes"])
            elif r["kind"] == "cidmap":
                var_cid = max(var_cid, r["rawBytes"])
            elif r["kind"] not in ("font", "content"):
                var_other[r["kind"]] = max(var_other.get(r["kind"], 0), r["rawBytes"])
    prof["variableImages"] = {
        k: {
            "maxRawBytes": int(v["maxRawBytes"] * BUDGET),
            "decodedBytes": sorted(x for x in v["decodedBytes"] if x is not None),
        }
        for k, v in var_images.items()
    }
    prof["variableCmapMaxBytes"] = int(var_cmap * BUDGET)
    prof["variableCidmapMaxBytes"] = int(var_cid * BUDGET)
    prof["variableOther"] = {k: int(v * BUDGET) for k, v in var_other.items()}

    # fonts: per family, the union of glyph hashes seen (plus optional reference fonts).
    # Pinned (fixed-hash) font programs contribute glyphs only; table rules are learned from
    # the variable programs, the only ones that reach the glyph check.
    fixed_font_sha = {h.split(":", 1)[1] for h in prof["fixed"] if h.startswith("font:")}
    fams = {}
    for f in facts:
        sha_of = {r["obj"]: r["rawSha"] for r in f["resources"] if r["kind"] == "font"}
        for ft in f["fonts"]:
            if "error" in ft:
                continue
            e = fams.setdefault(
                ft["family"], {"glyphs": set(), "tables": set(), "tableSha": {}, "tableMax": {}}
            )
            e["glyphs"].update(ft["glyphs"])
            if sha_of.get(ft["obj"]) in fixed_font_sha:
                continue
            e["tables"].add(tuple(ft["tables"]))
            for t, h in ft["tableSha"].items():
                e["tableSha"].setdefault(t, set()).add(h)
            for t, b in ft["tableBytes"].items():
                e["tableMax"][t] = max(e["tableMax"].get(t, 0), b)
    for fam, (glyphs, hint) in (reference_fonts or {}).items():
        e = fams.setdefault(fam, {"glyphs": set(), "tables": set(), "tableSha": {}, "tableMax": {}})
        e["glyphs"].update(glyphs)
        for t, h in hint.items():
            e["tableSha"].setdefault(t, set()).add(h)
    # tables with one identical hash in every sample of the family are pinned
    seen_by_fam = {}
    for f in facts:
        sha_of = {r["obj"]: r["rawSha"] for r in f["resources"] if r["kind"] == "font"}
        for ft in f["fonts"]:
            if "error" not in ft and sha_of.get(ft["obj"]) not in fixed_font_sha:
                seen_by_fam.setdefault(ft["family"], []).append(ft["tableSha"])
    pinned = {}
    for fam, lst in seen_by_fam.items():
        tables = set.intersection(*(set(x) for x in lst))
        pinned[fam] = (
            {t: lst[0][t] for t in tables if len({x[t] for x in lst}) == 1} if len(lst) >= MIN_PIN else {}
        )
    prof["fonts"] = {
        fam: {
            "glyphs": sorted(e["glyphs"]),
            "tables": [list(t) for t in sorted(e["tables"])],
            "pinnedTableSha": pinned.get(fam, {}),
            "hintingSha": {t: sorted(v) for t, v in e["tableSha"].items() if t in ("fpgm", "prep", "cvt")},
            "tableMaxBytes": {t: int(b * BUDGET) for t, b in e["tableMax"].items()},
        }
        for fam, e in fams.items()
    }

    ops, streams, sizes = set(), set(), []
    for f in facts:
        ops.update(f["content"]["ops"])
        for p in f["content"]["pages"]:
            streams.add(p["streams"])
            sizes.append(p["decodedBytes"])
    content: dict[str, Any] = {
        "ops": sorted(ops),
        "streamsPerPage": sorted(streams),
        "maxDecodedBytes": int(max(sizes or [0]) * BUDGET),
    }
    # instruction template: one operator sequence per approved version; operands that are
    # identical in every sample are pinned, the others get a per-position size budget
    seqs = {f["content"].get("sequence") for f in facts}
    content["sequences"] = sorted(x for x in seqs if x)
    # one positional template per sequence: two legitimate layouts in training no longer switch
    # pinning off; an instruction is pinned only when identical in every sample of that
    # sequence and never drawing into a field area
    content["templates"] = {}
    for sq in content["sequences"]:
        group = [f for f in facts if f["content"].get("sequence") == sq]
        cols = list(zip(*[f["content"]["instructions"] for f in group], strict=False))
        content["templates"][sq] = [
            {"pin": col[0][0]}
            if len({c[0] for c in col}) == 1 and not any(len(c) > 2 and c[2] for c in col)
            else {
                "max": int(max(c[1] for c in col) * BUDGET),
                **({"field": True} if any(len(c) > 2 and c[2] for c in col) else {}),
            }
            for col in cols
        ]
    tps = list(content["templates"].values())
    content["template"] = tps[0] if len(tps) == 1 else None  # kept for reports
    prof["content"] = content
    learn_accounting(prof, samples, facts)
    return prof


SIZE_SLACK = 1.25


def learn_accounting(prof, samples, facts):
    sizes = [d.__len__() for d, _ in samples]
    prof["fileBytes"] = [int(min(sizes) / SIZE_SLACK), int(max(sizes) * SIZE_SLACK)]
    kinds = {}
    for f in facts:
        for k, (n, size) in f.get("objects", {}).get("kinds", {}).items():
            e = kinds.setdefault(k, {"count": [n, n], "maxBytes": 0})
            e["count"] = [min(e["count"][0], n), max(e["count"][1], n)]
            e["maxBytes"] = max(e["maxBytes"], size)
    for k, e in kinds.items():
        e["maxBytes"] = int(e["maxBytes"] * BUDGET) + 64
    # kinds missing from some samples get a lower count bound of 0
    for k, e in kinds.items():
        if any(k not in f.get("objects", {}).get("kinds", {}) for f in facts):
            e["count"][0] = 0
    prof["objectKinds"] = kinds
    unref = {}
    for f in facts:
        for k, n in Counter(f.get("objects", {}).get("unreferenced", [])).items():
            unref[k] = max(unref.get(k, 0), n)
    prof["unreferencedMax"] = unref
    ratios, cont = {}, 0
    for f in facts:
        for r in f["resources"]:
            if r.get("flateRatio"):
                ratios[r["kind"]] = max(ratios.get(r["kind"], 0), r["flateRatio"])
            if r["kind"] == "container":
                cont = max(cont, r["rawBytes"])
    prof["flateRatioMax"] = {k: round(v * SIZE_SLACK + 0.05, 3) for k, v in ratios.items()}
    chains = {}
    for f in facts:
        for r in f["resources"]:
            if "filters" in r:
                chains.setdefault(r["kind"], set()).add(" ".join(r["filters"]))
    prof["filterChains"] = {k: sorted(v) for k, v in chains.items()}
    prof["containerMaxBytes"] = int(cont * BUDGET) + 1024
    prof["contentNonInstructionRatioMax"] = round(
        max(f["content"].get("nonInstructionRatio", 0) for f in facts) * 1.02 + 0.01, 4
    )
    prof["formSequences"] = sorted(
        {r["formSequence"] for f in facts for r in f["resources"] if r.get("formSequence")}
    )
    prof["sfntUnaccountedMax"] = max(
        [ft.get("sfntUnaccounted", 0) for f in facts for ft in f["fonts"]] or [0]
    )
    binding = {}
    for f in facts:
        for fam, pairs in f.get("glyphBindings", {}).items():
            b = binding.setdefault(fam, {})
            for h, t in pairs:
                b.setdefault(h, set()).add(t)
    prof["glyphBindings"] = {
        fam: {h: sorted(ts)[0] for h, ts in b.items() if len(ts) == 1} for fam, b in binding.items()
    }


def check_accounting(data, facts, prof):
    out = []
    lo, hi = prof.get("fileBytes", [0, 1 << 62])
    if not lo <= len(data) <= hi:
        out.append(_f("FILE_SIZE", f"{len(data)} bytes, approved range {lo}-{hi}"))
    kinds = prof.get("objectKinds", {})
    for k, (n, size) in facts.get("objects", {}).get("kinds", {}).items():
        e = kinds.get(k)
        if e is None:
            out.append(_f("OBJECT_BUDGET", f"unknown object kind {k}"))
            continue
        if not e["count"][0] <= n <= e["count"][1]:
            out.append(_f("OBJECT_BUDGET", f"{k} count {n}"))
        if size > e["maxBytes"]:
            out.append(_f("OBJECT_BUDGET", f"{k} {size} bytes"))
    for k, n in Counter(facts.get("objects", {}).get("unreferenced", [])).items():
        if n > prof.get("unreferencedMax", {}).get(k, 0):
            out.append(_f("UNREFERENCED_OBJECT", f"{k} x{n}"))
    for r in facts["resources"]:
        if r["kind"] == "container" and (
            r.get("referenced") or r["rawBytes"] > prof.get("containerMaxBytes", 0)
        ):
            out.append(
                _f(
                    "OBJECT_BUDGET",
                    f"container obj {r['obj']}" + (" referenced" if r.get("referenced") else " size"),
                )
            )
        pinned = f"{r['kind']}:{r['rawSha']}" in prof["fixed"]
        chain = " ".join(r.get("filters", []))
        if "filters" in r and not pinned and chain not in prof.get("filterChains", {}).get(r["kind"], []):
            out.append(
                _f(
                    "RESOURCE_UNKNOWN",
                    f"{r['kind']} obj {r['obj']} encoding not seen in the approved samples",
                )
            )
        lim = prof.get("flateRatioMax", {}).get(r["kind"])
        if r.get("flateRatio") and lim is not None and r["flateRatio"] > lim and not pinned:
            out.append(_f("FLATE_PADDING", f"{r['kind']} obj {r['obj']} ratio {r['flateRatio']}"))
        if (
            r["kind"] == "form"
            and f"form:{r['rawSha']}" not in prof["fixed"]
            and r.get("formSequence") not in prof.get("formSequences", [])
        ):
            out.append(_f("RESOURCE_UNKNOWN", f"form obj {r['obj']} sequence"))
    c = facts.get("content", {})
    if c.get("nonInstructionRatio", 0) > prof.get("contentNonInstructionRatioMax", 99):
        out.append(_f("CONTENT_SIZE", "non-instruction bytes (comments or filler)"))
    for ft in facts["fonts"]:
        if ft.get("sfntUnaccounted", 0) > prof.get("sfntUnaccountedMax", 0):
            out.append(_f("FONT_TABLES", f"{ft.get('family')} {ft['sfntUnaccounted']} bytes outside tables"))
    bad = 0
    for fam, pairs in facts.get("glyphBindings", {}).items():
        known = prof.get("glyphBindings", {}).get(fam, {})
        bad += sum(1 for h, t in pairs if h in known and known[h] != t)
    if bad:
        out.append(_f("GLYPH_MAPPING", f"{bad} glyph(s) mapped to another character"))
    return out


def signature_presence(facts: dict | None, approved_versions: list[dict[str, Any]]) -> list[Finding]:
    """SIG_MISSING when the document carries fewer signature values than every approved version expects."""
    profiles = [v["hardening"] for v in approved_versions if v.get("hardening")]
    if not profiles or facts is None or "error" in facts:
        return []
    expected = min(min(p["signatures"]["count"]) for p in profiles)
    signed = sum(1 for s in facts.get("signatures", []) if s.get("hasValue"))
    if signed < expected:
        return [_f("SIG_MISSING", f"signed={signed} expected={expected}")]
    return []


# ---------------------------------------------------------------- checking
def check(data: bytes, facts: dict | None, prof: dict, key: bytes) -> list[Finding]:
    if facts is None or "error" in facts:
        return [_f("HARDENING_ERROR", (facts or {}).get("error", "missing"))]
    if prof.get("hashKeyId") != key_id(key):
        return [_f("HARDENING_ERROR", "profile was learned with a different key")]
    parser_warnings = facts.get("parserWarnings", [])
    facts = keyed(facts, key)
    facts["parserWarnings"] = parser_warnings
    out = []
    eof = len(_eofs(data))
    if eof not in prof["eofCount"]:
        out.append(_f("EOF_COUNT", f"{eof}"))
    if tail_of(data).hex() not in prof["tails"]:
        out.append(_f("TAIL_MISMATCH", f"{len(tail_of(data))} bytes"))
    unseen = [w for w in facts.get("parserWarnings", []) if w not in prof.get("parserWarnings", [])]
    if unseen:
        out.append(_f("PARSER_REPAIR", f"{len(unseen)} warning type(s) not seen in the approved samples"))
    trailing = [r for r in facts["resources"] if r.get("flateTrailing")]
    if trailing:
        out.append(_f("FLATE_TRAILING", f"{len(trailing)} stream(s)"))
    out += check_accounting(data, facts, prof)
    out += _check_signatures(data, facts["signatures"], prof["signatures"])
    out += _check_resources(facts["resources"], prof)
    out += _check_fonts(facts["fonts"], prof["fonts"], prof["fixed"], facts["resources"])
    out += _check_content(facts["content"], prof["content"])
    return out


def _check_signatures(data, sigs, sp):
    out = []
    if len(sigs) not in sp["count"] or data.count(b"/ByteRange") != sum(1 for s in sigs if s.get("hasValue")):
        out.append(_f("SIG_COUNT", f"fields={len(sigs)} byteRanges={data.count(b'/ByteRange')}"))
    for s in sigs:
        if not s.get("hasValue"):
            continue
        br = s.get("byteRange", [])
        if len(br) != 4 or br[0] != 0 or br[2] + br[3] != len(data):
            out.append(_f("SIG_COVERAGE", s["field"]))
        if not s.get("slotWellFormed") or s.get("slotBytes") not in sp["slotBytes"]:
            out.append(_f("SIG_SLOT", s["field"]))
            continue
        if s.get("cmsDerBytes") is None or s.get("paddingNonZero", 1) > 0:
            out.append(_f("SIG_PADDING", f"{s['field']} nonzero={s.get('paddingNonZero')}"))
        if (
            s.get("cmsError")
            or s.get("cmsSignerInfos") != 1
            or s.get("cmsSignedAttrs") not in sp["signedAttrs"]
            or not set(s.get("cmsUnsignedAttrs", [])) <= set(sp["unsignedAttrs"])
        ):
            out.append(_f("SIG_CMS", s["field"]))
        if s.get("subFilter") not in sp["subFilter"]:
            out.append(_f("SIG_CMS", f"{s['field']} subFilter"))
    return out


def _check_resources(res, prof):
    out = []
    fixed = set(prof["fixed"])
    counts = Counter(r["kind"] for r in res if r["kind"] in CHECKED_KINDS)
    for k in CHECKED_KINDS:
        lo, hi = prof["counts"].get(k, [0, 0])
        if not lo <= counts.get(k, 0) <= hi:
            out.append(_f("RESOURCE_COUNT", f"{k}={counts.get(k, 0)}"))
    for r in res:
        if r["kind"] not in CHECKED_KINDS or f"{r['kind']}:{r['rawSha']}" in fixed:
            continue
        if r["kind"] == "font":
            continue  # validated glyph by glyph below
        if r["kind"] == "image":
            vp = prof["variableImages"].get(_profile_key(r["profile"]))
            if (
                vp is None
                or r["rawBytes"] > vp["maxRawBytes"]
                or "decodeError" in r
                or r.get("decodedBytes") not in vp["decodedBytes"]
                or r.get("jpegOk") is False
                or ("jpegSize" in r and r["jpegSize"] != [r["profile"]["w"], r["profile"]["h"]])
            ):
                out.append(_f("IMAGE_PROFILE", f"obj {r['obj']}"))
            continue
        if r["kind"] == "cmap":
            if r["rawBytes"] > prof["variableCmapMaxBytes"] or not r.get("printable"):
                out.append(_f("RESOURCE_UNKNOWN", f"cmap obj {r['obj']}"))
            continue
        if r["kind"] == "cidmap":
            if r["rawBytes"] > prof.get("variableCidmapMaxBytes", 0) or r.get("decodedBytes", 1) % 2:
                out.append(_f("RESOURCE_UNKNOWN", f"cidmap obj {r['obj']}"))
            continue
        limit = prof["variableOther"].get(r["kind"])
        if limit is None or r["rawBytes"] > limit:
            out.append(_f("RESOURCE_UNKNOWN", f"{r['kind']} obj {r['obj']}"))
    return out


def _check_fonts(fonts, fp, fixed, res):
    out = []
    pinned = {r["obj"] for r in res if r["kind"] == "font" and f"font:{r['rawSha']}" in fixed}
    for ft in fonts:
        if ft["obj"] in pinned:
            continue
        if "error" in ft:
            out.append(_f("FONT_ERROR", ft.get("family", "?")))
            continue
        ref = fp.get(ft["family"])
        if ref is None:
            out.append(_f("FONT_TABLES", f"{ft['family']} unknown family"))
            continue
        allowed = set(ref["glyphs"])
        unknown = sum(1 for g in ft["glyphs"] if g not in allowed)
        if unknown:
            out.append(_f("FONT_GLYPH", f"{ft['family']} {unknown} unknown glyphs"))
        if ft["tables"] not in ref["tables"]:
            out.append(_f("FONT_TABLES", f"{ft['family']} table set"))
        for t, h in ft["tableSha"].items():
            if t in ref["hintingSha"] and h not in ref["hintingSha"][t]:
                out.append(_f("FONT_TABLES", f"{ft['family']} {t}"))
            elif t in ref.get("pinnedTableSha", {}) and h != ref["pinnedTableSha"][t]:
                out.append(_f("FONT_TABLES", f"{ft['family']} {t} pinned"))
        if ft.get("locaOk") is False:
            out.append(_f("FONT_TABLES", f"{ft['family']} loca"))
        for t, b in ft["tableBytes"].items():
            if b > ref["tableMaxBytes"].get(t, 0):
                out.append(_f("FONT_TABLES", f"{ft['family']} {t} size"))
    return out


def _check_content(c, cp):
    out = []
    bad = sorted(op for op in c["ops"] if op not in cp["ops"])
    if bad:
        out.append(_f("CONTENT_OPS", ",".join(bad)))
    tp = (cp.get("templates") or {}).get(c.get("sequence")) or cp.get("template")
    if cp.get("sequences") and c.get("sequence") not in cp["sequences"]:
        out.append(_f("CONTENT_SEQUENCE", f"{len(c.get('instructions', []))} instructions"))
    elif tp and len(tp) == len(c.get("instructions", [])):
        pinned_bad = sum(
            1 for t, x in zip(tp, c["instructions"], strict=False) if "pin" in t and t["pin"] != x[0]
        )
        over = sum(1 for t, x in zip(tp, c["instructions"], strict=False) if "max" in t and x[1] > t["max"])
        if pinned_bad or over:
            out.append(_f("CONTENT_OPERANDS", f"pinned changed={pinned_bad} over budget={over}"))
    for i, p in enumerate(c["pages"]):
        if p["streams"] not in cp["streamsPerPage"]:
            out.append(_f("CONTENT_LAYOUT", f"page {i + 1} streams={p['streams']}"))
        if p["decodedBytes"] > cp["maxDecodedBytes"]:
            out.append(_f("CONTENT_SIZE", f"page {i + 1}"))
    return out
