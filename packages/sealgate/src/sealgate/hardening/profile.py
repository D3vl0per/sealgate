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
  SIGNER_CERT_UNSEEN                             a signer certificate no sample had (pinSignerCerts;
                                                 a warning, an unseen chain is SIG_CMS)
  RESOURCE_UNKNOWN, RESOURCE_COUNT, IMAGE_PROFILE embedded streams
  FONT_GLYPH, FONT_TABLES, FONT_ERROR            TrueType font programs
  CONTENT_OPS, CONTENT_SIZE, CONTENT_LAYOUT      page and form content
  CONTENT_SEQUENCE, CONTENT_OPERANDS             page instruction template (sequence, pinned operands)
  FLATE_TRAILING                                 bytes after the end of a stream's zlib data
  FLATE_PADDING                                  compressed far larger than the data needs (padding blocks)
  FILE_SIZE, OBJECT_BUDGET, UNREFERENCED_OBJECT  whole-file accounting: size, every object's kind,
                                                 count and written size, objects nothing references
  UNSEEN_METADATA_KEY                            an allowlisted metadata key no sample had, value within
                                                 its rule (a warning; facts.METADATA_ALLOWLIST)
  GLYPH_MAPPING                                  a glyph shape mapped to another character than in the
                                                 approved samples (drawn text differs from extracted text)
  PARSER_REPAIR                                  a qpdf warning the approved samples never produced
  GAP_BYTES                                      comments, stray bytes or extra whitespace outside
                                                 objects (and inside object streams) over the budget
  SIG_MISSING                                    fewer signature values than every approved version
                                                 expects; runs even when the layout is unknown
  HARDENING_INCOMPLETE                           a collector failed on this document (a hostile type,
                                                 a decode over the cap, the CPU budget): the checks
                                                 that need its facts did not run (fail closed, critical)
  HARDENING_ERROR                                the profile cannot be used: learned with another key,
                                                 or a profileVersion outside PROFILE_VERSION_MIN to
                                                 PROFILE_VERSION_CURRENT (configuration, fail closed;
                                                 the checks that need no profile still run)

When the skeleton matches no approved version, `check_unmatched` runs the subset that does
not depend on the layout against the nearest approved version's profile (see "Unknown layouts
keep their content checks" in docs/design.md). Without a profile, `check_layout_free` runs the
checks that need none.
"""

import calendar
import contextvars
import copy
import datetime
import hashlib
import hmac
import math
import re
import statistics
import time
from collections import Counter
from importlib.metadata import version
from pathlib import Path
from typing import Any

from sealgate.checks.intake import eof_positions
from sealgate.hardening import gaps as gaps_mod
from sealgate.hardening.facts import (
    EXTRA_GLYPH_TABLES,
    GLYPH_FREE_TABLES,
    HEADER_DERIVED,
    HEADER_GROWS,
    HEADER_MASKED,
)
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
    "UNSEEN_METADATA_KEY",
    "SIGNER_CERT_UNSEEN",
    "SIG_MISSING",
    "HARDENING_ERROR",
    "FLATE_TRAILING",
    "PARSER_REPAIR",
    "FILE_SIZE",
    "OBJECT_BUDGET",
    "UNREFERENCED_OBJECT",
    "FLATE_PADDING",
    "GLYPH_MAPPING",
    "GAP_BYTES",
    "GAP_WHITESPACE_KIND",
    "HARDENING_INCOMPLETE",
}
# Profile format version, written by `learn` and covered by the approval digest. Raise
# PROFILE_VERSION_CURRENT (and usually PROFILE_VERSION_MIN) whenever a change alters what the
# profile measures or how a key is computed. A profile without the field is version 1.
#   below MIN      refused: "learn again" (its checks would measure something else)
#   above CURRENT  refused: "upgrade sealgate" (this version cannot read it)
# 2: gap accounting (gaps, whitespaceKinds, shadow objects, strict xref tables), bounded
#    container decode, nested and page-only signature fields
# 3: positive gap accounting (trailerBytes, freeEntries, chain rows), decoded size of
#    variable streams, CMap comments, nested fields in the skeleton
# 4: placement as the reader sees it (supersededBytes, sections), summed trailer and free
#    rows, spellingBytes, dictionary keys per object kind, image geometry caps, learned
#    expansion, full filter names
# 5: per-role size and value shapes (roles), wrapper whitespace, pinned content comments and
#    field operand precision, generation numbers and free rows, Flate re-encoding levels
# 6: roles with optional keys, pins only from 3 samples, no pins for subset fonts, dates by
#    form, separator spellings, font table tails and checksums, CMS bounds, header line pin
PROFILE_VERSION_CURRENT = 11
PROFILE_VERSION_MIN = 11
# keys every profile of the current version has; a safety net behind the version check
REQUIRED_KEYS = (
    "gaps",
    "containerMaxDecodedBytes",
    "variableDecodedMaxBytes",
    "cmapSyntax",
    "expansion",
    "dictKeys",
    "roles",
)
# Absolute ceilings that need no profile (`check_layout_free` and `check_unmatched`; a matched
# profile uses its learned `expansion` instead): the streams that are not images and decode
# to more than EXPANSION_MAX times their raw size may decode to less than
# EXPANSION_MIN_BYTES together, those streams may not decode to more than DECODED_TOTAL_MAX
# bytes together, nor the images to more than IMAGE_TOTAL_MAX. Real files measured: at most
# 14x (p99 8x) per stream and 7 MiB in total.
EXPANSION_MAX = 50
EXPANSION_MIN_BYTES = 64 << 10
DECODED_TOTAL_MAX = 64 << 20
IMAGE_TOTAL_MAX = 256 << 20
EXPANSION_MODERATE = 20  # a stream over this ratio counts in the learned highRatioBytes
GAP_KEYS = (
    "commentBytes",
    "strayBytes",
    "whitespaceBytes",
    "trailerBytes",
    "freeEntries",
    "supersededBytes",
    "spellingBytes",
    "nameEscapes",
    "sections",
    "hexWhitespace",
    "emptySubsectionBytes",
    "wrapperWhitespace",
)
# whitespace byte values that are a finding on their own when the samples never had them;
# another unseen value (tab, CR) within the whitespace budget only warns (GAP_WHITESPACE_KIND)
HARD_WHITESPACE = {"00", "0c"}
# collector name -> the checks that read its facts; they are skipped when it failed
NEEDS = {
    "hidden": {"resources"},
    "accounting": {"objects", "resources", "references"},
    "streams": {"resources"},
    "unreferenced": {"objects", "references"},
    "signatures": {"signatures"},
    "resources": {"resources"},
    "fonts": {"fonts", "resources"},
    "content": {"content"},
}
RESOURCE_SLACK = 32  # streams a new layout may add over twice the nearest version's most
SPELLING_SLACK = 4  # spelling bytes over the largest sample value (no share: it scales with data)
GAP_SLACK = 16  # comment and stray bytes over the largest sample value
WS_SLACK = 16  # extra whitespace over the largest sample value (no share: it scales with data)
FIELD_BUDGET, FIELD_SLACK = 3, 64  # a field text instruction over its longest sample
FIELD_BYTES_PER_PT = 3  # ...or this many bytes per point of the field box width, if more


def field_budget(col) -> int:
    """Bytes a field text instruction may have: three times the longest sample plus 64, or,
    when that is more, three bytes per point of the field box width (a value that fits the
    box; its glyphs and kerning stay visible text)."""
    longest = max(c[1] for c in col)
    width = max([c[2] for c in col if len(c) > 2 and not isinstance(c[2], bool) and c[2]] or [0])
    return max(int(longest * FIELD_BUDGET) + FIELD_SLACK, int(width * FIELD_BYTES_PER_PT))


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


# ---------------------------------------------------------------- keyed hashes (protect field values)
# The worker returns plain hashes of document content. Before a profile is learned or compared,
# the parent re-keys every content hash with HMAC-SHA256 under a secret that exists only on the
# deployment host, so a profile cannot be tested against guessed field values (e.g. names).
# The key never enters the sandboxed worker.


class ProfileKeyError(Exception):
    pass


class PinError(ValueError):
    """A learn option the samples cannot honour (pinSignerCerts without signer certificates)."""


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


def _kg(key, h):
    """A keyed glyph hash, 64 bits: a reference font lists every glyph twice (full and outline
    only), and nobody without the key can aim at one."""
    return _k(key, h)[:16]


def _ks(key, h):
    """A short keyed hash (32 bits) for the large per glyph sets a reference font brings
    (encodings, names, order, table values): without the key nobody can aim at a collision,
    and each guess costs a submitted document."""
    return _k(key, h)[:8]


SHORT_GLYPH_SETS = ("raw", "rawStripped", "postNames", "keys", "boxes", "tableValues", "nameRecords")


TEXT_SHOWING = frozenset({"Tj", "TJ", "'", '"'})


def keyed(facts, key):
    """Copy of the hardening facts with every content-derived hash keyed."""
    f = copy.deepcopy(facts)
    for r in f.get("resources", []):
        r["rawSha"] = _k(key, r["rawSha"])
        for k in ("cmapMetaSha", "xmpShapeSha"):
            if k in r:
                r[k] = _k(key, r[k])
        if r.get("jpegSegments"):
            r["jpegSegments"] = {m: [n, _k(key, h)] for m, (n, h) in r["jpegSegments"].items()}
    for ft in f.get("fonts", []):
        for k in ("glyphs", "outlines", "components"):
            if k in ft:
                ft[k] = [_kg(key, g) if g else "" for g in ft[k]]
        for k in SHORT_GLYPH_SETS:
            if k in ft:
                ft[k] = [_ks(key, g) if g else "" for g in ft[k]]
        if "tableSha" in ft:
            ft["tableSha"] = {t: _k(key, h) for t, h in ft["tableSha"].items()}
            if ft.get("descriptorVals"):
                ft["descriptorVals"] = {t: _ks(key, h) for t, h in ft["descriptorVals"].items()}
    f["glyphBindings"] = {
        fam: [[_kg(key, h), t] for h, t in pairs] for fam, pairs in f.get("glyphBindings", {}).items()
    }
    for keys in ((f.get("objects") or {}).get("metadataKeys") or {}).values():
        if "<without>" in keys:
            keys["<without>"] = {s: _k(key, h) for s, h in keys["<without>"].items()}
    for r in (f.get("objects") or {}).get("roles", {}).values():
        if "h" in r:
            r["h"] = sorted(x if x == "<many>" else _k(key, x) for x in r["h"])
        for sh in r.get("values", {}).values():
            if "v" in sh:
                sh["v"] = [x if x == "<many>" else _k(key, x) for x in sh["v"]]
    for s in f.get("signatures") or []:
        if s.get("cmsSignerCertSha"):
            s["cmsSignerCertSha"] = _k(key, s["cmsSignerCertSha"])
    c = f.get("content") or {}
    if c.get("commentSha"):
        c["commentSha"] = _k(key, c["commentSha"])
    g = f.get("gaps") or {}
    if g.get("commentSha"):
        g["commentSha"] = _k(key, g["commentSha"])
    if g.get("supersededSha"):
        g["supersededSha"] = sorted(_k(key, x) for x in g["supersededSha"])
    if g.get("freeRowsSha"):
        g["freeRowsSha"] = _k(key, g["freeRowsSha"])
    c = f.get("content") or {}
    if c.get("sequence"):
        c["sequence"] = _k(key, c["sequence"])
    if c.get("instructions"):
        c["instructions"] = [
            [_k(key, x[0]), *list(x[1:4]), *([_keyed_frame(x[4], key)] if len(x) > 4 else [])]
            for x in c["instructions"]
        ]
    for r in f.get("resources") or []:
        if r.get("formFrames"):
            r["formFrames"] = [_keyed_frame(fr, key) for fr in r["formFrames"]]
    for im in c.get("inlineImages") or []:
        if "spell" in im:
            im["spell"] = _k(key, im["spell"])
        if im.get("jpegSegments"):
            im["jpegSegments"] = {m: [n, _k(key, h)] for m, (n, h) in im["jpegSegments"].items()}
    if c.get("propertyShapes"):
        c["propertyShapes"] = sorted(_k(key, x) for x in c["propertyShapes"])
    return f


def _keyed_frame(fr, key: bytes):
    """An instruction frame (facts.instruction_frame) with its value hashes keyed."""
    return None if fr is None else [[e[0], _ks(key, e[1]), *e[2:]] for e in fr]


def _hex_class(c: str) -> bytes:
    return b"[%s%s]" % (c.lower().encode(), c.upper().encode()) if c.isalpha() else c.encode()


def name_count(data: bytes, name: str) -> int:
    """How often the PDF name /`name` occurs in the raw bytes, also when written with #xx
    escapes (/Byte#52ange is /ByteRange to a reader)."""
    parts = b"".join(
        b"(?:%s|#%s%s)" % (re.escape(bytes([c])), *(_hex_class(h) for h in f"{c:02x}")) for c in name.encode()
    )
    return len(re.findall(b"/" + parts + rb"(?![^ \t\r\n\x0c\x00()<>\[\]{}/%])", data))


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
def learn(
    samples: list[tuple[bytes, dict]],
    reference_fonts: dict | None,
    key: bytes,
    *,
    pin_signer_certs: bool = False,
) -> dict:
    """samples: list of (raw bytes, hardening facts). Returns the profile dict (hashes keyed).
    pin_signer_certs: also pin the samples' signer certificates and chains (the template
    option pinSignerCerts)."""
    n = len(samples)
    facts = [keyed(f, key) for _, f in samples]
    samples = [(d, f) for (d, _), f in zip(samples, facts, strict=False)]
    reference_fonts = {
        fam: (
            [_kg(key, g) for g in ref[0]],
            {t: _k(key, h) for t, h in ref[1].items()},
            {c: [_kg(key, h) for h in hs] for c, hs in (ref[2] if len(ref) > 2 else {}).items()},
            ref[3] if len(ref) > 3 else {},
            [_ks(key, g) for g in (ref[4] if len(ref) > 4 else [])],
            [_ks(key, g) for g in (ref[5] if len(ref) > 5 else [])],
            [_ks(key, g)[:4] for g in (ref[6] if len(ref) > 6 else [])],  # names: 16 bits each
            [_ks(key, k) for k in (ref[7] if len(ref) > 7 else [])],
            [_ks(key, b) for b in (ref[8] if len(ref) > 8 else [])],
            [_kg(key, b) for b in (ref[9] if len(ref) > 9 else [])],
            [_ks(key, r) for r in (ref[10] if len(ref) > 10 else [])],
            [_ks(key, k) for k in (ref[11] if len(ref) > 11 else [])],
            dict(ref[12]) if len(ref) > 12 else {},
        )
        for fam, ref in (reference_fonts or {}).items()
    }
    prof = {
        "profileVersion": PROFILE_VERSION_CURRENT,
        "learnedWith": version("sealgate"),  # informational: no decision reads it
        "samples": n,
        "hashKeyId": key_id(key),
    }
    prof["eofCount"] = sorted({len(_eofs(d)) for d, _ in samples})
    prof["parserWarnings"] = sorted({w for f in facts for w in f.get("parserWarnings", [])})
    prof["tails"] = sorted({tail_of(d).hex() for d, _ in samples})

    sigs = [f["signatures"] for f in facts]
    sig_prof: dict[str, Any] = {
        "count": sorted({len(s) for s in sigs}),
        "slotBytes": sorted({r.get("slotBytes") for s in sigs for r in s if "slotBytes" in r}),
        "subFilter": sorted({r.get("subFilter") for s in sigs for r in s if "subFilter" in r}),
        "signedAttrs": sorted(
            {tuple(r.get("cmsSignedAttrs", [])) for s in sigs for r in s if r.get("hasValue")}
        ),
        "unsignedAttrs": sorted({a for s in sigs for r in s for a in r.get("cmsUnsignedAttrs", [])}),
    }
    prof["signatures"] = sig_prof
    sig_prof["signedAttrs"] = [list(x) for x in sig_prof["signedAttrs"]]
    # signed attribute values: pinned when every signed sample (at least MIN_PIN_SAMPLES) has
    # the same; signing time from the samples' earliest to the verify date
    signed_rs = [r for s in sigs for r in s if r.get("hasValue") and not r.get("cmsError")]
    attr_vals: dict[str, set] = {}
    for r in signed_rs:
        for oid, h in (r.get("cmsAttrValues") or {}).items():
            attr_vals.setdefault(oid, set()).add(h)
    sig_prof["attrPinned"] = {
        oid: next(iter(v))
        for oid, v in sorted(attr_vals.items())
        if len(v) == 1
        and len(signed_rs) >= MIN_PIN_SAMPLES
        and all(oid in (r.get("cmsAttrValues") or {}) for r in signed_rs)
    }
    times = [r["cmsSigningTime"] for r in signed_rs if r.get("cmsSigningTime") is not None]
    sig_prof["signingTimeFrom"] = min(times) if times else None
    sig_prof["signingTimeTo"] = max(times) if times else None
    vals = [r for s in sigs for r in s if r.get("hasValue") and not r.get("cmsError")]
    chains = {tuple(r.get("cmsChainSha", [])) for r in vals}
    der = max([r.get("cmsDerBytes") or 0 for r in vals] or [0])
    sig_prof["cms"] = {
        "certCount": sorted({len(r.get("cmsCertBytes", [])) for r in vals}),
        "certMaxBytes": max([b for r in vals for b in r.get("cmsCertBytes", [])] or [0]) + CERT_SLACK,
        "signerCertMaxBytes": max([r.get("cmsSignerCertBytes") or 0 for r in vals] or [0]) + CERT_SLACK,
        # the chain (every certificate but the signer's), pinned when every signature has the same
        "chainSha": list(next(iter(chains))) if len(chains) == 1 and n >= MIN_PIN_SAMPLES else None,
        "derMaxBytes": der + max(CERT_SLACK, math.ceil(der * ROLE_SLACK_SHARE)),
        "crls": sorted({r.get("cmsCrls", 0) for r in vals}),
        "crlMaxBytes": max([r.get("cmsCrlBytes", 0) for r in vals] or [0])
        + (CERT_SLACK if any(r.get("cmsCrls") for r in vals) else 0),
    }
    if pin_signer_certs:  # the issuer's certificates: an unseen signer warns, an unseen chain is critical
        if any(not r.get("cmsSignerCertSha") for r in vals):  # unsigned samples have nothing to pin
            raise PinError("cannot pin: the samples carry no signer certificate")
        sig_prof["cms"]["signerCerts"] = sorted(
            {r["cmsSignerCertSha"] for r in vals if r.get("cmsSignerCertSha")}
        )
        sig_prof["cms"]["chains"] = sorted({tuple(r.get("cmsChainSha", [])) for r in vals})
        sig_prof["cms"]["chains"] = [list(c) for c in sig_prof["cms"]["chains"]]

    # resources present in every sample (of at least 3) are pinned by hash; the rest get a variable profile.
    # Streams that follow a subset font's glyphs and metadata (dates) are never pinned.
    per_doc = [
        Counter(
            (r["kind"], r["rawSha"])
            for r in f["resources"]
            if r["kind"] in CHECKED_KINDS and not r.get("gd") and r["kind"] != "metadata"
        )
        for f in facts
    ]
    common = set(per_doc[0])
    for c in per_doc[1:]:
        common &= set(c)
    prof["fixed"] = sorted(f"{k}:{h}" for k, h in common) if n >= MIN_PIN_SAMPLES else []
    counts = {}
    for f in facts:
        c = Counter(r["kind"] for r in f["resources"] if r["kind"] in CHECKED_KINDS)
        for k in CHECKED_KINDS:
            counts.setdefault(k, set()).add(c.get(k, 0))
    prof["counts"] = {k: [min(v), max(v)] for k, v in counts.items()}
    var_images, var_cmap, var_cid, var_other = {}, 0, 0, {}
    jpeg_segs: dict[str, list] = {}  # per varying image profile (fixed images left out)
    for f in facts:
        for r in f["resources"]:
            if f"{r['kind']}:{r['rawSha']}" in prof["fixed"]:
                continue
            if r["kind"] == "image":
                key = _profile_key(r["profile"])
                e = var_images.setdefault(key, {"maxRawBytes": 0, "decodedBytes": set()})
                e["maxRawBytes"] = max(e["maxRawBytes"], r["rawBytes"])
                e["decodedBytes"].add(r.get("decodedBytes"))
                if "jpegSegments" in r:
                    jpeg_segs.setdefault(key, []).append(r["jpegSegments"])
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
        | ({"jpegSegments": learn_jpeg_segments(jpeg_segs[k], n)} if k in jpeg_segs else {})
        for k, v in var_images.items()
    }
    prof["variableCmapMaxBytes"] = int(var_cmap * BUDGET)
    prof["variableCidmapMaxBytes"] = int(var_cid * BUDGET)
    # Type 1 and CFF programs: no table check reaches them, so a tight size budget; forms have
    # the content discipline (learn_forms) and a size close to the samples
    prof["variableOther"] = {
        k: v + max(ROLE_SLACK_BYTES * 8, math.ceil(v * ROLE_SLACK_SHARE))
        if k == "font-other"
        else v + max(FORM_SLACK_BYTES, math.ceil(v * FORM_SLACK_SHARE))
        if k == "form"
        else int(v * BUDGET)
        for k, v in var_other.items()
    }
    # decoded size of the variable streams that are not images, per kind: a stream of normal
    # raw size can decode to far more (a padded ToUnicode map, for example)
    dec_max: dict[str, int] = {}
    for f in facts:
        for r in f["resources"]:
            if r["kind"] in ("image", "container") or f"{r['kind']}:{r['rawSha']}" in prof["fixed"]:
                continue
            if isinstance(r.get("decodedBytes"), int):
                dec_max[r["kind"]] = max(dec_max.get(r["kind"], 0), r["decodedBytes"])
    prof["variableDecodedMaxBytes"] = {k: int(v * BUDGET) + 1024 for k, v in dec_max.items()}
    # comments and extra whitespace inside variable CMaps (a reader skips both)
    cm = {"commentBytes": 0, "whitespaceBytes": 0}
    for f in facts:
        for r in f["resources"]:
            if r["kind"] == "cmap" and f"cmap:{r['rawSha']}" not in prof["fixed"]:
                for k, v in cm.items():
                    cm[k] = max(v, (r.get("syntaxGaps") or {}).get(k, 0))
    prof["cmapSyntax"] = {
        "commentBytes": cm["commentBytes"] + GAP_SLACK,
        "whitespaceBytes": cm["whitespaceBytes"] + WS_SLACK,
    }
    # the non-mapping syntax of variable CMaps (/CMapName, /Registry, /Ordering): pinned when
    # every sample has the same, otherwise bound to the longest plus STRING_SLACK
    metas = [
        (r["cmapMetaSha"], r["cmapMetaBytes"])
        for f in facts
        for r in f["resources"]
        if r["kind"] == "cmap" and "cmapMetaSha" in r and f"cmap:{r['rawSha']}" not in prof["fixed"]
    ]
    prof["cmapMeta"] = {
        "pin": sorted({h for h, _ in metas})
        if n >= MIN_PIN_SAMPLES and len({h for h, _ in metas}) == 1
        else [],
        "maxBytes": max([b for _, b in metas] or [0]) + STRING_SLACK,
        # block types (begincodespacerange, beginbfchar, ...): one no sample had is a finding
        "blocks": sorted(
            {b for f in facts for r in f["resources"] if r["kind"] == "cmap" for b in r.get("cmapBlocks", [])}
        ),
    }
    # metadata streams with their dates masked: pinned when every sample has the same shape
    xmp = [{r.get("xmpShapeSha") for r in f["resources"] if r["kind"] == "metadata"} for f in facts]
    prof["xmpShapeSha"] = sorted(xmp[0]) if n >= MIN_PIN_SAMPLES and all(x == xmp[0] for x in xmp) else []
    xd = [r["xmpDates"][0] for f in facts for r in f["resources"] if r.get("xmpDates")]
    prof["xmpDateFrom"] = min(xd) if xd else None
    xl = [r["xmpDates"][1] for f in facts for r in f["resources"] if r.get("xmpDates")]
    prof["xmpDateTo"] = max(xl) if xl else None

    # fonts: per family, the union of glyph hashes seen (plus optional reference fonts).
    # Pinned (fixed-hash) font programs contribute glyphs only; table rules are learned from
    # the variable programs, the only ones that reach the glyph check.
    fixed_font_sha = {str(h).split(":", 1)[1] for h in prof["fixed"] if str(h).startswith("font:")}
    fams = {}
    for f in facts:
        sha_of = {r["obj"]: r["rawSha"] for r in f["resources"] if r["kind"] == "font"}
        for ft in f["fonts"]:
            if "error" in ft:
                continue
            e = fams.setdefault(ft["family"], _new_family())
            e["glyphs"].update(ft["glyphs"])
            e["glyphs"].update(o for o in ft.get("outlines", []) if o)  # outline hashes too
            e["raw"].update(ft.get("raw", []))
            e["postNameMax"] = max(e["postNameMax"], ft.get("postNameMax", 0))
            e["orders"].append(ft)
            for k, nm in zip(ft.get("keys") or [], ft.get("postNames") or [], strict=False):
                e["sampleNames"].setdefault(k, set()).add(nm[:4])
            e["sampleKeys"].update(ft.get("keys") or [])
            e["nameRecords"].update(ft.get("nameRecords") or [])
            e["descriptors"].append((ft.get("descriptorFit") or {}, ft.get("descriptorVals") or {}))
            e["nameGapMax"] = max(e["nameGapMax"], ft.get("nameGap", 0))
            if sha_of.get(ft["obj"]) not in fixed_font_sha:
                rt = set(ft.get("roundTrip") or [])
                e["roundTrip"] = rt if e["roundTrip"] is None else e["roundTrip"] & rt
            e["canonical"] = e["canonical"] and not ft.get("nonCanonical")
            e["maxpMax"] = [
                max(a, b) for a, b in zip(e["maxpMax"], ft.get("maxpLimits") or [0] * 4, strict=False)
            ]
            for st in ft.get("glyphStats", []):
                e["glyphMax"] = [max(a, b) for a, b in zip(e["glyphMax"], st[:4], strict=False)]
                if st[3]:  # a glyph with an outline: its hinting program length
                    e["programLengths"].append(st[2])
            if sha_of.get(ft["obj"]) in fixed_font_sha:
                continue
            e["tables"].add(tuple(ft["tables"]))
            for t, h in ft["tableSha"].items():
                e["tableSha"].setdefault(t, set()).add(h)
            for t, b in ft["tableBytes"].items():
                e["tableMax"][t] = max(e["tableMax"].get(t, 0), b)
    headers: dict[str, list] = {}
    for f in facts:
        sha_of = {r["obj"]: r["rawSha"] for r in f["resources"] if r["kind"] == "font"}
        for ft in f["fonts"]:
            if "error" not in ft and "header" in ft and sha_of.get(ft["obj"]) not in fixed_font_sha:
                headers.setdefault(ft["family"], []).append((ft["header"], ft.get("headerDerived", {})))
    for fam, (
        glyphs,
        hint,
        by_char,
        _header,
        raw,
        values,
        names,
        gid_of,
        boxes,
        dups,
        *more,
    ) in reference_fonts.items():
        e = fams.setdefault(fam, _new_family())
        e["refDuplicates"] = sorted(dups)
        e["nameRecords"].update(more[0] if more else [])
        e["refClosure"] = sorted(more[1]) if len(more) > 1 else []
        e["refLayoutBytes"] = more[2] if len(more) > 2 else {}
        e["refBoxes"] = sorted(boxes)
        e["refOrder"] = gid_of
        e["sampleGlyphs"] = set(e["glyphs"])
        e["refStripped"] = sorted(raw)
        e["tableValues"] = sorted(values)
        e["refNames"] = names
        e["glyphs"].update(glyphs)
        e["byChar"] = by_char
        e["reference"] = True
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
        programs = {
            r["rawSha"]
            for f in facts
            for r in f["resources"]
            if r["kind"] == "font"
            for ft in f["fonts"]
            if ft["obj"] == r["obj"] and ft["family"] == fam
        }
        subset = any(ft.get("subset") for f in facts for ft in f["fonts"] if ft["family"] == fam)
        if subset:  # tables that follow the glyph set stay unpinned, layout tables too: a
            # subsetter keeps the lookups of the glyphs it keeps (bounded by size, a stated
            # capacity row, a learn and check warning)
            tables &= GLYPH_FREE_TABLES
        elif len(programs) > 1:  # whole programs that differ: layout tables pinned when they agree
            tables &= GLYPH_FREE_TABLES | (LAYOUT_TABLES if len(lst) >= MIN_PIN_SAMPLES else frozenset())
        pinned[fam] = (
            {t: lst[0][t] for t in tables if len({x[t] for x in lst}) == 1}
            if len(lst) >= MIN_PIN_SAMPLES
            else {}
        )
    prof["fonts"] = {
        fam: {
            "glyphs": sorted(e["glyphs"]),
            "reference": e["reference"],
            "raw": sorted(e["raw"]),
            "canonical": e["canonical"],
            "postNameMax": e["postNameMax"],
            "glyphOrder": _order_traits(e["orders"], e.get("refOrder")),
            "sampleNames": {k: sorted(v) for k, v in sorted(e["sampleNames"].items())},
            "roundTrip": sorted(e["roundTrip"] or ()),
            "nameRecords": sorted(e["nameRecords"]),
            "nameGapMax": e["nameGapMax"],
            **(_reference_sets(e) if e.get("reference") else {}),
            **({"byChar": e["byChar"]} if e.get("byChar") else {}),
            "glyphMax": dict(zip(("points", "contours", "instructions", "bytes"), e["glyphMax"], strict=True))
            | {
                "instructionsMean": math.ceil(statistics.fmean(e["programLengths"] or [0])),
                "maxpPoints": max(e["maxpMax"][0], e["maxpMax"][2]),
                "maxpContours": max(e["maxpMax"][1], e["maxpMax"][3]),
            },
            "subset": any(ft.get("subset") for f in facts for ft in f["fonts"] if ft.get("family") == fam),
            "tables": [list(t) for t in sorted(e["tables"])],
            "pinnedTableSha": pinned.get(fam, {}),
            **learn_descriptor(e["descriptors"]),
            # layout tables the samples did not agree on: bounded by size only
            "layoutUnpinned": sorted(
                {t for ts in e["tables"] for t in ts if t in LAYOUT_TABLES} - set(pinned.get(fam, {}))
            ),
            "header": learn_header(headers.get(fam, []), (reference_fonts.get(fam) or ((), {}, {}, {}))[3]),
            "hintingSha": {t: sorted(v) for t, v in e["tableSha"].items() if t in ("fpgm", "prep", "cvt")},
            # glyf, loca and hmtx have no byte bound of their own: their bytes are the glyphs
            # (each known by hash or bounded as a new glyph), the glyph count and the exact
            # spans. Other tables that follow the glyph set may grow with the glyph count
            # bound; the rest (and unknown tables) may be 2 percent larger than the samples'.
            "tableMaxBytes": {
                t: None
                if t in GLYPH_SPAN_TABLES
                else b  # per glyph tables a reader keeps apart (kern, hdmx, ...): no slack
                if t in EXTRA_GLYPH_TABLES
                else _layout_bound(b, e.get("refLayoutBytes", {}).get(t))
                if t in LAYOUT_TABLES
                else math.ceil(b * (1 + GLYPH_COUNT_SHARE)) + ROLE_SLACK_BYTES
                if t in GLYPH_TABLES
                else b + max(ROLE_SLACK_BYTES, math.ceil(b * ROLE_SLACK_SHARE))
                for t, b in e["tableMax"].items()
            },
        }
        for fam, e in fams.items()
    }

    fonts_p: dict[str, Any] = prof["fonts"]
    for fp in fonts_p.values():  # maxp limits count only where the producer derives them
        hdr, gm = fp.get("header") or {}, fp["glyphMax"]
        if "derived" not in (hdr.get("maxp.maxPoints") or {}):
            gm["maxpPoints"] = 0  # a subset that copies the full font's maxp (852 points)
        if "derived" not in (hdr.get("maxp.maxContours") or {}):
            gm["maxpContours"] = 0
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
            (
                {"pin": col[0][0]}
                if len({c[0] for c in col}) == 1
                and not any(len(c) > 2 and c[2] for c in col)
                and len(group) >= MIN_PIN_SAMPLES
                # field text varies with the value: a longer value is not a finding by itself
                else (
                    {"max": field_budget(col), "field": True}
                    if any(len(c) > 2 and c[2] for c in col)
                    else {"max": max(c[1] for c in col) + VARYING_SLACK_BYTES}
                )
            )
            | _frame_entry([c[4] if len(c) > 4 else None for c in col], len(group))
            for col in cols
        ]
    tps = list(content["templates"].values())
    content["template"] = tps[0] if len(tps) == 1 else None  # kept for reports
    prof["content"] = content
    learn_inline(prof, facts)
    learn_accounting(prof, samples, facts)
    return prof


def learn_descriptor(rows: list) -> dict:
    """FontDescriptor entries: derived from the program where every sample's value is one of
    the same candidates (the producer's trait), else pinned when every sample (at least
    MIN_PIN_SAMPLES) has one value; the rest keep their digit shape (value shapes)."""
    if not rows:
        return {}
    derived, pinned = {}, {}
    keys = set.intersection(*(set(v) for _, v in rows))
    for k in sorted(keys):
        fits = [set(f.get(k, [])) for f, _ in rows]
        common = set.intersection(*fits) if fits else set()
        if common:
            derived[k] = sorted(common)
        elif len(rows) >= MIN_PIN_SAMPLES and len({v[k] for _, v in rows}) == 1:
            pinned[k] = rows[0][1][k]
    return {"descriptorDerived": derived, "descriptorPinned": pinned}


def descriptor_off(ft, ref) -> list[str]:
    """Entries of a FontDescriptor off the learned derivation or pin."""
    fit, vals = ft.get("descriptorFit") or {}, ft.get("descriptorVals") or {}
    bad = [k for k, idx in (ref.get("descriptorDerived") or {}).items() if not set(fit.get(k, [])) & set(idx)]
    bad += [k for k, h in (ref.get("descriptorPinned") or {}).items() if vals.get(k) != h]
    return bad


def frame_template(frames: list, n: int) -> list | None:
    """What every operand of one instruction position may be, from the samples' frames
    (facts.instruction_frame): a number keeps its digits (one more integer digit allowed),
    and its value when every sample (at least MIN_PIN_SAMPLES) had the same; a name is one
    the samples used there, or, where they used several resource names, any name of a
    resource of the same category no longer than theirs; anything else is one of the
    samples' values. None for text-showing instructions (their strings are field data) or
    when the samples' operand kinds differ."""
    if not frames or any(fr is None for fr in frames):
        return None
    kinds = {"".join(e[0] for e in fr) for fr in frames}
    if len(kinds) != 1:
        return None
    out: list = []
    for col in zip(*frames, strict=True):
        kind, vals = col[0][0], {e[1] for e in col}
        if kind == "n":
            # [integer digits, places, trailing zeros or -1 where every sample had the places]
            shape = [max(e[k] for e in col) for k in (2, 3, 4)]
            if len({e[3] for e in col}) == 1:
                shape[2] = -1
            if len(vals) == 1 and n >= MIN_PIN_SAMPLES and len(col) >= MIN_PIN_SAMPLES:
                # a positioning number keeps its value for the rounding step tolerance
                out.append(["=", next(iter(vals)), *shape, *col[0][5:6]])
            else:
                out.append(["n", *shape])
        elif kind == "N":
            if len(vals) > 1 and all(e[3] is True for e in col):
                out.append(["R", max(e[2] for e in col)])
            else:
                out.append(["N", sorted(vals)])
        elif kind == "p":  # a field's property list: its shape is checked (propertyShapes)
            out.append(["p"])
        else:
            out.append(["o", sorted(vals)])
    return out


def _frame_entry(frames: list, n: int) -> dict:
    t = frame_template(frames, n)
    return {"f": t} if t else {}


STEPPED_NUMBERS_MAX = 32  # pinned numbers per document that may move by a rounding step
_STEPS: contextvars.ContextVar[list[int] | None] = contextvars.ContextVar("steps", default=None)


def _within_step(t: list, e: list) -> bool:
    """A pinned positioning number (facts.POSITION_OPS) with a fractional part that moved by
    at most the producer's rounding step: one unit of its last fractional digit (the samples'
    places, the value's places the same). Integers, matrix coefficients such as 1 0 0 1
    included, keep their value. Counted per document (STEPPED_NUMBERS_MAX)."""
    if not (len(t) > 5 and len(e) > 5 and t[3] > 0 and e[3] == t[3]):
        return False
    if abs(e[5] - t[5]) > 10.0 ** -t[3] + 1e-9:
        return False
    steps = _STEPS.get()
    if steps is not None:
        steps[0] += 1
    return True


def _stepped_over() -> list[Finding]:
    """CONTENT_OPERANDS when more pinned numbers than STEPPED_NUMBERS_MAX moved by a step."""
    steps = _STEPS.get()
    if steps and steps[0] > STEPPED_NUMBERS_MAX:
        return [_f("CONTENT_OPERANDS", f"{steps[0]} numbers moved by a rounding step")]
    return []


def frame_off(tf: list, fr) -> tuple[bool, bool]:
    """(critical, warning) for an instruction frame against its frame_template: an operand of
    another kind, a name outside the approved ones (or a resource name that resolves to no
    resource of its category, or is longer), a number with more digits are critical; a pinned
    number with another value of the same digits, or another value of another kind, warn."""
    if fr is None or len(fr) != len(tf):
        return True, False
    crit = warn = False
    for t, e in zip(tf, fr, strict=True):
        k = t[0]
        if (k in ("=", "n")) != (e[0] == "n") or (k in ("N", "R")) != (e[0] == "N"):
            return True, False
        if k in ("=", "n"):
            li, ld, lz = t[1:4] if k == "n" else t[2:5]
            if e[2] > li + 1 or places_off(e[3], e[4], ld, None if lz < 0 else lz):
                crit = True
            elif k == "=" and e[1] != t[1] and not _within_step(t, e):
                warn = True
        elif k == "N":
            crit = crit or e[1] not in t[1]
        elif k == "R":
            crit = crit or e[3] is not True or e[2] > t[1]
        elif k == "p":
            crit = crit or e[0] != "p"
        elif e[1] not in t[1]:
            warn = True
    return crit, warn


def learn_inline(prof, facts) -> None:
    """Inline images like image XObjects: the dictionaries as written, filter chains, the
    geometry (width and height at most the samples', bits per component as seen), the zlib
    levels, the wrapper line widths, how many per document, and whether the samples' data
    always decoded exactly. Marked-content property lists inside field blocks: their shapes
    and their longest string (bounded like a variable string)."""
    ims = [im for f in facts for im in (f.get("content") or {}).get("inlineImages", []) if "error" not in im]
    per_doc = [len((f.get("content") or {}).get("inlineImages", [])) for f in facts]
    prof["inlineImages"] = {
        "count": max(per_doc, default=0),
        "spell": sorted({im["spell"] for im in ims}),
        "filters": sorted({"|".join(im["filters"]) for im in ims}),
        "W": max([im["W"] for im in ims] or [0]),
        "H": max([im["H"] for im in ims] or [0]),
        "BPC": sorted({im["BPC"] for im in ims}),
        "levels": sorted({im["level"] for im in ims if im.get("level") is not None}),
        "widths": sorted({im["wrapper"][1] for im in ims if "wrapper" in im}),
        "opaque": any(im.get("exact") is None for im in ims),
        # encoded bytes: the largest sample's with the size slack and the varying slack
        "rawMax": int(max([im.get("rawBytes", 0) for im in ims] or [0]) * SIZE_SLACK) + VARYING_SLACK_BYTES,
        "jpegSegments": learn_jpeg_segments(
            [im.get("jpegSegments") for im in ims if "/DCTDecode" in im["filters"]], len(facts)
        ),
    }
    shapes = {x for f in facts for x in (f.get("content") or {}).get("propertyShapes", [])}
    longest = max([(f.get("content") or {}).get("propertyStringBytes", 0) for f in facts] or [0])
    prof["propertyShapes"] = {
        "shapes": sorted(shapes),
        "stringBytes": string_bound(longest) if longest else 0,
    }


def learn_jpeg_segments(segs: list, n_docs: int) -> dict:
    """The non-coding JPEG marker segments (APPn, COM, ...) of the samples' images: per marker
    the largest total, and its keyed hash when every sample image (of at least MIN_PIN_SAMPLES
    documents) wrote it the same. A marker no sample wrote is refused."""
    out: dict = {}
    for sg in segs:
        for m, (size, h) in (sg or {}).items():
            e = out.setdefault(m, {"max": 0, "h": set(), "n": 0})
            e["max"], e["n"] = max(e["max"], size), e["n"] + 1
            e["h"].add(h)
    return {
        m: {"max": e["max"]}
        | (
            {"pin": next(iter(e["h"]))}
            if len(e["h"]) == 1 and e["n"] == len(segs) and n_docs >= MIN_PIN_SAMPLES
            else {}
        )
        for m, e in out.items()
    }


def jpeg_segments_off(sg, learned: dict | None) -> list[str]:
    """Markers of a JPEG outside learn_jpeg_segments (a profile without them: none checked)."""
    if learned is None or sg is None:
        return []
    bad = []
    for m, (size, h) in sorted(sg.items()):
        e = learned.get(m)
        if e is None:
            bad.append(f"JPEG marker {m} the samples did not have")
        elif size > e["max"] or ("pin" in e and h != e["pin"]):
            bad.append(f"JPEG marker {m} segments differ from the samples")
    return bad


def _check_inline(facts, prof) -> list[Finding]:
    """Inline images and field property lists against learn_inline. Data that does not decode
    exactly to its geometry is critical with or without a profile (see _inline_exact)."""
    c = facts.get("content") or {}
    ims = c.get("inlineImages") or []
    lp = prof.get("inlineImages")
    out = _inline_exact(facts)
    if lp is not None and ims:
        if len(ims) > lp["count"]:
            out.append(_f("RESOURCE_COUNT", f"{len(ims)} inline images, approved {lp['count']}"))
        bad: list[str] = []
        for im in ims:
            if "error" in im:
                continue
            if im["spell"] not in lp["spell"]:
                bad.append("dictionary")
            if "|".join(im["filters"]) not in lp["filters"]:
                bad.append("filters")
            if im["W"] > lp["W"] or im["H"] > lp["H"] or im["BPC"] not in lp["BPC"]:
                bad.append(f"geometry {im['W']}x{im['H']}x{im['BPC']}")
            if im.get("exact") is None and not lp.get("opaque"):
                bad.append("data not decoded")
            if im.get("rawBytes", 0) > lp.get("rawMax", 1 << 30):
                bad.append(f"{im['rawBytes']} encoded bytes")
            bad += jpeg_segments_off(im.get("jpegSegments"), lp.get("jpegSegments"))
        if bad:
            out.append(_f("OBJECT_BUDGET", "inline image " + ", ".join(sorted(set(bad))[:4])))
        if any(im.get("level") is not None and im["level"] not in lp["levels"] for im in ims):
            out.append(_f("FLATE_PADDING", "inline image re-encoded (not the producer's level)"))
        if any("wrapper" in im and (im["wrapper"][0] or im["wrapper"][1] not in lp["widths"]) for im in ims):
            out.append(_f("GAP_BYTES", "inline image wrapper whitespace off the producer's layout"))
    pp = prof.get("propertyShapes")
    if pp is not None:
        new = [x for x in c.get("propertyShapes", []) if x not in pp["shapes"]]
        if new or c.get("propertyStringBytes", 0) > pp["stringBytes"]:
            out.append(_f("CONTENT_OPS", f"{len(new)} field property lists of another shape or longer"))
    return out


def _inline_exact(facts) -> list[Finding]:
    """Inline image data with bytes after its end, or that decodes to another size than its
    geometry (no profile needed)."""
    ims = (facts.get("content") or {}).get("inlineImages") or []
    n = sum(1 for im in ims if im.get("exact") is False or "error" in im)
    return [_f("FLATE_TRAILING", f"{n} inline images whose data does not end where it should")] if n else []


SIZE_SLACK = 1.25
VARYING_SLACK_BYTES = 64  # a varying instruction outside the fields over its largest sample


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
    prof["roles"] = learn_roles(facts)
    # dictionary key names per object kind: an unused key is free room for data
    names: dict[str, set[str]] = {}
    for f in facts:
        for k, ks in f.get("objects", {}).get("keys", {}).items():
            names.setdefault(k, set()).update(ks)
    prof["dictKeys"] = {k: sorted(v) for k, v in sorted(names.items())}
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
    # Flate encoder level per stream kind, pinned when every sample stream of the kind
    # recompresses to its exact bytes at a level
    levels: dict[str, set[int]] = {}
    unknown: set[str] = set()  # kinds with a stream no level reproduces (or too large)
    for f in facts:
        for r in f["resources"]:
            if "flateLevel" in r:
                level = r["flateLevel"]
                if level is None or level < 0:
                    unknown.add(r["kind"])
                else:
                    levels.setdefault(r["kind"], set()).add(level)
    prof["flateLevels"] = {k: sorted(v) for k, v in sorted(levels.items()) if k not in unknown}
    widths: dict[str, set[int]] = {}
    for f in facts:
        for r in f["resources"]:
            if r.get("wrapperWidth"):
                widths.setdefault(r["kind"], set()).add(r["wrapperWidth"])
    prof["wrapperWidths"] = {k: sorted(v) for k, v in sorted(widths.items())}
    prof["containerMaxBytes"] = int(cont * BUDGET) + 1024
    dec = max(
        [r.get("decodedBytes") or 0 for f in facts for r in f["resources"] if r["kind"] == "container"] or [0]
    )
    prof["containerMaxDecodedBytes"] = int(dec * BUDGET) + 1024
    gaps = {k: max((f.get("gaps") or {}).get(k, 0) for f in facts) for k in GAP_KEYS}
    prof["gaps"] = {
        "commentBytes": gaps["commentBytes"] + GAP_SLACK,
        "strayBytes": gaps["strayBytes"] + GAP_SLACK,
        "whitespaceBytes": gaps["whitespaceBytes"] + WS_SLACK,
        # the chain trailers and xref stream dictionaries, summed: a reader sees them, so they
        # are not gaps, but unused keys there carry data; /Prev and /Size digits vary a little
        "trailerBytes": gaps["trailerBytes"] + 32,
        # free xref rows carry 15 digits each and no object: no more in the chain than the
        # samples had
        "freeEntries": gaps["freeEntries"],
        # old bodies of incremental updates: zero for a producer that writes one revision
        "supersededBytes": gaps["supersededBytes"] + GAP_SLACK if gaps["supersededBytes"] else 0,
        # numbers, names and strings spelled longer than they need (leading zeros, escapes)
        "spellingBytes": gaps["spellingBytes"] + SPELLING_SLACK,
        # a name written with #xx for a plain character (/I#44 for /ID): no slack, any one
        # more than the samples hides a key from the checks that read the bytes
        "nameEscapes": gaps["nameEscapes"],
        # xref sections in the chain (one per revision)
        "sections": gaps["sections"],
        # whitespace inside hex strings: producers write none, so no slack
        "hexWhitespace": gaps["hexWhitespace"],
        # zero-count xref subsections: never needed, so no slack
        "emptySubsectionBytes": gaps["emptySubsectionBytes"],
        # whitespace in ASCII85 and ASCIIHex bodies beyond the regular line layout: no slack
        "wrapperWhitespace": gaps["wrapperWhitespace"],
        # the comment contents in file order: pinned when every sample has the same ones,
        # otherwise only their length counts (commentBytes)
        "commentSha": sorted({(f.get("gaps") or {}).get("commentSha", "") for f in facts})[:1]
        if len({(f.get("gaps") or {}).get("commentSha", "") for f in facts}) == 1
        else [],
        # generation numbers of in-use rows (a producer writes 0) and the free rows, pinned
        # when every sample has the same ones
        "generations": sorted({x for f in facts for x in (f.get("gaps") or {}).get("generations", [])}),
        "freeRowsSha": _same_in_all([[(f.get("gaps") or {}).get("freeRowsSha", "")] for f in facts]),
        # the old bodies of incremental updates: pinned when every sample has the same ones
        "supersededSha": _same_in_all([(f.get("gaps") or {}).get("supersededSha", []) for f in facts]),
        # the header line ("%PDF-1.x"): not part of the skeleton, pinned here
        "header": sorted({(f.get("gaps") or {}).get("header", "") for f in facts}),
        # how /ID is written (hex, two entries, their lengths): its 32 bytes stay free
        "idForms": sorted({x for f in facts for x in (f.get("gaps") or {}).get("idForms", [])}),
        # whitespace byte values the producer writes; any other value counts in full
        "whitespaceKinds": sorted(
            {k for f in facts for k in (f.get("gaps") or {}).get("whitespaceKinds", {})}
        ),
    }
    stats = [expansion_stats(f) for f in facts]
    prof["expansion"] = {
        "ratio": round(max(x["ratio"] for x in stats) * 1.25 + 0.5, 3),
        "highRatioBytes": int(max(x["highRatioBytes"] for x in stats) * BUDGET) + EXPANSION_MIN_BYTES,
    }
    prof["resourceTotal"] = max(len(f["resources"]) for f in facts)
    # separator spellings per token-pair context and the columns where each is written
    sep_file: dict = {}
    sep_content: dict = {}
    for f in facts:
        sep_file = gaps_mod.merge_columns(sep_file, (f.get("gaps") or {}).get("separatorColumns", {}))
        sep_content = gaps_mod.merge_columns(sep_content, f["content"].get("separatorColumns", {}))
    prof["separators"] = {"file": sep_file, "content": sep_content}
    # instructions whose operands do not fit the operator: none in a conforming producer
    prof["operandMisfitMax"] = max(f.get("content", {}).get("operandMisfit", 0) for f in facts)
    # page content bytes that are not instructions (whitespace beyond one separator, comments)
    prof["contentExtraBytesMax"] = max(_content_extra(f) for f in facts) + WS_SLACK
    shas = {f["content"].get("commentSha", "") for f in facts}
    prof["contentCommentSha"] = next(iter(shas)) if len(shas) == 1 else ""  # pinned when constant
    shape: dict[str, list[int]] = {}
    for f in facts:
        for op, (i, d) in f["content"].get("fieldOperandShape", {}).items():
            cur = shape.setdefault(op, [0, 0])
            cur[0], cur[1] = max(cur[0], i), max(cur[1], d)
    prof["fieldOperandShape"] = dict(sorted(shape.items()))
    learn_forms(prof, facts)
    prof["toUnicodeUnmappedMax"] = max(f.get("toUnicodeUnmapped", 0) for f in facts)
    # glyphs no shown string draws. A subsetter that keeps only .notdef and the used glyphs
    # (no sample has another) admits none. One that keeps a fixed range (ReportLab keeps the
    # printable ASCII glyphs) varies with the text, so there each undrawn glyph must be one
    # the samples or the reference font have, bound to the same character (_unknown_glyphs,
    # char_mismatch)
    unused = [_unused_total(f, prof) for f in facts]
    prof["unusedGlyphsMax"] = [max(u[0] for u in unused), max(u[1] for u in unused)]
    # the producer's convention for ToUnicode codes no glyph uses (for example <0000>): an
    # entry that follows it carries nothing, any other target counts
    targets = {t for f in facts for t in f.get("toUnicodeUnusedTargets", {})}
    prof["toUnicodeUnusedTargets"] = sorted(targets) if len(targets) <= MAX_UNUSED_TARGETS else None
    # the codes of unused entries follow the font (all codes without a glyph), entry counts
    # match their blocks, and the codespaces are the samples'
    xs = [f.get("xrefStreams") or {} for f in facts]
    prof["xrefStreams"] = {
        "predictors": sorted({p for x in xs for p in x.get("predictors", [])}),
        "rowTypes": sorted({t for x in xs for t in x.get("rowTypes", [])}),
        "objstmIndexBadMax": max(x.get("objstmIndexBad", 0) for x in xs),
    }
    prof["widthsSpanBadMax"] = max(f.get("widthsSpanBad", 0) for f in facts)
    prof["toUnicodeUnusedCodesOffMax"] = max(f.get("toUnicodeUnusedCodesOff", 0) for f in facts)
    prof["toUnicodeEntriesBadMax"] = max(f.get("toUnicodeEntriesBad", 0) for f in facts)
    prof["toUnicodeCodespaces"] = sorted({c for f in facts for c in f.get("toUnicodeCodespaces", [])})
    prof["widthsOffMax"] = max(f.get("widthsOff", 0) for f in facts)
    # CIDFont /W bound to the program only for a producer that always writes it that way
    prof["cidWidthsExact"] = all(f.get("cidWidthsOff", 0) == 0 for f in facts)
    prof["sfntUnaccountedMax"] = max(
        [ft.get("sfntUnaccounted", 0) for f in facts for ft in f["fonts"]] or [0]
    )
    fonts = [ft for f in facts for ft in f["fonts"] if "error" not in ft]
    dates = {tuple(ft.get("headDates", [])) for ft in fonts}
    prof["fontStructure"] = {
        # a writer that computes table checksums and the font checksum leaves no room there
        "checksumBadMax": max([ft.get("checksumBad", 0) for ft in fonts] or [0]),
        "headAdjust": bool(fonts) and all(ft.get("headAdjustOk") for ft in fonts),
        "tableExcessMax": max([ft.get("tableExcess", 0) for ft in fonts] or [0]),
        "padNonZeroMax": max([ft.get("padNonZero", 0) for ft in fonts] or [0]),
        "dirBadMax": max([ft.get("dirBad", 0) for ft in fonts] or [0]),
        "cmapLanguages": sorted({x for ft in fonts for x in ft.get("cmapLanguages", [])}),
        "tableBadMax": max([ft.get("tableBad", 0) for ft in fonts] or [0]),
        "duplicateGlyphsMax": max([ft.get("duplicateGlyphs", 0) for ft in fonts] or [0]),
        # a producer whose glyph headers hold their points' box: another box carries data
        "bboxDevMax": max([ft.get("bboxDev", 0) for ft in fonts] or [0]),
        # glyphs in a program: duplicate glyph bodies would add room, so a bound on the count
        "numGlyphsMax": math.ceil(
            max([ft.get("numGlyphs", 0) for ft in fonts] or [0]) * (1 + GLYPH_COUNT_SHARE)
        ),
        "tableLayouts": sorted({ft["tableLayout"] for ft in fonts if "tableLayout" in ft}),
        # head dates: pinned when every font of every sample has the same (no fresh subset)
        "headDates": [list(x) for x in dates] if len(facts) >= MIN_PIN_SAMPLES and len(dates) == 1 else [],
        "headDateMin": min([min(x) for x in dates if x] or [0]),
        **_head_stamp(dates, len(facts)),
    }
    # /Widths and /W: the writer's rounding of the program's advance widths
    miss = [f.get("widthsMiss") for f in facts if f.get("widthsMiss")]
    prof["widthsRounding"] = [i for i in range(len(miss[0])) if all(m[i] == 0 for m in miss)] if miss else []
    prof["widthsBound"] = bool(prof["widthsRounding"]) or (
        prof["widthsOffMax"] == 0 and prof["cidWidthsExact"]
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


STRING_GROWTH, STRING_CAP = 32, 256  # a variable string: longest + 32 or twice it, at most 256


def string_bound(longest: int) -> int:
    """How long a variable string may be: the longest sample plus 32 bytes or twice it, at
    most STRING_CAP (never below the longest)."""
    return max(longest, min(STRING_CAP, max(longest + STRING_GROWTH, 2 * longest)))


def learn_header(samples: list[tuple[dict, dict]], ref: dict) -> dict:
    """Per header field of head, hhea, maxp and post, how a document's value is bound:
    `derived` (it must equal the value recomputed from the glyph data: every sample did),
    `pin` (the values allowed: the samples' values, with fewer than 3 samples the reference
    font's value or the most common sample value), or `range` for a glyph dependent field
    the producer does not recompute (between the recomputed value and the reference font's,
    or the samples' extreme, on the side the glyph set grows)."""
    out: dict[str, dict] = {}
    if not samples:
        return out
    names = set.intersection(*(set(h) for h, _ in samples))
    for k in sorted(names):
        vals = [h[k] for h, _ in samples]
        if (k in HEADER_DERIVED or k in HEADER_MASKED) and all(_derived_eq(k, h[k], d) for h, d in samples):
            out[k] = {"derived": True}
        elif k in HEADER_MASKED:
            mask = 0
            for v in [*vals, ref.get(k, 0)]:
                mask |= v
            out[k] = {"mask": mask, "values": sorted(set(vals))}
        elif k in HEADER_DERIVED and len(set(vals)) > 1:
            grows = k in HEADER_GROWS
            far = max(vals) if grows else min(vals)
            if k in ref:
                far = max(far, ref[k]) if grows else min(far, ref[k])
            out[k] = {"range": far, "grows": grows}
        elif len(samples) >= MIN_PIN_SAMPLES:
            out[k] = {"pin": sorted(set(vals))}
        else:
            common = Counter(vals).most_common(1)[0][0]
            out[k] = {"pin": sorted({ref.get(k, common), common})}
    return out


def _derived_eq(k: str, v: int, derived: dict) -> bool:
    """A field equal to its recomputed value; numberOfHMetrics may also be the glyph count
    (a writer that does not compact the trailing equal advances)."""
    if k not in derived:
        return False
    if k == "hhea.numberOfHMetrics" and v == derived.get("maxp.numGlyphs"):
        return True
    return derived[k] == v


def header_off(ft: dict, rule: dict) -> list[str]:
    """Header fields of a font program outside their learned rule (see learn_header)."""
    have, derived = ft.get("header") or {}, ft.get("headerDerived") or {}
    bad = [k for k in rule if k not in have]
    for k, v in have.items():
        r = rule.get(k)
        if r is None:
            bad.append(k)
        elif "derived" in r:
            if not _derived_eq(k, v, derived):
                bad.append(k)
        elif "mask" in r:  # pruned bits: the samples' value, or recomputed bits of the mask
            d = derived.get(k)
            if v not in r["values"] and (d is None or v & ~r["mask"] or v & ~d):
                bad.append(k)
        elif "range" in r:
            d = derived.get(k)
            if d is None or not (d <= v <= r["range"] if r["grows"] else r["range"] <= v <= d):
                bad.append(k)
        elif v not in r["pin"]:
            bad.append(k)
    return sorted(set(bad))


MAC_EPOCH_OFFSET = 2082844800  # seconds from 1904-01-01 (sfnt dates) to 1970-01-01
CLOCK_SLACK = 86400  # a font stamped up to a day ahead of the checking clock
# a document date may be up to a year before the samples' earliest: a template learned from
# recent samples still verifies documents issued before them (about 1 bit more per date)
DATE_SLACK = 365 * 86400
# the verify date (the request's `today`): dates are bounded by it, not by the wall clock
_TODAY: contextvars.ContextVar[datetime.date | None] = contextvars.ContextVar("today", default=None)


def verify_now() -> int:
    """Seconds since 1970 at the end of the verify date (the wall clock without one)."""
    today = _TODAY.get()
    if today is None:
        return int(time.time())
    return calendar.timegm((today + datetime.timedelta(days=1)).timetuple())


def _in_date_window(start: int, lo: int, hi: int, latest: int = 0) -> bool:
    """From a year before the samples' earliest to the verify date (or the samples' latest,
    when the verify date is set before the samples were made), a day of clock slack."""
    return start - DATE_SLACK <= lo and hi <= max(verify_now(), latest) + CLOCK_SLACK


def _duplicates(ft, fp) -> int:
    """Extra copies of a glyph shape in a program; with a reference font, shapes the reference
    has several times (Latin A and Cyrillic A) are not counted."""
    if not fp.get("reference"):
        return ft.get("duplicateGlyphs", 0)
    same = set(fp.get("refDuplicates") or ())
    seen: set[str] = set()
    n = 0
    for g in ft.get("glyphs") or []:
        if g in seen and g not in same:
            n += 1
        seen.add(g)
    return n


def _head_stamp(dates: set, n: int) -> dict:
    """head dates of a producer that stamps `modified` on save: created is the same in every
    sample, modified differs. Created is then pinned and modified starts at the earliest."""
    dates = {d for d in dates if len(d) == 2}
    created = {c for c, _ in dates}
    if n < MIN_PIN_SAMPLES or len(created) != 1 or len(dates) < 2:
        return {}
    return {"headCreated": created.pop(), "headModifiedMin": min(m for _, m in dates)}


def _head_dates_check(prof, fam, dates) -> str | None:
    """None when the head dates are the samples', or when created is the pinned one and
    modified lies from the samples' earliest to now, for a producer whose samples were
    stamped or whose head recompiles as fontTools writes it (it may stamp on save, samples
    saved in one second cannot show it: about 32 bits per font, a capacity row); "bad"
    otherwise."""
    fs = prof.get("fontStructure") or {}
    pinned = fs.get("headDates") or []
    if not pinned and "headCreated" not in fs:
        return None
    if dates in pinned:
        return None
    now = verify_now() + MAC_EPOCH_OFFSET + CLOCK_SLACK
    if "headCreated" in fs:
        return None if dates[0] == fs["headCreated"] and fs["headModifiedMin"] <= dates[1] <= now else "bad"
    fp = (prof.get("fonts") or {}).get(fam) or {}
    stamped = "head" in (fp.get("roundTrip") or []) and any(
        dates[0] == c and m <= dates[1] <= now for c, m in pinned
    )
    return None if stamped else "bad"


def _layout_bound(b: int, ref_bytes: int | None) -> int:
    """A layout table's size bound: the largest sample's grown as pairs of glyphs grow with the
    glyph count bound (kerning and contextual lookups pair glyphs), never more than the
    reference font's table (a subset holds no more than its font)."""
    grown = math.ceil(b * (1 + GLYPH_COUNT_SHARE) ** 2) + ROLE_SLACK_BYTES
    return max(b, min(grown, ref_bytes)) if ref_bytes else grown


def _closure_excused(ft, fp: dict) -> bool:
    """Whether a program's GSUB closure glyphs are not counted as undrawn: its GSUB is the
    pinned one; or with a reference font every closure glyph is a glyph the reference's GSUB
    substitutes in; or without one (the closure glyphs that no sample had are then new glyphs
    without a reference: FONT_GLYPH_UNVERIFIED within the new glyph budget)."""
    pin = fp.get("pinnedTableSha", {})
    if "GSUB" in pin and (ft.get("tableSha") or {}).get("GSUB") == pin["GSUB"]:
        return True
    if not fp:
        return False
    if not fp.get("reference"):
        return True
    keys = ft.get("keys") or []
    want = set(fp.get("refClosure") or [])
    return bool(want) and all(i < len(keys) and keys[i] in want for i in ft.get("closure") or [])


def _unused_total(facts, prof=None) -> tuple[int, int]:
    """Glyphs (and their bytes) no shown string draws, over the document's TrueType programs,
    GSUB closure glyphs left out where _closure_excused."""
    fam_of = {ft.get("obj"): ft for ft in facts.get("fonts") or []}
    n = b = 0
    for num, v in (facts.get("unusedGlyphs") or {}).items():
        if v[0] < 0:
            continue
        n, b = n + v[0], b + v[1]
        ft = fam_of.get(int(num)) or {}
        fp = (((prof or {}).get("fonts") or {}).get(ft.get("family")) or {}) if prof else {}
        if len(v) > 3 and v[2] and _closure_excused(ft, fp):
            n, b = n - v[2], b - v[3]
    return n, b


def _charset_allowed(learned: int) -> int:
    """Charset classes a learned class admits: text classes nest (printable ASCII, other
    PDFDocEncoding text, UTF-16BE), and a variable string is visible metadata, so any text
    class is allowed. Binary (control characters, UTF-16 that does not decode) only when the
    samples had it."""
    return learned | 1 | 2 | 4


ROLE_SLACK_BYTES = 8  # a role's written size may exceed the largest sample by this...
ROLE_SLACK_SHARE = 0.02  # ...or by this share, whichever is more
STRING_SLACK = 8  # bytes a variable string may grow over the longest sample


def _same_in_all(sets: list[list[str]]) -> list[str]:
    """The hash list every sample has, or [] (not pinned) when they differ or are empty."""
    first = sorted(sets[0]) if sets else []
    return first if first and all(sorted(x) == first for x in sets) else []


def _content_extra(facts) -> int:
    """Page content bytes beyond the instructions as pikepdf writes them back (one separator
    per token): extra whitespace and comments."""
    c = facts.get("content") or {}
    if "extraBytes" in c:  # string spelling (escapes) is not filler: only separators and comments
        return c["extraBytes"]
    decoded = sum(p.get("decodedBytes", 0) for p in c.get("pages", []))
    return max(0, decoded - c.get("canonicalBytes", decoded))


CERT_SLACK = 64  # bytes a certificate or the CMS container may grow over the samples
MAX_UNUSED_TARGETS = 4  # targets of unused ToUnicode codes that still make a convention
# head created/modified (seconds since 1904) may not pass 2100-01-01 nor precede the samples'
FONT_DATE_MAX = 6185289600
MIN_PIN_SAMPLES = 3  # a value or object is pinned only when this many samples agree on it
FEW_SAMPLES_WARNING = "fewer than 3 samples: value pins disabled"
NO_REFERENCE_WARNING = (
    "subset font {} has no reference font: glyphs no sample had cannot be verified, so new "
    "characters leave covert capacity in their outlines and programs (FONT_GLYPH_UNVERIFIED); "
    "learn with --reference-font to close it"
)


LAYOUT_WARNING = (
    "font {} has OpenType layout tables ({}) that vary between the samples and are not "
    "recomputed: they are bounded by size only, so their full size is covert capacity; "
    "supply --reference-font to bound them by the reference"
)


def unbounded_layout(prof: dict | None) -> list[tuple[str, str]]:
    """Font families of a profile with layout tables bounded by size only."""
    return sorted(
        (fam, ", ".join(e["layoutUnpinned"]))
        for fam, e in ((prof or {}).get("fonts") or {}).items()
        if e.get("layoutUnpinned")
    )


def unverified_fonts(prof: dict | None) -> list[str]:
    """Subset font families of a profile that have no reference font."""
    return sorted(
        fam
        for fam, e in ((prof or {}).get("fonts") or {}).items()
        if e.get("subset") and not e.get("reference")
    )


ROLE_MATCH = 0.6  # key sets of one kind this similar (Jaccard) are one role with optional keys
NEVER_PINNED_KINDS = ("stream:/ObjStm", "stream:/XRef", "trailer")  # they follow the object layout


def _merge_values(dst: dict, values: dict, counts: Counter | None = None) -> None:
    """Merge value shapes (see facts.value_shapes) into `dst`; `counts` gets one per path."""
    for path, sh in values.items():
        t = dst.setdefault(path, {})
        if counts is not None:
            counts[path] += 1
        for k, v in sh.items():
            if k == "v":
                t.setdefault("v", set()).update(v)
            elif k in ("L", "D", "Z"):
                t.setdefault(k, set()).update(v)
            elif k == "tmin":
                t["tmin"] = min(t.get("tmin", v), v)
            elif k == "cs":
                t["cs"] = t.get("cs", 0) | v
            elif k == "n":
                lo, hi = t.get("n", v)
                t["n"] = [min(lo, v[0]), max(hi, v[1])]
            else:
                t[k] = max(t.get(k, 0), v)


def places_off(d: int, z: int, places: int, zeros: int | None = None) -> bool:
    """One number against the samples' decimal places (the one rule for every number sealgate
    checks). `z`: its trailing fraction zeros. More places is off. Where every sample had
    `places` places (zeros None: a fixed format, or a producer that strips zeros), a value
    with fewer that ends in a zero is off too (neither writes it; at most one bit per number
    that ends in a zero). Where the samples' places varied (a producer that strips zeros),
    more trailing zeros than the samples wrote (`zeros`) is off."""
    if d > places:
        return True
    return z > zeros if zeros is not None else (z > 0 and d < places)


def _decimals_off(sh: dict, places: int) -> bool:
    """places_off over a value shape's decimal places (D) and those of its values that end in
    a zero (Z)."""
    return any(places_off(p, 0, places) for p in sh.get("D", [])) or any(
        places_off(p, 1, places) for p in sh.get("Z", [])
    )


def _alike(a: set, b: set) -> float:
    """How alike two key sets of one kind are: 1 when one holds the other and is at least
    half its size (a producer that writes optional keys), else their Jaccard index."""
    small, big = (a, b) if len(a) <= len(b) else (b, a)
    if small <= big and 2 * len(small) >= len(big):
        return 1.0
    return _jaccard(a, b)


def _jaccard(a: set, b: set) -> float:
    return len(a & b) / max(1, len(a | b))


def _role_records(f) -> list[dict]:
    out = []
    for role, r in (f.get("objects") or {}).get("roles", {}).items():
        kind = r.get("kind", role.split("{", 1)[0])
        keys = r.get("keys")
        if keys is None:  # older facts: the key set from the role name
            keys = role.split("{", 1)[1].rstrip("}").split(",") if "{" in role else []
        out.append({**r, "kind": kind, "keys": [k for k in keys if k]})
    return out


def _role_size(recs, shapes: dict, optional: set) -> int:
    """The largest size an object of the role may have with its values inside their shapes:
    per sample, the bytes outside the variable strings and names, at most; plus each of their
    length bounds, and every optional key with its value at the bound. Without that, a
    document whose long values fall together (each seen, never at once) would be over."""
    var = {
        p: sh["len"]
        for p, sh in shapes.items()
        if "len" in sh and "[]" not in p and p.rsplit("#", 1)[-1] in ("str", "name")
    }
    fixed = 0
    for _, r in recs:
        vals = r.get("values", {})
        fixed = max(fixed, r["bytes"] - sum(vals[p].get("len", 0) for p in var if p in vals))
    keyed = {p.split("#", 1)[0] for p in var}
    extra = sum(len(k) + 4 for k in optional if k not in keyed)  # an optional key of another shape
    extra += sum(len(p.split("#", 1)[0]) + 4 for p in var if p.split("#", 1)[0] in optional)
    largest = max(r["bytes"] for _, r in recs)
    return max(largest, fixed + sum(var.values()) + extra)


def widths_growth(doc: dict, learned: dict) -> int:
    """Bytes a font dictionary's width arrays (/Widths, a CIDFont's /W) hold over the
    samples' longest: their entries follow the glyph set and each is bound to the program's
    advance width, so they may grow with the glyph count share like the program's tables
    (entries past that share are not excused)."""
    out = 0
    for base in ("/Widths", "/W"):
        nums = [sh for p, sh in learned.items() if p.startswith(base + "[") and p.endswith("#num")]
        if not nums:
            continue
        elem = max(sh.get("i", 1) + (sh.get("d", 0) + 1 if sh.get("d") else 0) + 1 for sh in nums)
        for p, sh in learned.items():
            if (p.split("#", 1)[0] == base or p.startswith(base + "[")) and p.endswith("#arr") and "n" in sh:
                hi, got = sh["n"][1], (doc.get(p) or {}).get("n", [0, 0])[1]
                out += max(0, min(got, math.ceil(hi * (1 + GLYPH_COUNT_SHARE))) - hi) * elem
    return out


def learn_roles(facts) -> dict[str, Any]:
    """Per structural role: the largest written size plus a tight slack, and per value path
    the shape the samples had.

    A role is an object kind with a key set; key sets of one kind that are alike (_alike)
    form one role whose keys present in every sample are required and the others optional.
    A name or string that is the same in at least MIN_PIN_SAMPLES samples is pinned (keyed
    hash); a variable one gets a length bound (names: the longest, strings: see
    string_bound) and strings keep their charset class. A date keeps its exact length and
    form only. Numbers keep their integer digits and decimal places, arrays their length
    range. A role whose objects are identical in every sample (and in at least
    MIN_PIN_SAMPLES) is pinned whole, except for objects that follow the glyph set of a
    subset font and object and xref stream dictionaries. With fewer than MIN_PIN_SAMPLES
    samples nothing is pinned."""
    n_samples = len(facts)
    clusters: dict[str, list[dict[str, Any]]] = {}
    for i, f in enumerate(facts):
        for r in sorted(_role_records(f), key=lambda x: (x["kind"], x["keys"])):
            ks = set(r["keys"])
            cands: list[dict[str, Any]] = clusters.setdefault(r["kind"], [])
            best: Any = max(cands, key=lambda c: _alike(ks, c["all"]), default=None)
            if best is None or (best["all"] != ks and _alike(ks, best["all"]) < ROLE_MATCH):
                fresh: dict[str, Any] = {"all": set(), "core": None, "recs": []}
                cands.append(fresh)
                best = fresh
            best["all"] = best["all"] | ks
            best["core"] = ks if best["core"] is None else best["core"] & ks
            best["recs"].append((i, r))
    out: dict[str, Any] = {}
    for kind, cands in sorted(clusters.items()):
        for c in cands:
            files = {i for i, _ in c["recs"]}
            values: dict[str, dict] = {}
            counts: Counter = Counter()
            per_file: dict[int, dict] = {}
            for i, r in c["recs"]:
                _merge_values(per_file.setdefault(i, {}), r.get("values", {}))
            for v in per_file.values():
                _merge_values(values, v, counts)
            few = n_samples < MIN_PIN_SAMPLES
            shapes = {}
            for path, t in sorted(values.items()):
                vk = path.rsplit("#", 1)[-1]
                vals = t.get("v", set())
                pinned = (
                    not few and counts[path] >= MIN_PIN_SAMPLES and len(vals) == 1 and "<many>" not in vals
                )
                if vk in ("name", "str") and pinned:
                    shapes[path] = {"pin": sorted(vals)}
                elif vk == "name":
                    shapes[path] = {"len": t.get("len", 0)}
                elif vk == "str":
                    cs = t.get("cs", 0)
                    shapes[path] = {"len": string_bound(t.get("len", 0)), **({"cs": cs} if cs else {})}
                elif vk == "date":
                    # never pinned: its length, and a window from the samples' earliest to
                    # the verify date
                    shapes[path] = {"L": sorted(t.get("L", set()))} | (
                        {"from": t["tmin"], "to": t["t"]} if "tmin" in t else {}
                    )
                else:
                    shapes[path] = {k: v for k, v in t.items() if k in ("i", "d", "n")}
                    if vk == "num" and "d" in t:
                        if len(t.get("D", ())) == 1:
                            # a fixed format (%.2f) or a producer that strips zeros whose
                            # samples all had D places (places_off without zeros)
                            shapes[path]["D"] = sorted(t["D"])
                        else:  # places varied: a producer that strips zeros (places_off with zeros)
                            shapes[path]["Z"] = sorted(t.get("Z", set()))
            core = sorted(c["core"] or [])
            size = _role_size(c["recs"], shapes, set(c["all"]) - set(core))
            name = kind + "{" + ",".join(core) + "}"
            while name in out:
                name += "+"
            role: dict[str, Any] = {
                "kind": kind,
                "keys": core,
                "optional": sorted(c["all"] - set(core)),
                "bytes": size + max(ROLE_SLACK_BYTES, math.ceil(size * ROLE_SLACK_SHARE)),
                "values": shapes,
            }
            gd = any(r.get("gd") for _, r in c["recs"])
            if gd:
                role["glyphDependent"] = True
            hashes = {tuple(r.get("h", ["<many>"])) for _, r in c["recs"]}
            if (
                not few
                and not gd
                and kind not in NEVER_PINNED_KINDS
                and len(files) == n_samples
                and len(hashes) == 1
                and "<many>" not in next(iter(hashes))
            ):
                role["pin"] = list(next(iter(hashes)))
            out[name] = role
    return out


def unseen_metadata(facts, prof) -> dict[str, list[str]]:
    """Per kind, the allowlisted metadata keys (facts.METADATA_ALLOWLIST) the samples never had
    whose values keep to their rules: a warning instead of a key-set finding. Empty when the
    profile sets allowUnseenMetadataKeys to false."""
    if prof.get("allowUnseenMetadataKeys") is False:
        return {}
    known = prof.get("dictKeys", {})
    out: dict[str, list[str]] = {}
    for kind, keys in ((facts.get("objects") or {}).get("metadataKeys") or {}).items():
        if kind not in known:
            continue
        ok = sorted(k for k, m in keys.items() if k != "<without>" and k not in known[kind] and m.get("ok"))
        if ok:
            out[kind] = ok
    return out


def _strip_metadata(records: list[dict], excused: dict[str, list[str]], meta: dict) -> list[dict]:
    """Role records without the excused metadata keys: their keys, value paths, bytes and
    content hash (the hash of the dictionary without them, from the facts)."""
    out = []
    for r in records:
        drop = excused.get(r["kind"], [])
        if not drop:
            out.append(r)
            continue
        vals = r.get("values", {})
        without = meta[r["kind"]].get("<without>", {}).get(",".join(drop))
        out.append(
            {
                **r,
                "keys": [k for k in r["keys"] if k not in drop],
                "values": {
                    p: v for p, v in vals.items() if not any(p.startswith((k + "#", k + "/")) for k in drop)
                },
                "bytes": r["bytes"] - excused_bytes(meta, r["kind"], drop),
                "h": [without] if without else r.get("h", []),
            }
        )
    return out


def excused_bytes(meta: dict, kind: str, keys: list[str]) -> int:
    """Written bytes of excused metadata keys (with their values)."""
    return sum(meta[kind][k]["bytes"] for k in keys)


def match_roles(facts, learned: dict, excused: dict | None = None) -> tuple[dict[str, dict], list[dict]]:
    """Map the document's roles to the learned ones: same kind, every required key and no key
    outside the required and optional ones; the role with the most required keys wins.
    Returns (learned name -> merged record, records that match no learned role)."""
    by_kind: dict[str, list[tuple[str, dict]]] = {}
    for name, lr in learned.items():
        kind = lr.get("kind", name.split("{", 1)[0])
        by_kind.setdefault(kind, []).append((name, lr))
    matched: dict[str, dict] = {}
    unmatched = []
    records = _role_records(facts)
    if excused:
        records = _strip_metadata(records, excused, facts["objects"]["metadataKeys"])
    for r in records:
        ks = set(r["keys"])
        best = None
        for name, lr in by_kind.get(r["kind"], []):
            core = set(lr.get("keys", name.split("{", 1)[1].rstrip("}").split(",") if "{" in name else []))
            core.discard("")
            if core <= ks <= core | set(lr.get("optional", [])) and (best is None or len(core) > best[1]):
                best = (name, len(core))
        if best is None:
            unmatched.append(r)
            continue
        m = matched.setdefault(best[0], {"n": 0, "bytes": 0, "values": {}, "h": set()})
        m["n"] += r.get("n", 1)
        m["bytes"] = max(m["bytes"], r["bytes"])
        m["h"].update(r.get("h", ["<many>"]))
        _merge_values(m["values"], r.get("values", {}))
    return matched, unmatched


# /Widths and CIDFont /W follow the codes a document uses. When the profile binds every entry
# to the font program (widthsBound), or the font is a subset, their array lengths are left
# to the role's byte budget.
PROGRAM_BOUND_ARRAYS = frozenset({"/W#arr", "/W[]#arr", "/Widths#arr"})


def _role_name(role: str) -> str:
    """The kind of a role, for finding details (the key set can be long)."""
    return role.split("{", 1)[0]


def _check_roles(facts, prof, *, matched_version: bool = True) -> list[Finding]:
    """OBJECT_BUDGET for an object whose structural role the samples never had, that is larger
    than its role allows, or whose values leave the learned shape (another pinned value, a
    longer name or string, more digits or decimal places, another array length, a date of
    another length). For an unmatched document (`matched_version=False`) the roles the nearest
    version has are held to the same rules; new roles count against UNKNOWN_KIND_BYTES."""
    learned = prof.get("roles")
    if learned is None:
        return []
    out = []
    got, new = match_roles(facts, learned, unseen_metadata(facts, prof))
    if matched_version:
        for r in new:
            out.append(_f("OBJECT_BUDGET", f"{r['kind']}: a key set not seen in the approved samples"))
    else:
        total = sum(r.get("n", 1) * r["bytes"] for r in new)
        if total > UNKNOWN_KIND_BYTES:
            names = " ".join(sorted({r["kind"] for r in new})[:6])
            out.append(_f("OBJECT_BUDGET", f"{total} bytes in roles the nearest version lacks: {names}"))
    bound = prof.get("widthsBound", prof.get("cidWidthsExact"))
    for role, r in sorted(got.items()):
        lr = learned[role]
        name = _role_name(role)
        if r["bytes"] > lr["bytes"] + widths_growth(r["values"], lr["values"]):
            out.append(_f("OBJECT_BUDGET", f"{name}: {r['bytes']} bytes, role allows {lr['bytes']}"))
        if "pin" in lr and not r["h"] <= set(lr["pin"]):
            out.append(_f("OBJECT_BUDGET", f"{name}: content differs from the approved samples"))
        bad = []
        for path, sh in sorted(r["values"].items()):
            ls = lr["values"].get(path)
            if ls is None:
                bad.append(f"{path} not seen")
                continue
            if "pin" in ls and not set(sh.get("v", [])) <= set(ls["pin"]):
                bad.append(f"{path} value")
            if sh.get("len", 0) > ls.get("len", 1 << 62):
                bad.append(f"{path} length {sh['len']}")
            if "cs" in ls and sh.get("cs", 0) & ~_charset_allowed(ls["cs"]):
                bad.append(f"{path} charset")
            if "L" in ls and not set(sh.get("L", [])) <= set(ls["L"]):
                bad.append(f"{path} length {sorted(sh.get('L', []))[:3]}")
            if sh.get("bad"):
                bad.append(f"{path} not a calendar date")
            if (
                "from" in ls
                and "t" in sh
                and not _in_date_window(ls["from"], sh.get("tmin", sh["t"]), sh["t"], ls.get("to", 0))
            ):
                bad.append(f"{path} date outside the window")
            if (
                sh.get("i", 0) > ls.get("i", 1 << 62)
                or sh.get("d", 0) > ls.get("d", 1 << 62)
                or ("D" in ls and _decimals_off(sh, max(ls["D"])))
                or ("Z" in ls and not set(sh.get("Z", [])) <= set(ls["Z"]))
            ):
                bad.append(f"{path} digits {sh.get('i', 0)}.{sh.get('d', 0)}")
            if (
                "n" in sh
                and "n" in ls
                and not (path in PROGRAM_BOUND_ARRAYS and (bound or lr.get("glyphDependent")))
                and not (ls["n"][0] <= sh["n"][0] and sh["n"][1] <= ls["n"][1])
            ):
                bad.append(f"{path} array length {sh['n'][0]}-{sh['n'][1]}")
        if bad:
            out.append(_f("OBJECT_BUDGET", f"{name} values: " + ", ".join(bad[:6])))
    return out


def _check_unreferenced(facts, prof):
    out = []
    for k, n in Counter(facts.get("objects", {}).get("unreferenced", [])).items():
        if n > prof.get("unreferencedMax", {}).get(k, 0):
            out.append(_f("UNREFERENCED_OBJECT", f"{k} x{n}"))
    return out


def _check_streams(facts, prof):
    """Encoding, Flate padding and container budgets of every stream (layout independent)."""
    out = []
    for r in facts["resources"]:
        if r["kind"] == "container":
            why = (
                "referenced"
                if r.get("referenced")
                else "size"
                if r["rawBytes"] > prof.get("containerMaxBytes", 0)
                else "decoded size"
                if r.get("decodedOverCap")
                or (r.get("decodedBytes") or 0) > prof.get("containerMaxDecodedBytes", 0)
                else None
            )
            if why:
                out.append(_f("OBJECT_BUDGET", f"container obj {r['obj']} {why}"))
        elif r.get("decodedOverCap"):
            out.append(_f("OBJECT_BUDGET", f"{r['kind']} obj {r['obj']} decoded size over the cap"))
        elif r["kind"] != "image" and f"{r['kind']}:{r['rawSha']}" not in prof["fixed"]:
            lim = prof.get("variableDecodedMaxBytes", {}).get(r["kind"])
            if lim is not None and (r.get("decodedBytes") or 0) > lim:
                out.append(
                    _f("OBJECT_BUDGET", f"{r['kind']} obj {r['obj']} decoded size {r['decodedBytes']}")
                )
            syn, cap = r.get("syntaxGaps"), prof.get("cmapSyntax", {})
            if r["kind"] == "cmap" and syn is not None:
                over = [f"{k} {syn[k]}" for k in syn if syn[k] > cap.get(k, 0)]
                if over:
                    out.append(_f("GAP_BYTES", f"cmap obj {r['obj']} " + ", ".join(over)))
        pinned = f"{r['kind']}:{r['rawSha']}" in prof["fixed"]
        pin = prof.get("flateLevels", {}).get(r["kind"])
        if pin and not pinned and "flateLevel" in r and r["flateLevel"] not in pin:
            out.append(
                _f("FLATE_PADDING", f"{r['kind']} obj {r['obj']} re-encoded (not the producer's level)")
            )
        width = r.get("wrapperWidth")
        if width and width not in prof.get("wrapperWidths", {}).get(r["kind"], []):
            w, term = divmod(width, 10)
            out.append(_f("GAP_BYTES", f"{r['kind']} obj {r['obj']} wrapper line width {w} end {term}"))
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
    return out + _check_images(facts)


SEPARATOR_SLACK = 8  # separator spelling bytes outside the learned pattern
GLYPH_COUNT_SHARE = 0.25  # glyphs a subset font may have over the largest sample
# sfnt tables whose size follows the glyph set (bounded by their format and the glyph count)
GLYPH_SPAN_TABLES = frozenset({"glyf", "loca", "hmtx"})
GLYPH_TABLES = frozenset({"glyf", "loca", "hmtx", "cmap", "post", "hdmx", "kern", "vmtx", "LTSH", "VDMX"})
# OpenType layout tables: their size follows the glyph set (a subsetter keeps the lookups of
# the glyphs it keeps), bounded like the other glyph following tables
LAYOUT_TABLES = frozenset({"GDEF", "GPOS", "GSUB", "MATH", "BASE", "JSTF"})
FORM_SLACK_BYTES, FORM_SLACK_SHARE = 64, 0.0  # a variable form over its largest sample
FORM_COUNT_SHARE = 0.25  # more drawing operators than the samples had (a QR code, a chart)
# path construction and painting: their count follows the drawn data
DRAWING_OPS = frozenset(
    {"re", "m", "l", "c", "v", "y", "h", "f", "f*", "F", "S", "s", "B", "B*", "b", "b*", "n"}
)


def _variable_forms(f, prof) -> list[dict]:
    return [r for r in f["resources"] if r["kind"] == "form" and f"form:{r['rawSha']}" not in prof["fixed"]]


def learn_forms(prof, facts) -> None:
    """Variable forms: the exact sequences when every sample has the same set (and there are
    at least MIN_PIN_SAMPLES samples); otherwise the operators seen and their counts: a count
    every sample agrees on stays exact, drawing operators and counts that vary may grow by
    FORM_COUNT_SHARE over the largest. Always: operand digits per operator, comments (pinned
    when constant), extra bytes, and the separators."""
    per_doc = [_variable_forms(f, prof) for f in facts]
    seqs = [sorted({r.get("formSequence", "") for r in rs}) for rs in per_doc]
    constant = len(facts) >= MIN_PIN_SAMPLES and all(x == seqs[0] for x in seqs)
    prof["formSequences"] = seqs[0] if constant else []
    counts: dict[str, set[int]] = {}
    shape: dict[str, list[int]] = {}
    for rs in per_doc:
        for r in rs:
            for op, n in r.get("formOps", {}).items():
                counts.setdefault(op, set()).add(n)
            for op, sh in r.get("formOperandShape", {}).items():
                cur = shape.setdefault(op, [0, 0, 0])
                for k, v in enumerate(sh):
                    cur[k] = max(cur[k], v)
    # a count the samples agree on stays exact; drawing operators, and any operator whose
    # count follows the data (a QR code wraps every module in q ... Q), get a range
    exact = len(facts) >= MIN_PIN_SAMPLES
    prof["formOps"] = {
        op: {"n": sorted(ns)}
        if exact and len(ns) == 1 and op not in DRAWING_OPS
        else {"max": max(ns) + math.ceil(max(ns) * FORM_COUNT_SHARE)}
        for op, ns in sorted(counts.items())
    }
    prof["formOperandShape"] = dict(sorted(shape.items()))
    # per form sequence, a frame template per instruction (as page content); names per
    # operator for a form of another sequence
    by_seq: dict[str, list] = {}
    names: dict[str, list] = {}  # op -> [name hashes, longest resource name]
    values: dict[str, list] = {}  # op -> per operand the value hashes seen
    docs_of: dict[str, set] = {}  # sequence -> the sample documents that have it
    for i_doc, rs in enumerate(per_doc):
        for r in rs:
            frs = r.get("formFrames")
            if frs is None:
                continue
            by_seq.setdefault(r.get("formSequence", ""), []).append(frs)
            docs_of.setdefault(r.get("formSequence", ""), set()).add(i_doc)
            for op, fr in zip(r.get("formSeq") or [], frs, strict=False):
                if fr is not None:
                    vs = values.setdefault(op, [set() for _ in fr])
                    if len(vs) == len(fr):
                        for k, e in enumerate(fr):
                            vs[k].add(e[1])
                    else:
                        values[op] = []  # operand counts vary: no values pinned
                for e in fr or []:
                    if e[0] == "N":
                        cur = names.setdefault(op, [set(), 0])
                        cur[0].add(e[1])
                        if e[3]:
                            cur[1] = max(cur[1], e[2])
    prof["formTemplates"] = {
        # values pinned only for a sequence every sample document has (a form that draws data,
        # a barcode, has a sequence per value: three of them may agree at a position by chance)
        sq: [
            frame_template(list(col), len(col) if len(docs_of[sq]) >= len(facts) else 0)
            for col in zip(*frs, strict=True)
        ]
        for sq, frs in sorted(by_seq.items())
        if len({len(x) for x in frs}) == 1
    }
    prof["formNames"] = {op: [sorted(v[0]), v[1]] for op, v in sorted(names.items())}
    # an operand with one value in every sample form (at least MIN_PIN_SAMPLES documents)
    prof["formValues"] = {
        op: [next(iter(v)) if len(v) == 1 else None for v in vs]
        for op, vs in sorted(values.items())
        if len(facts) >= MIN_PIN_SAMPLES and any(len(v) == 1 for v in vs)
    }
    # the string bytes one instruction shows: bounded like field text
    longest = max([r.get("formStringBytes", 0) for rs in per_doc for r in rs] or [0])
    prof["formStringBytesMax"] = int(longest * FIELD_BUDGET) + FIELD_SLACK
    shas = [sorted({r.get("formCommentSha", "") for r in rs}) for rs in per_doc]
    prof["formCommentSha"] = (
        shas[0] if len(facts) >= MIN_PIN_SAMPLES and all(x == shas[0] for x in shas) else None
    )
    prof["formCommentBytesMax"] = max([r.get("formCommentBytes", 0) for rs in per_doc for r in rs] or [0])
    prof["formExtraBytesMax"] = (
        max([r.get("formExtraBytes", 0) for rs in per_doc for r in rs] or [0]) + SEPARATOR_SLACK
    )
    cols: dict = {}
    for rs in per_doc:
        for r in rs:
            cols = gaps_mod.merge_columns(cols, r.get("formSeparatorColumns", {}))
    prof["separators"]["form"] = cols


def _form_frames_off(r, prof) -> tuple[list[str], int]:
    """A variable form's instructions against the frame template of its sequence; a form of
    a sequence the samples did not have: every name one the samples used with that operator,
    or a resource of that category no longer than theirs, and an operand every sample form
    had with one value keeps it (else a warning). Returns (critical details, warnings)."""
    frs = r.get("formFrames")
    if frs is None or "formTemplates" not in prof:
        return [], 0
    tps = prof["formTemplates"].get(r.get("formSequence", ""))
    if tps is not None and len(tps) == len(frs):
        offs = [frame_off(t, fr) for t, fr in zip(tps, frs, strict=True) if t is not None]
        n = sum(1 for cr, _ in offs if cr)
        return ([f"{n} instructions with operands outside the approved ones"] if n else []), sum(
            1 for cr, w in offs if w and not cr
        )
    learned, pinned = prof.get("formNames", {}), prof.get("formValues", {})
    n = warn = 0
    for op, fr in zip(r.get("formSeq") or [], frs, strict=False):
        pv = pinned.get(op) or []
        for k, e in enumerate(fr or []):
            if e[0] == "N":
                ln = learned.get(op, [[], 0])
                n += e[1] not in ln[0] and not (e[3] is True and e[2] <= ln[1])
            elif len(pv) == len(fr) and pv[k] is not None and e[1] != pv[k]:
                warn += 1
    return ([f"{n} names outside the approved ones"] if n else []), warn


def _check_forms(facts, prof) -> list[Finding]:
    """RESOURCE_UNKNOWN for a variable form outside what learn_forms learned."""
    out = []
    ops_l = prof.get("formOps")
    for r in _variable_forms(facts, prof):
        bad = []
        if "formOps" not in r:
            bad.append("content does not parse")
        elif prof.get("formSequences"):
            if r["formSequence"] not in prof["formSequences"]:
                bad.append("sequence")
        elif ops_l is not None:
            for op, n in sorted(r["formOps"].items()):
                e = ops_l.get(op)
                if e is None:
                    bad.append(f"operator {op}")
                elif n > e.get("max", 1 << 30) or ("n" in e and n not in e["n"]):
                    bad.append(f"{n} x {op}")
        elif r["formSequence"] not in prof.get("formSequences", []):  # a profile without formOps
            bad.append("sequence")
        frame_bad, frame_warn = _form_frames_off(r, prof)
        bad += frame_bad
        if frame_warn:
            out.append(_f("CONTENT_OPERANDS", f"form obj {r['obj']} {frame_warn} operands with other values"))
        learned = prof.get("formOperandShape", {})
        for op, sh in sorted(r.get("formOperandShape", {}).items()):
            i, d = [*sh, 0][:2]
            li, ld = [*learned.get(op, (0, 0)), 0][:2]
            if i > li + 1 or d > ld:  # per value places: the form's frames (places_off)
                bad.append(f"{op} operand digits {i}.{d}")
        if r.get("formStringBytes", 0) > prof.get("formStringBytesMax", 1 << 30):
            bad.append(f"{r['formStringBytes']} string bytes in one instruction")
        pin = prof.get("formCommentSha")
        if pin is not None and r.get("formCommentSha", "") not in pin:
            bad.append("comments")
        if r.get("formCommentBytes", 0) > prof.get("formCommentBytesMax", 1 << 30):
            bad.append(f"{r['formCommentBytes']} comment bytes")
        if r.get("formExtraBytes", 0) > prof.get("formExtraBytesMax", 1 << 30):
            bad.append(f"{r['formExtraBytes']} bytes of whitespace and comments")
        if bad:
            out.append(_f("RESOURCE_UNKNOWN", f"form obj {r['obj']} " + ", ".join(bad[:6])))
    return out


def separator_misfit(facts, prof) -> int:
    """Separator spellings of the file and the page content outside the learned pattern."""
    learned = prof.get("separators")
    if learned is None:
        return 0
    g, c = facts.get("gaps") or {}, facts.get("content") or {}
    bad = gaps_mod.separator_misfit(
        g.get("separators", {}), g.get("separatorColumns", {}), learned.get("file", {})
    ) + gaps_mod.separator_misfit(
        c.get("separators", {}), c.get("separatorColumns", {}), learned.get("content", {})
    )
    if "form" in learned:
        for r in _variable_forms(facts, prof):
            bad += gaps_mod.separator_misfit(
                r.get("formSeparators", {}), r.get("formSeparatorColumns", {}), learned["form"]
            )
    return bad


def _check_hidden(facts, prof, *, matched=True):
    """FLATE_TRAILING (no profile needed) and GAP_BYTES against the learned budget."""
    out = []
    trailing = [r for r in facts["resources"] if r.get("flateTrailing")]
    if trailing:
        out.append(_f("FLATE_TRAILING", f"{len(trailing)} stream(s)"))
    budget = prof.get("gaps")
    gaps = facts.get("gaps")
    if budget is not None and gaps is not None:
        over = [f"{k} {gaps.get(k, 0)}" for k in GAP_KEYS if gaps.get(k, 0) > budget.get(k, 0)]
        known = set(budget.get("whitespaceKinds", []))
        odd = {k: n for k, n in gaps.get("whitespaceKinds", {}).items() if k not in known}
        kinds = "whitespace bytes " + ",".join(f"0x{k} x{n}" for k, n in sorted(odd.items()))
        ws_over = gaps.get("whitespaceBytes", 0) > budget.get("whitespaceBytes", 0)
        if odd and (HARD_WHITESPACE & set(odd) or ws_over):
            over.append(kinds)  # NUL or form feed, or an unseen value with excess whitespace
        elif odd:
            out.append(_f("GAP_WHITESPACE_KIND", kinds))  # an isolated tab or CR: warn
        # producer pins hold for an unmatched file too (it is compared to its nearest version);
        # the old bodies of a signed layout only for the matched version
        gens = set(gaps.get("generations", [])) - set(budget.get("generations", gaps.get("generations", [])))
        if gens:
            over.append(f"generation numbers not seen in the approved samples: {sorted(gens)[:4]}")
        free = budget.get("freeRowsSha", [])
        if free and [gaps.get("freeRowsSha", "")] != free:
            over.append("free xref rows differ from the approved samples")
        old = budget.get("supersededSha", [])
        if old and matched and not set(gaps.get("supersededSha", [])) <= set(old):
            over.append("superseded bodies differ from the approved samples")
        pinned = budget.get("commentSha", [])
        if pinned and gaps.get("commentSha") not in pinned:
            over.append("comment contents differ from the approved samples")
        forms = set(gaps.get("idForms", [])) - set(budget.get("idForms", []))
        if forms:
            over.append(f"/ID written as {sorted(forms)[0]}, not as in the approved samples")
        header = budget.get("header")
        if header and gaps.get("header") not in header:
            over.append("header line not seen in the approved samples")
        misfit = separator_misfit(facts, prof)
        if misfit > SEPARATOR_SLACK:
            over.append(f"separator spellings {misfit} bytes off the producer's pattern")
        out += [_f("GAP_BYTES", x) for x in over]  # one finding per reason
    return out


def _incomplete(facts):
    """HARDENING_INCOMPLETE for each collector that failed on this document."""
    failed = facts.get("incomplete") or {}
    return (
        [_f("HARDENING_INCOMPLETE", ", ".join(f"{k}: {v}" for k, v in sorted(failed.items())))]
        if failed
        else []
    )


def _can(facts, check):
    return not (NEEDS[check] & set(facts.get("incomplete") or {}))


def _check_kind_sizes(facts, prof) -> list[Finding]:
    """OBJECT_BUDGET for an object larger than the largest of its kind the nearest version
    allows (`objectKinds` maxBytes, a loose budget): a value grown behind a skeleton change
    (a longer catalog name, say) still has a bound without a layout."""
    out = []
    kinds = prof.get("objectKinds", {})
    for k, (_, size) in sorted(facts.get("objects", {}).get("kinds", {}).items()):
        e = kinds.get(k)
        if e is not None and size > e["maxBytes"]:
            out.append(_f("OBJECT_BUDGET", f"{k} {size} bytes"))
    return out


def check_accounting(data, facts, prof):
    out = []
    lo, hi = prof.get("fileBytes", [0, 1 << 62])
    excused = unseen_metadata(facts, prof)
    meta = (facts.get("objects") or {}).get("metadataKeys") or {}
    extra = sum(excused_bytes(meta, k, ks) for k, ks in excused.items())
    if not lo <= len(data) - extra <= hi:
        out.append(_f("FILE_SIZE", f"{len(data)} bytes, approved range {lo}-{hi}"))
    kinds = prof.get("objectKinds", {})
    for k, (n, size) in facts.get("objects", {}).get("kinds", {}).items():
        e = kinds.get(k)
        if e is None:
            out.append(_f("OBJECT_BUDGET", f"unknown object kind {k}"))
            continue
        if not e["count"][0] <= n <= e["count"][1]:
            out.append(_f("OBJECT_BUDGET", f"{k} count {n}"))
        if size - excused_bytes(meta, k, excused.get(k, [])) > e["maxBytes"]:
            out.append(_f("OBJECT_BUDGET", f"{k} {size} bytes"))
    out += _check_keys(facts, prof, known_kinds_only=False)
    out += _check_roles(facts, prof)
    out += _check_unreferenced(facts, prof)
    out += _check_streams(facts, prof)
    out += _check_forms(facts, prof)
    out += _check_content_extra(facts, prof)
    c = facts.get("content", {})
    learned_shape = prof.get("fieldOperandShape", {})
    for op, (i, d) in sorted(c.get("fieldOperandShape", {}).items()):
        li, ld = learned_shape.get(op, (0, 0))
        # one more integer digit: a field value moves a coordinate past 99 or 999
        if i > li + 1 or d > ld:
            out.append(_f("CONTENT_OPERANDS", f"field {op} operand digits {i}.{d}, approved {li}.{ld}"))
    out += _check_font_programs(facts, prof)
    return out


def _check_content_extra(facts, prof) -> list[Finding]:
    """Page content bytes beyond the instructions, and the pinned content comments."""
    out = []
    c = facts.get("content", {})
    if _content_extra(facts) > prof.get("contentExtraBytesMax", 0):
        out.append(_f("CONTENT_SIZE", f"{_content_extra(facts)} non-instruction bytes (comments or filler)"))
    if prof.get("contentCommentSha") and c.get("commentSha") != prof["contentCommentSha"]:
        out.append(_f("GAP_BYTES", "page content comments differ from the approved samples"))
    if c.get("operandMisfit", 0) > prof.get("operandMisfitMax", 0):
        out.append(
            _f("CONTENT_OPS", f"{c['operandMisfit']} instructions with operands the operator does not take")
        )
    return out


def _check_font_programs(facts, prof, families: set[str] | None = None) -> list[Finding]:
    """Font program structure (bytes outside tables, glyph tails, checksums, widths and
    ToUnicode bound to the program). `families` limits it to the fonts the nearest version
    knows (unmatched documents)."""
    out = []
    for ft in facts["fonts"]:
        if families is not None and ft.get("family") not in families:
            continue
        if ft.get("sfntUnaccounted", 0) > prof.get("sfntUnaccountedMax", 0):
            out.append(_f("FONT_TABLES", f"{ft.get('family')} {ft['sfntUnaccounted']} bytes outside tables"))
        if ft.get("glyfExcess", 0) > 0:
            out.append(
                _f("FONT_TABLES", f"{ft.get('family')} {ft['glyfExcess']} bytes in glyphs no outline uses")
            )
    if facts.get("widthsOff", 0) > prof.get("widthsOffMax", 0):
        out.append(_f("FONT_TABLES", f"{facts['widthsOff']} /Widths entries do not follow the font program"))
    if prof.get("cidWidthsExact") and facts.get("cidWidthsOff", 0):
        out.append(_f("FONT_TABLES", f"{facts['cidWidthsOff']} /W entries do not follow the font program"))
    xl, xd = prof.get("xrefStreams"), facts.get("xrefStreams") or {}
    if xl is not None and (
        not set(xd.get("predictors", [])) <= set(xl["predictors"])
        or not set(xd.get("rowTypes", [])) <= set(xl["rowTypes"])
        or xd.get("objstmIndexBad", 0) > xl["objstmIndexBadMax"]
    ):
        out.append(_f("OBJECT_BUDGET", "xref stream predictor, row filters or object stream indexes"))
    if facts.get("widthsSpanBad", 0) > prof.get("widthsSpanBadMax", 1 << 30):
        out.append(_f("FONT_TABLES", "/Widths length not /LastChar - /FirstChar + 1"))
    if facts.get("toUnicodeUnusedCodesOff", 0) > prof.get("toUnicodeUnusedCodesOffMax", 1 << 30):
        out.append(_f("GLYPH_MAPPING", "ToUnicode entries for codes the font does not leave unused"))
    if facts.get("toUnicodeEntriesBad", 0) > prof.get("toUnicodeEntriesBadMax", 1 << 30):
        out.append(_f("GLYPH_MAPPING", "ToUnicode blocks whose counts or codes do not match their entries"))
    if "toUnicodeCodespaces" in prof and not set(facts.get("toUnicodeCodespaces", [])) <= set(
        prof["toUnicodeCodespaces"]
    ):
        out.append(_f("GLYPH_MAPPING", "ToUnicode codespace other than the approved ones"))
    conv = prof.get("toUnicodeUnusedTargets")
    if conv is not None:  # the producer's convention: entries that follow it are fine
        odd = sum(n for t, n in facts.get("toUnicodeUnusedTargets", {}).items() if t not in conv)
    else:
        odd = max(0, facts.get("toUnicodeUnmapped", 0) - prof.get("toUnicodeUnmappedMax", 0))
    if odd:
        out.append(_f("GLYPH_MAPPING", f"{odd} ToUnicode codes map no glyph of the font"))
    n_unused, b_unused = _unused_total(facts, prof)
    lim = prof.get("unusedGlyphsMax") or [1 << 30, 1 << 30]
    if lim[0] == 0 and n_unused:
        out.append(_f("FONT_TABLES", f"{n_unused} glyphs ({b_unused} bytes) no text draws"))
    if facts.get("toUnicodeOutside", 0):
        out.append(_f("GLYPH_MAPPING", f"{facts['toUnicodeOutside']} ToUnicode codes outside the codespace"))
    if facts.get("fontProgramErrors", 0):
        out.append(_f("FONT_ERROR", f"{facts['fontProgramErrors']} font programs do not open"))
    if facts.get("toUnicodeErrors", 0):
        out.append(_f("GLYPH_MAPPING", f"{facts['toUnicodeErrors']} ToUnicode maps do not parse"))
    rounding = prof.get("widthsRounding")
    miss = facts.get("widthsMiss")
    if rounding and miss and min(miss[i] for i in rounding) > 0:
        out.append(
            _f("FONT_TABLES", f"{min(miss[i] for i in rounding)} widths not written the producer's way")
        )
    fs = prof.get("fontStructure", {})
    for ft in facts["fonts"]:
        if (families is not None and ft.get("family") not in families) or "error" in ft:
            continue
        fam = ft.get("family")
        if ft.get("checksumBad", 0) > fs.get("checksumBadMax", 1 << 30):
            out.append(_f("FONT_TABLES", f"{fam} table checksums"))
        if fs.get("headAdjust") and ft.get("headAdjustOk") is False:
            out.append(_f("FONT_TABLES", f"{fam} font checksum"))
        if ft.get("tableExcess", 0) > fs.get("tableExcessMax", 1 << 30):
            out.append(_f("FONT_TABLES", f"{fam} {ft['tableExcess']} bytes after hmtx or loca entries"))
        hdr = ((prof.get("fonts") or {}).get(fam) or {}).get("header")
        if hdr and "header" in ft and (off := header_off(ft, hdr)):
            out.append(_f("FONT_TABLES", f"{fam} header fields off: " + ", ".join(off[:6])))
        fp = (prof.get("fonts") or {}).get(fam) or {}
        if _duplicates(ft, fp) > fs.get("duplicateGlyphsMax", 1 << 30):
            out.append(_f("FONT_TABLES", f"{fam} {ft['duplicateGlyphs']} duplicate glyphs"))
        if ft.get("programBad", 0):
            out.append(
                _f("FONT_TABLES", f"{fam} {ft['programBad']} hinting programs are not instruction streams")
            )
        fp = (prof.get("fonts") or {}).get(fam) or {}
        if fp.get("reference"):
            # a stored box other than the points' box must be the reference glyph's
            boxes = set(fp.get("refBoxes") or ())
            if odd := sum(1 for b in ft.get("boxes") or [] if b not in boxes):
                out.append(
                    _f(
                        "FONT_TABLES",
                        f"{fam} {odd} glyph boxes are neither their points' nor the reference's",
                    )
                )
        elif ft.get("bboxDev", 0) > fs.get("bboxDevMax", 1 << 30):
            # without one, no further off its points than the samples'
            out.append(_f("FONT_TABLES", f"{fam} {ft['bboxBad']} glyph boxes differ from their points"))
        if ft.get("tableBad", 0) > fs.get("tableBadMax", 1 << 30):
            out.append(_f("FONT_TABLES", f"{fam} a table does not fit its format"))
        if ft.get("numGlyphs", 0) > fs.get("numGlyphsMax", 1 << 30):
            out.append(_f("FONT_TABLES", f"{fam} {ft['numGlyphs']} glyphs"))
        if ft.get("padNonZero", 0) > fs.get("padNonZeroMax", 1 << 30):
            out.append(_f("FONT_TABLES", f"{fam} non-zero table padding"))
        if ft.get("dirBad", 0) > fs.get("dirBadMax", 1 << 30):
            out.append(_f("FONT_TABLES", f"{fam} table directory search fields"))
        if "cmapLanguages" in fs and not set(ft.get("cmapLanguages", [])) <= set(fs["cmapLanguages"]):
            out.append(_f("FONT_TABLES", f"{fam} cmap language fields"))
        if fs.get("tableLayouts") and ft.get("tableLayout") not in fs["tableLayouts"]:
            out.append(_f("FONT_TABLES", f"{fam} tables laid out another way"))
        dates = ft.get("headDates")
        verdict = _head_dates_check(prof, fam, dates) if dates else None
        if verdict == "bad":
            out.append(_f("FONT_TABLES", f"{fam} head dates"))
        elif dates and not all(fs.get("headDateMin", 0) <= d <= FONT_DATE_MAX for d in dates):
            out.append(_f("FONT_TABLES", f"{fam} head dates out of range"))
    bad = 0
    for fam, pairs in facts.get("glyphBindings", {}).items():
        known = prof.get("glyphBindings", {}).get(fam, {})
        by_char = ((prof.get("fonts") or {}).get(fam) or {}).get("byChar") or {}
        # one shape for several characters (Latin A and Cyrillic A) where the reference font
        # draws that character with it
        bad += sum(
            1
            for h, t in pairs
            if h in known
            and known[h] != t
            and h not in (by_char.get("-".join(f"{ord(c):x}" for c in t)) or ())
        )
    if bad:
        out.append(_f("GLYPH_MAPPING", f"{bad} glyph(s) mapped to another character"))
    return out


def signature_presence(facts: dict | None, approved_versions: list[dict[str, Any]]) -> list[Finding]:
    """SIG_MISSING when the document carries fewer signature values than every approved version expects."""
    if facts is None or "error" in facts:
        return []
    # the version is read first: a profile this sealgate cannot read (newer format) is
    # skipped, and an older one is read only where its signature counts are well formed
    # (HARDENING_ERROR reports the refusal itself)
    counts = []
    for v in approved_versions:
        p = v.get("hardening")
        if not p or profile_status(p) == "upgrade sealgate":
            continue
        sig = p.get("signatures")
        c = sig.get("count") if isinstance(sig, dict) else None
        if isinstance(c, list) and c and all(isinstance(x, int) and not isinstance(x, bool) for x in c):
            counts.append(min(c))
    if not counts:
        return []
    expected = min(counts)
    signed = sum(1 for s in facts.get("signatures", []) if s.get("hasValue"))
    if signed < expected:
        return [_f("SIG_MISSING", f"signed={signed} expected={expected}")]
    return []


# ---------------------------------------------------------------- checking
def profile_version(prof: dict) -> int:
    """The profile's format version; a profile without the field is version 1."""
    v = prof.get("profileVersion", 1)
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def profile_status(prof: dict | None) -> str:
    """ "ok", "learn again" (older than PROFILE_VERSION_MIN), "upgrade sealgate" (newer than
    PROFILE_VERSION_CURRENT), or "none" for a version without a profile."""
    if not prof:
        return "none"
    v = profile_version(prof)
    if v < PROFILE_VERSION_MIN:
        return "learn again"
    if v > PROFILE_VERSION_CURRENT:
        return "upgrade sealgate"
    return "ok"


def _profile_refused(prof, key):
    """Why this profile cannot be used here (HARDENING_ERROR detail), or None."""
    v = profile_version(prof)
    if v < PROFILE_VERSION_MIN:
        return f"profile version {v}, this sealgate needs {PROFILE_VERSION_MIN} or newer: learn again"
    if v > PROFILE_VERSION_CURRENT:
        return f"profile version {v} is newer than this sealgate supports: upgrade sealgate"
    if prof.get("hashKeyId") != key_id(key):
        return "profile was learned with a different key"
    return None


def _prepare(data, facts, prof, key):
    """Keyed facts, or the findings that stop the profile checks: HARDENING_INCOMPLETE when
    the document's facts are missing (the document caused it) or the profile is incomplete
    for its version; HARDENING_ERROR when the profile cannot be used here (another version
    or key: configuration). Both come with the checks that need no profile."""
    if facts is None or "error" in facts:
        return None, [_f("HARDENING_INCOMPLETE", (facts or {}).get("error", "no facts"))]
    refused = _profile_refused(prof, key)
    if refused is not None:
        return None, [_f("HARDENING_ERROR", refused), *check_layout_free(data, facts)]
    missing = [k for k in REQUIRED_KEYS if k not in prof]
    if missing:
        # a profile of the current version that lacks keys is broken or edited: no profile
        # check can be trusted, and the document cannot be cleared without them
        detail = "profile lacks " + ",".join(missing)
        return None, [_f("HARDENING_INCOMPLETE", detail), *check_layout_free(data, facts)]
    parser_warnings = facts.get("parserWarnings", [])
    facts = keyed(facts, key)
    facts["parserWarnings"] = parser_warnings
    return facts, []


def _check_revisions(data, facts, prof):
    out = []
    eof = len(_eofs(data))
    if eof not in prof["eofCount"]:
        out.append(_f("EOF_COUNT", f"{eof}"))
    if tail_of(data).hex() not in prof["tails"]:
        out.append(_f("TAIL_MISMATCH", f"{len(tail_of(data))} bytes"))
    unseen = [w for w in facts.get("parserWarnings", []) if w not in prof.get("parserWarnings", [])]
    if unseen:
        out.append(_f("PARSER_REPAIR", f"{len(unseen)} warning type(s) not seen in the approved samples"))
    return out


def check(
    data: bytes, facts: dict | None, prof: dict, key: bytes, today: datetime.date | None = None
) -> list[Finding]:
    token, steps = _TODAY.set(today), _STEPS.set([0])
    try:
        return _check(data, facts, prof, key) + _stepped_over()
    finally:
        _TODAY.reset(token)
        _STEPS.reset(steps)


def _check(data: bytes, facts: dict | None, prof: dict, key: bytes) -> list[Finding]:
    facts, out = _prepare(data, facts, prof, key)
    if facts is None:
        return out
    out += _incomplete(facts)
    out += _check_revisions(data, facts, prof)
    if _can(facts, "hidden"):
        out += _check_hidden(facts, prof)
    if _can(facts, "accounting"):
        out += check_accounting(data, facts, prof)
        out += _check_learned_expansion(facts, prof)
    if _can(facts, "signatures"):
        out += _check_signatures(data, facts["signatures"], prof["signatures"])
    if _can(facts, "resources"):
        out += _check_resources(facts["resources"], prof)
    if _can(facts, "fonts"):
        out += _check_fonts(
            facts["fonts"],
            prof["fonts"],
            prof["fixed"],
            facts["resources"],
            bindings=facts.get("glyphBindings"),
            learned_bindings=prof.get("glyphBindings"),
        )
    if _can(facts, "content"):
        out += _check_content(facts["content"], prof["content"])
        out += _check_inline(facts, prof)
    return out


def check_unmatched(
    data: bytes, facts: dict | None, prof: dict, key: bytes, today: datetime.date | None = None
) -> list[Finding]:
    token, steps = _TODAY.set(today), _STEPS.set([0])
    try:
        return _check_unmatched(data, facts, prof, key) + _stepped_over()
    finally:
        _TODAY.reset(token)
        _STEPS.reset(steps)


def _check_unmatched(data: bytes, facts: dict | None, prof: dict, key: bytes) -> list[Finding]:
    """The layout-independent subset of `check`, for a document whose skeleton matches no
    approved version, against the nearest approved version's profile: revisions and tail,
    parser repairs, hidden bytes (gaps, Flate trailing and padding, stream encodings and
    container budgets), unreferenced objects and the signature container, plus the tight
    checks of everything the nearest version has: its roles (values, pins, sizes), its fonts
    (same family) and the page content's extra bytes and comments. New roles share a small
    budget (UNKNOWN_KIND_BYTES); resource counts and the instruction template are left out."""
    facts, out = _prepare(data, facts, prof, key)
    if facts is None:
        return out
    out += _incomplete(facts)
    out += _check_revisions(data, facts, prof)
    if _can(facts, "hidden"):
        out += _check_hidden(facts, prof, matched=False)
    if _can(facts, "streams"):
        out += _check_unmatched_streams(facts, prof)
    if _can(facts, "unreferenced"):
        out += _check_unreferenced(facts, prof)
        out += _check_keys(facts, prof, known_kinds_only=True)
        out += _check_unknown_kinds(facts, prof)
        out += _check_kind_sizes(facts, prof)
    if _can(facts, "accounting"):
        # the roles, fonts and page content the nearest version has keep its tight rules
        out += _check_roles(facts, prof, matched_version=False)
        out += _check_content_extra(facts, prof)
        out += _check_forms(facts, prof)
        out += _check_inline(facts, prof)
        families = set(prof.get("fonts", {}))
        out += _check_font_programs(facts, prof, families)
    if _can(facts, "fonts"):
        known = [ft for ft in facts["fonts"] if ft.get("family") in prof.get("fonts", {})]
        out += _check_fonts(
            known,
            prof["fonts"],
            prof["fixed"],
            facts["resources"],
            bindings=facts.get("glyphBindings"),
            learned_bindings=prof.get("glyphBindings"),
        )
    if _can(facts, "signatures"):
        out += _check_signatures(data, facts["signatures"], prof["signatures"])
    return out


def expansion_stats(facts) -> dict[str, Any]:
    """Decoded against raw size over the streams that are not images: the total ratio, the
    decoded bytes of the streams over EXPANSION_MODERATE and over EXPANSION_MAX, the decoded
    total, and the decoded total of the images."""
    raw = dec = high = over = images = 0
    for r in facts.get("resources", []):
        d = r.get("decodedBytes")
        if not isinstance(d, int):
            continue
        if r["kind"] == "image":
            images += d
            continue
        n = max(1, r.get("rawBytes", 0))
        raw, dec = raw + n, dec + d
        high += d if d > EXPANSION_MODERATE * n else 0
        over += d if d > EXPANSION_MAX * n else 0
    return {
        "ratio": round(dec / max(1, raw), 3),
        "highRatioBytes": high,
        "overBytes": over,
        "decoded": dec,
        "images": images,
    }


UNKNOWN_KIND_BYTES = 256  # written bytes a new layout may put in object kinds the nearest version lacks


def _check_unknown_kinds(facts, prof):
    """OBJECT_BUDGET when the object kinds the nearest version does not know hold more than
    UNKNOWN_KIND_BYTES (count x largest written size per kind): a new layout may bring a
    small new dictionary, not a container for data under a made-up /Type."""
    known = set(prof.get("objectKinds", {})) | set(prof.get("dictKeys", {}))
    kinds = facts.get("objects", {}).get("kinds", {})
    new = {k: n * size for k, (n, size) in kinds.items() if k not in known}
    total = sum(new.values())
    if total > UNKNOWN_KIND_BYTES:
        names = " ".join(sorted(new)[:6])
        return [_f("OBJECT_BUDGET", f"{total} bytes in object kinds the nearest version lacks: {names}")]
    return []


def _check_keys(facts, prof, *, known_kinds_only):
    """OBJECT_BUDGET for dictionary keys no sample had in that object kind (an unused key is
    room for data). For a new layout only the kinds the nearest version knows are checked."""
    out, known = [], prof.get("dictKeys", {})
    excused = unseen_metadata(facts, prof)
    for kind, ks in sorted(excused.items()):
        out.append(
            _f(
                "UNSEEN_METADATA_KEY",
                f"{kind} metadata keys not seen in the approved samples: {' '.join(ks)}",
            )
        )
    for k, ks in facts.get("objects", {}).get("keys", {}).items():
        if known_kinds_only and k not in known:
            continue
        inner = {n for key in excused.get(k, ()) for n in facts["objects"]["metadataKeys"][k][key]["inner"]}
        unseen = sorted(set(ks) - set(known.get(k, [])) - set(excused.get(k, ())) - inner)
        if unseen:
            out.append(
                _f("OBJECT_BUDGET", f"{k} keys not seen in the approved samples: {' '.join(unseen[:8])}")
            )
    return out


def _check_unmatched_streams(facts, prof):
    """Stream checks for a new layout: the learned stream rules, the absolute ceilings, and
    at most twice the nearest version's stream count plus RESOURCE_SLACK."""
    out = _check_streams(facts, prof) + _check_expansion(facts)
    n, top = len(facts["resources"]), prof.get("resourceTotal", 0)
    if n > 2 * top + RESOURCE_SLACK:
        out.append(_f("RESOURCE_COUNT", f"{n} streams, the nearest version has at most {top}"))
    return out


def _check_expansion(facts):
    """OBJECT_BUDGET over the absolute ceilings (see EXPANSION_MAX), for documents without a
    matching profile: a changed skeleton cannot take padded streams past them."""
    out, x = [], expansion_stats(facts)
    if x["overBytes"] >= EXPANSION_MIN_BYTES:
        out.append(_f("OBJECT_BUDGET", f"streams over {EXPANSION_MAX}x decode to {x['overBytes']} bytes"))
    if x["decoded"] > DECODED_TOTAL_MAX:
        out.append(_f("OBJECT_BUDGET", f"streams decode to {x['decoded']} bytes"))
    if x["images"] > IMAGE_TOTAL_MAX:
        out.append(_f("OBJECT_BUDGET", f"images decode to {x['images']} bytes"))
    return out


def _check_learned_expansion(facts, prof):
    """OBJECT_BUDGET over the learned expansion: the total ratio and the decoded bytes of
    streams over EXPANSION_MODERATE (many small padded streams add up here)."""
    out, x, lim = [], expansion_stats(facts), prof.get("expansion", {})
    if x["decoded"] >= EXPANSION_MIN_BYTES and x["ratio"] > lim.get("ratio", 0):
        out.append(_f("OBJECT_BUDGET", f"streams decode to {x['ratio']}x their size"))
    if x["highRatioBytes"] > lim.get("highRatioBytes", 0):
        out.append(
            _f("OBJECT_BUDGET", f"streams over {EXPANSION_MODERATE}x decode to {x['highRatioBytes']} bytes")
        )
    return out


def _check_images(facts):
    """An image with no sane geometry (any filter: nothing bounds its data), a codec image
    (JPEG, JPEG 2000, JBIG2, CCITT) larger than its geometry allows, or a JPEG 2000 stream
    without its signature: structure, no profile."""
    out = []
    for r in facts.get("resources", []):
        if r["kind"] != "image":
            continue
        if r.get("geometryBad"):
            out.append(_f("OBJECT_BUDGET", f"image obj {r['obj']} has no sane size (width, height, pixels)"))
        elif r.get("codecOk") is False:
            out.append(_f("OBJECT_BUDGET", f"image obj {r['obj']} codec data does not fit the image size"))
    return out


def check_layout_free(data: bytes, facts: dict | None) -> list[Finding]:
    """Checks that need no learned profile, for documents without one: bytes after a stream's
    compressed data, decoded container size over the hard cap, and the signature container
    shape (coverage, malformed slot, padding, CMS form)."""
    if facts is None or "error" in facts:
        return [_f("HARDENING_INCOMPLETE", (facts or {}).get("error", "no facts"))]
    out = _incomplete(facts)
    out += [f for f in _check_hidden(facts, {}) if f["code"] == "FLATE_TRAILING"]
    out += [
        _f("OBJECT_BUDGET", f"{r['kind']} obj {r['obj']} decoded size over the cap")
        for r in facts.get("resources", [])
        if r.get("decodedOverCap")
    ]
    out += _check_images(facts)
    out += _check_expansion(facts)
    out += _inline_exact(facts)
    misfit = (facts.get("content") or {}).get("operandMisfit", 0)
    if misfit:  # the operand arity needs no profile
        out.append(_f("CONTENT_OPS", f"{misfit} instructions with operands the operator does not take"))
    ends = revision_ends(data)
    signed = [s for s in facts.get("signatures", []) if s.get("hasValue")]
    reach = [s["byteRange"][2] + s["byteRange"][3] for s in signed if len(s.get("byteRange", [])) == 4]
    if signed and max(reach, default=-1) != len(data):
        # with no profile, no revision may follow the last signature (a profile may allow a
        # DSS update the samples had)
        out.append(_f("SIG_COVERAGE", "the last signature does not reach the end of the file"))
    for s in signed:
        if not _covers_a_revision(s.get("byteRange", []), ends):
            out.append(_f("SIG_COVERAGE", s["field"]))
        if not s.get("slotWellFormed"):
            out.append(_f("SIG_SLOT", s["field"]))
            continue
        if s.get("cmsDerBytes") is None or s.get("paddingNonZero", 1) > 0:
            out.append(_f("SIG_PADDING", f"{s['field']} nonzero={s.get('paddingNonZero')}"))
        if s.get("cmsError") or s.get("cmsSignerInfos") != 1:
            out.append(_f("SIG_CMS", s["field"]))
    return out


def revision_ends(data: bytes) -> set[int]:
    """Where a revision ends: just after each %%EOF marker, or after the end of line that
    follows it (a signer signs the file as it was, with or without that end of line)."""
    out = set()
    for e in _eofs(data):
        end = e + 5
        out.add(end)
        for eol in (b"\r\n", b"\n", b"\r"):
            if data.startswith(eol, end):
                out.add(end + len(eol))
                break
    return out


def _covers_a_revision(br, ends: set[int]) -> bool:
    """A ByteRange that starts at 0 and ends exactly where a revision ends."""
    return len(br) == 4 and br[0] == 0 and br[2] + br[3] in ends


def _check_signatures(data, sigs, sp):
    out = []
    n_br = name_count(data, "ByteRange")
    if len(sigs) not in sp["count"] or n_br != sum(1 for s in sigs if s.get("hasValue")):
        out.append(_f("SIG_COUNT", f"fields={len(sigs)} byteRanges={n_br}"))
    ends = revision_ends(data)
    for s in sigs:
        if not s.get("hasValue"):
            continue
        # each signature covers its own revision exactly; revisions after the last one are
        # bounded by the learned revision count (EOF_COUNT) and gap budgets
        if not _covers_a_revision(s.get("byteRange", []), ends):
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
        vals = s.get("cmsAttrValues") or {}
        if any(vals.get(oid) != h for oid, h in (sp.get("attrPinned") or {}).items()):
            out.append(_f("SIG_CMS", f"{s['field']} signed attribute values"))
        if s.get("cmsAttrsDerivedOff"):
            out.append(_f("SIG_CMS", f"{s['field']} content type or message digest off the document"))
        st = s.get("cmsSigningTime")
        if (
            st is not None
            and sp.get("signingTimeFrom") is not None
            and not _in_date_window(sp["signingTimeFrom"], st, st, sp.get("signingTimeTo") or 0)
        ):
            out.append(_f("SIG_CMS", f"{s['field']} signing time outside the window"))
        if s.get("subFilter") not in sp["subFilter"]:
            out.append(_f("SIG_CMS", f"{s['field']} subFilter"))
        cp = sp.get("cms")
        if cp is not None and not s.get("cmsError"):
            bad = []
            if len(s.get("cmsCertBytes", [])) not in cp["certCount"]:
                bad.append(f"{len(s.get('cmsCertBytes', []))} certificates")
            if max(s.get("cmsCertBytes", []) or [0]) > cp["certMaxBytes"]:
                bad.append("certificate size")
            if (s.get("cmsSignerCertBytes") or 0) > cp["signerCertMaxBytes"]:
                bad.append("signer certificate size")
            chain = s.get("cmsChainSha", [])
            if (cp.get("chainSha") is not None and chain != cp["chainSha"]) or (
                "chains" in cp and chain not in cp["chains"]
            ):
                bad.append("certificate chain")
            elif "signerCerts" in cp and not s.get("cmsSignerCertSha"):  # never a silent pass
                out.append(_f("SIGNER_CERT_UNSEEN", f"{s['field']} signer certificate not identified"))
            elif "signerCerts" in cp and s.get("cmsSignerCertSha") not in cp["signerCerts"]:
                out.append(_f("SIGNER_CERT_UNSEEN", f"{s['field']} signer certificate no sample had"))
            if (s.get("cmsDerBytes") or 0) > cp["derMaxBytes"]:
                bad.append(f"{s.get('cmsDerBytes')} bytes")
            if s.get("cmsCrls", 0) not in cp["crls"] or s.get("cmsCrlBytes", 0) > cp["crlMaxBytes"]:
                bad.append("revocation data")
            if bad:
                out.append(_f("SIG_CMS", f"{s['field']}: " + ", ".join(bad)))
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
                # image codecs are not decoded (None): the JPEG frame size is checked instead
                or (r.get("decodedBytes") is not None and r["decodedBytes"] not in vp["decodedBytes"])
                or r.get("jpegOk") is False
                or ("jpegSize" in r and r["jpegSize"] != [r["profile"]["w"], r["profile"]["h"]])
            ):
                out.append(_f("IMAGE_PROFILE", f"obj {r['obj']}"))
            elif bad := jpeg_segments_off(r.get("jpegSegments"), vp.get("jpegSegments", {})):
                out.append(_f("IMAGE_PROFILE", f"obj {r['obj']} " + ", ".join(bad[:3])))
            continue
        if r["kind"] == "cmap":
            if r["rawBytes"] > prof["variableCmapMaxBytes"] or not r.get("printable"):
                out.append(_f("RESOURCE_UNKNOWN", f"cmap obj {r['obj']}"))
            meta = prof.get("cmapMeta") or {}
            new = set(r.get("cmapBlocks", [])) - set(meta.get("blocks", r.get("cmapBlocks", [])))
            if new:
                out.append(_f("RESOURCE_UNKNOWN", f"cmap obj {r['obj']} blocks " + " ".join(sorted(new))))
            if meta.get("pin") and r.get("cmapMetaSha") not in meta["pin"]:
                out.append(
                    _f("RESOURCE_UNKNOWN", f"cmap obj {r['obj']} names differ from the approved samples")
                )
            elif r.get("cmapMetaBytes", 0) > meta.get("maxBytes", 1 << 30):
                out.append(
                    _f("RESOURCE_UNKNOWN", f"cmap obj {r['obj']} {r['cmapMetaBytes']} bytes around the map")
                )
            continue
        if (
            r["kind"] == "metadata"
            and prof.get("xmpShapeSha")
            and r.get("xmpShapeSha") not in prof["xmpShapeSha"]
        ):
            out.append(_f("RESOURCE_UNKNOWN", f"metadata obj {r['obj']} differs from the approved samples"))
        if r["kind"] == "metadata" and r.get("xmpDatesBad"):
            out.append(_f("RESOURCE_UNKNOWN", f"metadata obj {r['obj']} dates that are no calendar dates"))
        xd = r.get("xmpDates")
        if (
            r["kind"] == "metadata"
            and xd
            and prof.get("xmpDateFrom") is not None
            and not _in_date_window(prof["xmpDateFrom"], *xd, prof.get("xmpDateTo") or 0)
        ):
            out.append(_f("RESOURCE_UNKNOWN", f"metadata obj {r['obj']} dates outside the window"))
        if r["kind"] == "cidmap":
            if r["rawBytes"] > prof.get("variableCidmapMaxBytes", 0) or r.get("decodedBytes", 1) % 2:
                out.append(_f("RESOURCE_UNKNOWN", f"cidmap obj {r['obj']}"))
            continue
        limit = prof["variableOther"].get(r["kind"])
        if limit is None or r["rawBytes"] > limit:
            out.append(_f("RESOURCE_UNKNOWN", f"{r['kind']} obj {r['obj']}"))
    return out


def _new_family() -> dict[str, Any]:
    return {
        "glyphs": set(),
        "glyphMax": [0, 0, 0, 0],  # points, contours, instruction bytes, description bytes
        "maxpMax": [0, 0, 0, 0],  # the samples' maxp maxPoints, maxContours, composite ones
        "descriptors": [],  # per sample program: (descriptor_fit, value hashes)
        "raw": set(),  # glyph encodings (description bytes) of the samples and the reference
        "canonical": True,  # every sample glyph written as fontTools writes it
        "postNameMax": 0,  # the longest post glyph name
        "orders": [],  # the sample programs, for the glyph order trait
        "sampleNames": {},  # glyph identity -> the post names the samples gave it
        "sampleKeys": set(),  # outline identities of the samples' glyphs
        "nameRecords": set(),  # name table records of the samples and the reference
        "nameGapMax": 0,  # name table bytes no record reaches, in the samples
        "roundTrip": None,  # tables every sample program recompiles byte for byte
        "programLengths": [],  # hinting bytes per sample glyph
        "tables": set(),
        "tableSha": {},
        "tableMax": {},
        "reference": False,
    }


def _unknown_glyphs(ft, ref, bindings, learned_bindings) -> tuple[int, list[int], list[int], set]:
    """(spoofed count, unverified glyph indexes, unverified component indexes, new characters)
    of a font, for the glyphs the samples and the reference do not have. A glyph is known by
    its full hash or by its outline alone. An unknown glyph that no code maps (and no
    composite draws), or that shows a character the samples showed with another glyph, or
    any unknown glyph of a family with a reference font, is spoofed. Without a reference, an
    unknown glyph for a new character cannot be verified: it is only reported."""
    # full and outline hashes (outline hashes have their own prefix)
    allowed = set(ref["glyphs"]) | {h for hs in (ref.get("byChar") or {}).values() for h in hs}
    full, out = ft["glyphs"], ft.get("outlines") or [None] * len(ft["glyphs"])
    unknown = [
        i
        for i, (g, o) in enumerate(zip(full, out, strict=False))
        if g not in allowed and not (o and o in allowed)
    ]
    if not unknown:
        return 0, [], [], set()
    if ref.get("reference"):
        return len(unknown), [], [], set()
    shows = {}
    for h, t in bindings:
        shows.setdefault(h, set()).add(t)
    seen_with: dict[str, set] = {}
    for h, t in learned_bindings.items():
        seen_with.setdefault(t, set()).add(h)
    parts = set(ft.get("components", []))
    closure = set(ft.get("closure") or [])  # kept through the program's own GSUB
    undrawn = set(ft.get("unused", [])) - closure
    spoofed, mapped, comps, new_chars = 0, [], [], set()
    for i in unknown:
        chars = shows.get(full[i])
        if i in undrawn:
            spoofed += 1  # a new glyph no text draws: its outline and program are only data
        elif chars is None and (full[i] in parts or i in closure):
            comps.append(i)  # an accent or base drawn only inside a composite of a new character
        elif not chars or any(c in seen_with for c in chars):
            spoofed += 1
        else:
            mapped.append(i)
            new_chars |= chars
    return spoofed, mapped, comps, new_chars


def char_mismatch(ft, ref, bindings, learned_bindings) -> int:
    """Glyphs shown for a character that are not the approved glyph for that character: the
    reference font's glyph for it (by its full or its outline hash), or else the glyph the
    samples showed for it. A known glyph drawn for another character ('9' shown as '0') is
    as much a forgery as an unknown one."""
    outline = dict(zip(ft["glyphs"], ft.get("outlines") or [], strict=False))
    by_char = ref.get("byChar") or {}
    seen_with: dict[str, set] = {}
    for h, t in learned_bindings.items():
        seen_with.setdefault(t, set()).add(h)
    bad = set()
    for h, t in bindings:
        if h not in outline or not t:
            continue
        want = by_char.get("-".join(f"{ord(c):x}" for c in t))
        if want is not None:
            if h != want[0] and not (outline[h] and outline[h] == want[-1]):
                bad.add(h)
        elif len(t) > 1:
            # a glyph shown for several characters: a ligature the samples showed so, or one
            # the reference font's GSUB makes (above); any other is a glyph standing for text
            # it does not draw
            if learned_bindings.get(h) != t:
                bad.add(h)
        elif t in seen_with and h not in seen_with[t]:
            bad.add(h)
    return len(bad)


def _reference_sets(e) -> dict:
    """The per glyph sets of a reference font that the producer's samples need (a reference
    font has thousands of glyphs): its glyph order and names only for a producer that keeps
    the reference order or writes post names, its per glyph table values only when the
    samples have such tables, its glyph encodings only for a producer that does not pack
    glyphs as fontTools does. A document that leaves those traits fails elsewhere (the
    glyph order, the post format and size, the table set, the packing)."""
    names = any(ft.get("postNames") for ft in e["orders"])
    order = "reference" in _order_traits(e["orders"], e.get("refOrder")) or names
    extra = any(t.strip() in EXTRA_GLYPH_TABLES for ft in e["orders"] for t in ft.get("tables", []))
    return {
        "tableValues": e["tableValues"] if extra else [],
        "refOrder": (e.get("refOrder") or []) if order else [],
        "refStripped": [] if e["canonical"] else e.get("refStripped") or [],
        "refNames": (e.get("refNames") or []) if names else [],
        "sampleGlyphs": sorted(e.get("sampleGlyphs") or ()),
        "sampleOutlines": sorted(e["sampleKeys"]),
        "refBoxes": e.get("refBoxes") or [],
        "refDuplicates": e.get("refDuplicates") or [],
        # outline keys of the reference glyphs its GSUB substitutes in, for the glyphs the
        # samples' programs keep through the closure
        "refClosure": e.get("refClosure") or [],
    }


def _order_holds(ft, ref_order: list | None) -> set[str]:
    """The glyph order traits a font program follows: glyphs by code (a simple font's code or
    a CID), by first use in the text, or in the reference font's glyph order."""
    out = set()
    if ft.get("orderByCode"):
        out.add("code")
    if ft.get("orderByFirstUse"):
        out.add("firstUse")
    if ref_order:
        at: dict = {}  # an outline the reference has more than once (Latin A, Cyrillic A): every glyph
        for i, k in enumerate(ref_order):
            at.setdefault(k, []).append(i)
        last, follows = -1, True
        for k in ft.get("keys") or []:
            if k not in at:
                continue
            nxt = [g for g in at[k] if g > last]  # the smallest later glyph keeps the most room
            if not nxt:
                follows = False
                break
            last = nxt[0]
        if follows:
            out.add("reference")
    return out


def _order_traits(fonts: list, ref_order: list | None) -> list[str]:
    """The glyph order traits every sample program followed (see _order_holds). Each fixes
    the order of a given glyph set, so the reference order (which needs the reference's
    glyph order in the profile) is kept only when neither code nor first use order held."""
    if not fonts:
        return []
    held = set.intersection(*(_order_holds(ft, ref_order) for ft in fonts))
    if held & {"code", "firstUse"}:
        held.discard("reference")
    return sorted(held)


def _check_glyph_tables(ft, ref) -> list[Finding]:
    """The per glyph tables (kern, hdmx, LTSH, vmtx, VDMX) and post glyph names: every table
    must come back byte for byte from a decompile and compile, with a reference font its
    values for the glyphs present and its glyph names must be the reference's, and names
    must be valid glyph names (without a reference no longer than the samples')."""
    fam, out = ft["family"], []
    if ft.get("roundTripBad"):
        out.append(_f("FONT_TABLES", f"{fam} bytes no field holds in " + ", ".join(ft["roundTripBad"])))
    if ref.get("reference"):
        allowed = set(ref.get("tableValues") or [])
        off = sum(1 for v in ft.get("tableValues") or [] if v not in allowed)
        if off:
            out.append(_f("FONT_TABLES", f"{fam} {off} glyph table values differ from the reference font"))
    # a known glyph keeps a name the samples or the reference gave it
    names: dict[str, set] = {k: set(v) for k, v in (ref.get("sampleNames") or {}).items()}
    for k, nm in zip(ref.get("refOrder") or [], ref.get("refNames") or [], strict=False):
        names.setdefault(k, set()).add(nm)
    wrong = sum(
        1
        for k, nm in zip(ft.get("keys") or [], ft.get("postNames") or [], strict=False)
        if k in names and nm[:4] not in names[k]
    )
    if wrong:
        out.append(_f("FONT_TABLES", f"{fam} {wrong} glyph names differ from the approved ones"))
    # a glyph no sample or reference named: only its canonical name (no free text)
    keys = ft.get("keys") or []
    free = sum(1 for i in ft.get("postNamesOdd") or [] if i >= len(keys) or keys[i] not in names)
    if free:
        out.append(_f("FONT_TABLES", f"{fam} {free} glyph names are not the glyph's canonical name"))
    if not ref.get("reference") and ft.get("postNameMax", 0) > ref.get("postNameMax", 1 << 30):
        out.append(_f("FONT_TABLES", f"{fam} a glyph name of {ft['postNameMax']} characters"))
    # name records: the samples' or the reference's, a subset tag prefix aside
    if "nameRecords" in ref:
        known_records = set(ref["nameRecords"])
        new = sum(1 for r in ft.get("nameRecords") or [] if r not in known_records)
        if new or ft.get("namePrefixBad") or ft.get("nameGap", 0) > ref.get("nameGapMax", 0):
            out.append(_f("FONT_TABLES", f"{fam} name records differ from the approved ones ({new} new)"))
    if ft.get("postNamesBad"):
        out.append(_f("FONT_TABLES", f"{fam} {ft['postNamesBad']} post names are not glyph names"))
    if ft.get("roundTrip") is not None:
        lost = sorted(
            set(ref.get("roundTrip") or ()) & {t.strip() for t in ft["tables"]} - set(ft["roundTrip"])
        )
        if lost:
            out.append(
                _f(
                    "FONT_TABLES",
                    f"{fam} tables that do not recompile as the producer's do: {', '.join(lost)}",
                )
            )
    # a subsetter's choice of glyphs varies with the text (ReportLab keeps code ranges): how
    # many no text draws is free, each must be a glyph the samples had (or, with a reference
    # font, in the GSUB closure of drawn ones), and the glyph count row bounds them all
    undrawn = ft.get("unused") or []
    if ref.get("reference"):
        # a glyph no text draws is only kept as the producer keeps it: one the samples kept,
        # never a reference glyph the samples did not have
        known = set(ref.get("sampleGlyphs") or ())
        shapes = set(ref.get("sampleOutlines") or ())
        outl = ft.get("outlines") or [""] * len(ft["glyphs"])
        keys = ft.get("keys") or [""] * len(ft["glyphs"])
        closure = set(ft.get("closure") or ())
        # a sample glyph, or one stripped of its hinting (no program: its outline entry is set)
        foreign = sum(
            1
            for i in undrawn
            if i < len(ft["glyphs"])
            and i not in closure
            and ft["glyphs"][i] not in known
            and not (outl[i] and (outl[i] in known or keys[i] in shapes))
        )
        if foreign:
            out.append(_f("FONT_GLYPH", f"{fam} {foreign} glyphs no text draws that the samples never had"))
    # each trait fixes the order of a given glyph set; samples of few characters (ASCII in
    # code order is also in reference order) may hold several, so one of them must hold
    traits = ref.get("glyphOrder") or []
    if traits and not set(traits) & _order_holds(ft, ref.get("refOrder")):
        out.append(
            _f("FONT_TABLES", f"{fam} glyphs in another order than the producer's ({', '.join(traits)})")
        )
    return out


def reencoded(ft, ref, allowed) -> int:
    """Glyphs whose bytes are another encoding of an approved glyph (a glyph is known by what
    it is; its bytes must then be the samples' or the reference's, or fontTools' packing for
    a producer that always writes that), and new glyphs not packed the producer's way."""
    raw, stripped = set(ref.get("raw") or ()), set(ref.get("refStripped") or ())
    if not raw:
        return 0
    noncanon = set(ft.get("nonCanonical") or [])
    outl = ft.get("outlines") or [""] * len(ft["glyphs"])
    rs = ft.get("rawStripped") or [""] * len(ft["glyphs"])
    n = 0
    for i, (g, o, r) in enumerate(zip(ft["glyphs"], outl, ft.get("raw") or [], strict=False)):
        known = g in allowed or bool(o and o in allowed)
        # the samples' bytes, or the reference's (hinting aside: the identity binds it)
        same = r in raw or (bool(rs[i]) and rs[i] in stripped)
        if ref.get("canonical"):
            n += i in noncanon and (not known or not same)
        elif known and not same:
            n += 1
    return n


UNVERIFIED_POINT_SHARE = 1.25  # points of a new glyph over the samples' largest glyph
UNVERIFIED_BYTES_PER_CHAR = 2  # bytes of new glyphs per new character, in largest sample glyphs
# fixed floors for a profile learned from few samples (2 or 3 subsets show few glyphs)
UNVERIFIED_POINTS_FLOOR = 128  # points of one new glyph
UNVERIFIED_PROGRAM_FLOOR = 512  # hinting bytes of one new glyph
UNVERIFIED_CONTOURS_FLOOR = 8  # contours of one new glyph
UNVERIFIED_PROGRAM_MEAN_FLOOR = 128  # hinting bytes per new glyph on average


def unverified_overrun(ft, ref, mapped: list[int], comps: list[int], new_chars: set) -> list[str]:
    """What new glyphs (no reference font) carry beyond the samples' glyphs: more glyphs than
    new characters, a glyph with more points or contours or a longer hinting program than
    the samples' largest, a point outside the font box, or more bytes in all than twice the
    largest sample glyph per new character (GSUB closure glyphs included), or any new glyph in
    a document that shows no new character."""
    stats = ft.get("glyphStats") or []
    gm = ref.get("glyphMax") or {}
    if not stats or not gm:
        return []
    bad = []
    if len(mapped) > len(new_chars):
        bad.append(f"{len(mapped)} glyphs for {len(new_chars)} new characters")
    # a GSUB closure glyph (reached through the document's own GSUB from a drawn glyph) counts
    # against the new characters' budget; a document that shows no new character has no new
    # glyph at all
    if (mapped or comps) and not new_chars:
        bad.append(f"{len(mapped) + len(comps)} new glyphs and no new character")
    total = programs = 0
    # the base is every glyph of the samples' programs (drawn or not, components included)
    # and their maxp limits, with fixed floors
    max_pts = max(
        math.ceil(gm["points"] * UNVERIFIED_POINT_SHARE), gm.get("maxpPoints", 0), UNVERIFIED_POINTS_FLOOR
    )
    max_cont = max(gm["contours"], gm.get("maxpContours", 0), UNVERIFIED_CONTOURS_FLOOR)
    max_ins = max(gm["instructions"], UNVERIFIED_PROGRAM_FLOOR)
    for i in mapped + comps:
        pts, cont, ins, size, outside = stats[i]
        total += size
        programs += ins
        if pts > max_pts or cont > max_cont:
            bad.append(f"a glyph of {pts} points, {cont} contours")
        if ins > max_ins:
            bad.append(f"a glyph program of {ins} bytes")
        if outside:
            bad.append("a glyph outside the font box")
    if total > UNVERIFIED_BYTES_PER_CHAR * gm["bytes"] * max(1, len(new_chars)):
        bad.append(f"{total} bytes of new glyphs")
    # hinting: the new glyphs together no more than the samples' mean glyph program each, one
    # of them up to the samples' largest (a single genuine glyph, an accent above all, may need
    # that much; new glyphs on average do not)
    mean = gm.get("instructionsMean")
    n_new = len(mapped + comps)
    if mean is not None and n_new:
        mean = max(mean, UNVERIFIED_PROGRAM_MEAN_FLOOR)
    if mean is not None and n_new and programs > mean * (n_new - 1) + max(mean, max_ins):
        bad.append(f"{programs} bytes of hinting in new glyphs")
    return bad


def _check_fonts(fonts, fp, fixed, res, *, bindings=None, learned_bindings=None):  # noqa: PLR0913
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
        spoofed, mapped, comps, new_chars = _unknown_glyphs(
            ft,
            ref,
            (bindings or {}).get(ft["family"], []),
            (learned_bindings or {}).get(ft["family"], {}),
        )
        if spoofed:
            out.append(_f("FONT_GLYPH", f"{ft['family']} {spoofed} glyphs differ from the approved ones"))
        allowed = set(ref["glyphs"]) | {h for hs in (ref.get("byChar") or {}).values() for h in hs}
        out += _check_glyph_tables(ft, ref)
        if n_re := reencoded(ft, ref, allowed):
            out.append(
                _f("FONT_GLYPH", f"{ft['family']} {n_re} glyphs encoded another way than the approved ones")
            )
        wrong = char_mismatch(
            ft, ref, (bindings or {}).get(ft["family"], []), (learned_bindings or {}).get(ft["family"], {})
        )
        if wrong:
            out.append(
                _f(
                    "FONT_GLYPH",
                    f"{ft['family']} {wrong} glyphs are not the approved glyph for their character",
                )
            )
        if mapped or comps:
            over = unverified_overrun(ft, ref, mapped, comps, new_chars)
            detail = f"{ft['family']} {len(mapped) + len(comps)} new glyphs (no reference font)"
            out.append(
                finding(
                    "FONT_GLYPH_UNVERIFIED",
                    "QUARANTINE" if over else "INFO",
                    "hardening",
                    detail + (": " + ", ".join(sorted(set(over))[:4]) if over else ""),
                )
            )
        if ft["tables"] not in ref["tables"]:
            out.append(_f("FONT_TABLES", f"{ft['family']} table set"))
        if d_off := descriptor_off(ft, ref):
            out.append(_f("FONT_TABLES", f"{ft['family']} descriptor {', '.join(d_off[:4])} off the program"))
        for t, h in ft["tableSha"].items():
            if t in ref["hintingSha"] and h not in ref["hintingSha"][t]:
                out.append(_f("FONT_TABLES", f"{ft['family']} {t}"))
            elif t in ref.get("pinnedTableSha", {}) and h != ref["pinnedTableSha"][t]:
                out.append(_f("FONT_TABLES", f"{ft['family']} {t} pinned"))
        if ft.get("locaOk") is False:
            out.append(_f("FONT_TABLES", f"{ft['family']} loca"))
        for t, b in ft["tableBytes"].items():
            if t not in GLYPH_SPAN_TABLES and b > (ref["tableMaxBytes"].get(t) or 0):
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
            1
            for t, x in zip(tp, c["instructions"], strict=False)
            # an instruction with a frame template: its numbers are checked there (step rule)
            if "pin" in t and "f" not in t and t["pin"] != x[0]
        )
        over = sum(
            1
            for t, x in zip(tp, c["instructions"], strict=False)
            if "max" in t and t.get("field") and x[1] > t["max"]
        )
        if pinned_bad or over:
            out.append(_f("CONTENT_OPERANDS", f"pinned changed={pinned_bad} over budget={over}"))
        # every instruction but shown text, in field blocks too: operand kinds, names that
        # resolve to the resources the samples used there, number digits; pinned values warn
        offs = [
            frame_off(t["f"], x[4] if len(x) > 4 else None)
            for t, x in zip(tp, c["instructions"], strict=False)
            if "f" in t
        ]
        n_crit = sum(1 for cr, _ in offs if cr)
        n_warn = sum(1 for cr, w in offs if w and not cr)
        if n_crit:
            out.append(_f("CONTENT_OPS", f"{n_crit} instructions with operands outside the approved ones"))
        if n_warn:
            out.append(_f("CONTENT_OPERANDS", f"{n_warn} instructions with other operand values"))
        # only field text may legitimately grow: a varying instruction elsewhere over its
        # largest sample plus 64 bytes carries something. Text outside the template's fields
        # (a template without field areas, text the producer adds) is visible: a warning
        grown = [
            x[3] if len(x) > 3 else ""
            for t, x in zip(tp, c["instructions"], strict=False)
            if "max" in t and not t.get("field") and x[1] > t["max"]
        ]
        text = sum(1 for op in grown if op in TEXT_SHOWING)
        if len(grown) > text:
            out.append(_f("CONTENT_OPS", f"{len(grown) - text} varying instructions over their size"))
        if text:
            out.append(_f("CONTENT_OPERANDS", f"{text} text instructions outside fields over their size"))
    for i, p in enumerate(c["pages"]):
        if p["streams"] not in cp["streamsPerPage"]:
            out.append(_f("CONTENT_LAYOUT", f"page {i + 1} streams={p['streams']}"))
        if p["decodedBytes"] > cp["maxDecodedBytes"]:
            out.append(_f("CONTENT_SIZE", f"page {i + 1}"))
    return out
