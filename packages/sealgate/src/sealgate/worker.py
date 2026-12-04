# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
# ruff: noqa: PLR0911, PLR0912, PLR2004, PLC0415, SIM118, PLR1714, RUF046
# (a parser is branchy by nature; imports are lazy so the worker starts fast)
"""Sandboxed parser. Runs in a child process as `python -I -m sealgate.worker` (see sandbox.py).

Reads from stdin one JSON request line, then the PDF bytes (no file is written anywhere):
  {"fields": [{"name", "rect"}...]}  or  {"fieldSets": {"<templateId>": [{"name", "rect"}...]}}
  or {"mode": "lines"} (skeleton and text lines, for template induction)
and prints one JSON object on stdout. It returns facts only:
the skeleton-v2 structure, risk paths, per-field text and the
boilerplate text. The parent process never parses PDFs itself.

Errors are reported as class names only (no messages, no values).
"""

import json
import math
import re
import sys
from typing import Any

RISK_KEYS = {
    "/JavaScript",
    "/JS",
    "/OpenAction",
    "/AA",
    "/Launch",
    "/EmbeddedFile",
    "/EmbeddedFiles",
    "/XFA",
    "/RichMedia",
    "/SubmitForm",
    "/ImportData",
    "/GoToR",
    "/GoToE",
    "/URI",
    "/Movie",
    "/Sound",
    "/3D",
    # attachments, portfolios, optional content, rendering hooks
    "/EF",
    "/AF",
    "/Collection",
    "/OCProperties",
    "/NeedsRendering",
    "/RichMediaExecute",
}
RISK_S_VALUES = {
    "/JavaScript",
    "/Launch",
    "/SubmitForm",
    "/ImportData",
    "/GoToR",
    "/GoToE",
    "/Named",
    "/Hide",
    "/SetOCGState",
    "/Rendition",
    "/GoTo3DView",
    "/RichMediaExecute",
    "/Movie",
    "/Sound",
    "/ResetForm",
}
RISK_TYPES = {"/Filespec", "/EmbeddedFile", "/RichMediaExecute"}
VOLATILE_KEYS = {
    "/Contents",
    "/ByteRange",
    "/M",
    "/CreationDate",
    "/ModDate",
    "/ID",
    "/V",
    "/Length",
    "/Name",
    "/Reason",
    "/Location",
    "/ContactInfo",
    "/Prop_Build",
    "/DigestValue",
    "/Cert",
}
MAX_DEPTH = 12
MAX_OBJECTS = 5000
SUBSET_PREFIX = re.compile(r"^[A-Z]{6}\+")


def strip_subset(name: str) -> str:
    """'/ABCDEF+Helvetica' -> '/Helvetica' (font-subset tag removed, spec §7.6)."""
    if name.startswith("/"):
        return "/" + SUBSET_PREFIX.sub("", name[1:])
    return SUBSET_PREFIX.sub("", name)


PDF_WS = b" \t\r\n\x0c\x00"


def _pdfminer_whitespace() -> None:
    """pdfminer's ASCII85 and ASCIIHex decoders reject NUL and form feed, which PDF counts as
    whitespace (a parse error on a valid file): strip every PDF whitespace byte first. The
    hardening facts count that whitespace (wrapperWhitespace)."""
    from pdfminer import ascii85, pdftypes

    if getattr(ascii85, "_sealgate_ws", False):
        return
    a85, ahx = ascii85.ascii85decode, ascii85.asciihexdecode

    def a85_ws(data: bytes) -> bytes:
        return a85(data.translate(None, PDF_WS))

    def ahx_ws(data: bytes) -> bytes:
        return ahx(data.translate(None, PDF_WS))

    for mod in (ascii85, pdftypes):  # pdftypes imported the names
        setattr(mod, "ascii85decode", a85_ws)  # noqa: B010 (a module attribute the checker types)
        setattr(mod, "asciihexdecode", ahx_ws)  # noqa: B010
    setattr(ascii85, "_sealgate_ws", True)  # noqa: B010


class LimitExceeded(Exception):
    pass


def _rnd(x):
    # floor(x + 0.5): explicit half-up rounding (not banker's rounding), stable across platforms
    return int(math.floor(float(x) + 0.5))


class Normalizer:
    def __init__(self, pikepdf):
        self.pk = pikepdf
        self.visited = set()
        self.risk_visited = set()
        self.risks = set()
        self.count = 0

    def _check(self, d, path):
        for k in d.keys():
            if str(k) in RISK_KEYS:
                self.risks.add(f"{path}{k}")
        s = d.get("/S")
        if s is not None and str(s) in RISK_S_VALUES:
            self.risks.add(f"{path}/S={s}")
        t = d.get("/Type")
        if t is not None and str(t) in RISK_TYPES:
            self.risks.add(f"{path}/Type={t}")

    def risk_walk(self, obj, path):
        """Risk-key scan of a subtree that the skeleton does not describe (volatile values, deep
        subtrees). Iterative, bounded by MAX_OBJECTS; never changes the skeleton."""
        pk = self.pk
        stack = [(obj, path)]
        while stack:
            o, pth = stack.pop()
            if isinstance(o, (pk.Dictionary, pk.Stream)):
                self._count()
                if o.is_indirect:
                    if o.objgen in self.risk_visited:
                        continue
                    self.risk_visited.add(o.objgen)
                self._check(o, pth)
                for k in o.keys():
                    stack.append((o[k], pth + str(k)))
            elif isinstance(o, pk.Array):
                for x in o:
                    stack.append((x, pth + "[]"))

    def norm(self, obj, depth, path):
        pk = self.pk
        if depth > MAX_DEPTH:
            self.risk_walk(obj, path)
            return "<deep>"
        if isinstance(obj, pk.Stream):
            self._count()
            if self._seen(obj):
                return "<ref>"
            self._check(obj, path)
            d = {}
            for k in obj.keys():
                if str(k) in VOLATILE_KEYS:
                    # kept as <v> (not dropped): an added key changes the skeleton
                    self.risk_walk(obj[k], path + str(k))
                    d[str(k)] = "<v>"
                else:
                    d[str(k)] = self.norm(obj[k], depth + 1, path + str(k))
            return {"<stream>": d}
        if isinstance(obj, pk.Dictionary):
            self._count()
            if self._seen(obj):
                return "<ref>"
            self._check(obj, path)
            out = {}
            for k in sorted(obj.keys(), key=str):
                if str(k) in VOLATILE_KEYS:
                    self.risk_walk(obj[k], path + str(k))  # the skeleton keeps "<v>", risks are still found
                    out[str(k)] = "<v>"
                else:
                    out[str(k)] = self.norm(obj[k], depth + 1, path + str(k))
            return out
        if isinstance(obj, pk.Array):
            items = [self.norm(x, depth + 1, path + "[]") for x in obj]
            if all(
                i == "<num>" or i == "<numarray>" or (isinstance(i, list) and all(j == "<num>" for j in i))
                for i in items
            ):
                return "<numarray>"
            if len(items) > 4 and all(
                json.dumps(i, sort_keys=True) == json.dumps(items[0], sort_keys=True) for i in items
            ):
                return {"<array>": items[0], "n": "<num>"}
            return items
        if isinstance(obj, pk.Name):
            return strip_subset(str(obj))
        if isinstance(obj, pk.String):
            return "<str>"
        if isinstance(obj, bool):
            return obj
        if isinstance(obj, int) or type(obj).__name__ in ("Decimal", "float"):
            return "<num>"
        if obj is None or type(obj).__name__ == "Null":
            return None
        return "<unknown>"

    def _seen(self, obj):
        if not obj.is_indirect:
            return False
        og = obj.objgen
        if og in self.visited:
            return True
        self.visited.add(og)
        return False

    def _count(self):
        self.count += 1
        if self.count > MAX_OBJECTS:
            raise LimitExceeded("objects")


def skeleton_of(pdf, pk):
    from sealgate.hardening.facts import METADATA_ALLOWLIST

    n = Normalizer(pk)
    root = n.norm(pdf.Root, 0, "Root")
    if isinstance(root, dict):
        # harmless metadata keys (/Lang, /PageLabels, ...) do not make another layout: they
        # are walked for risks above, and the hardening profile checks them (an unseen one is
        # UNSEEN_METADATA_KEY when its value keeps to its rule, critical otherwise)
        root = {k: v for k, v in root.items() if k not in METADATA_ALLOWLIST["dict:/Catalog"]}
    pages = []

    # every entry is type-checked: a hostile type changes the skeleton, it never stops the run
    def d(v):
        return v if isinstance(v, pk.Dictionary) else pk.Dictionary()

    def a(v):
        return list(v) if isinstance(v, pk.Array) else []

    def key(v, k):
        return str(v.get(k, "/?")) if isinstance(v, pk.Dictionary) else "<" + type(v).__name__ + ">"

    for p in pdf.pages:
        res = d(p.obj.get("/Resources"))
        try:
            mb = [_rnd(x) for x in p.mediabox]
        except Exception:
            mb = ["<bad>"]
        pages.append(
            {
                "mediaBox": mb,
                "fonts": sorted(strip_subset(key(f, "/BaseFont")) for f in d(res.get("/Font")).values()),
                "xobjects": sorted(key(x, "/Subtype") for x in d(res.get("/XObject")).values()),
                "annots": sorted(key(x, "/Subtype") for x in a(p.obj.get("/Annots"))),
            }
        )
    # terminal fields by full name, through the same walk as the signature facts: a field
    # nested under /Kids shows in the skeleton like a top-level one
    from sealgate.hardening.facts import FieldTreeTooLarge, form_fields

    fields = []
    acro = pdf.Root.get("/AcroForm")
    if isinstance(acro, pk.Dictionary):
        try:
            for name, ft, _ in form_fields(acro, pk, set()):
                fields.append({"name": name, "type": str(ft) if ft is not None else ""})
        except FieldTreeTooLarge:  # reported by the hardening facts; the skeleton just differs
            fields = [{"name": "<too large>", "type": ""}]
    return {
        # the header version is not part of the skeleton: the hardening profile pins it
        "alg": "skeleton-v2",
        "extensionLevel": int(pdf.extension_level),
        "pageCount": len(pdf.pages),
        "pages": pages,
        "fields": fields,
        "root": root,
    }, sorted(n.risks)


def _walk_chars(node, out):
    if hasattr(node, "_objs"):
        for child in node._objs:
            _walk_chars(child, out)
    elif type(node).__name__ == "LTChar":
        out.append(node)


def extract_text(source, field_sets):
    """Field texts and boilerplate text per field set (one set per template).

    A glyph belongs to a field when its origin lies inside the field rect. Glyphs are ordered
    by page, then baseline (top first), then x. A space is inserted when the gap to the next
    glyph on the same baseline exceeds a quarter of the font size (TJ kerning used as a space);
    a line break separates baselines and pages. Whitespace is collapsed by the caller.
    """
    from pdfminer.high_level import extract_pages

    _pdfminer_whitespace()
    chars_by_page = []
    for page in extract_pages(source, laparams=None):
        found = []
        _walk_chars(page, found)
        chars_by_page.append(found)

    def origin(ch):
        m = ch.matrix
        return float(m[4]), float(m[5])

    out = {}
    for set_id, rects in field_sets.items():
        texts = {name: [] for name in rects}
        boiler = []
        for chars in chars_by_page:
            ordered = sorted(chars, key=lambda c: (-round(origin(c)[1], 1), origin(c)[0]))
            last = {}
            for ch in ordered:
                ox, oy = origin(ch)
                target = boiler
                for name, (x, y, w, h) in rects.items():
                    if x <= ox <= x + w and y <= oy <= y + h:
                        target = texts[name]
                        break
                prev = last.get(id(target))
                t = ch.get_text()
                if prev is not None:
                    py, px1, psize = prev
                    if abs(py - oy) > 0.5:
                        target.append("\n")
                    elif ch.x0 - px1 > 0.25 * max(psize, 1.0) and not t.isspace():
                        target.append(" ")
                target.append(t)
                last[id(target)] = (oy, ch.x1, ch.size)
            boiler.append("\n")
        out[set_id] = ({k: "".join(v) for k, v in texts.items()}, "".join(boiler))
    return out


OBJECT_TOKEN = re.compile(
    rb"/(JavaScript|JS|OpenAction|AA|Launch|EmbeddedFiles|EmbeddedFile|XFA|RichMedia"
    rb"|SubmitForm|ImportData|GoToR|GoToE|RichMediaExecute|Rendition|SetOCGState|GoTo3DView"
    rb"|Collection|OCProperties|NeedsRendering|Filespec)(?![A-Za-z0-9])"
)


def _in_use(pdf):
    """(num, gen) of every in-use xref entry. By xref entry, not pdf.objects: an indirect
    number or boolean comes back as a plain Python value there, without an objgen."""
    return [og for og, e in sorted(pdf.get_xref_table().items()) if e.type in (1, 2) and og != (0, 0)]


def indirect_objects(pdf):
    """Every in-use indirect object; numbers and booleans come as plain Python values."""
    return [pdf.get_object(og) for og in _in_use(pdf)]


def object_tokens(pdf, pk):
    """Risky names in every cross-referenced object (any type), including objects inside object
    streams. pikepdf writes names canonically, so #xx escapes are already decoded. An object that
    cannot be written back is reported as SCAN_ERROR (fail closed), not skipped."""
    found = set()
    for o in indirect_objects(pdf):
        if not isinstance(o, pk.Object):
            continue  # an indirect number, boolean or null holds no name
        try:
            text = (
                o.stream_dict.unparse(resolved=True) if isinstance(o, pk.Stream) else o.unparse(resolved=True)
            )
        except Exception:
            found.add("SCAN_ERROR")
            continue
        found.update(m.decode() for m in OBJECT_TOKEN.findall(text))
    return sorted(found)


def warning_kind(w):
    """qpdf warning without file names, offsets and object numbers (structure only, value-free)."""
    w = re.sub(r"^.*?(?:\.pdf|BytesIO object at 0x[0-9a-f]+>|stream <[^>]*>)\S*(?: \([^)]*\))?: ", "", w)
    return re.sub(r"[0-9]+", "N", w).strip()


def _field_sets(request):
    if "fieldSets" in request:
        return {k: {f["name"]: tuple(f["rect"]) for f in v} for k, v in request["fieldSets"].items()}
    return {"_": {f["name"]: tuple(f["rect"]) for f in request.get("fields", [])}}


def _line_record(line, page_no):
    """One pdfminer text line: text, bounding box, glyph origins and glyph right edges (x per
    character, None for inserted spaces), the glyph-origin box [x0, y0, x1, y1] and the
    largest font size."""
    text = []
    ox = []
    ex = []
    oys = []
    size = 0.0
    for item in line:
        t = item.get_text()
        if type(item).__name__ == "LTChar":
            m = item.matrix
            for ch in t:
                text.append(ch)
                ox.append(round(float(m[4]), 3))
                ex.append(round(float(item.x1), 3))
            oys.append(round(float(m[5]), 3))
            size = max(size, float(item.size))
        else:
            for ch in t:
                text.append(ch)
                ox.append(None)
                ex.append(None)
    while text and text[-1] in "\r\n":
        text.pop()
        ox.pop()
        ex.pop()
    xs = [x for x in ox if x is not None]
    if not xs:
        return None
    return {
        "page": page_no,
        "text": "".join(text),
        "x0": round(float(line.x0), 3),
        "y0": round(float(line.y0), 3),
        "x1": round(float(line.x1), 3),
        "y1": round(float(line.y1), 3),
        "ox": ox,
        "ex": ex,
        "size": round(size, 3),
        "origin": [min(xs), min(oys), max(xs), max(oys)],
    }


def extract_lines(source):
    """Horizontal text lines (pdfminer LTTextLineHorizontal with default layout analysis)."""
    from pdfminer.high_level import extract_pages
    from pdfminer.layout import LAParams, LTTextLineHorizontal

    _pdfminer_whitespace()

    out = []
    pages = []

    def walk(node, page_no):
        if isinstance(node, LTTextLineHorizontal):
            rec = _line_record(node, page_no)
            if rec is not None:
                out.append(rec)
        elif hasattr(node, "_objs"):
            for child in node._objs:
                walk(child, page_no)

    for page_no, page in enumerate(extract_pages(source, laparams=LAParams())):
        pages.append([round(float(v), 3) for v in page.bbox])
        walk(page, page_no)
    return out, pages


def run_lines(data):
    """Skeleton and text lines only. The text stays in this result; it is never logged."""
    import io

    import pikepdf

    with pikepdf.open(io.BytesIO(data)) as pdf:
        skel, _ = skeleton_of(pdf, pikepdf)
    lines, pages = extract_lines(io.BytesIO(data))
    return {"ok": True, "skeleton": skel, "lines": lines, "pages": pages}


def run(data, request):
    import io

    import pikepdf

    result: dict[str, Any] = {"ok": True}
    sets = _field_sets(request) or {"_": {}}  # no template considered: boilerplate text only
    all_rects = [r for rects in sets.values() for r in rects.values()]
    with pikepdf.open(io.BytesIO(data)) as pdf:
        result["encrypted"] = bool(pdf.is_encrypted)
        skel, risks = skeleton_of(pdf, pikepdf)
        if request.get("hardening", True):
            try:
                from sealgate.hardening.facts import collect

                result["hardening"] = collect(pdf, pikepdf, data, [list(r) for r in all_rects])
            except Exception as e:  # a collector failure must not fail the whole run
                result["hardening"] = {"error": type(e).__name__}
        result["objectTokens"] = object_tokens(pdf, pikepdf)
        result["objectNumbers"] = sorted(num for num, _ in _in_use(pdf))
        result["parserWarnings"] = sorted({warning_kind(w) for w in pdf.get_warnings()})
        hard: dict[str, Any] = result.get("hardening") or {}
        if hard and "error" not in hard:
            hard["parserWarnings"] = result["parserWarnings"]
    result["skeleton"] = skel
    result["riskPaths"] = risks
    by_set = extract_text(io.BytesIO(data), sets)
    result["textBySet"] = {k: {"fieldTexts": v[0], "boilerplateText": v[1]} for k, v in by_set.items()}
    first = next(iter(by_set.values()))
    result["fieldTexts"], result["boilerplateText"] = first
    return result


def main():
    raw = sys.stdin.buffer.read()
    head, _, data = raw.partition(b"\n")
    request = json.loads(head.decode("utf-8") or "{}")
    try:
        out = run_lines(data) if request.get("mode") == "lines" else run(data, request)
    except LimitExceeded as e:
        out = {"ok": False, "error": "LIMIT", "reason": str(e)}
    except MemoryError:
        out = {"ok": False, "error": "PARSE_ERROR", "reason": "MemoryError"}
    except RecursionError:
        out = {"ok": False, "error": "PARSE_ERROR", "reason": "RecursionError"}
    except Exception as e:  # any parser failure is a PARSE_ERROR, message withheld
        out = {"ok": False, "error": "PARSE_ERROR", "reason": type(e).__name__}
    sys.stdout.write(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
