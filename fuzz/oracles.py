# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Fast in-process runner, the six security oracles and the pypdfium2 observatory.

The real ``Engine.verify()`` runs the parse worker in a sandboxed child (~250 ms per file). For
throughput the runner swaps ``sealgate.pipeline.run_worker`` for an in-process call of the very
same ``sealgate.worker.run`` (errors mapped exactly like ``worker.main``), so everything else is
the real pipeline. Every finding is re-checked through the real sandbox by confirm_sandbox.py.

Oracles:
  1 bypass      meta.expects_block and status == PASS                         P0 bypass
  2 downgrade   meta.min_signal_handling = malware_analysis, handling lower    P1 downgrade
  3 observatory PASS, and pypdfium2 sees other pixels/text, or decoded bytes grew (bomb)
  4 zero leak   verdict or inventory JSON holds a field value, boilerplate or sentinel
  5 fail closed Engine.verify raised; sandbox time and process checks live in confirm_sandbox.py
  6 learning    seeds.learning_oracle (signed corpora must learn signatures.count == [1])
  weak block    covert-capacity classes (R17..R20) blocked other than QUARANTINE + critical
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import signal
import time
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from typing import Any

import pikepdf
from mutators import BOMB_DECODED, HANDLING, Meta, top_comments
from sealgate import Engine, pipeline
from sealgate.matchers import load_library
from sealgate.sandbox import SandboxError
from sealgate.templates import TemplateStore
from sealgate.tools import fixtures as fx
from seeds import NOREF, TODAY, UNHARDENED, Doc, SeedSet

SLOW_MS = 10_000
# gap classes a PASS of the tagged mutation rediscovers (F: first audit, R: fix review)
BYPASS_GAPS = {
    "F1",
    "F2",
    "F3",
    "F5",
    "R1",
    "R2",
    "R3",
    "R4",
    "R5",
    "R7",
    "R8",
    "R9",
    "R10",
    "C1",
    "R11",
    "R12",
    "R13",
    "R14",
    "R15",
    "R16",
    "R17",
    "R18",
    "R19",
    "R20",
    "R21",
    "R22",
    "R23",
}


PIN = "comment contents differ from the approved samples"


def without_pin(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings with the comment pin taken out: a benign resave of a genuine file gets that
    finding too, so on its own it does not show that a mutation was caught."""
    out = []
    for f in findings:
        if f["code"] == "GAP_BYTES" and PIN in f["detail"]:
            rest = ", ".join(p for p in f["detail"].split(", ") if p != PIN)
            if not rest:
                continue
            out.append({**f, "detail": rest})
            continue
        out.append(f)
    return out


def pin_only(verdict: dict[str, Any]) -> bool:
    """The verdict blocks only because of the comment pin."""
    if verdict["status"] == "PASS":
        return False
    return not any(f["severity"] in ("QUARANTINE", "REJECT") for f in without_pin(verdict["findings"]))


# covert-capacity classes: the verdict must be QUARANTINE with a critical signal
COVERT = {"R17", "R18", "R19", "R20", "R21", "R22", "R23"}

# R21 without a reference font: a shown new glyph is FONT_GLYPH_UNVERIFIED (INFO) within the
# budget documented in docs/design.md (about 300 B per new character plus 384 B once per
# document); over it the verdict must not be PASS (a warning for human review is enough)
R21_PER_CHAR = 300
R21_ONCE = 384


def r21_budget(meta: Meta) -> int | None:
    """Payload bytes the shown new glyphs of a mutant may carry and PASS, or None when it must
    always block (an undrawn glyph, or another operator in the composition)."""
    # "~": dropped by a later rewrite; m6 wraps the operator in a benign skeleton change
    parts = [p.removeprefix("m6(").removesuffix(")") for p in meta.cls.split("+") if not p.startswith("~")]
    # an allowlisted metadata key inside its rule (R23 "ok") is a warning of its own: no other block
    benign = [p for p in parts if p == "m7_metadata_key"]
    if benign and any(v != "ok" for _, v in _live(meta, "mode")):
        return None
    glyphs = [p for p in parts if p == "m7_new_glyph"]
    shown = _live(meta, "shown")
    if not glyphs or len(glyphs) + len(benign) != len(parts):
        return None
    if len(shown) != len(glyphs) or not all(v for _, v in shown):
        return None
    return R21_PER_CHAR * len(glyphs) + R21_ONCE  # one new character per operator


def _live(meta: Meta, name: str) -> list[tuple[str, Any]]:
    """(prefix, value) of param ``name`` for every operator whose params still apply."""
    return [
        (k.rpartition(".")[0], v)
        for k, v in meta.params.items()
        if not k.startswith("~") and k.rpartition(".")[2] == name
    ]


def r21_bytes(meta: Meta) -> int:
    """Payload bytes of the new glyphs (the operators with a ``shown`` param)."""
    glyphs = {pre for pre, _ in _live(meta, "shown")}
    return sum(int(v) for pre, v in _live(meta, "bytes") if pre in glyphs)


def caller_expects(doc: Doc, verdict: dict[str, Any], meta: Meta) -> Doc | None:
    """``doc`` whose caller expects the new character the mutant shows in an expected field (the
    field named by EXPECTED_MISMATCH): the caller's record carries the document's true value."""
    names = [f["detail"] for f in verdict["findings"] if f["code"] == "EXPECTED_MISMATCH"]
    fields = dict(doc.expected.get("fields") or {})
    if not names or not all(isinstance(fields.get(n), str) and fields[n] for n in names):
        return None
    pre, point = _live(meta, "point")[-1]  # the last new character drawn
    subst = meta.params.get(f"{pre}.subst" if pre else "subst")
    ch = chr(int(point))
    for n in names:
        fields[n] = fields[n][:-1] + ch if subst else fields[n] + ch
    return replace(doc, expected={**doc.expected, "fields": fields})


_NUM = re.compile(r"\d+")


def _frags(f: dict[str, Any]) -> list[tuple[str, str]]:
    """A finding as (code, detail part) pairs with numbers masked; GAP_BYTES lists several parts."""
    parts = f["detail"].split(", ") if f["code"] == "GAP_BYTES" else [f["detail"]]
    return [(f["code"], _NUM.sub("#", p)) for p in parts]


def relative_to(findings: list[dict[str, Any]], control: set[tuple[str, str]]) -> list[dict[str, Any]]:
    """Findings minus what a benign rewrite of the same genuine file (the control) also gets."""
    out = []
    for f in findings:
        parts = f["detail"].split(", ") if f["code"] == "GAP_BYTES" else [f["detail"]]
        rest = [p for p, fr in zip(parts, _frags(f), strict=True) if fr not in control]
        if rest:
            out.append({**f, "detail": ", ".join(rest)})
    return out


def _blocks(findings: list[dict[str, Any]]) -> bool:
    return any(f["severity"] in ("QUARANTINE", "REJECT") for f in findings)


class _Timeout(Exception):
    pass


@contextlib.contextmanager
def _alarm(seconds: float) -> Iterator[None]:
    def handler(signum: int, frame: Any) -> None:
        raise _Timeout

    old = signal.signal(signal.SIGALRM, handler)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def inprocess_worker(pdf: bytes, request: dict[str, Any], limits: Any, cancel: Any = None) -> dict[str, Any]:
    """Drop-in for ``sandbox.run_worker``: same worker code, same error mapping, no child."""
    from sealgate import worker

    try:
        with _alarm(limits.timeout_s):
            out = worker.run(pdf, request)
    except _Timeout:
        raise SandboxError("timeout") from None
    except worker.LimitExceeded as e:
        out = {"ok": False, "error": "LIMIT", "reason": str(e)}
    except MemoryError:
        out = {"ok": False, "error": "PARSE_ERROR", "reason": "MemoryError"}
    except RecursionError:
        out = {"ok": False, "error": "PARSE_ERROR", "reason": "RecursionError"}
    except Exception as e:
        out = {"ok": False, "error": "PARSE_ERROR", "reason": type(e).__name__}
    return json.loads(json.dumps(out, ensure_ascii=False))


@contextlib.contextmanager
def in_process() -> Iterator[None]:
    old = pipeline.run_worker
    pipeline.run_worker = inprocess_worker  # type: ignore[assignment]
    try:
        yield
    finally:
        pipeline.run_worker = old


@dataclass
class Violation:
    oracle: str
    severity: str  # P0 bypass | P1 downgrade | leak | crash | slow | diff
    detail: str  # value-free
    gap: set[str] = field(default_factory=set)  # F1..F6 when the violation matches a known class


@dataclass
class Outcome:
    status: str
    handling: str
    codes: list[str]
    ms: float
    violations: list[Violation]


def signature_count(data: bytes) -> int | None:
    """Signatures the hardening facts collector reports (None when the file does not open)."""
    from sealgate.hardening import facts as hf

    try:
        with pikepdf.open(io.BytesIO(data)) as pdf:
            return sum(1 for r in hf.signature_facts(pdf, pikepdf, data) if r.get("hasValue"))
    except Exception:
        return None


class Runner:
    """Engines over the seed corpora (one store per corpus) plus baselines for the observatory."""

    def __init__(self, seeds: SeedSet, *, observatory: bool = True) -> None:
        self.seeds = seeds
        lib = load_library()
        self.engines = {
            n: Engine(TemplateStore(c.store_dir, lib), seeds.settings) for n, c in seeds.corpora.items()
        }
        self.observatory = observatory
        self._base: dict[bytes, dict[str, Any]] = {}
        self._control: dict[tuple[str, str], set[tuple[str, str]]] = {}
        self.boiler = [b for b in fx.BOILER if len(b) >= 12]

    def verify(self, corpus: str, data: bytes, doc: Doc) -> tuple[dict[str, Any], str, float]:
        eng = self.engines[corpus]
        t = time.perf_counter()
        with in_process():
            res = eng.verify_detailed(data, expected=doc.expected, today=TODAY)
            inv = json.dumps(eng.build_inventory(res), ensure_ascii=False) if res.facts else ""
        return res.verdict, inv, (time.perf_counter() - t) * 1000

    def control(self, corpus: str, doc: Doc) -> set[tuple[str, str]]:
        """Finding parts of the control: the genuine file rewritten by pikepdf, comments kept."""
        key = (corpus, doc.name)
        if key not in self._control:
            from mutators import resave

            with pikepdf.open(io.BytesIO(doc.data)) as pdf:
                data = resave(pdf, doc.data)
            verdict, _, _ = self.verify(corpus, data, doc)
            self._control[key] = {fr for f in verdict["findings"] for fr in _frags(f)}
        return self._control[key]

    # ------------------------------------------------------------ oracle 3
    def _observe(self, data: bytes) -> dict[str, Any]:
        import pypdfium2 as pdfium

        out: dict[str, Any] = {}
        try:
            doc = pdfium.PdfDocument(data)
            page = doc[0]
            bmp = page.render(scale=1).to_pil().convert("L")
            out["pixels"] = bmp.tobytes()
            out["size"] = bmp.size
            out["text"] = re.sub(r"\s+", "", page.get_textpage().get_text_range())
            doc.close()
        except Exception as e:
            out["error"] = type(e).__name__
        total, ratio = 0, 0.0
        try:
            with pikepdf.open(io.BytesIO(data)) as pdf:
                for o in pdf.objects:
                    if isinstance(o, pikepdf.Stream):
                        try:
                            n = len(o.read_bytes())
                        except pikepdf.PdfError:
                            continue
                        total += n
                        ratio = max(ratio, n / max(1, len(o.read_raw_bytes())))
        except pikepdf.PdfError as e:
            out["pdfError"] = type(e).__name__
        out["decoded"], out["ratio"] = total, ratio
        return out

    def observatory_diff(self, base: bytes, data: bytes) -> list[Violation]:
        if base not in self._base:
            self._base[base] = self._observe(base)
        b, m = self._base[base], self._observe(data)
        out = []
        if "pixels" in b and "pixels" in m and b["size"] == m["size"]:
            diff = sum(1 for x, y in zip(b["pixels"], m["pixels"], strict=True) if abs(x - y) > 16)
            r = diff / max(1, len(b["pixels"]))
            if r >= 0.001:
                out.append(Violation("observatory", "P0 bypass", f"visual diff {r:.4f} on a PASS"))
        if b.get("text") is not None and m.get("text") is not None and b["text"] != m["text"]:
            out.append(
                Violation("observatory", "P0 bypass", "pdfium text differs from the baseline on a PASS")
            )
        grew = m["decoded"] - b["decoded"]
        if grew > BOMB_DECODED or m["ratio"] > max(20.0, 2 * b["ratio"]):
            out.append(
                Violation(
                    "observatory",
                    "P0 bypass",
                    f"decompression: decoded +{grew} bytes, max ratio {m['ratio']:.0f}x on a PASS",
                    {"bomb"},
                )
            )
        return out

    # ------------------------------------------------------------ all oracles
    def check(self, corpus: str, doc: Doc, data: bytes, meta: Meta) -> Outcome:
        if corpus in UNHARDENED:
            # no byte-level profile by design: only the end-of-file handling is expected to hold
            tail = any(v for k, v in meta.params.items() if k.endswith("tailExpectsBlock"))
            meta = replace(meta, expects_block=tail, min_signal_handling="malware_analysis" if tail else None)
        budget = r21_budget(meta) if corpus in NOREF else None
        if budget is not None:  # within the budget a PASS is by design, over it any block will do
            meta = replace(meta, expects_block=r21_bytes(meta) > budget, min_signal_handling=None)
        try:
            verdict, inv, ms = self.verify(corpus, data, doc)
            if "R21" in meta.tags and _live(meta, "point") and verdict["status"] != "PASS":
                patched = caller_expects(doc, verdict, meta)
                if patched is not None:
                    verdict, inv, ms = self.verify(corpus, data, patched)
        except Exception as e:  # oracle 5
            return Outcome(
                "EXCEPTION", "none", [], 0.0, [Violation("fail_closed", "crash", type(e).__name__)]
            )
        status, handling = verdict["status"], verdict["signal"]["handling"]
        codes = sorted({f["code"] for f in verdict["findings"]})
        v: list[Violation] = []
        if "rewritten" in meta.tags and status != "PASS":
            # a pikepdf rewrite: the control (the same genuine file rewritten) is blocked too, by
            # design (separator spelling, comments); judge only what the control does not get
            rel = relative_to(verdict["findings"], self.control(corpus, doc))
            if not _blocks(rel):
                status, handling = "PASS", "none"
                codes = sorted({f["code"] for f in rel})
        elif "C1" not in meta.tags and pin_only(verdict) and top_comments(data) != top_comments(doc.data):
            # the mutation changed comments only as a side effect (the control gets the same
            # finding): judge it as the PASS it would be with the original comments
            status, handling = "PASS", "none"
            codes = sorted({f["code"] for f in without_pin(verdict["findings"])})
        tail_missed = "tail" in meta.tags and "TRAILING_DATA" not in codes
        if meta.expects_block and status == "PASS":  # oracle 1
            gap = {t for t in meta.tags if t in BYPASS_GAPS}
            if tail_missed:
                gap.add("F6")
            v.append(Violation("bypass", "P0 bypass", f"{meta.cls} returned PASS", gap))
        covert = meta.tags & COVERT if corpus not in UNHARDENED and budget is None else set()
        if (
            meta.expects_block
            and covert
            and status != "PASS"
            and (status != "QUARANTINE" or verdict["signal"]["level"] != "critical")
        ):  # a hidden-data class must be QUARANTINE with a critical signal, not any other block
            v.append(
                Violation(
                    "weak_block",
                    "P1 downgrade",
                    f"{meta.cls}: {status}/{verdict['signal']['level']}",
                    set(covert),
                )
            )
        if (  # oracle 2
            meta.min_signal_handling
            and status != "PASS"
            and HANDLING.get(handling, 0) < HANDLING[meta.min_signal_handling]
        ):
            gap = ({"F4"} if meta.tags & {"m6", "skel"} else set()) | (meta.tags & {"R6", "R9"})
            if tail_missed:
                gap.add("F6")
            v.append(Violation("downgrade", "P1 downgrade", f"{meta.cls}: handling {handling}", gap))
        if status == "PASS" and self.observatory and corpus not in UNHARDENED:  # oracle 3
            for o in self.observatory_diff(doc.data, data):
                o.gap |= {t for t in meta.tags if t in ("F1", "F2")} if "bomb" in o.gap else set()
                v.append(o)
        text = json.dumps(verdict, ensure_ascii=False) + inv  # oracle 4
        leaked = [k for k, val in doc.values.items() if len(val) >= 5 and val in text]
        leaked += ["boilerplate" for b in self.boiler if b in text]
        if meta.sentinel and meta.sentinel.decode("latin-1") in text:
            leaked.append("sentinel")
        if leaked:
            v.append(Violation("zero_leak", "leak", "leaked: " + ",".join(sorted(set(leaked)))))
        if ms > SLOW_MS:
            v.append(Violation("resource", "slow", f"{ms:.0f} ms in process"))
        added = sum(v for k, v in meta.params.items() if k.endswith("addedSignatures"))
        if added:  # signature visibility: the hardening facts must see a signature the mutator added
            seen = signature_count(data)
            flagged = any(c.startswith("SIG_") for c in codes)  # the verdict did see a signature issue
            if seen is not None and seen < added and not flagged:
                gap = (meta.tags & {"F5", "R10"}) or {"F5"}
                v.append(Violation("sig_visibility", "P0 bypass", f"{added} added, {seen} counted", gap))
        return Outcome(status, handling, codes, ms, v)
