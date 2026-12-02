# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Attack signals for a consuming service (for example one that runs a circuit breaker).

sealgate does not hold, release or override anything here. It classifies each verdict's
findings into an attack signal and, on request, summarises a stream of verdicts. The
consuming service decides what to do.

Worst-case model: the attacker can produce validly signed documents. A finding inside the
signed bytes then means the upstream issuer can no longer be trusted.

Per-document signal (added to every verdict as `signal`):
  level        "critical" | "warning" | "none"
  handling     "malware_analysis" | "human_review" | "caller_error" | "none"
  categories   which attack classes the findings point to (see CATEGORY)
  codes        the finding codes behind the signal
  suggested    "halt_releases" (critical) | "watch_rate" (warning) | "none"

Stream assessment (`summarize`): over verdicts in arrival order, reports the first critical
signal, the warning count in the last `window` verdicts, and whether the warning rate
crossed `warn_threshold`. Defaults are starting points to be tuned on real traffic.
"""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any, cast

import yaml

from sealgate.types import Finding, Level, Signal, Verdict

CATEGORY: dict[str, set[str]] = {
    # content inside the signed bytes deviates from the approved issuer output
    "issuer_content": {
        "RISK_KEY", "RAW_KEYWORD", "ENCRYPTED", "FONT_TABLES", "FONT_ERROR",
        "CONTENT_OPS", "CONTENT_LAYOUT", "CONTENT_SIZE",
        "RESOURCE_UNKNOWN", "RESOURCE_COUNT", "IMAGE_PROFILE", "SIG_CMS",
        "OBJECT_KEYWORD", "FLATE_TRAILING", "FLATE_PADDING", "FILE_SIZE", "OBJECT_BUDGET",
        "UNREFERENCED_OBJECT", "GLYPH_MAPPING",
    },
    # deviations from a profile learned from samples: legitimate variation produces them
    # too, so by default they warn instead of halting
    "profile_deviation": {"FONT_GLYPH", "CONTENT_SEQUENCE", "CONTENT_OPERANDS"},
    # caller contract errors: the document is quarantined, but this says nothing about an attack
    "caller_contract": {"EXPECTED_MISSING"},
    # the file parses differently depending on the reader (repaired xref, two bodies per object)
    "parser_differential": {"PARSER_REPAIR", "DUPLICATE_OBJECT", "ORPHAN_OBJECT"},
    # a signing issuer delivered an unsigned document: the chain (or the validator) failed
    "signature_absent": {"SIG_MISSING"},
    # bytes outside the signature were changed or added
    "transit_tamper": {
        "SIG_PADDING", "SIG_COVERAGE", "SIG_SLOT", "SIG_COUNT", "TAIL_MISMATCH",
        "EOF_COUNT", "TRAILING_DATA",
    },
    # a layout or fixed text the approval does not cover (also a legitimate new version)
    "layout_drift": {"UNKNOWN_TEMPLATE", "BOILERPLATE_MISMATCH", "NO_POLICY"},
    # field data unseen, malformed or different from what was requested
    "data_anomaly": {
        "FIELD_MISSING", "FIELD_PATTERN", "FIELD_ENUM", "FIELD_DATE_RANGE", "EXPECTED_MISMATCH",
    },
    # inputs that break or stress the parser
    "parser_abuse": {
        "PARSE_ERROR", "CHECK_ERROR", "HARDENING_ERROR", "EMPTY", "TOO_LARGE", "BAD_HEADER", "NO_EOF",
    },
}  # fmt: skip
CODE_CATEGORY = {c: cat for cat, codes in CATEGORY.items() for c in codes}
NON_ATTACK = set(CATEGORY["caller_contract"])
UNCLASSIFIED = "unclassified"
LEVEL_ORDER = {"none": 0, "warning": 1, "critical": 2}
HANDLING_ORDER = {"none": 0, "caller_error": 1, "human_review": 2, "malware_analysis": 3}
SUGGESTED = {"critical": "halt_releases", "warning": "watch_rate", "none": "none"}
FAIL_CLOSED = {"level": "critical", "handling": "malware_analysis"}


class SignalConfigError(ValueError):
    """Bad signal configuration."""


@dataclass(frozen=True)
class SignalConfig:
    categories: dict[str, dict[str, str]] = field(default_factory=dict)
    codes: dict[str, dict[str, str]] = field(default_factory=dict)


def _check_entries(entries: Any, what: str) -> dict[str, dict[str, str]]:
    if not isinstance(entries, dict):
        raise SignalConfigError(f"signal config: '{what}' must be a mapping")
    for name, entry in entries.items():
        if not isinstance(entry, dict):
            raise SignalConfigError(f"signal config: {what} entry '{name}' must be a mapping")
        level, handling = entry.get("level"), entry.get("handling")
        if "level" in entry and not (isinstance(level, str) and level in LEVEL_ORDER):
            raise SignalConfigError(f"signal config: bad level for '{name}'")
        if "handling" in entry and not (isinstance(handling, str) and handling in HANDLING_ORDER):
            raise SignalConfigError(f"signal config: bad handling for '{name}'")
    return entries


def load_signal_config(path: Path | None = None) -> SignalConfig:
    """Load a signal policy; without a path the packaged default is used."""
    try:
        if path is None:
            text = resources.files("sealgate").joinpath("data/signals.yaml").read_text("utf-8")
        else:
            text = Path(path).read_text("utf-8")
        data = yaml.safe_load(text) or {}
    except (OSError, yaml.YAMLError) as e:
        raise SignalConfigError(f"cannot load signal config: {type(e).__name__}") from None
    if not isinstance(data, dict):
        raise SignalConfigError("signal config must be a mapping")
    categories = _check_entries(data.get("categories") or {}, "categories")
    codes = _check_entries(data.get("codes") or {}, "codes")
    return SignalConfig(categories=categories, codes=codes)


@lru_cache(maxsize=1)
def _default_config() -> SignalConfig:
    return load_signal_config(None)


def _policy(code: str, cfg: SignalConfig) -> tuple[str, str, str]:
    cat = CODE_CATEGORY.get(code, UNCLASSIFIED)
    entry = dict(cfg.categories.get(cat, FAIL_CLOSED))
    entry.update(cfg.codes.get(code, {}))
    return cat, entry.get("level", "critical"), entry.get("handling", "malware_analysis")


def codes_at_level(level: str, cfg: SignalConfig | None = None) -> set[str]:
    """Known finding codes whose policy level is `level`."""
    cfg = cfg or _default_config()
    return {c for c in CODE_CATEGORY if _policy(c, cfg)[1] == level}


def classify(findings: Iterable[Finding], cfg: SignalConfig | None = None) -> Signal:
    cfg = cfg or _default_config()
    codes = sorted({f["code"] for f in findings if f["severity"] != "INFO"})
    level, handling, cats = "none", "none", set()
    for c in codes:
        cat, lv, hd = _policy(c, cfg)
        cats.add(cat)
        if LEVEL_ORDER[lv] > LEVEL_ORDER[level]:
            level = lv
        if HANDLING_ORDER.get(hd, 3) > HANDLING_ORDER[handling]:
            handling = hd
    return {
        "level": cast(Level, level),
        "handling": handling,
        "categories": sorted(cats),
        "codes": codes,
        "suggested": SUGGESTED[level],
    }


def summarize(verdicts: Iterable[Verdict], window: int = 200, warn_threshold: int = 5) -> dict[str, Any]:
    """Stream assessment over verdicts (dicts with `signal`, `verdictId`) in arrival order."""
    first_critical = None
    crossed_at = None
    recent: list[int] = []
    by_level: Counter[str] = Counter()
    by_category: Counter[str] = Counter()
    for i, v in enumerate(verdicts, start=1):
        s = v.get("signal") or classify(v.get("findings", []))
        by_level[s["level"]] += 1
        by_category.update(s["categories"])
        if s["level"] == "critical" and first_critical is None:
            first_critical = {"index": i, "verdictId": v.get("verdictId"), "categories": s["categories"]}
        recent = [*recent, 1 if s["level"] == "warning" else 0][-window:]
        if crossed_at is None and sum(recent) >= warn_threshold:
            crossed_at = i
    return {
        "verdicts": sum(by_level.values()),
        "attackSuspected": first_critical is not None or crossed_at is not None,
        "firstCritical": first_critical,
        "warningRateCrossedAt": crossed_at,
        "warningsInLastWindow": sum(recent),
        "window": window,
        "warnThreshold": warn_threshold,
        "byLevel": dict(by_level),
        "byCategory": dict(by_category),
    }
