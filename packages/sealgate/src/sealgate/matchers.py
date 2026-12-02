# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Configurable field matchers and cross-check normalisation.

Rules live in configuration, not in code: the matcher library (a YAML file, the packaged
default when no path is given), a template's own "matchers" section, and per field a
matcher name or an inline dict (may extend a named matcher with "base"), "pattern",
"maxLength", "enum", date window keys and "expected" for the cross-check.

Every rule is resolved and compiled when the template is loaded: an unknown matcher, an
invalid regex, an unknown script or an unknown normaliser raises MatcherError. At check
time the input length is capped first and every regex match runs with a timeout, so a
slow custom regex fails closed instead of hanging the service.

Regex placeholders: {L} letter, {Lu} capital (any letter for caseless scripts), {M}
combining mark, {J} zero-width joiners (only when "joiners" is true). "scripts" is a list
of Unicode script names or "any". With "mixedScripts" false the letters of one value must
come from one script, except the groups in "allowedScriptMixes". Values are NFC-normalised
before matching. Reason codes never contain the value.
"""

import datetime as dt
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import regex
import yaml

from sealgate.types import FieldRule, Template

REGEX_TIMEOUT_S = 0.05
DEFAULT_MAX_LENGTH = 200
DEFAULT_NORMALIZE = ["nfc", "collapse_ws", "casefold"]
# scripts with upper/lower case; for all others {Lu} means "any letter of the script"
CASED_SCRIPTS = {
    "Latin", "Greek", "Cyrillic", "Armenian", "Georgian", "Coptic", "Glagolitic", "Cherokee",
    "Deseret", "Osage", "Adlam", "Old_Hungarian", "Warang_Citi", "Medefaidrin", "Vithkuqi",
}  # fmt: skip
# used for the mixed-script check when "scripts" is "any"
KNOWN_SCRIPTS = [
    "Latin", "Greek", "Cyrillic", "Armenian", "Georgian", "Hebrew", "Arabic", "Syriac", "Thaana",
    "Devanagari", "Bengali", "Gurmukhi", "Gujarati", "Oriya", "Tamil", "Telugu", "Kannada",
    "Malayalam", "Sinhala", "Thai", "Lao", "Tibetan", "Myanmar", "Ethiopic", "Khmer", "Mongolian",
    "Hangul", "Hiragana", "Katakana", "Han", "Bopomofo", "Yi", "Tifinagh", "Cherokee",
]  # fmt: skip
DEFAULT_SCRIPT_MIXES = [["Han", "Hiragana", "Katakana"], ["Hangul", "Han"]]

ResolvedRule = dict[str, Any]


class MatcherError(ValueError):
    """Bad matcher configuration."""


@dataclass(frozen=True)
class MatcherLibrary:
    matchers: dict[str, dict[str, Any]] = field(default_factory=dict)
    defaults: dict[str, Any] = field(default_factory=dict)


def load_library(path: Path | None = None) -> MatcherLibrary:
    """Load a matcher library; without a path the packaged default is used."""
    try:
        if path is None:
            text = resources.files("sealgate").joinpath("data/matchers.yaml").read_text("utf-8")
        else:
            text = Path(path).read_text("utf-8")
        data = yaml.safe_load(text) or {}
    except (OSError, yaml.YAMLError) as e:
        raise MatcherError(f"cannot load matcher library: {type(e).__name__}") from None
    if not isinstance(data, dict):
        raise MatcherError("matcher library must be a mapping")
    matchers = data.get("matchers") or {}
    defaults = data.get("defaults") or {}
    if not isinstance(matchers, dict) or not isinstance(defaults, dict):
        raise MatcherError("matcher library: 'matchers' and 'defaults' must be mappings")
    return MatcherLibrary(matchers=matchers, defaults=defaults)


NORMALIZERS: dict[str, Callable[[str], str]] = {
    "nfc": lambda s: unicodedata.normalize("NFC", s),
    "trim": lambda s: s.strip(),
    "collapse_ws": lambda s: re.sub(r"\s+", " ", s).strip(),
    "casefold": lambda s: s.casefold(),
    "lower": lambda s: s.lower(),
    "upper": lambda s: s.upper(),
    "strip_diacritics": lambda s: "".join(
        c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn"
    ),
    "digits_only": lambda s: re.sub(r"[^0-9]", "", s),
}


def normalize(value: str, steps: list[str]) -> str:
    for st in steps:
        value = NORMALIZERS[st](value)
    return value


def _sp(name: str) -> str:
    return r"\p{Script=" + name + "}"


def _script_ok(name: str) -> bool:
    try:
        regex.compile(_sp(name))
        return True
    except regex.error:
        return False


def letter_classes(scripts: list[str] | str, joiners: bool = False) -> dict[str, str]:
    """Character classes for the regex placeholders, from the configured scripts."""
    if scripts == "any":
        letter = r"\p{L}"
        upper = r"[\p{Lu}\p{Lt}\p{Lo}]"
    else:
        names = list(scripts)

        def sc(xs: list[str]) -> str:
            return "".join(_sp(x) for x in xs)

        cased = [x for x in names if x in CASED_SCRIPTS]
        caseless = [x for x in names if x not in CASED_SCRIPTS]
        letter = "[[" + sc(names) + r"]&&\p{L}]"
        parts = []
        if cased:
            parts.append("[[" + sc(cased) + r"]&&[\p{Lu}\p{Lt}]]")
        if caseless:
            parts.append("[[" + sc(caseless) + r"]&&\p{L}]")
        upper = "[" + "".join(parts) + "]"
    # combining marks without default-ignorable code points (variation selectors etc.)
    return {
        "{L}": letter,
        "{Lu}": upper,
        "{M}": r"[\p{M}--\p{Default_Ignorable_Code_Point}]",
        "{J}": "\u200c\u200d" if joiners else "",  # zero-width non-joiner and joiner
    }


def expand(pattern: str, scripts: list[str] | str, joiners: bool = False) -> str:
    if not any(t in pattern for t in ("{L}", "{Lu}", "{M}", "{J}")):
        return pattern
    out = pattern
    for k, v in letter_classes(scripts, joiners).items():
        out = out.replace(k, v)
    return out if out.startswith("(?V1)") else "(?V1)" + out


@lru_cache(maxsize=512)
def _compile(pattern: str) -> Any:
    try:
        return regex.compile(pattern)
    except regex.error as e:
        raise MatcherError(f"invalid regex: {e}") from None


def _base_rule(field: FieldRule, named: dict[str, dict[str, Any]]) -> dict[str, Any]:
    fname = field.get("name", "?")
    spec = field.get("matcher")
    rule: dict[str, Any] = {}
    if isinstance(spec, str):
        if spec not in named:
            raise MatcherError(f"field {fname}: unknown matcher '{spec}'")
        rule = dict(named[spec])
        rule["name"] = spec
    elif isinstance(spec, dict):
        base = spec.get("base")
        if base is not None:
            if base not in named:
                raise MatcherError(f"field {fname}: unknown base matcher '{base}'")
            rule = dict(named[base])
        rule.update({k: v for k, v in spec.items() if k != "base"})
        rule["name"] = spec.get("name", f"custom:{fname}")
    if field.get("pattern"):
        rule["regex"] = field["pattern"]
        rule.setdefault("name", f"pattern:{fname}")
    return rule


def _apply_overrides(rule: dict[str, Any], field: FieldRule) -> None:
    raw: dict[str, Any] = dict(field)
    for k in ("maxLength", "enum", "hosts", "scripts", "mixedScripts", "allowedScriptMixes", "joiners"):
        if k in raw:
            rule[k] = raw[k]
    if "maxAgeDays" in field or "date" in field:
        base = rule.get("date") or {"format": "%Y-%m-%d", "maxFutureDays": 1}
        if not isinstance(base, dict):
            raise MatcherError(f"field {field.get('name', '?')}: date block needs a format string")
        d = dict(base)
        if "maxAgeDays" in field:
            d["maxAgeDays"] = field["maxAgeDays"]
        fmt = field.get("date")
        if isinstance(fmt, str):
            d["format"] = fmt
        rule["date"] = d
    exp = field.get("expected")
    if isinstance(exp, dict) and "normalize" in exp:
        rule["crossNormalize"] = exp["normalize"]


def _check_scripts(rule: dict[str, Any], fname: str) -> None:
    if rule["scripts"] == "any":
        return
    if not isinstance(rule["scripts"], list) or not rule["scripts"]:
        raise MatcherError(f'field {fname}: scripts must be a non-empty list or "any"')
    for sname in rule["scripts"]:
        if not isinstance(sname, str) or not _script_ok(sname):
            raise MatcherError(f"field {fname}: unknown script '{sname}'")


def _check_shapes(rule: dict[str, Any], fname: str) -> None:
    for k in ("hosts", "enum"):
        v = rule.get(k)
        if v is not None and (not isinstance(v, list) or not all(isinstance(x, str) for x in v)):
            raise MatcherError(f"field {fname}: {k} must be a list of strings")
    d = rule.get("date")
    if d is not None and (not isinstance(d, dict) or not isinstance(d.get("format"), str)):
        raise MatcherError(f"field {fname}: date block needs a format string")
    if rule.get("regex") is not None and not isinstance(rule["regex"], str):
        raise MatcherError(f"field {fname}: regex must be a string")
    if not isinstance(rule.get("normalize", []), list):
        raise MatcherError(f"field {fname}: normalize must be a list")


def resolve(field: FieldRule, template: Template, lib: MatcherLibrary) -> ResolvedRule:
    """Effective rule for a field. Raises MatcherError on bad configuration."""
    if not isinstance(field, dict):
        raise MatcherError("field entry must be a mapping")
    fname = field.get("name", "?")
    tpl_matchers = template.get("matchers") or {}
    if not isinstance(tpl_matchers, dict):
        raise MatcherError("template 'matchers' must be a mapping")
    named = {**lib.matchers, **tpl_matchers}
    for mname, mdef in named.items():
        if not isinstance(mdef, dict):
            raise MatcherError(f"matcher '{mname}' must be a mapping")
    spec = field.get("matcher")
    if spec is not None and not isinstance(spec, (str, dict)):
        raise MatcherError(f"field {fname}: matcher must be a name or a mapping")
    rule = _base_rule(field, named)
    _apply_overrides(rule, field)
    _check_shapes(rule, fname)
    for k, v in {**lib.defaults, **(template.get("matcherDefaults") or {})}.items():
        rule.setdefault(k, v)
    rule.setdefault("scripts", ["Latin"])
    rule.setdefault("mixedScripts", False)
    rule.setdefault("allowedScriptMixes", DEFAULT_SCRIPT_MIXES)
    _check_scripts(rule, fname)
    if rule.get("regex"):
        rule["regex"] = expand(rule["regex"], rule["scripts"], bool(rule.get("joiners")))
    rule.setdefault("maxLength", DEFAULT_MAX_LENGTH)
    rule.setdefault("normalize", DEFAULT_NORMALIZE)
    for st in list(rule["normalize"]) + list(rule.get("crossNormalize", [])):
        if st not in NORMALIZERS:
            raise MatcherError(f"field {fname}: unknown normaliser '{st}'")
    if rule.get("regex"):
        _compile(rule["regex"])
    ml = rule["maxLength"]
    if not isinstance(ml, int) or isinstance(ml, bool) or ml < 1:
        raise MatcherError(f"field {fname}: maxLength must be a positive integer")
    return rule


def validate_template(template: Template, lib: MatcherLibrary) -> None:
    fields = template.get("fields", [])
    if not isinstance(fields, list):
        raise MatcherError("template 'fields' must be a list")
    if not isinstance(template.get("matchers") or {}, dict):
        raise MatcherError("template 'matchers' must be a mapping")
    for f in fields:
        resolve(f, template, lib)


@lru_cache(maxsize=256)
def _script_pat(name: str) -> Any:
    return regex.compile(_sp(name))


def scripts_of(value: str, scripts: list[str] | str = "any") -> set[str]:
    """Unicode scripts of the letters in a value (names only, never the value). A letter
    outside the candidate list is named by its Unicode name prefix, so two different
    unlisted scripts never collapse into one class."""
    cands = KNOWN_SCRIPTS if scripts == "any" else list(scripts)
    found: set[str] = set()
    for ch in value:
        if not regex.match(r"\p{L}", ch):
            continue
        for sname in cands:
            if _script_pat(sname).match(ch):
                found.add(sname)
                break
        else:
            try:
                found.add("other:" + unicodedata.name(ch).split()[0])
            except ValueError:
                found.add("other:unnamed")
    return found


INVISIBLE = regex.compile(r"\p{Default_Ignorable_Code_Point}")
JAVA_DATE = (("yyyy", "%Y"), ("MM", "%m"), ("dd", "%d"))


def _strptime_format(fmt: str) -> str:
    if "%" in fmt:
        return fmt
    for a, b in JAVA_DATE:
        fmt = fmt.replace(a, b)
    return fmt


def _date_reasons(d: dict[str, Any], date_text: str, today: dt.date | None) -> list[str]:
    try:
        when = dt.datetime.strptime(date_text.strip(), _strptime_format(d["format"])).date()
    except ValueError:
        return ["FIELD_PATTERN:bad date"]
    today = today or dt.date.today()
    out: list[str] = []
    if when.year < d.get("minYear", 1):
        out.append("FIELD_DATE_RANGE")
    lo = d.get("maxAgeDays")
    hi = d.get("maxFutureDays", 1)
    if (lo is not None and when < today - dt.timedelta(days=lo)) or (
        hi is not None and when > today + dt.timedelta(days=hi)
    ):
        out.append("FIELD_DATE_RANGE")
    return out


def _early_reason(rule: dict[str, Any], value: str) -> str | None:
    if len(value) > rule["maxLength"]:
        return "FIELD_PATTERN:too long"
    allowed_invisible = {"\u200c", "\u200d"} if rule.get("joiners") else set()
    if any(ch not in allowed_invisible for ch in INVISIBLE.findall(value)):
        return "FIELD_PATTERN:invisible characters"
    if not rule.get("mixedScripts", False):
        used = scripts_of(value, rule.get("scripts", "any"))
        if len(used) > 1 and not any(used <= set(g) for g in rule.get("allowedScriptMixes", [])):
            return "FIELD_PATTERN:mixed scripts"
    return None


def check(rule: ResolvedRule, value: str, today: dt.date | None = None) -> list[str]:
    """Reason codes for a non-empty value; empty list means ok.

    Codes are "FIELD_PATTERN", "FIELD_ENUM", "FIELD_DATE_RANGE", or "FIELD_PATTERN:<why>"
    with a fixed reason (too long, invisible characters, mixed scripts, regex timeout,
    bad date, host not allowed). The value never appears in a code.
    """
    value = unicodedata.normalize("NFC", value)
    early = _early_reason(rule, value)
    if early:
        return [early]
    out: list[str] = []
    date_text = value
    if rule.get("regex"):
        try:
            m = _compile(rule["regex"]).fullmatch(value, timeout=REGEX_TIMEOUT_S)
        except TimeoutError:
            return ["FIELD_PATTERN:regex timeout"]
        if not m:
            out.append("FIELD_PATTERN")
        elif "date" in m.re.groupindex and m.group("date"):
            date_text = m.group("date")  # a date embedded in a longer value
    if rule.get("enum") and value not in rule["enum"]:
        out.append("FIELD_ENUM")
    if rule.get("date") and not out:
        out = _date_reasons(rule["date"], date_text, today)
        if out == ["FIELD_PATTERN:bad date"]:
            return out
    if rule.get("hosts") is not None and value.startswith(("http://", "https://")) and not out:
        host = (urlsplit(value).hostname or "").lower()
        allowed = [h.lower() for h in rule["hosts"]]
        if not any(host == h or host.endswith("." + h) for h in allowed):
            out.append("FIELD_PATTERN:host not allowed")
    return out


def same(rule: ResolvedRule, got: str, want: str) -> bool:
    steps = rule.get("crossNormalize") or rule["normalize"]
    return normalize(got, steps) == normalize(str(want), steps)
