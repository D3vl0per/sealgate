# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
# ruff: noqa: RUF001
"""Matcher library mechanism: scripts, invisible characters, normalisers, dates, overrides."""

import datetime as dt
import time
from pathlib import Path

import pytest
from sealgate import matchers
from sealgate.types import FieldRule, Template

TODAY = dt.date(2026, 12, 1)
MAX_SECONDS = 2
LIB = matchers.load_library()


def rule(name: str, tpl: Template | None = None, **override):
    field: FieldRule = {"name": "f", "matcher": name, **override}  # type: ignore[typeddict-item]
    return matchers.resolve(field, tpl or {}, LIB)


def ok(r, v: str) -> bool:
    return not matchers.check(r, v, today=TODAY)


def test_library_has_no_locale_specific_entries():
    assert set(LIB.matchers) == {
        "name", "name_upper", "place", "date_iso", "date_dmy", "integer",
        "alnum_id", "email", "phone_e164", "url", "free_text",
    }  # fmt: skip


def test_load_library_from_path(tmp_path: Path):
    p = tmp_path / "lib.yaml"
    p.write_text("matchers:\n  code3:\n    regex: '[A-Z]{3}'\n    maxLength: 3\n", encoding="utf-8")
    lib = matchers.load_library(p)
    r = matchers.resolve({"name": "f", "matcher": "code3"}, {}, lib)
    assert ok(r, "ABC") and not ok(r, "AB1")
    with pytest.raises(matchers.MatcherError):
        matchers.load_library(tmp_path / "missing.yaml")
    p.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(matchers.MatcherError):
        matchers.load_library(p)
    p.write_text("matchers: [1]\n", encoding="utf-8")
    with pytest.raises(matchers.MatcherError):
        matchers.load_library(p)


@pytest.mark.parametrize(
    "matcher,good,bad",
    [
        (
            "name_upper",
            ["ANNA LEE", "O'BRIEN-SMITH EVA", "ÉVA ÅKE"],
            ["Anna Lee", "ANNA  LEE", "ЖУКОВ", "A<B"],
        ),
        ("name", ["Anna Lee", "Çelik Ñoño", "Dr. Who"], ["李", "Anna;DROP", "Anna 2"]),
        ("place", ["Springfield", "Saint-Étienne", "New York"], ["<x>", "A" * 61, "Town 12"]),
        ("date_iso", ["2026-11-30"], ["2026.11.30.", "2026-13-01", "٢٠٢٦-11-30"]),
        ("date_dmy", ["30/11/2026"], ["2026-11-30", "30/13/2026", "3/1/2026"]),
        ("integer", ["0", "12345"], ["-1", "1.5", "1" * 19, "١٢"]),
        ("alnum_id", ["AB1234CD"], ["ab12", "A-1", "A" * 41]),
        ("email", ["sample.anna@example.org", "a@b.co"], ["a@b", "a b@c.org", "a@-b.org", "@b.org"]),
        ("phone_e164", ["+15550100123"], ["0015550100123", "+0123", "15550100123"]),
        ("free_text", ["Hello, world (v2).", "Ünïcode ok"], ["<script>", "a" * 501, "a\nb"]),
    ],
)
def test_library_matchers(matcher, good, bad):
    r = rule(matcher)
    for v in good:
        assert ok(r, v), (matcher, v)
    for v in bad:
        assert not ok(r, v), (matcher, v)


def test_url_requires_allowed_host():
    r = rule("url", hosts=["example.org"])
    assert ok(r, "https://example.org/check?id=1")
    assert ok(r, "https://www.example.org/x")
    assert not ok(r, "https://example.org.evil.test/x")
    assert not ok(r, "http://example.org/x")
    assert not ok(rule("url"), "https://example.com/")  # empty allowlist allows nothing


def test_date_window_from_field_override():
    r = rule("date_iso", maxAgeDays=90)
    assert ok(r, "2026-10-01")
    assert matchers.check(r, "2026-08-01", today=TODAY) == ["FIELD_DATE_RANGE"]
    assert matchers.check(r, "2026-12-05", today=TODAY) == ["FIELD_DATE_RANGE"]


def test_field_date_format_override_and_bad_date():
    r = matchers.resolve(
        {"name": "f", "matcher": {"regex": "[0-9]{8}", "maxLength": 8}, "date": "yyyyMMdd"}, {}, LIB
    )
    assert ok(r, "20261130")
    assert matchers.check(r, "20261340", today=TODAY) == ["FIELD_PATTERN:bad date"]


def test_date_default_today_is_wall_clock():
    r = rule("date_iso")
    assert matchers.check(r, "2999-01-01") == ["FIELD_DATE_RANGE"]


def test_enum_override():
    r = rule("alnum_id", enum=["AAA", "BBB"])
    assert ok(r, "AAA")
    assert matchers.check(r, "CCC", today=TODAY) == ["FIELD_ENUM"]


def test_cross_check_normalisation_per_matcher():
    assert matchers.same(rule("phone_e164"), "+1 555 010 0123", "+15550100123")
    assert matchers.same(rule("email"), " Sample.Anna@Example.ORG", "sample.anna@example.org")
    assert matchers.same(rule("name"), "Anna  Lee", "ANNA LEE")
    assert not matchers.same(rule("name"), "Anais Lee", "Anaïs Lee")
    loose = matchers.resolve(
        {
            "name": "f",
            "matcher": "name",
            "expected": {"normalize": ["nfc", "collapse_ws", "casefold", "strip_diacritics"]},
        },
        {},
        LIB,
    )
    assert matchers.same(loose, "Anais Lee", "Anaïs Lee")


def test_custom_regex_matcher_in_template():
    tpl: Template = {"matchers": {"tax_id": {"regex": "8[0-9]{9}", "maxLength": 10, "normalize": ["trim"]}}}
    r = matchers.resolve({"name": "ref", "matcher": "tax_id"}, tpl, LIB)
    assert ok(r, "8123456789") and not ok(r, "7123456789")
    inline = matchers.resolve({"name": "x", "matcher": {"base": "email", "maxLength": 30}}, {}, LIB)
    assert not ok(inline, "a" * 25 + "@example.org")


def test_legacy_pattern_field():
    r = matchers.resolve({"name": "f", "pattern": "[0-9]{3}-[A-Z]{2}", "maxLength": 6}, {}, LIB)
    assert r["name"] == "pattern:f"
    assert ok(r, "123-AB") and not ok(r, "123-ab")


def test_inline_locale_matchers_defined_by_the_template():
    # a template carries its own locale-specific rules; the library does not
    tpl: Template = {
        "matchers": {
            "postal": {"regex": "[1-9][0-9]{3}", "maxLength": 4, "normalize": ["trim"]},
            "phone_local": {
                "regex": "(?:\\+99|0)[ \\-]?[1-9][0-9]{2}[ \\-]?[0-9]{4}",
                "maxLength": 14,
                "normalize": ["digits_only"],
            },
            "district_place": {
                "regex": "{Lu}[{Lu}{M}'.\\-]*(?: (?:0?[1-9]|1[0-9]|2[0-3])\\.)?",
                "maxLength": 40,
            },
        }
    }
    postal = matchers.resolve({"name": "f", "matcher": "postal"}, tpl, LIB)
    assert ok(postal, "1051") and not ok(postal, "0123") and not ok(postal, "10510")
    phone = matchers.resolve({"name": "f", "matcher": "phone_local"}, tpl, LIB)
    assert ok(phone, "+99 123 4567") and ok(phone, "0-123-4567") and not ok(phone, "+44 123 4567")
    assert matchers.same(phone, "+99 123 4567", "991234567")
    place = matchers.resolve({"name": "f", "matcher": "district_place"}, tpl, LIB)
    assert ok(place, "SPRINGFIELD 11.") and not ok(place, "SPRINGFIELD 24.")


@pytest.mark.parametrize(
    "field,err",
    [
        ({"name": "f", "matcher": "nope"}, "unknown matcher"),
        ({"name": "f", "matcher": {"base": "nope"}}, "unknown base matcher"),
        ({"name": "f", "matcher": {"regex": "([a-z"}}, "invalid regex"),
        ({"name": "f", "matcher": "email", "expected": {"normalize": ["rot13"]}}, "unknown normaliser"),
        ({"name": "f", "matcher": "email", "maxLength": 0}, "maxLength"),
        ({"name": "f", "matcher": "email", "maxLength": True}, "maxLength"),
        ({"name": "f", "matcher": "name", "scripts": []}, "non-empty list"),
        ({"name": "f", "matcher": "name", "scripts": "Latin"}, "non-empty list"),
    ],
)
def test_bad_configuration_is_rejected(field, err):
    with pytest.raises(matchers.MatcherError, match=err):
        matchers.resolve(field, {}, LIB)


def test_matcher_error_is_a_value_error():
    assert issubclass(matchers.MatcherError, ValueError)


def test_validate_template_raises_on_bad_field():
    good: Template = {"id": "t", "fields": [{"name": "f", "matcher": "email"}]}
    matchers.validate_template(good, LIB)
    bad: Template = {
        "id": "t",
        "fields": [{"name": "f", "matcher": "email"}, {"name": "g", "matcher": "nope"}],
    }
    with pytest.raises(matchers.MatcherError, match="field g"):
        matchers.validate_template(bad, LIB)


def test_catastrophic_custom_regex_fails_closed_quickly():
    r = matchers.resolve({"name": "f", "matcher": {"regex": "(a|a)+$", "maxLength": 200}}, {}, LIB)
    t = time.perf_counter()
    out = matchers.check(r, "a" * 40 + "!")
    assert out == ["FIELD_PATTERN:regex timeout"] and time.perf_counter() - t < MAX_SECONDS


def test_overlong_input_is_rejected_before_regex():
    assert matchers.check(rule("email"), "a" * 300) == ["FIELD_PATTERN:too long"]


def test_invisible_characters_are_rejected():
    r = rule("name")
    assert matchers.check(r, "Anna\u200bLee") == ["FIELD_PATTERN:invisible characters"]
    assert matchers.check(r, "Anna️ Lee") == ["FIELD_PATTERN:invisible characters"]
    assert matchers.check(r, "\u2060Anna Lee") == ["FIELD_PATTERN:invisible characters"]


def test_reason_codes_never_contain_the_value():
    for v in ("SECRETVALUE<>", "SECRET\u200bVALUE", "SECRETVALUE" * 30):
        for code in matchers.check(rule("name"), v):
            assert "SECRET" not in code


# ---------------------------------------------------------------- international text
INTERNATIONAL = ["ЖУКОВ ИВАН", "ΠΑΠΑΔΟΠΟΥΛΟΣ", "محمد علي", "山田 太郎", "やまだ たろう", "김민준", "ÉVA ÅKE"]


def test_default_is_latin_only():
    r = rule("name_upper")
    assert [v for v in INTERNATIONAL if ok(r, v)] == ["ÉVA ÅKE"]


def test_any_script_accepts_international_names():
    r = rule("name_upper", scripts="any")
    assert all(ok(r, v) for v in INTERNATIONAL)


def test_script_list_limits_to_the_listed_scripts():
    r = rule("name_upper", scripts=["Latin", "Cyrillic", "Greek"])
    assert ok(r, "ЖУКОВ ИВАН") and ok(r, "ΠΑΠΑΔΟΠΟΥΛΟΣ") and not ok(r, "محمد علي") and not ok(r, "山田 太郎")


@pytest.mark.parametrize(
    "value", ["EVA АННА", "PAPP Ж", "PΑPP"]
)  # Latin mixed with Cyrillic / Greek look-alikes
def test_mixed_scripts_are_rejected_even_when_both_are_allowed(value):
    r = rule("name_upper", scripts="any")
    assert matchers.check(r, value) == ["FIELD_PATTERN:mixed scripts"]


def test_japanese_and_korean_mixes_are_allowed_by_default():
    r = rule("name", scripts="any")
    assert ok(r, "山田 たろう") and ok(r, "김 民俊")


def test_mixed_scripts_can_be_allowed_explicitly():
    r = rule("name_upper", scripts="any", mixedScripts=True)
    assert ok(r, "EVA АННА")


def test_unlisted_scripts_do_not_collapse_into_one_class():
    assert matchers.scripts_of("ab", ["Cyrillic"]) == {"other:LATIN"}
    assert matchers.scripts_of("aж", ["Cyrillic"]) == {"other:LATIN", "Cyrillic"}


def test_combining_marks_and_nfc():
    r = rule("name", scripts="any")
    assert ok(r, "Aná Lee")  # decomposed accent, NFC-normalised before matching
    assert ok(r, "नरेंद्र मोदी")  # Devanagari with combining vowel signs


def test_joiners_only_when_enabled():
    persian = "می\u200cخواهم"  # zero-width non-joiner inside a Persian word
    assert not ok(rule("name", scripts=["Arabic"]), persian)
    assert ok(rule("name", scripts=["Arabic"], joiners=True), persian)


def test_template_wide_script_default():
    tpl: Template = {"matcherDefaults": {"scripts": ["Latin", "Cyrillic"]}}
    r = matchers.resolve({"name": "f", "matcher": "name_upper"}, tpl, LIB)
    assert ok(r, "ЖУКОВ ИВАН")
    assert not ok(rule("name_upper"), "ЖУКОВ ИВАН")


def test_unknown_script_is_a_configuration_error():
    with pytest.raises(matchers.MatcherError, match="unknown script"):
        matchers.resolve({"name": "f", "matcher": "name", "scripts": ["Klingon"]}, {}, LIB)
