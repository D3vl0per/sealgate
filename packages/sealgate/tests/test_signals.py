# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Attack-signal classification and stream assessment."""

import uuid
from pathlib import Path

import pytest
from sealgate.hardening.profile import HARDENING_CODES
from sealgate.signals import (
    CATEGORY,
    CODE_CATEGORY,
    NON_ATTACK,
    SignalConfigError,
    classify,
    codes_at_level,
    load_signal_config,
    summarize,
)
from sealgate.types import Finding, Severity, Verdict

FIRST_CRITICAL_INDEX = 11
CROSSED_AT = 13


def f(*codes: str, sev: Severity = "QUARANTINE") -> list[Finding]:
    return [{"code": c, "severity": sev, "check": "x", "detail": ""} for c in codes]


def v(*codes: str) -> Verdict:
    findings = f(*codes)
    return {"verdictId": str(uuid.uuid4()), "findings": findings, "signal": classify(findings)}


def test_clean_verdict_has_no_signal():
    assert classify([]) == {
        "level": "none",
        "handling": "none",
        "categories": [],
        "codes": [],
        "suggested": "none",
    }


def test_info_findings_do_not_signal():
    assert classify(f("TEMPLATE_HINT", sev="INFO"))["level"] == "none"


@pytest.mark.parametrize("code", sorted(codes_at_level("critical")))
def test_critical_codes(code: str):
    s = classify(f(code))
    assert s["level"] == "critical" and s["suggested"] == "halt_releases"


@pytest.mark.parametrize("code", sorted(codes_at_level("warning")))
def test_warning_codes(code: str):
    s = classify(f(code))
    assert s["level"] == "warning" and s["suggested"] == "watch_rate"


def test_critical_wins_over_warning_and_lists_categories():
    s = classify(f("UNKNOWN_TEMPLATE", "SIG_MISSING"))
    assert s["level"] == "critical"
    assert s["categories"] == ["layout_drift", "signature_absent"]


def test_every_pipeline_code_is_categorised():
    base = {
        "EMPTY", "TOO_LARGE", "BAD_HEADER", "NO_EOF", "TRAILING_DATA", "RAW_KEYWORD", "RISK_KEY",
        "PARSE_ERROR", "CHECK_ERROR", "ENCRYPTED", "UNKNOWN_TEMPLATE", "NO_POLICY", "FIELD_MISSING",
        "FIELD_PATTERN", "FIELD_ENUM", "FIELD_DATE_RANGE", "BOILERPLATE_MISMATCH", "EXPECTED_MISMATCH",
        "EXPECTED_MISSING", "PARSER_REPAIR", "DUPLICATE_OBJECT", "OBJECT_KEYWORD",
    }  # fmt: skip
    assert (base | HARDENING_CODES | {"ORPHAN_OBJECT"}) <= set(CODE_CATEGORY)
    assert {"EXPECTED_MISSING"} == NON_ATTACK


def test_missing_caller_data_is_not_an_attack_signal():
    assert classify(f("EXPECTED_MISSING"))["level"] == "none"


def test_categories_do_not_overlap():
    seen: set[str] = set()
    for codes in CATEGORY.values():
        assert not seen & codes
        seen |= codes


def test_stream_first_critical_is_reported():
    stream = [v() for _ in range(10)] + [v("RISK_KEY")] + [v() for _ in range(5)]
    out = summarize(stream)
    assert out["attackSuspected"] and out["firstCritical"]["index"] == FIRST_CRITICAL_INDEX


def test_stream_warning_rate_crossing():
    stream = [v("UNKNOWN_TEMPLATE") if i % 3 == 0 else v() for i in range(30)]
    out = summarize(stream, window=20, warn_threshold=5)
    assert out["warningRateCrossedAt"] == CROSSED_AT and out["firstCritical"] is None


def test_isolated_warnings_outside_window_are_not_an_attack():
    stream = [v("FIELD_ENUM")] + [v() for _ in range(50)] + [v("FIELD_ENUM")]
    out = summarize(stream, window=10, warn_threshold=2)
    assert not out["attackSuspected"]


def test_summarize_classifies_when_signal_missing():
    out = summarize([{"verdictId": "x", "findings": f("SIG_MISSING")}])
    assert out["firstCritical"]["categories"] == ["signature_absent"]


def test_unknown_code_is_critical():
    s = classify(f("SOMETHING_NEW"))
    assert s["level"] == "critical" and s["categories"] == ["unclassified"]
    assert s["handling"] == "malware_analysis"


def test_profile_deviation_warns_and_routes_to_human_review():
    s = classify(f("CONTENT_SEQUENCE", "CONTENT_OPERANDS"))
    assert s["level"] == "warning" and s["handling"] == "human_review"
    assert classify(f("FONT_GLYPH"))["level"] == "critical"  # a glyph that differs from the approved one


def test_data_anomalies_are_not_sent_to_malware_analysis():
    for codes in (("FIELD_ENUM",), ("FIELD_DATE_RANGE",), ("EXPECTED_MISMATCH",), ("UNKNOWN_TEMPLATE",)):
        assert classify(f(*codes))["handling"] == "human_review"
    assert classify(f("EXPECTED_MISSING"))["handling"] == "caller_error"
    assert classify(f("RISK_KEY", "FIELD_ENUM"))["handling"] == "malware_analysis"


def test_signal_levels_are_configurable(tmp_path: Path):
    p = tmp_path / "signals.yaml"
    p.write_text("codes:\n  CONTENT_OPERANDS: {level: critical}\n", "utf-8")
    cfg = load_signal_config(p)
    assert classify(f("CONTENT_OPERANDS"), cfg)["level"] == "critical"
    assert classify(f("CONTENT_OPERANDS"))["level"] == "warning"


def test_default_config_loads_and_covers_all_categories():
    cfg = load_signal_config(None)
    assert set(CATEGORY) | {"unclassified"} == set(cfg.categories)


def test_bad_config_is_rejected(tmp_path: Path):
    p = tmp_path / "s.yaml"
    p.write_text("codes:\n  X: {level: bogus}\n", "utf-8")
    with pytest.raises(SignalConfigError):
        load_signal_config(p)
    with pytest.raises(SignalConfigError):
        load_signal_config(tmp_path / "missing.yaml")


# Literal policy table: edits to CATEGORY or the packaged yaml must change this on purpose.
EXPECTED: dict[str, tuple[str, str, str]] = {
    "BAD_HEADER": ("parser_abuse", "warning", "malware_analysis"),
    "BOILERPLATE_MISMATCH": ("layout_drift", "warning", "human_review"),
    "CHECK_ERROR": ("parser_abuse", "warning", "malware_analysis"),
    "CONTENT_LAYOUT": ("issuer_content", "critical", "malware_analysis"),
    "CONTENT_OPERANDS": ("profile_deviation", "warning", "human_review"),
    "FONT_GLYPH_UNVERIFIED": ("profile_deviation", "warning", "human_review"),
    "UNSEEN_METADATA_KEY": ("profile_deviation", "warning", "human_review"),
    "SIGNER_CERT_UNSEEN": ("profile_deviation", "warning", "human_review"),
    "CONTENT_OPS": ("issuer_content", "critical", "malware_analysis"),
    "CONTENT_SEQUENCE": ("profile_deviation", "warning", "human_review"),
    "CONTENT_SIZE": ("issuer_content", "critical", "malware_analysis"),
    "DUPLICATE_OBJECT": ("parser_differential", "critical", "malware_analysis"),
    "EMPTY": ("parser_abuse", "warning", "malware_analysis"),
    "ENCRYPTED": ("issuer_content", "critical", "malware_analysis"),
    "EOF_COUNT": ("transit_tamper", "warning", "malware_analysis"),
    "EXPECTED_MISMATCH": ("data_anomaly", "warning", "human_review"),
    "EXPECTED_MISSING": ("caller_contract", "none", "caller_error"),
    "FIELD_DATE_RANGE": ("data_anomaly", "warning", "human_review"),
    "FIELD_ENUM": ("data_anomaly", "warning", "human_review"),
    "FIELD_MISSING": ("data_anomaly", "warning", "human_review"),
    "FIELD_PATTERN": ("data_anomaly", "warning", "human_review"),
    "FILE_SIZE": ("issuer_content", "critical", "malware_analysis"),
    "FLATE_PADDING": ("issuer_content", "critical", "malware_analysis"),
    "FLATE_TRAILING": ("issuer_content", "critical", "malware_analysis"),
    "FONT_ERROR": ("issuer_content", "critical", "malware_analysis"),
    "FONT_GLYPH": ("issuer_content", "critical", "malware_analysis"),
    "FONT_TABLES": ("issuer_content", "critical", "malware_analysis"),
    "GAP_BYTES": ("issuer_content", "critical", "malware_analysis"),
    "GAP_WHITESPACE_KIND": ("profile_deviation", "warning", "human_review"),
    "HARDENING_INCOMPLETE": ("issuer_content", "critical", "malware_analysis"),
    "GLYPH_MAPPING": ("issuer_content", "critical", "malware_analysis"),
    "HARDENING_ERROR": ("parser_abuse", "warning", "malware_analysis"),
    "IMAGE_PROFILE": ("issuer_content", "critical", "malware_analysis"),
    "NO_EOF": ("parser_abuse", "warning", "malware_analysis"),
    "NO_POLICY": ("layout_drift", "warning", "human_review"),
    "OBJECT_BUDGET": ("issuer_content", "critical", "malware_analysis"),
    "OBJECT_KEYWORD": ("issuer_content", "critical", "malware_analysis"),
    "ORPHAN_OBJECT": ("parser_differential", "critical", "malware_analysis"),
    "PARSER_REPAIR": ("parser_differential", "critical", "malware_analysis"),
    "PARSE_ERROR": ("parser_abuse", "warning", "malware_analysis"),
    "RAW_KEYWORD": ("issuer_content", "critical", "malware_analysis"),
    "RESOURCE_COUNT": ("issuer_content", "critical", "malware_analysis"),
    "RESOURCE_UNKNOWN": ("issuer_content", "critical", "malware_analysis"),
    "RISK_KEY": ("issuer_content", "critical", "malware_analysis"),
    "SIG_CMS": ("issuer_content", "critical", "malware_analysis"),
    "SIG_COUNT": ("transit_tamper", "warning", "malware_analysis"),
    "SIG_COVERAGE": ("transit_tamper", "warning", "malware_analysis"),
    "SIG_MISSING": ("signature_absent", "critical", "human_review"),
    "SIG_PADDING": ("transit_tamper", "warning", "malware_analysis"),
    "SIG_SLOT": ("transit_tamper", "warning", "malware_analysis"),
    "TAIL_MISMATCH": ("transit_tamper", "warning", "malware_analysis"),
    "TOO_LARGE": ("parser_abuse", "warning", "malware_analysis"),
    "TRAILING_DATA": ("transit_tamper", "warning", "malware_analysis"),
    "UNKNOWN_TEMPLATE": ("layout_drift", "warning", "human_review"),
    "UNREFERENCED_OBJECT": ("issuer_content", "critical", "malware_analysis"),
}

EXPECTED_CATEGORY_POLICY = {
    "issuer_content": ("critical", "malware_analysis"),
    "parser_differential": ("critical", "malware_analysis"),
    "signature_absent": ("critical", "human_review"),
    "unclassified": ("critical", "malware_analysis"),
    "profile_deviation": ("warning", "human_review"),
    "transit_tamper": ("warning", "malware_analysis"),
    "parser_abuse": ("warning", "malware_analysis"),
    "layout_drift": ("warning", "human_review"),
    "data_anomaly": ("warning", "human_review"),
    "caller_contract": ("none", "caller_error"),
}


@pytest.mark.parametrize("code", sorted(EXPECTED))
def test_code_policy_is_pinned(code: str):
    category, level, handling = EXPECTED[code]
    s = classify(f(code))
    assert s["categories"] == [category]
    assert (s["level"], s["handling"]) == (level, handling)


def test_pinned_table_covers_exactly_the_known_codes():
    assert set(EXPECTED) == set(CODE_CATEGORY)
    assert {c: cat for c, (cat, _, _) in EXPECTED.items()} == CODE_CATEGORY


def test_packaged_yaml_policy_is_pinned():
    cfg = load_signal_config(None)
    assert {k: (e["level"], e["handling"]) for k, e in cfg.categories.items()} == EXPECTED_CATEGORY_POLICY
    assert cfg.codes == {}


@pytest.mark.parametrize("entry", ["{level: 3}", "{level: [a]}", "{handling: [x]}", "{handling: 1}"])
def test_non_string_level_or_handling_is_config_error(tmp_path: Path, entry: str):
    p = tmp_path / "s.yaml"
    p.write_text(f"codes:\n  X: {entry}\n", "utf-8")
    with pytest.raises(SignalConfigError):
        load_signal_config(p)
