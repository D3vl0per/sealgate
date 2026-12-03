# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
import json
from pathlib import Path

import pytest
from sealgate.canonical import dumps, sha256_json, sha256_text
from sealgate.checks.intake import eof_positions, intake
from sealgate.checks.revisions import duplicate_objects, orphan_objects
from sealgate.types import Finding

MAX = 20 << 20


def test_canonical_json_is_sorted_and_compact():
    assert dumps({"b": 1, "a": [True, None, "ő"]}) == '{"a":[true,null,"ő"],"b":1}'
    assert sha256_json({"b": 1, "a": 2}) == sha256_text('{"a":2,"b":1}')


def test_intake_rejects_polyglot_and_truncated():
    data = b"JUNK" * 25 + b"%PDF-1.4\n%%EOF\n"
    assert [f["code"] for f in intake(data, max_bytes=MAX)] == ["BAD_HEADER"]
    assert [f["code"] for f in intake(b"%PDF-1.4\n1 0 obj\n", max_bytes=MAX)] == ["NO_EOF"]
    assert [f["code"] for f in intake(b"", max_bytes=MAX)] == ["EMPTY"]


def test_intake_flags_trailing_junk_but_allows_whitespace():
    assert intake(b"%PDF-1.4\n%%EOF\n\n\n", max_bytes=MAX) == []
    codes = [f["code"] for f in intake(b"%PDF-1.4\n%%EOF\nJUNKJUNK", max_bytes=MAX)]
    assert codes == ["TRAILING_DATA"]


def test_nul_and_long_whitespace_after_the_end_are_trailing_data():
    base = b"%PDF-1.4\n%%EOF"
    assert intake(base + b"\r\n", max_bytes=MAX) == []
    for tail in (b"\n" + b"\x00" * 500, b"\x00", b"\n" + b" " * 100, b"\t" * 40):
        assert [f["code"] for f in intake(base + tail, max_bytes=MAX)] == ["TRAILING_DATA"], tail[:3]


_BODY = b"%PDF-1.4\n1 0 obj\n<< >>\nendobj\n"
REV = _BODY + b"xref\n0 1\n0000000000 65535 f \ntrailer\n<< >>\nstartxref\n%d\n%%%%EOF\n" % len(_BODY)


def test_every_later_end_marker_closes_a_revision():
    assert intake(REV, max_bytes=MAX) == []
    update = (
        b"2 0 obj\n<< >>\nendobj\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< >>\nstartxref\n%d\n%%%%EOF\n"
    )
    at = len(REV) + update.index(b"xref")
    assert intake(REV + update % at, max_bytes=MAX) == []
    fake = REV + b"HIDDEN_PAYLOAD_" * 25 + b"\n%%EOF\n"
    assert [f["code"] for f in intake(fake, max_bytes=MAX)] == ["TRAILING_DATA"]
    pointless = REV + b"HIDDEN_PAYLOAD_" * 25 + b"\nstartxref\n5\n%%EOF\n"
    assert [f["code"] for f in intake(pointless, max_bytes=MAX)] == ["TRAILING_DATA"]


def test_intake_over_max_bytes_rejects():
    findings: list[Finding] = intake(b"%PDF-1.4\n\n\n", max_bytes=10)
    assert [(f["code"], f["severity"]) for f in findings] == [("TOO_LARGE", "REJECT")]
    assert findings[0]["detail"] == "size>10"


def test_eof_only_at_line_start():
    assert eof_positions(b"%%EOF\nx\n%%EOF") == [0, 8]
    assert eof_positions(b"% %%EOF\n") == []


def test_intake_on_corpus(corpus: Path):
    manifest = json.loads((corpus / "manifest.json").read_text())
    seen = set()
    for fx in manifest["fixtures"]:
        data = (corpus / fx["id"]).read_bytes()
        codes = {f["code"] for f in intake(data, max_bytes=MAX)}
        expected = {"BAD_HEADER", "NO_EOF", "TRAILING_DATA"} & set(fx["expect_codes"])
        assert codes == expected, fx["id"]
        seen |= codes
    assert seen == {"BAD_HEADER", "NO_EOF", "TRAILING_DATA"}


def test_duplicate_objects_only_within_one_revision():
    assert (
        duplicate_objects(b"1 0 obj <<>> endobj 1 0 obj <<>> endobj\n%%EOF\n")[0]["code"]
        == "DUPLICATE_OBJECT"
    )
    assert duplicate_objects(b"1 0 obj <<>> endobj\n%%EOF\n1 0 obj <<>> endobj\n%%EOF\n") == []
    assert duplicate_objects(b"1 0 obj <<>> endobj 01 0 obj <<>> endobj\n%%EOF\n")
    assert duplicate_objects(b"1 0 obj <<>> endobj 1 1 obj <<>> endobj\n%%EOF\n")
    assert duplicate_objects(b"1 0 obj <<>> endobj\n% %%EOF\n1 0 obj <<>> endobj\n%%EOF\n")


def test_duplicate_objects_detail_format():
    f = duplicate_objects(b"1 0 obj <<>> endobj 1 0 obj <<>> endobj\n%%EOF\n")[0]
    assert (f["severity"], f["check"], f["detail"]) == (
        "QUARANTINE",
        "rawscan",
        "1 object numbers defined twice",
    )


def test_orphan_objects():
    data = b"1 0 obj <<>> endobj\n2 0 obj <<>> endobj\n%%EOF\n"
    assert orphan_objects(data, {1, 2}) == []
    f = orphan_objects(data, {1})[0]
    assert (f["code"], f["severity"], f["detail"]) == (
        "ORPHAN_OBJECT",
        "QUARANTINE",
        "1 object(s) outside the cross-reference",
    )


@pytest.mark.parametrize("cls", ["genuine"])
def test_corpus_has_no_duplicate_objects(corpus: Path, cls: str):
    for p in sorted((corpus / cls).glob("*.pdf"))[:5]:
        assert duplicate_objects(p.read_bytes()) == []
