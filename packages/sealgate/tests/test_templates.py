# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
import copy
import json
import os
import threading
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from sealgate.api import Engine
from sealgate.matchers import load_library
from sealgate.settings import Settings
from sealgate.templates import (
    POLICY_KEYS,
    TemplateError,
    TemplateStore,
    add_candidates,
    approval_digest,
    approve,
    load_template,
)
from sealgate.templates.store import validate
from sealgate.tools.fixtures import minimal_pdf
from sealgate.types import Template

LIB = load_library()
FIELDS = 6
EXAMPLE = Path(__file__).resolve().parents[3] / "examples" / "templates" / "inspection-report.yaml"
SAMPLES = 3
GROUP = {
    "skeletonSha256": "11" * 32,
    "boilerplateSha256": "22" * 32,
    "tlshReference": "T1AA",
    "count": SAMPLES,
}


def base() -> Any:
    return {
        "id": "tpl-a",
        "fields": [{"name": "code", "rect": [10, 10, 100, 20], "matcher": "alnum_id"}],
        "versions": [],
    }


def approved_tpl() -> Any:
    tpl = base()
    add_candidates(tpl, [GROUP])
    approve(tpl, "cand-11111111", "2025a", "tester")
    return tpl


def write(p: Path, tpl: Any) -> Path:
    p.write_text(yaml.safe_dump(tpl, sort_keys=False), encoding="utf-8")
    return p


def test_example_template_loads_and_has_no_versions() -> None:
    tpl = load_template(EXAMPLE, LIB)
    assert tpl["versions"] == []
    assert len(tpl["fields"]) == FIELDS


def test_approve_requires_pending_candidate_and_name() -> None:
    tpl = base()
    add_candidates(tpl, [GROUP])
    with pytest.raises(TemplateError):
        approve(tpl, "cand-11111111", "2025a", "  ")
    v = approve(tpl, "cand-11111111", "2025a", "tester")
    assert v["status"] == "approved" and v["id"] == "2025a"
    assert approval_digest(tpl, v) == v["approval"]["digest"]
    with pytest.raises(TemplateError):
        approve(tpl, "2025a", "2025b", "tester")
    with pytest.raises(TemplateError):
        approve(tpl, "nope", "2025b", "tester")


def test_approve_records_token_id_outside_digest() -> None:
    plain, with_token = base(), base()
    add_candidates(plain, [GROUP])
    add_candidates(with_token, [GROUP])
    a = approve(plain, "cand-11111111", "2025a", "tester")
    b = approve(with_token, "cand-11111111", "2025a", "tester", token_id="ops-1")  # noqa: S106 (a token id, not a secret)
    assert "tokenId" not in a["approval"]
    assert b["approval"]["tokenId"] == "ops-1" and b["approval"]["by"] == "tester"
    assert a["approval"]["digest"] == b["approval"]["digest"] == approval_digest(with_token, b)


def test_add_candidates_skips_known_skeletons() -> None:
    tpl = base()
    assert add_candidates(tpl, [GROUP]) == ["cand-11111111"]
    assert add_candidates(tpl, [GROUP]) == []
    assert tpl["versions"][0]["sampleCount"] == SAMPLES


def test_roundtrip_through_store(tmp_path: Path) -> None:
    store = TemplateStore(tmp_path, LIB)
    tpl = approved_tpl()
    store.put(tpl)
    assert (tmp_path / "tpl-a.yaml").exists()
    assert not list(tmp_path.glob("*.tmp"))
    assert TemplateStore(tmp_path, LIB).get("tpl-a") == tpl
    assert [t["id"] for t in store.list()] == ["tpl-a"]
    store.delete("tpl-a")
    assert store.list() == []
    with pytest.raises(TemplateError):
        store.get("tpl-a")


def test_json_template_accepted(tmp_path: Path) -> None:
    (tmp_path / "tpl-a.json").write_text(json.dumps(approved_tpl()), encoding="utf-8")
    assert TemplateStore(tmp_path, LIB).get("tpl-a")["versions"][0]["id"] == "2025a"


def test_reload_picks_up_disk_changes(tmp_path: Path) -> None:
    store = TemplateStore(tmp_path, LIB)
    write(tmp_path / "tpl-a.yaml", base())
    assert store.list() == []
    store.reload()
    assert len(store.list()) == 1


def test_refresh_one_template_from_disk(tmp_path: Path) -> None:
    store = TemplateStore(tmp_path, LIB)
    store.put(approved_tpl())
    revoked = base()
    add_candidates(revoked, [GROUP])
    write(tmp_path / "tpl-a.yaml", revoked)  # approval revoked out of band
    assert store.get("tpl-a")["versions"][0]["status"] == "approved"
    store.refresh("tpl-a")
    assert store.get("tpl-a")["versions"][0]["status"] == "pending"
    # a file that no longer validates is dropped from the cache, then reported
    bad = approved_tpl()
    bad["versions"][0]["approval"]["digest"] = "0" * 64
    write(tmp_path / "tpl-a.yaml", bad)
    with pytest.raises(TemplateError):
        store.refresh("tpl-a")
    with pytest.raises(TemplateError):
        store.get("tpl-a")
    # a deleted file is dropped; a new file is picked up
    store.put(base())
    (tmp_path / "tpl-a.yaml").unlink()
    store.refresh("tpl-a")
    assert store.list() == []
    (tmp_path / "tpl-a.json").write_text(json.dumps(base()), encoding="utf-8")
    store.refresh("tpl-a")
    assert store.get("tpl-a") == base()
    other = {**base(), "id": "tpl-b"}
    write(tmp_path / "tpl-c.yaml", other)
    with pytest.raises(TemplateError):
        store.refresh("tpl-c")
    with pytest.raises(TemplateError):
        store.refresh("../x")


def test_get_returns_copy(tmp_path: Path) -> None:
    store = TemplateStore(tmp_path, LIB)
    store.put(base())
    store.get("tpl-a")["fields"].clear()
    assert store.get("tpl-a")["fields"]


def test_approved_version_with_bad_digest_refused(tmp_path: Path) -> None:
    tpl = approved_tpl()
    tpl["versions"][0]["approval"]["digest"] = "bad"
    with pytest.raises(TemplateError, match="approval digest mismatch"):
        load_template(write(tmp_path / "tpl-a.yaml", tpl), LIB)


def _edit_skeleton(t: Any) -> None:
    t["versions"][0]["skeletonSha256"] = "33" * 32


def _edit_matcher(t: Any) -> None:
    t["fields"][0]["matcher"] = "email"


def _edit_allowlist(t: Any) -> None:
    t["allowedRawKeywords"] = ["JS"]


@pytest.mark.parametrize("edit", [_edit_skeleton, _edit_matcher, _edit_allowlist])
def test_digest_mismatch_refuses_load(tmp_path: Path, edit: Any) -> None:
    tpl = approved_tpl()
    edit(tpl)
    with pytest.raises(TemplateError, match="approval digest mismatch"):
        load_template(write(tmp_path / "tpl-a.yaml", tpl), LIB)


def test_unknown_status_refused(tmp_path: Path) -> None:
    tpl = approved_tpl()
    tpl["versions"][0]["status"] = "retired"
    with pytest.raises(TemplateError, match="unknown status"):
        load_template(write(tmp_path / "tpl-a.yaml", tpl), LIB)


@pytest.mark.parametrize("bad", ["../x", "a", "A-b", "-ab", "x/y", "x" * 64, "", "a.b"])
def test_bad_id_rejected(tmp_path: Path, bad: str) -> None:
    store = TemplateStore(tmp_path / "root", LIB)
    tpl = base()
    tpl["id"] = bad
    with pytest.raises(TemplateError):
        store.put(tpl)
    with pytest.raises(TemplateError):
        store.get(bad)
    with pytest.raises(TemplateError):
        store.delete(bad)
    assert not (tmp_path / "x.yaml").exists()


def test_concurrent_put_never_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = TemplateStore(tmp_path, LIB)
    a, b = base(), base()
    b["description"] = "second body " * 1000
    store.put(a)
    errors: list[BaseException] = []
    stop = threading.Event()
    reads = [0]
    real_replace = os.replace

    def checked_replace(src: Any, dst: Any) -> None:
        # the tmp file must be complete when it is moved into place
        assert load_template(Path(src), LIB) in (a, b)
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", checked_replace)

    def reader() -> None:
        try:
            while not stop.is_set():
                assert load_template(tmp_path / "tpl-a.yaml", LIB) in (a, b)
                reads[0] += 1
        except BaseException as e:
            errors.append(e)

    def work(i: int) -> None:
        try:
            for _ in range(5):
                store.put(copy.deepcopy(a if i % 2 else b))
        except BaseException as e:
            errors.append(e)

    rd = threading.Thread(target=reader)
    rd.start()
    threads = [threading.Thread(target=work, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    stop.set()
    rd.join()
    assert not errors
    assert reads[0] > 0
    assert load_template(tmp_path / "tpl-a.yaml", LIB) in (a, b)
    assert not list(tmp_path.glob("*.tmp"))


def test_failed_write_cleans_tmp_and_raises_template_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = TemplateStore(tmp_path, LIB)

    def boom(src: Any, dst: Any) -> None:
        raise OSError("disk")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(TemplateError) as ei:
        store.put(base())
    assert isinstance(ei.value.__cause__, OSError)
    assert not list(tmp_path.glob("*.tmp"))
    assert not (tmp_path / "tpl-a.yaml").exists()
    assert store.list() == []


def test_put_of_json_template_replaces_json_file(tmp_path: Path) -> None:
    (tmp_path / "tpl-a.json").write_text(json.dumps(base()), encoding="utf-8")
    store = TemplateStore(tmp_path, LIB)
    tpl = store.get("tpl-a")
    tpl["description"] = "changed"
    store.put(tpl)
    assert not (tmp_path / "tpl-a.json").exists()
    assert TemplateStore(tmp_path, LIB).get("tpl-a")["description"] == "changed"


def _full_approved() -> Any:
    tpl = base()
    tpl["fields"][0]["rect"] = [1, 2, 3, 4]
    tpl.update(
        matchers={"m": {"regex": "[a-z]+"}},
        matcherDefaults={"scripts": ["Latin"]},
        allowedRawKeywords=[],
        allowedRiskPaths=[],
        allowEncrypted=False,
        fieldChecks=True,
    )
    add_candidates(tpl, [GROUP])
    approve(tpl, "cand-11111111", "2025a", "tester")
    return tpl


POLICY_EDITS: dict[str, Any] = {
    "fields.rect": lambda t: t["fields"][0].__setitem__("rect", [9, 9, 9, 9]),
    "fields": lambda t: t["fields"].append({"name": "extra", "rect": [5, 5, 5, 5], "matcher": "alnum_id"}),
    "matchers": lambda t: t["matchers"]["m"].__setitem__("regex", "[0-9]+"),
    "matcherDefaults": lambda t: t["matcherDefaults"].__setitem__("scripts", ["Greek"]),
    "allowedRawKeywords": lambda t: t["allowedRawKeywords"].append("JS"),
    "allowedRiskPaths": lambda t: t["allowedRiskPaths"].append("/A"),
    "allowEncrypted": lambda t: t.__setitem__("allowEncrypted", True),
    "fieldChecks": lambda t: t.__setitem__("fieldChecks", False),
}


def test_policy_edits_cover_every_policy_key() -> None:
    assert set(POLICY_KEYS) <= {k.split(".")[0] for k in POLICY_EDITS}


@pytest.mark.parametrize("name", list(POLICY_EDITS))
def test_every_policy_edit_invalidates_approval(tmp_path: Path, name: str) -> None:
    tpl = _full_approved()
    load_template(write(tmp_path / "tpl-a.yaml", tpl), LIB)  # intact one loads
    POLICY_EDITS[name](tpl)
    with pytest.raises(TemplateError, match="approval digest mismatch"):
        load_template(write(tmp_path / "tpl-a.yaml", tpl), LIB)


def _raw(p: Path, data: bytes) -> Path:
    p.write_bytes(data)
    return p


@pytest.mark.parametrize(
    "text",
    [
        b"\xff\xfe\x00bad",
        b"- a\n- b\n",
        b"just text",
        b"id: [unclosed",
        b"id: tpl-a\nfields: {}\n",
        b"id: tpl-a\nfields: [3]\n",
        b"id: tpl-a\nfields: [{name: f, matcher: [1]}]\n",
        b"id: tpl-a\nmatchers: {m: 5}\nfields: [{name: f, matcher: m}]\n",
        b"id: tpl-a\nmatchers: [1]\nfields: []\n",
        b"id: tpl-a\nmatchers: {m: {date: {maxAgeDays: 3}}}\nfields: [{name: f, matcher: m}]\n",
        b"id: tpl-a\nmatchers: {m: {date: 5}}\nfields: [{name: f, matcher: m}]\n",
        b"id: tpl-a\nmatchers: {m: {hosts: x}}\nfields: [{name: f, matcher: m}]\n",
        b"id: tpl-a\nfields: [{name: f, matcher: alnum_id, enum: x}]\n",
        b"id: tpl-a\nversions: [5]\n",
        b"id: tpl-a\nversions: [{id: v, status: approved, at: 2026-01-01}]\n",
        b"id: tpl-a\nversions: [{id: v, status: pending, at: 2026-01-01}]\n",
        b"id: 5\n",
    ],
)
def test_malformed_files_raise_template_error(tmp_path: Path, text: bytes) -> None:
    with pytest.raises(TemplateError):
        load_template(_raw(tmp_path / "t.yaml", text), LIB)


def test_missing_file_raises_template_error(tmp_path: Path) -> None:
    with pytest.raises(TemplateError):
        load_template(tmp_path / "nope.yaml", LIB)


def test_filename_must_match_id(tmp_path: Path) -> None:
    write(tmp_path / "other.yaml", base())
    with pytest.raises(TemplateError, match="does not match"):
        TemplateStore(tmp_path, LIB)


BAD_FIELDS = {
    "rect with three numbers": [{"name": "a", "rect": [1, 2, 3]}],
    "no rect": [{"name": "a"}],
    "string rect": [{"name": "a", "rect": "abcd"}],
    "zero width": [{"name": "a", "rect": [0, 0, 0, 5]}],
    "negative height": [{"name": "a", "rect": [0, 0, 5, -1]}],
    "nan": [{"name": "a", "rect": [0, 0, float("nan"), 1]}],
    "infinity": [{"name": "a", "rect": [float("inf"), 0, 1, 1]}],
    "huge integer": [{"name": "a", "rect": [10**400, 0, 1, 1]}],
    "huge integer size": [{"name": "a", "rect": [0, 0, 10**400, 1]}],
    "bool coordinate": [{"name": "a", "rect": [True, 0, 1, 1]}],
    "string coordinate": [{"name": "a", "rect": ["0", 0, 1, 1]}],
    "duplicate names": [{"name": "a", "rect": [0, 0, 1, 1]}, {"name": "a", "rect": [5, 5, 1, 1]}],
    "name not a string": [{"name": 5, "rect": [0, 0, 1, 1]}],
    "empty name": [{"name": "", "rect": [0, 0, 1, 1]}],
}


@pytest.mark.parametrize("fields", BAD_FIELDS.values(), ids=BAD_FIELDS.keys())
def test_bad_fields_refused(fields: list[dict[str, Any]]) -> None:
    with pytest.raises(TemplateError):
        validate({"id": "tpl-a", "fields": fields, "versions": []}, LIB)


def test_store_refuses_huge_integer_rect(tmp_path: Path) -> None:
    """A 400-digit integer overflows float(); the store refuses the file instead of crashing."""
    (tmp_path / "tpl-a.yaml").write_text(
        "id: tpl-a\nversions: []\nfields:\n  - name: a\n    rect: [" + "9" * 400 + ", 0, 1, 1]\n"
    )
    with pytest.raises(TemplateError, match="finite numbers"):
        TemplateStore(tmp_path, LIB)


@pytest.mark.parametrize(
    "extra",
    [
        {"fieldChecks": "no"},
        {"fieldChecks": 0},
        {"allowEncrypted": 1},
        {"allowEncrypted": None},
        {"allowedRawKeywords": [5]},
        {"allowedRawKeywords": "JS"},
        {"allowedRiskPaths": [["/Root"]]},
    ],
)
def test_bad_policy_types_refused(extra: dict[str, Any]) -> None:
    with pytest.raises(TemplateError):
        validate({"id": "tpl-a", "fields": [], "versions": [], **extra}, LIB)


def test_good_policy_types_accepted() -> None:
    tpl = {
        "id": "tpl-a",
        "fields": [{"name": "a", "rect": [0, 0.5, 10, 2.5]}, {"name": "b", "rect": [-5, 0, 1, 1]}],
        "versions": [],
        "fieldChecks": False,
        "allowEncrypted": True,
        "allowedRawKeywords": ["JS"],
        "allowedRiskPaths": ["/Root/OpenAction"],
    }
    assert validate(tpl, LIB) is tpl


def test_bad_put_never_breaks_other_templates(tmp_path: Path) -> None:
    store = TemplateStore(tmp_path, LIB)
    store.put({"id": "good-one", "fields": [], "versions": []})
    for fields in BAD_FIELDS.values():
        with pytest.raises(TemplateError):
            store.put(cast(Template, {"id": "other-draft", "fields": fields, "versions": []}))
    assert [t["id"] for t in store.list()] == ["good-one"]
    assert not (tmp_path / "other-draft.yaml").exists()
    engine = Engine(store, Settings())
    v = engine.verify(
        minimal_pdf([b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [] /Count 0 >>"])
    )
    assert not [f for f in v["findings"] if f["code"] == "CHECK_ERROR"]
