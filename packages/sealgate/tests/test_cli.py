# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Command line: exit codes, output rules and the template workflow."""

import datetime as dt
import io
import json
import os
import stat
from pathlib import Path

import pytest
import yaml
from sealgate.cli import main
from sealgate.hardening import load_key
from sealgate.hardening.profile import signature_presence
from sealgate.matchers import load_library
from sealgate.settings import SettingsError, load_settings
from sealgate.templates import TemplateStore
from sealgate.templates.approval import approval_digest
from sealgate.tools import fixtures
from sealgate.tools.mutate import MUTATIONS

TODAY = "2026-12-01"
USAGE = 2
QUARANTINE = 10
REJECT = 20
MAX_UPLOAD = 1000
SHA_LEN = 64
MODE = 0o600
KEY_LEN = 32
CPU_S = 3


def _manifest(corpus: Path) -> list[dict]:
    return json.loads((corpus / "manifest.json").read_text())["fixtures"]


def _pick(corpus: Path, status: str, *, cls: str | None = None) -> Path:
    for e in _manifest(corpus):
        if e["expect_status"] == status and (cls is None or e["cls"] == cls):
            return corpus / e["id"]
    raise AssertionError(status)


@pytest.fixture(scope="module")
def tdir(golden_store: TemplateStore) -> str:
    return str(golden_store.root)


@pytest.fixture(scope="module")
def key(golden_key_file: Path) -> str:
    return str(golden_key_file)


def _exp(corpus: Path, f: Path) -> list[str]:
    """``--expected`` arguments for a corpus file (genuine documents need the cross-check)."""
    entry = next(e for e in _manifest(corpus) if corpus / e["id"] == f)
    return ["--expected", str(corpus / entry["expected_file"])] if entry["expected_file"] else []


def _verify(
    capsys: pytest.CaptureFixture[str], f: Path, tdir: str, key: str, *extra: str
) -> tuple[int, dict]:
    code = main(["verify", str(f), "--templates", tdir, "--profile-key", key, "--today", TODAY, *extra])
    out = capsys.readouterr().out
    return code, json.loads(out)


@pytest.mark.parametrize(("status", "code"), [("PASS", 0), ("QUARANTINE", QUARANTINE), ("REJECT", REJECT)])
def test_verify_exit_codes(  # noqa: PLR0913, PLR0917
    corpus: Path, tdir: str, key: str, capsys: pytest.CaptureFixture[str], status: str, code: int
) -> None:
    f = _pick(corpus, status)
    got, verdict = _verify(capsys, f, tdir, key, *_exp(corpus, f))
    assert got == code
    assert verdict["status"] == status
    assert verdict["schemaVersion"] == 1


def test_verify_expected_and_jsonl(
    corpus: Path, tdir: str, key: str, capsys: pytest.CaptureFixture[str]
) -> None:
    entry = next(e for e in _manifest(corpus) if e["expected_file"] and e["expect_status"] == "PASS")
    got, verdict = _verify(
        capsys, corpus / entry["id"], tdir, key, "--expected", str(corpus / entry["expected_file"]), "--jsonl"
    )
    assert got == 0
    assert verdict["status"] == "PASS"


def test_verify_config_file(
    corpus: Path, tdir: str, key: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text(yaml.safe_dump({"engine": {"templates_dir": tdir, "profile_key_file": key}, "http": {}}))
    f = _pick(corpus, "PASS")
    assert main(["verify", str(f), "--config", str(cfg), "--today", TODAY, *_exp(corpus, f)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "PASS"


def test_verify_usage_errors(
    corpus: Path, tdir: str, key: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = _pick(corpus, "PASS")
    assert main(["verify", str(tmp_path / "missing.pdf"), "--templates", tdir]) == USAGE
    assert main(["verify", str(f)]) == USAGE  # no templates directory anywhere
    assert main(["verify", str(f), "--templates", str(tmp_path / "none")]) == USAGE
    assert main(["verify", str(f), "--templates", str(tmp_path)]) == USAGE  # empty store
    assert main(["verify", str(f), "--templates", tdir]) == USAGE  # hardened template, no key
    assert main(["verify", str(f), "--templates", tdir, "--profile-key", key, "--today", "nope"]) == USAGE
    bad = tmp_path / "e.json"
    bad.write_text("[1]")
    assert (
        main(["verify", str(f), "--templates", tdir, "--profile-key", key, "--expected", str(bad)]) == USAGE
    )
    assert main([]) == USAGE
    out = capsys.readouterr()
    assert '"status"' not in out.out


def test_unexpected_exception_exits_2_without_verdict(
    corpus: Path, tdir: str, key: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*a: object, **k: object) -> None:
        raise RuntimeError("secret field value")

    monkeypatch.setattr("sealgate.api.Engine.verify", boom)
    assert main(["verify", str(_pick(corpus, "PASS")), "--templates", tdir, "--profile-key", key]) == USAGE
    cap = capsys.readouterr()
    assert cap.out == ""
    assert cap.err.strip() == "error: RuntimeError"


def test_skeleton(corpus: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = _pick(corpus, "PASS")
    assert main(["skeleton", str(f)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert len(out["skeletonSha256"]) == SHA_LEN
    assert "skeleton" not in out
    assert main(["skeleton", str(f), "--full"]) == 0
    assert "skeleton" in json.loads(capsys.readouterr().out)
    junk = f.parent / "junk.bin"
    junk.write_bytes(b"not a pdf")
    try:
        assert main(["skeleton", str(junk)]) == USAGE
    finally:
        junk.unlink()


@pytest.fixture(scope="module")
def samples(corpus: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("samples")
    ids = [e["id"] for e in _manifest(corpus) if e["cls"] == "genuine" and e["layout"] == "v1"][:6]
    for i in ids:
        (d / Path(i).name).write_bytes((corpus / i).read_bytes())
    return d


def test_induce_prints_and_writes_yaml(
    samples: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["induce", str(samples), "--id", "sample-doc"]) == 0
    tpl = yaml.safe_load(capsys.readouterr().out)
    assert tpl["id"] == "sample-doc"
    assert tpl["fields"]
    out = tmp_path / "t.yaml"
    assert main(["induce", str(samples), "--id", "sample-doc", "--out", str(out), "--largest-group"]) == 0
    assert yaml.safe_load(out.read_text())["id"] == "sample-doc"


def test_induce_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["induce", str(tmp_path), "--id", "sample-doc"]) == USAGE
    assert capsys.readouterr().err.startswith("induce: too_few_samples:")


def test_learn_approve_verify_flow(
    corpus: Path, samples: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    templates = tmp_path / "templates"
    keyfile = tmp_path / "k"
    assert main(["keygen", str(keyfile)]) == 0
    capsys.readouterr()
    base = ["--templates", str(templates), "--id", "flow-doc"]
    assert main(["learn", str(samples), *base, "--no-hardening"]) == 0
    res = json.loads(capsys.readouterr().out)
    assert res["added"]
    cand = res["added"][0]
    assert main(["approve", *base, "--candidate", cand, "--as", "v1", "--by", "tester"]) == 0
    assert json.loads(capsys.readouterr().out)["approved"] == "v1"
    # a held-out genuine sample, not used for learning; induced fields carry no cross-check
    held_out = next(
        corpus / e["id"]
        for e in _manifest(corpus)
        if e["cls"] == "genuine" and e["layout"] == "v1" and not (samples / Path(e["id"]).name).exists()
    )
    code = main(["verify", str(held_out), "--templates", str(templates), "--today", TODAY])
    verdict = json.loads(capsys.readouterr().out)
    assert code == 0
    assert verdict["status"] == "PASS"
    assert verdict["findings"] == []
    assert verdict["templateId"] == "flow-doc"
    assert verdict["templateVersion"] == "v1"
    # hardening needs a key; with one it works
    assert main(["learn", str(samples), "--templates", str(templates), "--id", "flow-doc"]) == USAGE
    assert "profile key" in capsys.readouterr().err
    font = fixtures.find_font()
    assert (
        main(
            [
                "learn",
                str(samples),
                *base,
                "--profile-key",
                str(keyfile),
                "--reference-font",
                f"DejaVuSans={font}",
            ]
        )
        == 0
    )
    assert main(["learn", str(samples), *base, "--no-hardening", "--reference-font", "bad"]) == USAGE


def test_profile_upgrade_path(
    corpus: Path, samples: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An approved version 1 profile, then templates check says "learn again",
    then learn adds a refresh candidate, approving it replaces the version, and the held-out
    sample passes again."""
    templates, keyfile = tmp_path / "templates", tmp_path / "k"
    assert main(["keygen", str(keyfile)]) == 0
    tid = ["--templates", str(templates), "--id", "up-doc"]
    base = [*tid, "--profile-key", str(keyfile)]
    font = ["--reference-font", f"DejaVuSans={fixtures.find_font()}"]
    capsys.readouterr()
    assert main(["learn", str(samples), *base, *font]) == 0
    cand = json.loads(capsys.readouterr().out)["added"][0]
    assert main(["approve", *tid, "--candidate", cand, "--as", "v1", "--by", "tester"]) == 0
    # make it a version 1 profile, approved as such
    store = TemplateStore(templates, load_library())
    tpl = store.get("up-doc")
    v = tpl["versions"][0]
    v["hardening"].pop("profileVersion")
    v["approval"]["digest"] = approval_digest(tpl, v)
    store.put(tpl)
    held_out = next(
        corpus / e["id"]
        for e in _manifest(corpus)
        if e["cls"] == "genuine" and e["layout"] == "v1" and not (samples / Path(e["id"]).name).exists()
    )
    verify = ["verify", str(held_out), "--templates", str(templates), "--profile-key", str(keyfile)]
    capsys.readouterr()
    assert main(["templates", "check", str(templates)]) == 1
    assert "learn again" in capsys.readouterr().out
    main([*verify, "--today", TODAY])
    assert "HARDENING_ERROR" in {f["code"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert main(["learn", str(samples), *base, *font]) == 0
    added = json.loads(capsys.readouterr().out)["added"]
    assert len(added) == 1 and added[0].endswith("-refresh")
    assert main(["learn", str(samples), *base, *font]) == 0  # no second refresh while one is pending
    assert json.loads(capsys.readouterr().out)["added"] == []
    assert main(["approve", *tid, "--candidate", added[0], "--as", "v1", "--by", "tester"]) == 0
    tpl = TemplateStore(templates, load_library()).get("up-doc")
    assert [(x["id"], x["status"]) for x in tpl["versions"]] == [("v1", "approved")]
    assert "supersedes" not in tpl["versions"][0]
    capsys.readouterr()
    assert main(["templates", "check", str(templates)]) == 0
    capsys.readouterr()
    assert main([*verify, "--today", TODAY]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "PASS"
    # --refresh asks for a new candidate even when the profile is current
    assert main(["learn", str(samples), *base, *font, "--refresh"]) == 0
    assert json.loads(capsys.readouterr().out)["added"][0].endswith("-refresh")


def test_signature_presence_reads_the_version_first() -> None:
    newer = {"hardening": {"profileVersion": 99, "signatures": "another shape"}}
    older = {"hardening": {"signatures": {"count": [1]}}}
    broken = {"hardening": {"signatures": {"count": "x"}}}
    facts = {"signatures": []}
    assert signature_presence(facts, [newer, broken]) == []
    assert [f["code"] for f in signature_presence(facts, [newer, older])] == ["SIG_MISSING"]


def test_approve_requires_by_and_known_candidate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = ["approve", "--templates", str(tmp_path), "--id", "x-doc", "--candidate", "cand-1", "--as", "v1"]
    assert main(base) == USAGE
    assert main([*base, "--by", "a"]) == USAGE  # no such template
    capsys.readouterr()


def test_keygen(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "sub" / "profile.key"
    p.parent.mkdir()
    assert main(["keygen", str(p)]) == 0
    assert stat.S_IMODE(os.stat(p).st_mode) == MODE
    assert len(load_key(p)) == KEY_LEN
    assert p.read_text().strip() not in capsys.readouterr().out
    before = p.read_text()
    assert main(["keygen", str(p)]) == USAGE
    assert p.read_text() == before


def test_mutate(corpus: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = _pick(corpus, "PASS")
    assert main(["mutate", str(f), "--out", str(tmp_path / "m"), "--only", "append_eof,nope"]) == USAGE
    assert "valid names" in capsys.readouterr().err
    assert not (tmp_path / "m").exists()
    name = next(iter(MUTATIONS))
    assert main(["mutate", str(f), "--out", str(tmp_path / "m"), "--only", name]) == 0
    assert sorted(p.name for p in (tmp_path / "m").iterdir()) == sorted([f"{name}.pdf", "manifest.json"])
    assert json.loads(capsys.readouterr().out)["skipped"] == []
    manifest = json.loads((tmp_path / "m" / "manifest.json").read_text())
    m = MUTATIONS[name]
    assert manifest["fixtures"] == [
        {
            "id": f"{name}.pdf",
            "cls": "genuine" if m.status == "PASS" else "mutation",
            "expect_status": m.status,
            "expect_codes": list(m.codes),
        }
    ]


def test_mutate_skips_what_does_not_apply(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bare = tmp_path / "bare.pdf"
    bare.write_bytes(
        fixtures.minimal_pdf(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
            ]
        )
    )
    out = tmp_path / "m"
    assert main(["mutate", str(bare), "--out", str(out), "--only", "font_glyph_program,trailing_junk"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["written"] == ["trailing_junk.pdf"]
    assert rep["skipped"] == [{"name": "font_glyph_program", "reason": "no embedded TrueType font program"}]
    assert sorted(p.name for p in out.iterdir()) == ["manifest.json", "trailing_junk.pdf"]
    assert main(["mutate", str(bare), "--out", str(tmp_path / "n"), "--only", "font_glyph_program"]) == USAGE
    assert "no mutation could be applied" in capsys.readouterr().err
    assert not (tmp_path / "n").exists()
    junk = tmp_path / "junk.pdf"
    junk.write_bytes(b"not a pdf")
    assert main(["mutate", str(junk), "--out", str(tmp_path / "j")]) == USAGE
    assert "readable PDF" in capsys.readouterr().err


def test_eval_json_and_md(corpus: Path, tdir: str, key: str, capsys: pytest.CaptureFixture[str]) -> None:
    args = ["eval", str(corpus), "--templates", tdir, "--profile-key", key, "--today", TODAY]
    assert main(args) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["false_pass"] == []
    assert main([*args, "--format", "md"]) == 0
    assert capsys.readouterr().out.startswith("# Evaluation report")
    assert main(["eval", str(corpus / "nope"), "--templates", tdir, "--profile-key", key]) == USAGE


def test_signals(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    calm = {"verdictId": "a", "signal": {"level": "none", "categories": []}}
    crit = {"verdictId": "b", "signal": {"level": "critical", "categories": ["active_content"]}}
    f = tmp_path / "v.jsonl"
    f.write_text(json.dumps(calm) + "\n\n")
    assert main(["signals", str(f)]) == 0
    assert json.loads(capsys.readouterr().out)["verdicts"] == 1
    f.write_text(json.dumps(calm) + "\n" + json.dumps(crit) + "\n")
    assert main(["signals", str(f)]) == QUARANTINE
    capsys.readouterr()
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(calm) + "\n"))
    assert main(["signals"]) == 0
    capsys.readouterr()
    f.write_text("{bad secret\n")
    assert main(["signals", str(f)]) == USAGE
    assert "secret" not in capsys.readouterr().err


def test_load_settings(tmp_path: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "engine": {
                    "templates_dir": "/t",
                    "profile_key_file": "/k",
                    "sandbox": {
                        "timeout_s": 5,
                        "mem_bytes": 1 << 28,
                        "cpu_s": CPU_S,
                        "network_isolation": "off",
                    },
                },
                "http": {"max_upload_bytes": MAX_UPLOAD},
                "auth": {"anything": 1},
            }
        )
    )
    s = load_settings(cfg)
    assert s.templates_dir == Path("/t")
    assert s.profile_key_path == Path("/k")
    assert s.max_bytes == MAX_UPLOAD
    assert (s.sandbox.timeout_s, s.sandbox.cpu_s, s.sandbox.network_isolation) == (5.0, CPU_S, "off")
    assert load_settings(_write(tmp_path, {})) == load_settings(_write(tmp_path, {"engine": None}))


def _write(tmp_path: Path, data: object) -> Path:
    p = tmp_path / "x.yaml"
    p.write_text(yaml.safe_dump(data))
    return p


@pytest.mark.parametrize(
    ("data", "needle"),
    [
        ({"engine": {"bogus": 1}}, "engine.bogus"),
        ({"engine": {"sandbox": {"nope": 1}}}, "engine.sandbox.nope"),
        ({"engine": {"sandbox": {"timeout_s": -1}}}, "engine.sandbox.timeout_s"),
        ({"engine": {"sandbox": {"cpu_s": True}}}, "engine.sandbox.cpu_s"),
        ({"engine": {"sandbox": {"network_isolation": "x"}}}, "network_isolation"),
        ({"engine": {"templates_dir": 5}}, "engine.templates_dir"),
        ({"engine": [1]}, "engine"),
        ({"http": {"max_upload_bytes": "big"}}, "http.max_upload_bytes"),
        ([1], "config"),
    ],
)
def test_load_settings_errors(tmp_path: Path, data: object, needle: str) -> None:
    with pytest.raises(SettingsError, match=needle):
        load_settings(_write(tmp_path, data))


def test_load_settings_unreadable(tmp_path: Path) -> None:
    with pytest.raises(SettingsError):
        load_settings(tmp_path / "missing.yaml")
    bad = tmp_path / "b.yaml"
    bad.write_text("a: [")
    with pytest.raises(SettingsError, match="YAML"):
        load_settings(bad)


def test_verify_today_is_used(
    corpus: Path, corpus_today: dt.date, tdir: str, key: str, capsys: pytest.CaptureFixture[str]
) -> None:
    f = _pick(corpus, "QUARANTINE", cls="date_old")
    assert dt.date.fromisoformat(TODAY) == corpus_today
    code, verdict = _verify(capsys, f, tdir, key, *_exp(corpus, f))
    assert code == QUARANTINE
    assert "FIELD_DATE_RANGE" in {x["code"] for x in verdict["findings"]}
    inspection_day = (corpus_today - dt.timedelta(days=fixtures.OLD_DATE_DAYS)).isoformat()
    code, verdict = _verify(capsys, f, tdir, key, *_exp(corpus, f), "--today", inspection_day)
    assert "FIELD_DATE_RANGE" not in {x["code"] for x in verdict["findings"]}
