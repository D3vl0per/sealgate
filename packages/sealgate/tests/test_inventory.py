# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""CycloneDX 1.6 document inventory: structure only, keyed inner hashes."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import json
import re
from pathlib import Path
from typing import Any

import pikepdf
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from jsonschema.validators import Draft7Validator
from referencing import Registry, Resource
from sealgate.api import Engine, VerifyResult
from sealgate.attest import attest, build_statement
from sealgate.canonical import sha256_json
from sealgate.cli import main
from sealgate.hardening import ProfileKeyError
from sealgate.integrity import SigningKey
from sealgate.matchers import load_library
from sealgate.settings import Settings
from sealgate.templates import TemplateStore
from sealgate.tools import fixtures

SCHEMAS = Path(__file__).parent / "data" / "cyclonedx"
OTHER_KEY = bytes(range(1, 33))
TODAY = dt.date(2026, 12, 1)


@pytest.fixture(scope="session")
def validator() -> Any:
    resources = {}
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((SCHEMAS / name).read_text())
        resources[doc["$id"]] = Resource.from_contents(doc)
    registry: Registry = Registry().with_resources(resources.items())
    bom = json.loads((SCHEMAS / "bom-1.6.schema.json").read_text())
    return Draft7Validator(bom, registry=registry)


def _result(engine: Engine, corpus: Path, rel: str) -> tuple[bytes, VerifyResult]:
    data = (corpus / rel).read_bytes()
    return data, engine.verify_detailed(data, today=TODAY)


def _walk(obj: Any) -> Any:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk(v)
    elif isinstance(obj, str):
        yield obj


def _hash_values(inv: dict) -> list[str]:
    out: list[str] = []

    def rec(o: Any) -> None:
        if isinstance(o, dict):
            if "hashes" in o:
                out.extend(h["content"] for h in o["hashes"])
            for v in o.values():
                rec(v)
        elif isinstance(o, list):
            for v in o:
                rec(v)

    rec(inv)
    return out


def test_inventory_validates_against_cyclonedx_1_6_schema(
    validator: Any, golden_engine: Engine, corpus: Path
) -> None:
    for rel in ("genuine/v1_g00.pdf", "attacks/embedded_file_00.pdf"):
        _, res = _result(golden_engine, corpus, rel)
        inv = golden_engine.build_inventory(res)
        errors = [e.message for e in validator.iter_errors(inv)]
        assert errors == []
        assert inv["bomFormat"] == "CycloneDX" and inv["specVersion"] == "1.6"
    kinds = {c["name"] for c in inv["components"]}
    assert "embedded-file" in kinds


def test_broken_inventory_fails_schema(validator: Any, golden_engine: Engine, corpus: Path) -> None:
    _, res = _result(golden_engine, corpus, "genuine/v1_g00.pdf")
    inv = golden_engine.build_inventory(res)
    inv["specVersion"] = "9.9"
    del inv["metadata"]["component"]["name"]
    inv["components"][0]["hashes"][0]["content"] = "not-hex"
    inv["serialNumber"] = "nope"
    assert len(list(validator.iter_errors(inv))) >= 3


def test_inventory_components(golden_engine: Engine, corpus: Path) -> None:
    _, res = _result(golden_engine, corpus, "genuine/v1_g00.pdf")
    inv = golden_engine.build_inventory(res)
    names = [c["name"] for c in inv["components"]]
    assert "DejaVuSans" in names and "content-streams" in names
    props = {p["name"]: p["value"] for p in inv["metadata"]["properties"]}
    assert props["sealgate:pages"] == "1"
    assert props["sealgate:skeletonSha256"] == res.verdict["skeletonSha256"]
    assert props["sealgate:templateId"] == res.verdict["templateId"]
    assert props["sealgate:sealgateVersion"] == res.verdict["sealgateVersion"]
    assert any(k.startswith("sealgate:objects:") for k in props)
    cs = next(c for c in inv["components"] if c["name"] == "content-streams")
    cprops = {p["name"]: p["value"] for p in cs["properties"]}
    # one text-show per fixed line, label and value
    assert cprops["sealgate:op:Tj"] == str(len(fixtures.BOILER) + 2 * len(fixtures.FIELDS))


def _plain_stream_hashes(data: bytes) -> set[str]:
    """Plain sha256 (full and 32-hex prefix) of every stream's raw and decoded bytes, and of the file."""
    out = {hashlib.sha256(data).hexdigest()}
    with pikepdf.open(io.BytesIO(data)) as pdf:
        for o in pdf.objects:
            if isinstance(o, pikepdf.Stream):
                for b in (o.read_raw_bytes(), o.read_bytes()):
                    out.add(hashlib.sha256(b).hexdigest())
    return out | {h[:32] for h in out}


def test_inner_hashes_are_keyed(
    golden_store: TemplateStore, golden_engine: Engine, tmp_path: Path, corpus: Path
) -> None:
    other = tmp_path / "other.key"
    other.write_text(OTHER_KEY.hex())
    engine_b = Engine(golden_store, Settings(profile_key_path=other))
    data, res_a = _result(golden_engine, corpus, "genuine/v1_g00.pdf")
    res_b = engine_b.verify_detailed(data, today=TODAY)
    a, b = golden_engine.build_inventory(res_a), engine_b.build_inventory(res_b)
    whole = res_a.verdict["sha256"]
    inner_a = [h for h in _hash_values(a) if h != whole]
    inner_b = [h for h in _hash_values(b) if h != whole]
    assert inner_a and len(inner_a) == len(inner_b)
    assert set(inner_a).isdisjoint(inner_b)
    assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in inner_a)
    plain = _plain_stream_hashes(data)
    for blob in (json.dumps(a), json.dumps(res_a.facts)):
        assert not any(p in blob for p in plain - {whole, whole[:32]})
    assert any(
        p["name"] == "sealgate:hash" and p["value"] == "hmac-profile-key"
        for c in a["components"]
        for p in c["properties"]
    )
    assert _hash_values(a).count(whole) == 1


FORBIDDEN_KEYS = {
    "instructions",
    "tableSha",
    "glyphs",
    "glyphBindings",
    "parserWarnings",
    "rawSha",
    "sequence",
}


def test_result_facts_are_value_free(golden_engine: Engine, corpus: Path) -> None:
    data, res = _result(golden_engine, corpus, "genuine/v1_g00.pdf")
    assert res.facts is not None
    keys = {k for k in _walk(res.facts) if isinstance(k, str)}
    assert not keys & FORBIDDEN_KEYS
    assert not {"textBySet", "fieldTexts", "boilerplateText", "objectTokens"} & keys
    hexes = {h for h in re.findall(r"[0-9a-f]{32,64}", json.dumps(res.facts))}
    assert hexes, "keyed hashes are present"
    assert not hexes & _plain_stream_hashes(data)  # facts never hold the file hash


def test_inventory_has_no_text_or_values(golden_engine: Engine, corpus: Path) -> None:
    _, res = _result(golden_engine, corpus, "genuine/v1_g00.pdf")
    inv = golden_engine.build_inventory(res)
    assert res.facts is not None
    assert "glyphBindings" not in res.facts and "textBySet" not in res.facts
    text = json.dumps(inv)
    assert "glyph" not in text.lower().replace("glyphcount", "")
    manifest = json.loads((corpus / "manifest.json").read_text())
    exp = json.loads((corpus / manifest["fixtures"][0]["expected_file"]).read_text())
    values = [v for v in _walk(exp) if isinstance(v, str) and len(v) >= 4]
    # field values of the document never appear anywhere in the inventory
    for v in values:
        if v in {"PASS", "genuine"}:
            continue
        assert v not in text or v in {"v1", "sealgate"}
    # info keys only
    props = {p["name"]: p["value"] for p in inv["metadata"]["properties"]}
    assert "sealgate:infoKeys" in props


def test_inventory_stable_for_same_file(golden_engine: Engine, corpus: Path) -> None:
    _, r1 = _result(golden_engine, corpus, "genuine/v1_g00.pdf")
    _, r2 = _result(golden_engine, corpus, "genuine/v1_g00.pdf")
    assert r1.verdict["verdictId"] != r2.verdict["verdictId"]
    assert golden_engine.build_inventory(r1) == golden_engine.build_inventory(r2)
    _, r3 = _result(golden_engine, corpus, "genuine/v1_g01.pdf")
    assert (
        golden_engine.build_inventory(r3)["serialNumber"] != golden_engine.build_inventory(r1)["serialNumber"]
    )


def test_inventory_needs_profile_key(tmp_path: Path, corpus: Path) -> None:
    empty = Engine(TemplateStore(tmp_path / "none", load_library()), Settings())
    res = empty.verify_detailed((corpus / "genuine/v1_g00.pdf").read_bytes(), today=TODAY)
    with pytest.raises(ProfileKeyError):
        empty.build_inventory(res)


def test_inventory_without_facts_is_still_valid(validator: Any, golden_engine: Engine) -> None:
    res = golden_engine.verify_detailed(b"not a pdf", today=TODAY)
    assert res.facts is None
    inv = golden_engine.build_inventory(res)
    assert list(validator.iter_errors(inv)) == []
    assert inv.get("components", []) == []


def test_attestation_carries_inventory_digest(golden_engine: Engine, corpus: Path) -> None:
    _, res = _result(golden_engine, corpus, "genuine/v1_g00.pdf")
    inv = golden_engine.build_inventory(res)
    pem = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    key = SigningKey.ed25519_pem("k1", pem)
    env = attest(res, key, inventory=inv)
    pred = json.loads(base64.b64decode(env["payload"]))["predicate"]
    assert pred["inventoryDigest"] == sha256_json(inv)
    plain = json.loads(base64.b64decode(attest(res, key)["payload"]))["predicate"]
    assert "inventoryDigest" not in plain
    assert "inventoryDigest" not in build_statement(res.verdict, res.template)["predicate"]


def test_cli_inventory(
    golden_store: TemplateStore, golden_key_file: Path, corpus: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pdf = str(corpus / "genuine/v1_g00.pdf")
    rc = main(
        ["inventory", pdf, "--templates", str(golden_store.root), "--profile-key", str(golden_key_file)]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert json.loads(out)["bomFormat"] == "CycloneDX"
    assert main(["inventory", pdf, "--templates", str(golden_store.root)]) == 2


def test_cli_inventory_without_templates_creates_no_directory(
    golden_key_file: Path,
    corpus: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    rc = main(["inventory", str(corpus / "genuine/v1_g00.pdf"), "--profile-key", str(golden_key_file)])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["bomFormat"] == "CycloneDX"
    assert list(tmp_path.iterdir()) == []
