# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Template management API: list, get, put, delete, induce, learn and approve."""

from __future__ import annotations

import copy
import datetime as dt
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import anyio
import httpx
import pytest
import yaml
from sealgate.hardening.profile import PROFILE_VERSION_CURRENT
from sealgate.matchers import load_library
from sealgate.sandbox import SandboxError
from sealgate.templates import TemplateError, TemplateStore, approval_digest, approve, load_template
from sealgate.templates import induce as induce_mod
from sealgate.types import Template, Version
from sealgate_server import routes_templates as rt
from sealgate_server.app import create_app
from sealgate_server.config import ServerConfig
from server_helpers import bearer, client_for

pytestmark = pytest.mark.anyio

TID = "inspection-report"
N_INDUCE = 10
N_LEARN = 20


@pytest.fixture
def store_dir(tmp_path: Path, templates_dir: Path) -> Path:
    """A private, writable copy of the golden templates directory."""
    out = tmp_path / "store"
    shutil.copytree(templates_dir, out)
    return out


@pytest.fixture
def cfg(make_cfg: Callable[..., ServerConfig], store_dir: Path) -> Callable[..., ServerConfig]:
    def build(**sections: dict[str, Any]) -> ServerConfig:
        engine = {"templates_dir": str(store_dir), **sections.pop("engine", {})}
        return make_cfg(engine=engine, **sections)

    return build


def _genuine(corpus: Path, manifest: list[dict[str, Any]], layout: str) -> list[bytes]:
    ids = [e["id"] for e in manifest if e["cls"] == "genuine" and e["layout"] == layout]
    return [(corpus / i).read_bytes() for i in ids]


def _samples(data: list[bytes]) -> list[tuple[str, tuple[str, bytes, str]]]:
    return [("samples[]", (f"s{n}.pdf", d, "application/pdf")) for n, d in enumerate(data)]


def _stored(store_dir: Path, tid: str = TID) -> Template:
    return load_template(store_dir / f"{tid}.yaml", load_library())


def _with_pending(store_dir: Path) -> tuple[Template, str]:
    """Turn the golden template's last approved version back into a pending candidate."""
    tpl = _stored(store_dir)
    v = tpl["versions"][-1]
    v["status"] = "pending"
    v.pop("approval")
    v["id"] = "cand-test"
    TemplateStore(store_dir, load_library()).put(tpl)
    return tpl, "cand-test"


async def _approve(  # noqa: PLR0913 (test helper mirrors the request fields)
    c: httpx.AsyncClient,
    tid: str,
    cand: str,
    new_id: str,
    *,
    by: str = "tester",
    who: str = "admin",
    digest: str | None = None,
) -> httpx.Response:
    """POST /approve with the digest of the candidate as a reviewer would fetch it."""
    if digest is None:
        r = await c.get(f"/v1/templates/{tid}/versions/{cand}", headers=bearer("reader"))
        digest = r.json()["digest"] if r.status_code == 200 else "0" * 64
    body = {"as": new_id, "by": by, "digest": digest}
    return await c.post(f"/v1/templates/{tid}/versions/{cand}/approve", headers=bearer(who), json=body)


async def _put_json(c: httpx.AsyncClient, tid: str, body: Any, who: str = "admin") -> httpx.Response:
    headers = {**bearer(who), "Content-Type": "application/json"}
    return await c.put(f"/v1/templates/{tid}", content=json.dumps(body), headers=headers)


# ------------------------------------------------------------------------- full flow


async def test_full_flow_induce_put_learn_approve_verify(
    cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    fixed_today: dt.date,
) -> None:
    v1 = _genuine(corpus, manifest, "v1")
    async with client_for(create_app(cfg())) as c:
        r = await c.post(
            "/v1/templates/induce",
            headers=bearer("admin"),
            files=_samples(v1[:N_INDUCE]),
            data={"id": "flow-doc", "largest_group": "false"},
        )
        assert r.status_code == 200, r.text
        draft = r.json()["template"]
        assert draft["id"] == "flow-doc" and draft["versions"] == []
        assert {f["name"] for f in draft["fields"]} == {f["name"] for f in r.json()["report"]}
        assert (await c.get("/v1/templates/flow-doc", headers=bearer("reader"))).status_code == 404

        r = await c.put(
            "/v1/templates/flow-doc",
            content=yaml.safe_dump(draft),
            headers={**bearer("writer"), "Content-Type": "application/yaml"},
        )
        assert r.status_code == 201, r.text

        r = await c.post(
            "/v1/templates/flow-doc/learn", headers=bearer("writer"), files=_samples(v1[:N_LEARN])
        )
        assert r.status_code == 200, r.text
        assert r.json()["skipped"] == 0
        (cand,) = r.json()["added"]

        r = await _approve(c, "flow-doc", cand, "layout-1", by="tester", who="admin")
        assert r.status_code == 200, r.text

        for data in v1[N_LEARN : N_LEARN + 3]:
            r = await c.post(
                "/v1/verify",
                headers=bearer("verifier"),
                files={"file": ("doc.pdf", data, "application/pdf")},
                data={"template_id": "flow-doc"},
            )
            assert r.status_code == 200, r.text
            v = r.json()
            assert v["status"] == "PASS", [f["code"] for f in v["findings"]]
            assert v["templateId"] == "flow-doc" and v["templateVersion"] == "layout-1"


# --------------------------------------------------------------------------- reading


async def test_list_and_get(cfg: Callable[..., ServerConfig], store_dir: Path) -> None:
    stored = _stored(store_dir)
    async with client_for(create_app(cfg())) as c:
        r = await c.get("/v1/templates", headers=bearer("reader"))
        assert r.status_code == 200
        (item,) = r.json()["templates"]
        assert item["id"] == TID and item["description"] == stored.get("description")
        assert item["versions"] == [
            {
                "id": v["id"],
                "status": v["status"],
                "digest": approval_digest(stored, v),
                "profileVersion": PROFILE_VERSION_CURRENT,
                "profile": "ok",
            }
            for v in stored["versions"]
        ]

        r = await c.get(f"/v1/templates/{TID}", headers=bearer("reader"))
        assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
        assert r.json() == stored

        r = await c.get(f"/v1/templates/{TID}", headers={**bearer("reader"), "Accept": "application/yaml"})
        assert r.status_code == 200 and r.headers["content-type"].startswith("application/yaml")
        assert yaml.safe_load(r.text) == stored
        assert next(iter(yaml.safe_load(r.text))) == next(iter(stored)), "key order kept"

        for bad in ("missing-one", "NOT_AN_ID"):
            r = await c.get(f"/v1/templates/{bad}", headers=bearer("reader"))
            assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
        assert (await c.get("/v1/templates", headers=bearer("verifier"))).status_code == 403


async def test_not_ready_store_503(make_cfg: Callable[..., ServerConfig], tmp_path: Path) -> None:
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "broken.yaml").write_text("id: broken\nfields: 3\n")
    async with client_for(create_app(make_cfg(engine={"templates_dir": str(bad)}))) as c:
        r = await c.get("/v1/templates", headers=bearer("admin"))
    assert r.status_code == 503 and r.json()["error"]["code"] == "not_ready"


# --------------------------------------------------------------------------------- PUT


async def test_put_create_replace_and_validate(cfg: Callable[..., ServerConfig], store_dir: Path) -> None:
    stored = _stored(store_dir)
    new = {**copy.deepcopy(stored), "id": "other-doc", "description": "Other", "versions": []}
    async with client_for(create_app(cfg())) as c:
        r = await _put_json(c, "other-doc", new)
        assert r.status_code == 201, r.text
        assert _stored(store_dir, "other-doc") == new
        new["description"] = "Changed"
        r = await _put_json(c, "other-doc", new)
        assert r.status_code == 200 and r.json()["description"] == "Changed"

        # non-policy edit of an approved template keeps its approvals
        same = copy.deepcopy(stored)
        same["description"] = "New wording"
        assert (await _put_json(c, TID, same)).status_code == 200

        r = await _put_json(c, "third-doc", new)
        assert r.status_code == 400 and r.json()["error"]["code"] == "id_mismatch"
        bad_rule = {**new, "fields": [{"name": "x", "matcher": "no-such-matcher"}]}
        r = await _put_json(c, "other-doc", bad_rule)
        assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_template"
        for body in ("[1, 2]", "{unbalanced", "a: &a [*a]"):
            r = await c.put(
                "/v1/templates/other-doc",
                content=body,
                headers={**bearer("admin"), "Content-Type": "application/yaml"},
            )
            assert r.status_code == 400, body
        r = await c.put(
            "/v1/templates/other-doc", content="x", headers={**bearer("admin"), "Content-Type": "text/plain"}
        )
        assert r.status_code == 415
        r = await _put_json(c, "BAD_ID", new)
        assert r.status_code == 400
        assert (await _put_json(c, "other-doc", new, who="reader")).status_code == 403


@pytest.mark.parametrize(
    "fields",
    [
        [{"name": "a", "rect": [1, 2, 3]}],
        [{"name": "a"}],
        [{"name": "a", "rect": "abcd"}],
        [{"name": "a", "rect": [0, 0, 0, 1]}],
        [{"name": "a", "rect": [0, 0, 1, 1]}, {"name": "a", "rect": [5, 5, 1, 1]}],
        [{"name": "a", "rect": [10**400, 0, 1, 1]}],
    ],
)
async def test_put_malformed_fields_422_and_verify_unaffected(
    cfg: Callable[..., ServerConfig], store_dir: Path, corpus: Path, fields: list[dict[str, Any]]
) -> None:
    body = {"id": "other-doc", "fields": fields, "versions": []}
    pdf = next(corpus.glob("genuine/*.pdf")).read_bytes()
    async with client_for(create_app(cfg())) as c:
        r = await _put_json(c, "other-doc", body)
        assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_template"
        assert not (store_dir / "other-doc.yaml").exists()
        r = await c.post("/v1/verify", headers=bearer("verifier"), files={"file": ("d", pdf)})
        assert r.status_code == 200
        assert "CHECK_ERROR" not in {f["code"] for f in r.json()["findings"]}


async def test_put_too_large_413(cfg: Callable[..., ServerConfig]) -> None:
    body = json.dumps({"id": "big-doc", "description": "x" * 5000})
    async with client_for(create_app(cfg(http={"max_template_bytes": 1000}))) as c:
        r = await c.put(
            "/v1/templates/big-doc",
            content=body,
            headers={**bearer("admin"), "Content-Type": "application/json"},
        )
    assert r.status_code == 413 and r.json()["error"]["code"] == "too_large"


async def test_put_cannot_create_approved_version_422(
    cfg: Callable[..., ServerConfig], store_dir: Path
) -> None:
    stored = _stored(store_dir)
    # The digest does not cover the template id, so a copy carries valid digests.
    clone = copy.deepcopy(stored)
    clone["id"] = "clone-doc"
    for v in clone["versions"]:
        assert v["approval"]["digest"] == approval_digest(clone, v)
    pending, cand = _with_pending(store_dir)
    approve(pending, cand, "self-approved", "mallory")  # correctly computed digest
    async with client_for(create_app(cfg())) as c:
        r = await _put_json(c, "clone-doc", clone)
        assert r.status_code == 422 and r.json()["error"]["code"] == "approval_not_allowed"
        r = await _put_json(c, TID, pending)
        assert r.status_code == 422 and r.json()["error"]["code"] == "approval_not_allowed"
        # changing an approved version's body (here its approver) is refused too
        edited = _stored(store_dir)
        edited["versions"][0]["approval"]["by"] = "someone-else"
        r = await _put_json(c, TID, edited)
        assert r.status_code == 422 and r.json()["error"]["code"] == "approval_not_allowed"
    assert _stored(store_dir)["versions"][-1]["status"] == "pending"
    assert not (store_dir / "clone-doc.yaml").exists()


async def test_put_changing_approved_policy_422(cfg: Callable[..., ServerConfig], store_dir: Path) -> None:
    stored = _stored(store_dir)
    changed = copy.deepcopy(stored)
    changed["fields"][0]["rect"][2] += 10
    for v in changed["versions"]:  # re-approve locally so every digest is correct again
        v["status"] = "pending"
        del v["approval"]
        vid = v["id"]
        v["id"] = "tmp-" + vid
        approve(changed, "tmp-" + vid, vid, "mallory")
    async with client_for(create_app(cfg())) as c:
        r = await _put_json(c, TID, changed)
        assert r.status_code == 422 and r.json()["error"]["code"] == "approval_not_allowed"
        assert _stored(store_dir) == stored

        # the documented way: every version back to pending, then approve again
        for v in changed["versions"]:
            v["status"] = "pending"
            del v["approval"]
        r = await _put_json(c, TID, changed)
        assert r.status_code == 200, r.text
        assert {v["status"] for v in _stored(store_dir)["versions"]} == {"pending"}
        vid = changed["versions"][0]["id"]
        r = await _approve(c, TID, vid, "re-1", by="ops", who="admin")
        assert r.status_code == 200, r.text
    assert _stored(store_dir)["versions"][0]["status"] == "approved"


async def test_concurrent_puts_atomic(cfg: Callable[..., ServerConfig], store_dir: Path) -> None:
    stored = _stored(store_dir)
    results: list[int] = []
    async with client_for(create_app(cfg())) as c:

        async def one(n: int) -> None:
            body = {**copy.deepcopy(stored), "description": f"edit {n} " + "x" * 2000}
            results.append((await _put_json(c, TID, body)).status_code)

        async with anyio.create_task_group() as tg:
            for n in range(10):
                tg.start_soon(one, n)
        assert results == [200] * 10
        r = await c.get(f"/v1/templates/{TID}", headers={**bearer("reader"), "Accept": "application/yaml"})
    got = yaml.safe_load(r.text)
    assert got["description"].startswith("edit ")
    assert _stored(store_dir) == got
    assert not list(store_dir.glob("*.tmp"))


# ------------------------------------------------------------------------ DELETE


async def test_delete(cfg: Callable[..., ServerConfig], store_dir: Path) -> None:
    async with client_for(create_app(cfg())) as c:
        assert (await c.delete(f"/v1/templates/{TID}", headers=bearer("reader"))).status_code == 403
        r = await c.delete(f"/v1/templates/{TID}", headers=bearer("writer"))
        assert r.status_code == 204 and r.content == b""
        assert not (store_dir / f"{TID}.yaml").exists()
        assert (await c.delete(f"/v1/templates/{TID}", headers=bearer("writer"))).status_code == 404
        assert (await c.get("/v1/templates", headers=bearer("reader"))).json()["templates"] == []


# ---------------------------------------------------------------------- approve


async def test_approve_needs_approve_scope_403(cfg: Callable[..., ServerConfig], store_dir: Path) -> None:
    _, cand = _with_pending(store_dir)
    async with client_for(create_app(cfg())) as c:
        r = await _approve(c, TID, cand, "x1", by="me", who="writer")
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    assert _stored(store_dir)["versions"][-1]["status"] == "pending"


async def test_approval_records_token_id(cfg: Callable[..., ServerConfig], store_dir: Path) -> None:
    _, cand = _with_pending(store_dir)
    url = f"/v1/templates/{TID}/versions/{cand}/approve"
    async with client_for(create_app(cfg())) as c:
        r = await _approve(c, TID, cand, "layout-9", by="alice")
        assert r.status_code == 200, r.text
        assert r.json()["id"] == "layout-9" and r.json()["status"] == "approved"
        approval = r.json()["approval"]
        assert approval["by"] == "alice" and approval["tokenId"] == "admin"
        r = await c.get(f"/v1/templates/{TID}", headers=bearer("reader"))
        assert r.json()["versions"][-1]["approval"]["tokenId"] == "admin"

        r = await _approve(c, TID, "layout-9", "x2", by="a", who="admin")
        assert r.status_code == 409 and r.json()["error"]["code"] == "not_pending"
        r = await _approve(c, TID, "nope", "x2", by="a", who="admin")
        assert r.status_code == 404
        r = await _approve(c, "missing-doc", "nope", "x2", by="a", who="admin")
        assert r.status_code == 404
        d = {"digest": "0" * 64}
        for body in (
            {"as": "x2", **d},
            {"as": "x2", "by": "  ", **d},
            {"as": "", "by": "a", **d},
            {"as": "x2", "by": "a", "z": 1, **d},
            [1],
        ):
            r = await c.post(url, headers=bearer("admin"), json=body)
            assert r.status_code == 400, body
        for body in ({"as": "x2", "by": "a"}, {"as": "x2", "by": "a", "digest": "abc"}):
            r = await c.post(url, headers=bearer("admin"), json=body)
            assert r.status_code == 422 and r.json()["error"]["code"] == "digest_required", body
        r = await c.post(
            url, headers={**bearer("admin"), "Content-Type": "application/json"}, content=b"{nope"
        )
        assert r.status_code == 400
    assert _stored(store_dir)["versions"][-1]["approval"]["tokenId"] == "admin"


async def test_approve_version_id_in_use_409(cfg: Callable[..., ServerConfig], store_dir: Path) -> None:
    tpl, cand = _with_pending(store_dir)
    taken = tpl["versions"][0]["id"]
    async with client_for(create_app(cfg())) as c:
        r = await _approve(c, TID, cand, taken, by="a", who="admin")
    assert r.status_code == 409 and r.json()["error"]["code"] == "version_id_in_use"


# ---------------------------------------------------------------------- read-only


async def test_read_only_store_409(
    cfg: Callable[..., ServerConfig], store_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, cand = _with_pending(store_dir)
    stored = _stored(store_dir)
    # os.access is patched because the suite may run as root, which can write anywhere
    monkeypatch.setattr("sealgate_server.routes_templates.os.access", lambda *_a, **_k: False)
    async with client_for(create_app(cfg())) as c:
        calls = [
            _put_json(c, TID, stored),
            c.delete(f"/v1/templates/{TID}", headers=bearer("admin")),
            c.post(f"/v1/templates/{TID}/learn", headers=bearer("admin"), files=_samples([b"%PDF-"])),
            _approve(c, TID, cand, "x", by="a", who="admin"),
        ]
        for call in calls:
            r = await call
            assert r.status_code == 409 and r.json()["error"]["code"] == "store_read_only"
        assert (await c.get(f"/v1/templates/{TID}", headers=bearer("reader"))).status_code == 200
    assert _stored(store_dir) == stored


async def test_permission_error_on_write_409(
    cfg: Callable[..., ServerConfig], store_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def denied(self: TemplateStore, tpl: Template) -> None:
        raise TemplateError("cannot write template: PermissionError") from PermissionError(13, "denied")

    monkeypatch.setattr(TemplateStore, "put", denied)
    async with client_for(create_app(cfg())) as c:
        r = await _put_json(c, TID, _stored(store_dir))
    assert r.status_code == 409 and r.json()["error"]["code"] == "store_read_only"


# ------------------------------------------------------------------ induce / learn


async def test_too_many_samples_413(
    cfg: Callable[..., ServerConfig], corpus: Path, manifest: list[dict[str, Any]]
) -> None:
    v1 = _genuine(corpus, manifest, "v1")[:3]
    async with client_for(create_app(cfg(http={"max_samples_per_request": 2}))) as c:
        r = await c.post(
            "/v1/templates/induce", headers=bearer("admin"), files=_samples(v1), data={"id": "x-doc"}
        )
        assert r.status_code == 413 and r.json()["error"]["code"] == "too_many_samples"
        r = await c.post(f"/v1/templates/{TID}/learn", headers=bearer("admin"), files=_samples(v1))
        assert r.status_code == 413 and r.json()["error"]["code"] == "too_many_samples"


async def test_induce_errors(
    cfg: Callable[..., ServerConfig], corpus: Path, manifest: list[dict[str, Any]]
) -> None:
    v1 = _genuine(corpus, manifest, "v1")[:3]
    async with client_for(create_app(cfg())) as c:
        r = await c.post(
            "/v1/templates/induce", headers=bearer("admin"), files=_samples(v1[:1]), data={"id": "x-doc"}
        )
        assert r.status_code == 422 and r.json()["error"]["code"] == "too_few_samples"
        r = await c.post("/v1/templates/induce", headers=bearer("admin"), files=_samples(v1))
        assert r.status_code == 400
        r = await c.post(
            "/v1/templates/induce", headers=bearer("admin"), files=_samples(v1), data={"id": "Bad Id"}
        )
        assert r.status_code == 400
        r = await c.post(
            "/v1/templates/induce",
            headers=bearer("admin"),
            files=_samples(v1),
            data={"id": "x-doc", "largest_group": "maybe"},
        )
        assert r.status_code == 400
        r = await c.post("/v1/templates/induce", headers=bearer("admin"), data={"id": "x-doc"})
        assert r.status_code in (400, 415)
        r = await c.post(
            "/v1/templates/induce", headers=bearer("reader"), files=_samples(v1), data={"id": "x-doc"}
        )
        assert r.status_code == 403


async def test_induce_sandbox_failure_is_422(
    cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*a: Any, **k: Any) -> Any:
        raise SandboxError("worker timed out")

    monkeypatch.setattr(induce_mod, "run_worker", fail)
    v1 = _genuine(corpus, manifest, "v1")[:3]
    async with client_for(create_app(cfg())) as c:
        r = await c.post(
            "/v1/templates/induce", headers=bearer("admin"), files=_samples(v1), data={"id": "x-doc"}
        )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "unreadable_sample"


async def test_induce_mixed_layouts_names_the_api_field(
    cfg: Callable[..., ServerConfig], corpus: Path, manifest: list[dict[str, Any]]
) -> None:
    samples = _genuine(corpus, manifest, "v1")[:3] + _genuine(corpus, manifest, "v2")[:3]
    async with client_for(create_app(cfg())) as c:
        r = await c.post(
            "/v1/templates/induce", headers=bearer("admin"), files=_samples(samples), data={"id": "x-doc"}
        )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "mixed_layouts"
    assert "largest_group" in r.json()["error"]["message"]
    assert "--" not in r.json()["error"]["message"]


async def test_template_route_unexpected_error_is_500(
    cfg: Callable[..., ServerConfig],
    corpus: Path,
    manifest: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def boom(*a: Any, **k: Any) -> Any:
        raise RuntimeError("secret document text")

    monkeypatch.setattr(rt, "induce", boom)
    v1 = _genuine(corpus, manifest, "v1")[:3]
    async with client_for(create_app(cfg())) as c:
        r = await c.post(
            "/v1/templates/induce", headers=bearer("admin"), files=_samples(v1), data={"id": "x-doc"}
        )
    assert r.status_code == 500
    assert r.json() == {"error": {"code": "internal_error", "message": "internal error"}}
    assert "RuntimeError" in caplog.text
    assert "secret document text" not in caplog.text


async def test_learn_unknown_template_404_and_no_samples_400(
    cfg: Callable[..., ServerConfig], corpus: Path, manifest: list[dict[str, Any]]
) -> None:
    v1 = _genuine(corpus, manifest, "v1")[:3]
    async with client_for(create_app(cfg())) as c:
        r = await c.post("/v1/templates/missing-doc/learn", headers=bearer("admin"), files=_samples(v1))
        assert r.status_code == 404
        r = await c.post(
            f"/v1/templates/{TID}/learn",
            headers=bearer("admin"),
            files={"other": ("a", b"x", "text/plain")},
        )
        assert r.status_code == 400


async def test_learn_known_layout_adds_nothing(
    cfg: Callable[..., ServerConfig], store_dir: Path, corpus: Path, manifest: list[dict[str, Any]]
) -> None:
    before = _stored(store_dir)
    v1 = _genuine(corpus, manifest, "v1")[:3]
    async with client_for(create_app(cfg())) as c:
        r = await c.post(
            f"/v1/templates/{TID}/learn", headers=bearer("admin"), files=_samples([*v1, b"junk"])
        )
    assert r.status_code == 200, r.text
    body = r.json()
    assert {k: body[k] for k in ("added", "skipped")} == {"added": [], "skipped": 1}
    # the server learns without a reference font: each subset font is named
    assert [w.split(": ", 1)[1].split(" has ")[0] for w in body["warnings"]] == ["subset font /DejaVuSans"]
    assert _stored(store_dir) == before


async def test_learn_conflict_when_template_changed(
    cfg: Callable[..., ServerConfig],
    store_dir: Path,
    corpus: Path,
    manifest: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = rt.learn

    def racing(*args: Any, **kwargs: Any) -> Any:
        res = real(*args, **kwargs)
        tpl = _stored(store_dir)
        tpl["description"] = "changed meanwhile"
        app.state.engine.store.put(tpl)
        return res

    trimmed = _stored(store_dir)
    trimmed["versions"] = trimmed["versions"][:1]  # forget the second layout, so learn adds one
    TemplateStore(store_dir, load_library()).put(trimmed)
    monkeypatch.setattr(rt, "learn", racing)
    app = create_app(cfg())
    async with client_for(app) as c:
        r = await c.post(
            f"/v1/templates/{TID}/learn",
            headers=bearer("admin"),
            files=_samples(_genuine(corpus, manifest, "v2")[:3]),
        )
    assert r.status_code == 409 and r.json()["error"]["code"] == "template_changed"


# ------------------------------------------------------- review fixes: I1, I2, I3


async def test_version_view_and_listing_expose_digest(
    cfg: Callable[..., ServerConfig], store_dir: Path
) -> None:
    tpl, cand = _with_pending(store_dir)
    expected = approval_digest(tpl, tpl["versions"][-1])
    async with client_for(create_app(cfg())) as c:
        r = await c.get(f"/v1/templates/{TID}/versions/{cand}", headers=bearer("reader"))
        assert r.status_code == 200
        view = r.json()
        assert view["digest"] == expected
        assert view["version"] == tpl["versions"][-1]
        assert set(view["policy"]) <= set(tpl) and view["policy"]["fields"] == tpl["fields"]
        listed = (await c.get("/v1/templates", headers=bearer("reader"))).json()["templates"][0]
        assert listed["versions"][-1] == {
            "id": cand,
            "status": "pending",
            "digest": expected,
            "profileVersion": PROFILE_VERSION_CURRENT,
            "profile": "ok",
        }
        assert (
            await c.get(f"/v1/templates/{TID}/versions/nope", headers=bearer("reader"))
        ).status_code == 404
        r = await c.get(f"/v1/templates/missing-doc/versions/{cand}", headers=bearer("reader"))
        assert r.status_code == 404


async def test_listing_shows_a_profile_that_needs_learning_again(
    cfg: Callable[..., ServerConfig], store_dir: Path
) -> None:
    tpl, cand = _with_pending(store_dir)
    del tpl["versions"][-1]["hardening"]["profileVersion"]  # learned by an older sealgate
    TemplateStore(store_dir, load_library()).put(tpl)
    async with client_for(create_app(cfg())) as c:
        listed = (await c.get("/v1/templates", headers=bearer("reader"))).json()["templates"][0]
    got = {v["id"]: (v["profileVersion"], v["profile"]) for v in listed["versions"]}
    assert got[cand] == (1, "learn again")


async def test_approve_with_stale_digest_after_concurrent_put_409(
    cfg: Callable[..., ServerConfig], store_dir: Path
) -> None:
    _, cand = _with_pending(store_dir)
    async with client_for(create_app(cfg())) as c:
        seen = (await c.get(f"/v1/templates/{TID}/versions/{cand}", headers=bearer("reader"))).json()[
            "digest"
        ]
        # a write token swaps the candidate's content under the same pending id
        swapped = _stored(store_dir)
        swapped["versions"][-1]["tlshReference"] = "T1" + "0" * 70
        assert (await _put_json(c, TID, swapped, who="writer")).status_code == 200
        r = await _approve(c, TID, cand, "layout-9", digest=seen)
        assert r.status_code == 409 and r.json()["error"]["code"] == "digest_mismatch"
        assert _stored(store_dir)["versions"][-1]["status"] == "pending"
        # the reviewer re-reads the changed candidate and approves what they now see
        fresh = (await c.get(f"/v1/templates/{TID}/versions/{cand}", headers=bearer("reader"))).json()[
            "digest"
        ]
        assert fresh != seen
        r = await _approve(c, TID, cand, "layout-9", digest=fresh)
        assert r.status_code == 200, r.text
    assert _stored(store_dir)["versions"][-1]["tlshReference"] == "T1" + "0" * 70


async def test_out_of_band_revocation_is_seen(cfg: Callable[..., ServerConfig], store_dir: Path) -> None:
    original = _stored(store_dir)
    async with client_for(create_app(cfg())) as c:
        # an operator revokes the last approval directly on disk while the server runs
        revoked = copy.deepcopy(original)
        last = revoked["versions"][-1]
        last["status"] = "pending"
        del last["approval"]
        last["id"] = "cand-revoked"
        TemplateStore(store_dir, load_library()).put(revoked)

        r = await _put_json(c, TID, original)  # keeps the revoked version as approved
        assert r.status_code == 422 and r.json()["error"]["code"] == "approval_not_allowed"
        assert _stored(store_dir) == revoked

        # approve sees the disk state: the revoked candidate exists and is pending
        r = await _approve(c, TID, "cand-revoked", "re-approved")
        assert r.status_code == 200, r.text
    assert _stored(store_dir)["versions"][-1]["id"] == "re-approved"


async def test_learn_saves_on_top_of_disk_state(
    cfg: Callable[..., ServerConfig], store_dir: Path, corpus: Path, manifest: list[dict[str, Any]]
) -> None:
    app = create_app(cfg())
    async with client_for(app) as c:
        # out of band: drop the second layout and rename the first one on disk
        edited = _stored(store_dir)
        edited["versions"] = edited["versions"][:1]
        edited["description"] = "edited on disk"
        TemplateStore(store_dir, load_library()).put(edited)
        r = await c.post(
            f"/v1/templates/{TID}/learn",
            headers=bearer("admin"),
            files=_samples(_genuine(corpus, manifest, "v2")[:3]),
        )
        assert r.status_code == 200, r.text
        assert len(r.json()["added"]) == 1
    saved = _stored(store_dir)
    assert saved["description"] == "edited on disk"
    assert [v["status"] for v in saved["versions"]] == ["approved", "pending"]


async def test_approve_hardening_without_profile_key_409(
    store_dir: Path, tokens_file: Path, golden_key_file: Path
) -> None:
    tpl = _stored(store_dir)
    for v in tpl["versions"]:  # nothing approved, so the engine starts without a key
        v["status"] = "pending"
        del v["approval"]
    TemplateStore(store_dir, load_library()).put(tpl)
    assert tpl["versions"][0].get("hardening")
    cfg = ServerConfig.model_validate(
        {"auth": {"tokens_file": str(tokens_file)}, "engine": {"templates_dir": str(store_dir)}}
    )
    async with client_for(create_app(cfg)) as c:
        r = await _approve(c, TID, tpl["versions"][0]["id"], "layout-x")
    assert r.status_code == 409 and r.json()["error"]["code"] == "profile_key_missing"
    assert {v["status"] for v in _stored(store_dir)["versions"]} == {"pending"}


# ------------------------------------------------------------------------- refresh


def _with_refresh(store_dir: Path, **changes: Any) -> tuple[Template, str, str]:
    """A pending copy of the first approved version that supersedes it."""
    tpl = _stored(store_dir)
    old = tpl["versions"][0]
    cand = cast(dict[str, Any], copy.deepcopy(old))
    cand.pop("approval")
    cand.update(status="pending", id="cand-refresh", supersedes=old["id"], **changes)
    tpl["versions"].append(cast(Version, cand))
    TemplateStore(store_dir, load_library()).put(tpl)
    return tpl, "cand-refresh", old["id"]


async def test_refresh_approval_may_reuse_the_replaced_id(
    cfg: Callable[..., ServerConfig], store_dir: Path
) -> None:
    _, cand, old = _with_refresh(store_dir)
    digest = _stored(store_dir)["versions"][0]["approval"]["digest"]
    async with client_for(create_app(cfg())) as c:
        r = await _approve(c, TID, cand, old, by="a", who="admin")
    assert r.status_code == 200, r.text
    ids = [v["id"] for v in _stored(store_dir)["versions"]]
    assert ids.count(old) == 1 and "cand-refresh" not in ids
    v = next(v for v in _stored(store_dir)["versions"] if v["id"] == old)
    assert v["superseded"] == {"id": old, "digest": digest}


async def test_refresh_must_keep_the_skeleton_409(cfg: Callable[..., ServerConfig], store_dir: Path) -> None:
    _, cand, old = _with_refresh(store_dir, skeletonSha256="f" * 64)
    async with client_for(create_app(cfg())) as c:
        r = await _approve(c, TID, cand, old, by="a", who="admin")
    assert r.status_code == 409 and r.json()["error"]["code"] == "refresh_invalid"


async def test_learn_with_refresh(
    cfg: Callable[..., ServerConfig], corpus: Path, manifest: list[dict[str, Any]], store_dir: Path
) -> None:
    v1 = _genuine(corpus, manifest, "v1")[:4]
    async with client_for(create_app(cfg())) as c:
        url = f"/v1/templates/{TID}/learn"
        r = await c.post(url, headers=bearer("admin"), files=_samples(v1), data={"refresh": "maybe"})
        assert r.status_code == 400
        r = await c.post(url, headers=bearer("admin"), files=_samples(v1))
        assert r.status_code == 200 and r.json()["added"] == []
        r = await c.post(url, headers=bearer("admin"), files=_samples(v1), data={"refresh": "true"})
        assert r.status_code == 200, r.text
        assert [a.endswith("-refresh") for a in r.json()["added"]] == [True]
