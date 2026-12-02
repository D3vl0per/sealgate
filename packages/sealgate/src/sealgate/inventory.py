# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Document inventory: what a PDF is made of, as CycloneDX 1.6 JSON (like an SBOM for a document).

Components: embedded fonts, images, the content streams (count and operator histogram) and
embedded files. Document properties: object counts by kind, page count, skeleton hash, matched
template id and version, sealgate version, and the names (never the values) of the
document information keys.

Structure only. There is no text, no glyph-to-character mapping and no metadata value. Hashes of
inner parts are HMAC-SHA256 under the deployment profile key: a plain hash of a content stream or
font subset could be brute-forced to recover short field values. The whole-file SHA-256, which
the verdict already carries, is the only plain hash. The output is stable for the same file,
template rules and key: the serial number derives from the file hash and there is no timestamp.
"""

from __future__ import annotations

import hashlib
import hmac
import uuid
from typing import Any

from sealgate.types import Verdict

SPEC_VERSION = "1.6"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.6.schema.json"
DOMAIN = b"sealgate-inventory-v1:"
SERIAL_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")  # the URL namespace
KEYED = {"name": "sealgate:hash", "value": "hmac-profile-key"}


def keyed_hash(key: bytes, plain: str) -> str:
    """HMAC-SHA256 (64 hex) of a plain fact hash under the profile key, with domain separation."""
    return hmac.new(key, DOMAIN + plain.encode("ascii"), hashlib.sha256).hexdigest()


def _prop(name: str, value: object) -> dict[str, str]:
    return {
        "name": f"sealgate:{name}",
        "value": str(value).lower() if isinstance(value, bool) else str(value),
    }


def _component(name: str, ref: str, hmac_hex: str | None, props: dict[str, object]) -> dict[str, Any]:
    comp: dict[str, Any] = {"type": "data", "bom-ref": ref, "name": name}
    properties = [_prop(k, v) for k, v in props.items() if v is not None]
    if hmac_hex is not None:
        comp["hashes"] = [{"alg": "SHA-256", "content": hmac_hex}]
        properties.append(dict(KEYED))
    comp["properties"] = properties
    return comp


def _fonts(facts: dict[str, Any], by_obj: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for f in sorted(facts.get("fonts", []), key=lambda f: f["obj"]):
        res = by_obj.get(f["obj"], {})
        props: dict[str, object] = {
            "kind": "font",
            "glyphCount": f.get("glyphCount"),
            "tables": ",".join(f["tables"]) if f.get("tables") else None,
            "rawBytes": res.get("rawBytes"),
        }
        name = f["family"].removeprefix("/")
        out.append(_component(name, f"font-{f['obj']}", res.get("hmac"), props))
    return out


def _images(res: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for r in sorted((r for r in res if r["kind"] == "image"), key=lambda r: r["obj"]):
        p = r.get("profile") or {}
        props: dict[str, object] = {
            "kind": "image",
            "filter": ",".join(x.removeprefix("/") for x in r.get("filters") or []) or "none",
            "width": p.get("w"),
            "height": p.get("h"),
            "bits": p.get("bpc"),
            "colorSpace": p.get("cs"),
            "softMask": p.get("smask"),
            "rawBytes": r["rawBytes"],
        }
        out.append(_component("image", f"image-{r['obj']}", r.get("hmac"), props))
    return out


def _content(c: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not c:
        return []
    pages = c.get("pages", [])
    props: dict[str, object] = {
        "kind": "content",
        "streams": sum(p["streams"] for p in pages),
        "decodedBytes": sum(p["decodedBytes"] for p in pages),
    }
    props.update({f"op:{op}": n for op, n in sorted(c.get("ops", {}).items())})
    return [_component("content-streams", "content-streams", c.get("hmac"), props)]


def _embedded(res: list[dict[str, Any]]) -> list[dict[str, Any]]:
    files = sorted((r for r in res if r.get("embedded")), key=lambda r: r["obj"])
    return [
        _component(
            "embedded-file",
            f"embedded-file-{r['obj']}",
            r.get("hmac"),
            {"kind": "embedded-file", "rawBytes": r["rawBytes"]},
        )
        for r in files
    ]


def build_inventory(facts: dict[str, Any] | None, verdict: Verdict) -> dict[str, Any]:
    """The CycloneDX 1.6 inventory for a verified document.

    Args:
        facts: ``VerifyResult.facts``: already value-free, with every inner hash keyed under the
            profile key by the run (None when the document could not be parsed; the inventory then
            has document properties only).
        verdict: The verdict of the same run.
    """
    facts = facts or {}
    available = facts.get("objects") is not None
    props = [
        _prop("sealgateVersion", verdict["sealgateVersion"]),
        _prop("size", verdict["size"]),
        _prop("factsAvailable", available),
    ]
    if verdict["skeletonSha256"]:
        props.append(_prop("skeletonSha256", verdict["skeletonSha256"]))
    if verdict["templateId"]:
        props += [
            _prop("templateId", verdict["templateId"]),
            _prop("templateVersion", verdict["templateVersion"]),
        ]
    if facts.get("pageCount") is not None:
        props.append(_prop("pages", facts["pageCount"]))
    if facts.get("pdfVersion"):
        props.append(_prop("pdfVersion", facts["pdfVersion"]))
    resources = facts.get("resources", [])
    if available:
        objects = facts["objects"]
        props.append(_prop("objects:total", objects["count"]))
        props += [_prop(f"objects:{k}", v[0]) for k, v in sorted(objects["kinds"].items())]
        props.append(_prop("objects:unreferenced", objects["unreferenced"]))
        props.append(_prop("infoKeys", ",".join(k.removeprefix("/") for k in facts.get("infoKeys", []))))
        props.append(_prop("metadataStreams", sum(1 for r in resources if r["kind"] == "metadata")))
    by_obj = {r["obj"]: r for r in resources}
    components = [
        *_fonts(facts, by_obj),
        *_images(resources),
        *_content(facts.get("content")),
        *_embedded(resources),
    ]
    props.append(_prop("embeddedFiles", sum(1 for r in resources if r.get("embedded"))))
    bom: dict[str, Any] = {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid5(SERIAL_NAMESPACE, verdict['sha256'])}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": "sealgate", "version": verdict["sealgateVersion"]}
                ]
            },
            "component": {
                "type": "file",
                "bom-ref": "document",
                "name": "document.pdf",
                "hashes": [{"alg": "SHA-256", "content": verdict["sha256"]}],
            },
            "properties": props,
        },
    }
    if components:
        bom["components"] = components
    return bom
