# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Six synthetic seed corpora and their learned, approved templates (local fuzzing only).

Every corpus is built from ``sealgate.tools.fixtures`` (invented values, synthetic layout) and
learned with the real ``sealgate.templates.learn`` (sandboxed worker), then approved:

  v1-unsigned            classic PDF 1.4 xref, [/ASCII85Decode /FlateDecode] page content
  v2-objstm-xref         PDF 1.7 with /ObjStm and /XRef streams (fixtures.v2_from_v1)
  v1-var-subset          non-ASCII letters in a field, so font subsets and ToUnicode maps vary
  v1-var-noref           v1-var-subset learned without a reference font (new glyphs are only INFO)
  v2-var-subset          v1-var-subset written like v2-objstm-xref (font dicts in an object stream)
  v1-signed-cms          incremental detached CMS signature (eofCount [2], fixed hex slot)
  v1-signed-nested-kids  the same, with the /FT /Sig field under a parent field's /Kids
  v1-rich-media          a JPEG and a Flate image, a form XObject and XMP metadata
  v1-unhardened          plain v1, template learned with harden=False (no byte-level profile)

The build is cached under ``<out>/work/<tree digest>``: the digest covers the sealgate sources,
so a patched tree learns its own profiles. Usage: ``python fuzz/seeds.py [--out .fuzz_out]``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import random
import shutil
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pikepdf
import sealgate
from pikepdf import Array, Dictionary, Name
from sealgate import Settings
from sealgate.hardening import facts as hf
from sealgate.matchers import load_library
from sealgate.templates import TemplateStore, approve, learn, load_template
from sealgate.tools import fixtures as fx
from sealgate.tools import mutate as mt

REPO = Path(__file__).resolve().parents[1]
TEMPLATE_SRC = REPO / "examples" / "templates" / "inspection-report.yaml"
TODAY = dt.date(2026, 12, 1)
KEY_HEX = "5e" * 32  # synthetic profile key for local fuzzing only
SLOT_HEX_LEN = 8192
TRAIN = 8
HOLDOUT = 3
CORPORA = (
    "v1-unsigned",
    "v2-objstm-xref",
    "v1-var-subset",
    "v2-var-subset",
    "v1-var-noref",
    "v1-signed-cms",
    "v1-signed-nested-kids",
    "v1-rich-media",
    "v1-unhardened",
)
UNHARDENED = {"v1-unhardened"}  # learned with harden=False: no byte-level profile at all
SIGNED = {"v1-signed-cms", "v1-signed-nested-kids"}
VAR_CORPORA = {"v1-var-subset", "v2-var-subset", "v1-var-noref"}  # font subsets vary per document
NOREF = {"v1-var-noref"}  # learned without a reference font: new glyphs only have a budget
# invented capitalised names with letters outside ASCII: each document embeds another font subset
VAR_NAMES = [
    "ÉLAN ÜBERWALD",
    "ÖDA ÑANDÚ",
    "ŁUCJA ÅSTRÖM",
    "ÇETIN ØSTBY",
    "ÁRPÁD ŒUVRE",
    "ÎLE ÆTHER",
    "ÚRSULA ŠTĚPÁN",
    "ÐORA ĞÜNEŞ",
    "ŻANA ĦAMRUN",
    "ÞÓRA ÐÍS",
    "ĽUBO ŇAVRÁT",
    "ŘEHO ŮDOLÍ",
]


@dataclass
class Doc:
    """One synthetic document: bytes, the caller's expected values and the ground-truth values."""

    name: str
    data: bytes
    expected: dict[str, Any]
    values: dict[str, str]


@dataclass
class Corpus:
    """A learned and approved seed corpus."""

    name: str
    template_id: str
    store_dir: Path
    train: list[Doc]
    holdout: list[Doc]
    learn_findings: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class SeedSet:
    """All corpora plus the shared settings (profile key) and the signing material."""

    root: Path
    settings: Settings
    corpora: dict[str, Corpus]
    signer_key_pem: bytes
    signer_cert_pem: bytes


def tree_digest() -> str:
    """Digest of the installed sealgate sources: a patched tree gets its own seed build."""
    pkg = Path(sealgate.__file__).resolve().parent
    h = hashlib.sha256()
    for p in sorted(pkg.rglob("*")):
        if p.suffix in (".py", ".yaml") and "__pycache__" not in p.parts:
            h.update(str(p.relative_to(pkg)).encode() + b"\0" + p.read_bytes())
    h.update(Path(__file__).read_bytes())
    return h.hexdigest()[:16]


# ---------------------------------------------------------------- signing
def make_signer() -> tuple[bytes, bytes]:
    """A throwaway self-signed RSA signer (PEM key, PEM certificate)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Fuzz Signer")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(dt.datetime(2026, 1, 1, tzinfo=dt.UTC))
        .not_valid_after(dt.datetime(2028, 1, 1, tzinfo=dt.UTC))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return key_pem, cert.public_bytes(serialization.Encoding.PEM)


def cms_sign(content: bytes, key_pem: bytes, cert_pem: bytes) -> bytes:
    """Detached CMS (PKCS#7) signature over ``content``, DER."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.serialization import pkcs7

    key: Any = serialization.load_pem_private_key(key_pem, password=None)
    cert = x509.load_pem_x509_certificate(cert_pem)
    return (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(content)
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary])
    )


def last_startxref(data: bytes) -> int:
    """Offset named by the last startxref keyword."""
    idx = data.rfind(b"startxref")
    return int(data[idx:].split()[1])


def sign_incremental(
    base: bytes, key_pem: bytes, cert_pem: bytes, *, nested: bool = False, kid_name: bool = True
) -> bytes:
    """Append an incremental update with a real detached CMS signature over the ByteRange.

    ``nested`` puts the /FT /Sig widget under a parent field's /Kids (ISO 32000-1 12.7.3.2);
    ``kid_name=False`` leaves that widget without its own /T (a pure widget kid that still
    carries /FT /Sig and /V).
    """
    with pikepdf.open(io.BytesIO(base)) as pdf:
        root_num = pdf.Root.objgen[0]
        page_num = pdf.pages[0].obj.objgen[0]
        size = int(pdf.trailer.Size)
        root_raw = pdf.Root.unparse(resolved=True).strip()
    prev = last_startxref(base)
    parent, field_num, val_num = (size, size + 1, size + 2) if nested else (None, size, size + 1)
    new_size = val_num + 1
    out = bytearray(base if base.endswith(b"\n") else base + b"\n")
    offsets: list[tuple[int, int]] = []

    def put(num: int, body: bytes) -> int:
        offsets.append((num, len(out)))
        start = len(out)
        out.extend(f"{num} 0 obj\n".encode() + body + b"\nendobj\n")
        return start

    top = parent if nested else field_num
    put(root_num, root_raw[:-2] + f" /AcroForm << /Fields [{top} 0 R] /SigFlags 3 >> >>".encode())
    if nested:
        put(size, f"<< /T (Signatures) /Kids [{field_num} 0 R] >>".encode())
    parent_ref = f"/Parent {parent} 0 R " if nested else ""
    put(
        field_num,
        (
            f"<< /Type /Annot /Subtype /Widget {parent_ref}/FT /Sig "
            + ("/T (Sig1) " if kid_name or not nested else "")
            + f"/V {val_num} 0 R "
            f"/Rect [0 0 0 0] /P {page_num} 0 R /F 132 >>"
        ).encode(),
    )
    br_ph = b"[0000000000 0000000000 0000000000 0000000000]"
    slot_ph = b"<" + b"0" * SLOT_HEX_LEN + b">"
    head = b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange "
    val_start = put(val_num, head + br_ph + b" /Contents " + slot_ph + b" /M (D:20261201120000Z) >>")
    br_pos = val_start + len(f"{val_num} 0 obj\n") + len(head)
    slot_pos = br_pos + len(br_ph) + len(b" /Contents ")
    xref = len(out)
    out += b"xref\n0 1\n0000000000 65535 f \n"
    for num, off in sorted(offsets):
        out += f"{num} 1\n{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {new_size} /Root {root_num} 0 R /Prev {prev} >>\n".encode()
    out += f"startxref\n{xref}\n%%EOF\n".encode()
    b2 = slot_pos + len(slot_ph)
    br = f"[{0:010d} {slot_pos:010d} {b2:010d} {len(out) - b2:010d}]".encode()
    out[br_pos : br_pos + len(br_ph)] = br
    der = cms_sign(bytes(out[:slot_pos]) + bytes(out[b2:]), key_pem, cert_pem)
    hexed = der.hex().encode()
    out[slot_pos : slot_pos + len(slot_ph)] = b"<" + hexed + b"0" * (SLOT_HEX_LEN - len(hexed)) + b">"
    return bytes(out)


# ---------------------------------------------------------------- rich media
def _jpeg(rng: random.Random, w: int = 48, h: int = 32) -> bytes:
    from PIL import Image

    img = Image.new("RGB", (w, h))
    img.putdata([(rng.randrange(256), rng.randrange(256), 128) for _ in range(w * h)])
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    return buf.getvalue()


def add_rich_media(v1: bytes, rng: random.Random, doc_no: int) -> bytes:
    """v1 plus a JPEG image, a Flate RGB image, a form XObject and XMP metadata, all drawn."""
    w, h = 48, 32
    with pikepdf.open(io.BytesIO(v1)) as pdf:
        jpeg = pdf.make_stream(b"")
        # one fixed JPEG for every document: a variable JPEG is always IMAGE_PROFILE (see README)
        jpeg.write(_jpeg(random.Random(7), w, h), filter=Name.DCTDecode)
        jpeg.update(
            {"/Type": Name.XObject, "/Subtype": Name.Image, "/Width": w, "/Height": h, "/BitsPerComponent": 8}
        )
        jpeg.ColorSpace = Name.DeviceRGB
        pixels = bytes(rng.randrange(256) for _ in range(w * h * 3))
        flate = pdf.make_stream(b"")
        flate.write(zlib.compress(pixels, 9), filter=Name.FlateDecode)
        flate.update(
            {"/Type": Name.XObject, "/Subtype": Name.Image, "/Width": w, "/Height": h, "/BitsPerComponent": 8}
        )
        flate.ColorSpace = Name.DeviceRGB
        form = pdf.make_stream(b"")
        form.write(zlib.compress(b"q 0.5 w 0 0 m 60 0 l 60 20 l S Q", 9), filter=Name.FlateDecode)
        form.update({"/Type": Name.XObject, "/Subtype": Name.Form, "/BBox": Array([0, 0, 60, 20])})
        page = pdf.pages[0].obj
        res = page.Resources
        if "/XObject" not in res:
            res.XObject = Dictionary()
        res.XObject.ImJ = jpeg
        res.XObject.ImF = flate
        res.XObject.Fm1 = form
        cs = mt.page_contents(pdf)
        draw = (
            b"\nq 96 0 0 64 48 400 cm /ImJ Do Q q 96 0 0 64 168 400 cm /ImF Do Q"
            b" q 1 0 0 1 300 420 cm /Fm1 Do Q\n"
        )
        mt.rewrite_stream(cs, cs.read_bytes() + draw)
        xmp = (
            b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
            b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            b'<rdf:Description xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/" '
            b'xmpMM:DocumentID="uuid:synthetic-'
            + f"{doc_no:04d}".encode()
            + b'"/></rdf:RDF></x:xmpmeta><?xpacket end="w"?>'
        )
        meta = pdf.make_stream(xmp)
        meta.update({"/Type": Name.Metadata, "/Subtype": Name.XML})
        pdf.Root.Metadata = meta
        return mt.save(pdf)


# ---------------------------------------------------------------- corpora
def render(
    name: str, vals: dict[str, str], rng: random.Random, doc_no: int, *, key_pem: bytes, cert_pem: bytes
) -> bytes:
    """One genuine document of corpus ``name`` with the given field values."""
    v1 = fx.draw_template(vals)
    if name in ("v2-objstm-xref", "v2-var-subset"):
        return fx.v2_from_v1(v1)
    if name == "v1-signed-cms":
        return sign_incremental(v1, key_pem, cert_pem)
    if name == "v1-signed-nested-kids":
        return sign_incremental(v1, key_pem, cert_pem, nested=True)
    if name == "v1-rich-media":
        return add_rich_media(v1, rng, doc_no)
    return v1


def _docs(name: str, n: int, rng: random.Random, key_pem: bytes, cert_pem: bytes) -> list[Doc]:
    out = []
    for i in range(n):
        over: dict[str, str] = {}
        if name in VAR_CORPORA:
            over["inspector"] = VAR_NAMES[i % len(VAR_NAMES)]
        vals = fx.genuine_values(rng, TODAY, **over)
        data = render(name, vals, rng, i, key_pem=key_pem, cert_pem=cert_pem)
        out.append(Doc(f"{name}/d{i:02d}", data, fx.requested(vals), vals))
    return out


def learning_oracle(corpus_name: str, tpl: dict[str, Any]) -> list[dict[str, Any]]:
    """Oracle 6: a signed corpus must learn signatures.count == [1] in every approved version."""
    if corpus_name not in SIGNED:
        return []
    bad = []
    for v in tpl.get("versions", []):
        count = (v.get("hardening") or {}).get("signatures", {}).get("count")
        if count != [1]:
            bad.append({"oracle": "learn_invariant", "version": v["id"], "learnedCount": count})
    return bad


def _build_corpus(
    name: str, root: Path, settings: Settings, key_pem: bytes, cert_pem: bytes, *, train: int = TRAIN
) -> Corpus:
    rng = random.Random(f"fuzz-seed-{name}")
    docs = _docs(name, train + HOLDOUT, rng, key_pem, cert_pem)
    tid = "fz-" + name
    store_dir = root / "templates" / name
    if store_dir.exists():
        shutil.rmtree(store_dir)
    store_dir.mkdir(parents=True)
    lib = load_library()
    tpl = load_template(TEMPLATE_SRC, lib)
    tpl["id"] = tid
    ref_fonts = {} if name in NOREF else {"/DejaVuSans": hf.reference_glyphs(fx.find_font())}
    res = learn(
        [d.data for d in docs[:train]],
        template=tpl,
        template_id=tid,
        settings=settings,
        reference_fonts=ref_fonts,
        harden=name not in UNHARDENED,
    )
    learned = res["template"]
    for i, cid in enumerate(res["added_candidates"], 1):
        approve(learned, cid, f"layout-{i}", by="fuzz-seeds")
    store = TemplateStore(store_dir, lib)
    store.put(learned)
    corpus_dir = root / "corpora" / name
    corpus_dir.mkdir(parents=True, exist_ok=True)
    for d in docs:
        (corpus_dir / (d.name.split("/")[1] + ".pdf")).write_bytes(d.data)
    return Corpus(
        name,
        tid,
        store_dir,
        docs[:train],
        docs[train:],
        learn_findings=learning_oracle(name, store.get(tid))
        + ([{"oracle": "learn_skipped", "skipped": res["skipped"]}] if res["skipped"] else []),
    )


def _save_index(root: Path, corpora: dict[str, Corpus]) -> None:
    idx = {
        name: {
            "templateId": c.template_id,
            "storeDir": str(c.store_dir),
            "learnFindings": c.learn_findings,
            "docs": [
                {"name": d.name, "role": role, "expected": d.expected, "values": d.values}
                for role, ds in (("train", c.train), ("holdout", c.holdout))
                for d in ds
            ],
        }
        for name, c in corpora.items()
    }
    (root / "index.json").write_text(json.dumps(idx, indent=1, ensure_ascii=False))


def _load_index(root: Path) -> dict[str, Corpus]:
    idx = json.loads((root / "index.json").read_text())
    out = {}
    for name, e in idx.items():
        docs = {"train": [], "holdout": []}
        for d in e["docs"]:
            data = (root / "corpora" / (d["name"] + ".pdf")).read_bytes()
            docs[d["role"]].append(Doc(d["name"], data, d["expected"], d["values"]))
        out[name] = Corpus(
            name, e["templateId"], Path(e["storeDir"]), docs["train"], docs["holdout"], e["learnFindings"]
        )
    return out


def build(
    out: Path | str = REPO / ".fuzz_out",
    *,
    rebuild: bool = False,
    only: tuple[str, ...] = CORPORA,
    train: int = TRAIN,
) -> SeedSet:
    """Build (or load the cached) seed corpora and approved templates (``train`` samples each)."""
    root = Path(out) / "work" / (tree_digest() + ("" if train == TRAIN else f"-t{train}"))
    root.mkdir(parents=True, exist_ok=True)
    key_path = root / "profile.key"
    key_path.write_text(KEY_HEX + "\n")
    settings = Settings(profile_key_path=key_path)
    if not (root / "signer.key").exists():
        k, c = make_signer()
        (root / "signer.key").write_bytes(k)
        (root / "signer.pem").write_bytes(c)
    key_pem, cert_pem = (root / "signer.key").read_bytes(), (root / "signer.pem").read_bytes()
    if (root / "index.json").exists() and not rebuild:
        corpora = _load_index(root)
        if all(n in corpora for n in only):
            return SeedSet(root, settings, {n: corpora[n] for n in only}, key_pem, cert_pem)
    corpora = {n: _build_corpus(n, root, settings, key_pem, cert_pem, train=train) for n in only}
    _save_index(root, corpora)
    return SeedSet(root, settings, corpora, key_pem, cert_pem)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=REPO / ".fuzz_out")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    s = build(args.out, rebuild=args.rebuild)
    for name, c in s.corpora.items():
        tpl = TemplateStore(c.store_dir, load_library()).get(c.template_id)
        versions = [v["id"] for v in tpl["versions"] if v["status"] == "approved"]
        print(
            f"{name}: train={len(c.train)} holdout={len(c.holdout)} approved={versions} "
            f"learn={c.learn_findings}"
        )
    print(f"seed root: {s.root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
