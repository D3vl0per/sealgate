# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Profile version 11: signer certificate pins, the CID order of an /Identity map, JPEG
marker segments, calendar dates, one decimal places rule, field property lists, layout
table bounds and GSUB closure glyphs, width arrays and the new glyph floors."""

from __future__ import annotations

import copy
import datetime as dt
import io
import random
from typing import Any

import genuine_gen as gg
import pikepdf
import pytest
from asn1crypto import cms
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from PIL import Image
from sealgate.hardening import facts as hf
from sealgate.hardening import profile as hp
from sealgate.signals import CATEGORY
from test_hidden_data import sign

KEY = b"k" * 32
DEVIATION = CATEGORY["profile_deviation"]


def _facts(data: bytes) -> tuple[bytes, dict[str, Any]]:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        return data, hf.collect(pdf, pikepdf, data)


def _codes(data: bytes, prof: dict[str, Any]) -> list[tuple[str, str]]:
    d, f = _facts(data)
    return [(x["code"], x["detail"]) for x in hp.check(d, f, prof, KEY) if x["severity"] != "INFO"]


# ---------------------------------------------------------------- signer certificates
def _signer(cn: str) -> Any:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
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
    return key, cert


def _plain(seed: int) -> bytes:
    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.pages[0].Contents = pdf.make_stream(b"q %d 0 0 1 0 0 cm Q\n" % seed)
    out = io.BytesIO()
    pdf.save(out)
    return out.getvalue()


@pytest.fixture(scope="module")
def signed() -> dict[str, Any]:
    issuer, other = _signer("synthetic issuer"), _signer("synthetic issuex")
    docs = [sign(_plain(s), issuer, nested=False) for s in (1, 2, 3)]
    return {
        "samples": [_facts(d) for d in docs],
        "known": sign(_plain(4), issuer, nested=False),
        "unseen": sign(_plain(5), other, nested=False),
    }


def test_signer_certificates_are_not_pinned_by_default(signed: dict[str, Any]) -> None:
    prof = hp.learn(signed["samples"], None, KEY)
    assert "signerCerts" not in prof["signatures"]["cms"]
    assert not [c for c, _ in _codes(signed["unseen"], prof) if c == "SIGNER_CERT_UNSEEN"]


def test_pinned_signer_certificates(signed: dict[str, Any]) -> None:
    prof = hp.learn(signed["samples"], None, KEY, pin_signer_certs=True)
    assert len(prof["signatures"]["cms"]["signerCerts"]) == 1
    assert _codes(signed["known"], prof) == []
    found = _codes(signed["unseen"], prof)
    assert ("SIGNER_CERT_UNSEEN", "Sig1 signer certificate no sample had") in found
    assert "SIGNER_CERT_UNSEEN" in DEVIATION
    assert not [(c, d) for c, d in found if c not in DEVIATION]


# ---------------------------------------------------------------- glyph order
def test_an_identity_cid_map_says_nothing_about_the_order() -> None:
    _, f = _facts(gg.type0_doc(3))
    assert all(ft.get("orderByCode") is False for ft in f["fonts"])


def test_reference_order_with_duplicate_outlines() -> None:
    ref = ["a", "b", "x", "c", "x"]  # one outline twice in the reference (Latin A, Cyrillic A)
    assert "reference" in hp._order_holds({"keys": ["a", "x", "c", "x"]}, ref)
    assert "reference" in hp._order_holds({"keys": ["b", "c", "x"]}, ref)
    assert "reference" not in hp._order_holds({"keys": ["c", "b"]}, ref)
    assert "reference" not in hp._order_holds({"keys": ["x", "x", "x"]}, ref)


def test_one_learned_glyph_order_must_hold() -> None:
    # samples in code order and in first use order: both are learned, one must hold
    prof = {"glyphOrder": ["code", "firstUse"]}
    ft = {"family": "/F", "keys": ["b", "a"], "orderByCode": True, "glyphs": [], "unused": []}
    assert not any("another order" in f["detail"] for f in hp._check_glyph_tables(ft, prof))
    ft["orderByCode"] = False
    assert any("another order" in f["detail"] for f in hp._check_glyph_tables(ft, prof))


def test_the_reference_order_is_not_kept_beside_the_code_order() -> None:
    # ASCII samples in code order are in reference order too: the code order is kept alone
    fonts = [{"keys": ["a", "b"], "orderByCode": True}]
    assert hp._order_traits(fonts, ["a", "b", "c"]) == ["code"]
    assert hp._order_traits([{"keys": ["a", "b"]}], ["a", "b", "c"]) == ["reference"]


# ---------------------------------------------------------------- JPEG segments
def _jpeg(comment: bytes = b"") -> bytes:
    b = io.BytesIO()
    Image.new("L", (8, 8), 128).save(b, "JPEG")
    data = b.getvalue()
    if comment:
        seg = b"\xff\xfe" + (len(comment) + 2).to_bytes(2, "big") + comment
        data = data[:2] + seg + data[2:]
    return data


def test_jpeg_marker_segments() -> None:
    plain = hf.jpeg_segments(_jpeg())
    assert plain is not None and "FE" not in plain and "E0" in plain
    com = hf.jpeg_segments(_jpeg(b"x" * 500))
    assert com is not None and com["FE"][0] == 502
    learned = hp.learn_jpeg_segments([plain, plain, plain], 3)
    assert "pin" in learned["E0"]
    assert hp.jpeg_segments_off(plain, learned) == []
    assert hp.jpeg_segments_off(com, learned) == ["JPEG marker FE the samples did not have"]
    varying = hp.learn_jpeg_segments([{"E1": [40, "a"]}, {"E1": [60, "b"]}], 3)
    assert hp.jpeg_segments_off({"E1": [60, "c"]}, varying) == []
    assert hp.jpeg_segments_off({"E1": [61, "c"]}, varying)
    assert hf.jpeg_segments(b"\xff\xd8\xff\xfe\x00") is None


def _image_doc(jpeg: bytes) -> bytes:
    pdf = pikepdf.new()
    pdf.add_blank_page()
    im = pdf.make_stream(jpeg)
    im.Type, im.Subtype, im.Width, im.Height = pikepdf.Name.XObject, pikepdf.Name.Image, 8, 8
    im.ColorSpace, im.BitsPerComponent, im.Filter = pikepdf.Name.DeviceGray, 8, pikepdf.Name.DCTDecode
    pdf.pages[0].Resources = pikepdf.Dictionary(XObject=pikepdf.Dictionary(Im1=im))
    pdf.pages[0].Contents = pdf.make_stream(b"q 8 0 0 8 0 0 cm /Im1 Do Q\n")
    out = io.BytesIO()
    pdf.save(out)
    return out.getvalue()


def test_a_comment_in_a_varying_jpeg_is_critical() -> None:
    def img(v: int) -> bytes:
        b = io.BytesIO()
        Image.new("L", (8, 8), v).save(b, "JPEG")
        return b.getvalue()

    prof = hp.learn([_facts(_image_doc(img(v))) for v in (10, 90, 200)], None, KEY)
    assert _codes(_image_doc(img(50)), prof) == []
    data = img(50)
    with_com = data[:2] + b"\xff\xfe\x00\x0a" + b"y" * 8 + data[2:]
    found = _codes(_image_doc(with_com), prof)
    assert any(
        c == "IMAGE_PROFILE" and d.endswith("JPEG marker FE the samples did not have") for c, d in found
    )


def _app2(data: bytes, n: int) -> bytes:
    body = b"z" * n
    return data[:2] + b"\xff\xe2" + (n + 2).to_bytes(2, "big") + body + data[2:]


def _two_image_doc(logo: bytes, photo: bytes) -> bytes:
    pdf = pikepdf.new()
    pdf.add_blank_page()
    xo = {}
    for name, (jpeg, w) in {"Im1": (logo, 16), "Im2": (photo, 256)}.items():
        im = pdf.make_stream(jpeg)
        im.Type, im.Subtype, im.Width, im.Height = pikepdf.Name.XObject, pikepdf.Name.Image, w, 8
        im.ColorSpace, im.BitsPerComponent = pikepdf.Name.DeviceGray, 8
        im.Filter = pikepdf.Name.DCTDecode
        xo[name] = im
    pdf.pages[0].Resources = pikepdf.Dictionary(
        XObject=pikepdf.Dictionary({"/" + k: v for k, v in xo.items()})
    )
    pdf.pages[0].Contents = pdf.make_stream(b"q 8 0 0 8 0 0 cm /Im1 Do Q q 8 0 0 8 9 0 cm /Im2 Do Q\n")
    out = io.BytesIO()
    pdf.save(out)
    return out.getvalue()


def test_a_fixed_logo_lends_its_segments_to_no_varying_image() -> None:
    def img(v: int, w: int = 8) -> bytes:  # noise: a photo large enough to hide 600 bytes by size
        b = io.BytesIO()
        Image.frombytes("L", (w, 8), random.Random(v).randbytes(w * 8)).save(b, "JPEG", quality=95)  # noqa: S311
        return b.getvalue()

    logo = _app2(img(30, 16), 600)
    prof = hp.learn([_facts(_two_image_doc(logo, img(v, 256))) for v in (10, 90, 200)], None, KEY)
    assert _codes(_two_image_doc(logo, img(50, 256)), prof) == []
    found = _codes(_two_image_doc(logo, _app2(img(50, 256), 600)), prof)
    assert any(c == "IMAGE_PROFILE" and "JPEG marker E2" in d for c, d in found), found
    # two samples (nothing fixed): the logo's profile still lends nothing to the photo's
    prof2 = hp.learn([_facts(_two_image_doc(logo, img(v, 256))) for v in (10, 90)], None, KEY)
    found = _codes(_two_image_doc(logo, _app2(img(50, 256), 600)), prof2)
    assert any(c == "IMAGE_PROFILE" and "JPEG marker E2" in d for c, d in found), found


# ---------------------------------------------------------------- calendar dates
def test_a_date_that_is_no_calendar_date_is_critical() -> None:
    def doc(date: str) -> bytes:
        pdf = pikepdf.new()
        pdf.add_blank_page()
        pdf.pages[0].Contents = pdf.make_stream(b"q Q\n")
        pdf.docinfo["/CreationDate"] = pikepdf.String(date)
        out = io.BytesIO()
        pdf.save(out)
        return out.getvalue()

    prof = hp.learn([_facts(doc(f"D:202601{d:02d}120000Z")) for d in (3, 5, 9)], None, KEY)
    found = _codes(doc("D:99999999999999Z"), prof)
    assert any("not a calendar date" in d for _, d in found), found
    assert hf.xmp_date_epoch(b"9999-99-99T99:99:99Z") is None


# ---------------------------------------------------------------- decimal places
def test_one_decimal_places_rule() -> None:
    n = lambda h, d, z: ["n", h, 3, d, z]  # noqa: E731
    tf = hp.frame_template([[n("a", 2, 0)], [n("b", 2, 0)], [n("c", 2, 0)]], 3)
    assert tf is not None
    assert hp.frame_off(tf, [n("d", 2, 1)]) == (False, False)  # 720.50, a fixed format
    assert hp.frame_off(tf, [n("d", 1, 0)]) == (False, False)  # 720.5, zeros stripped
    assert hp.frame_off(tf, [n("d", 1, 1)])[0]  # 720.0: neither
    assert hp.frame_off(tf, [n("d", 3, 0)])[0]  # more places
    assert hp.places_off(2, 1, 2) is False and hp.places_off(1, 1, 2) is True
    # places that varied (a producer that strips zeros): no more trailing zeros than the samples
    assert hp.places_off(1, 0, 2, 0) is False and hp.places_off(2, 1, 2, 0) is True
    assert hp.places_off(2, 1, 2, 1) is False and hp.places_off(3, 0, 2, 0) is True
    assert hp._decimals_off({"D": [2], "Z": [2]}, 2) is False
    assert hp._decimals_off({"D": [1], "Z": [1]}, 2) is True


def test_a_field_property_list_is_checked_by_its_shape() -> None:
    tf = hp.frame_template([[["N", "s", 5, None], ["p", ""]]] * 3, 3)
    assert tf == [["N", ["s"]], ["p"]]
    assert tf is not None
    assert hp.frame_off(tf, [["N", "s", 5, None], ["p", ""]]) == (False, False)
    assert hp.frame_off(tf, [["N", "s", 5, None], ["o", "z"]])[0]


# ---------------------------------------------------------------- layout tables, closure
def test_layout_table_bound() -> None:
    assert hp._layout_bound(600, None) == 946  # 600 x 1.25 x 1.25 + 8
    assert hp._layout_bound(600, 700) == 700  # never above the reference's table
    assert hp._layout_bound(600, 500) == 600


def test_closure_glyphs_are_excused_by_the_reference() -> None:
    ft = {"keys": ["a", "b", "fi"], "closure": [2], "tableSha": {"GSUB": "x"}}
    assert hp._closure_excused(ft, {"reference": True, "refClosure": ["fi"]})
    assert not hp._closure_excused(ft, {"reference": True, "refClosure": ["fl"]})
    assert hp._closure_excused(ft, {"reference": False})  # new glyphs without a reference
    assert hp._closure_excused(ft, {"reference": True, "pinnedTableSha": {"GSUB": "x"}})
    assert not hp._closure_excused(ft, {})


def test_reference_closure_glyphs() -> None:
    ref = hf.reference_glyphs(gg.REGULAR)
    assert len(ref[11]) > 0 and "GPOS" in ref[12]


def test_width_arrays_grow_with_the_glyph_count() -> None:
    learned = {"/Widths#arr": {"n": [10, 20]}, "/Widths[]#num": {"i": 3, "d": 0}}
    assert hp.widths_growth({"/Widths#arr": {"n": [22, 22]}}, learned) == 8
    assert hp.widths_growth({"/Widths#arr": {"n": [40, 40]}}, learned) == 20  # 25 percent at most
    assert hp.widths_growth({"/Widths#arr": {"n": [20, 20]}}, learned) == 0


def test_the_new_glyph_contour_floor() -> None:
    ref = {
        "glyphMax": {"points": 10, "contours": 1, "instructions": 20, "bytes": 100, "instructionsMean": 10}
    }
    ft = {"glyphStats": [[0, 0, 0, 0, 0], [40, 8, 500, 150, 0]]}
    assert hp.unverified_overrun(ft, ref, [1], [], {"x"}) == []
    ft["glyphStats"][1] = [40, 9, 500, 150, 0]
    assert hp.unverified_overrun(ft, ref, [1], [], {"x"})


# ---------------------------------------------------------------- round 11b
def test_a_closure_glyph_counts_against_the_new_characters() -> None:
    gm = {"points": 40, "contours": 3, "instructions": 100, "bytes": 200}
    ft = {"glyphStats": [[30, 2, 50, 150, 0], [128, 2, 50, 260, 0]], "closure": [1]}
    # no new character shown: no new glyph at all, a GSUB closure glyph included
    assert hp.unverified_overrun(ft, {"glyphMax": gm}, [], [1], set())
    # one new character: its glyph and the closure glyph share its bytes (2 x 200)
    assert hp.unverified_overrun(ft, {"glyphMax": gm}, [0], [1], {"Z"})
    assert hp.unverified_overrun(ft, {"glyphMax": gm}, [0], [1], {"Y", "Z"}) == []


def test_the_rounding_step_is_for_fractional_numbers_only() -> None:
    n = lambda h, d, v: ["n", h, 2, d, 0, v]  # noqa: E731
    frac = ["=", "a", 2, 1, -1, 14.4]
    assert hp.frame_off([frac], [n("b", 1, 14.5)]) == (False, False)
    assert hp.frame_off([frac], [n("b", 1, 14.6)]) == (False, True)
    whole = ["=", "a", 2, 0, -1, 40.0]  # an integer, a matrix coefficient: exact
    assert hp.frame_off([whole], [n("b", 0, 41.0)]) == (False, True)


def test_at_most_32_stepped_numbers_per_document() -> None:
    frac = ["=", "a", 2, 1, -1, 14.4]
    token = hp._STEPS.set([0])
    try:
        for _ in range(hp.STEPPED_NUMBERS_MAX):
            hp.frame_off([frac], [["n", "b", 2, 1, 0, 14.5]])
        assert hp._stepped_over() == []
        hp.frame_off([frac], [["n", "b", 2, 1, 0, 14.5]])
        assert [f["code"] for f in hp._stepped_over()] == ["CONTENT_OPERANDS"]
    finally:
        hp._STEPS.reset(token)


def _drawing(content: bytes) -> bytes:
    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.pages[0].Contents = pdf.make_stream(content)
    out = io.BytesIO()
    pdf.save(out)
    return out.getvalue()


def test_a_pinned_instruction_keeps_the_step_and_the_sample_rules() -> None:
    page = b"q %s w 10 10 600.00 20.50 re S Q\n"
    # three samples alike: the fractional width may move by one step, an integer may not
    prof = hp.learn([_facts(_drawing(page % b"1.00")) for _ in range(3)], None, KEY)
    assert _codes(_drawing(b"q 1.00 w 10 10 600.01 20.50 re S Q\n"), prof) == []
    assert ("CONTENT_OPERANDS", "1 instructions with other operand values") in _codes(
        _drawing(b"q 1.00 w 11 10 600.00 20.50 re S Q\n"), prof
    )
    # two samples alike: nothing is pinned by value
    prof2 = hp.learn([_facts(_drawing(page % b"1.00")) for _ in range(2)], None, KEY)
    assert _codes(_drawing(page % b"2.00"), prof2) == []


def _cms_of(data: bytes) -> bytes:
    with pikepdf.open(io.BytesIO(data)) as pdf:
        v = pdf.Root.AcroForm.Fields[0].V
        return bytes(v.Contents)


def test_a_signer_named_by_its_key_identifier_is_found(signed: dict[str, Any]) -> None:
    der = _cms_of(signed["known"]).rstrip(b"\0")
    by_serial = hf._cms_facts(der)["cmsSignerCertSha"]
    ci = cms.ContentInfo.load(der)
    sd = ci["content"]
    cert = sd["certificates"][0].chosen
    si = sd["signer_infos"][0]
    si["sid"] = cms.SignerIdentifier(name="subject_key_identifier", value=cert.public_key.sha1)
    assert by_serial and hf._cms_facts(ci.dump(force=True))["cmsSignerCertSha"] == by_serial
    sd["certificates"] = cms.CertificateSet([])  # a CMS without certificates names no signer
    assert hf._cms_facts(ci.dump(force=True))["cmsSignerCertSha"] is None


def test_pinning_needs_a_signer_certificate_and_an_unknown_signer_warns(signed: dict[str, Any]) -> None:
    def no_signer(f: dict[str, Any]) -> dict[str, Any]:
        f = copy.deepcopy(f)
        for s in f["signatures"]:
            s["cmsSignerCertSha"] = None
        return f

    with pytest.raises(hp.PinError, match="cannot pin: the samples carry no signer certificate"):
        hp.learn([(d, no_signer(f)) for d, f in signed["samples"]], None, KEY, pin_signer_certs=True)
    prof = hp.learn(signed["samples"], None, KEY, pin_signer_certs=True)
    d, f = _facts(signed["known"])
    found = [(x["code"], x["detail"]) for x in hp.check(d, no_signer(f), prof, KEY)]
    assert ("SIGNER_CERT_UNSEEN", "Sig1 signer certificate not identified") in found
