# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
import json
import re
import time
from pathlib import Path

import pytest
import sealgate.checks.rawscan as rs
from sealgate.api import Engine
from sealgate.checks.rawscan import (
    DIRECT_LENGTH,
    OBJ_HEADER,
    STREAM_START,
    _stream_bodies,
    rawscan,
    syntax_bytes,
)
from sealgate.matchers import load_library
from sealgate.settings import Settings
from sealgate.templates import TemplateStore
from sealgate.tools.fixtures import minimal_pdf


def test_rawscan_respects_allow_list():
    data = b"<< /OpenAction 1 0 R /JS (x) >>"
    assert rawscan(data, set())[0]["detail"] == "tokens=JS,OpenAction"
    assert rawscan(data, {"JS", "OpenAction"}) == []
    assert rawscan(data, ["JS"])[0]["detail"] == "tokens=OpenAction"


def test_rawscan_ignores_compressed_stream_bodies_but_not_objects():
    body = b"5 0 obj << /Length 10 >>\nstream\n/JS xx /AA\nendstream\nendobj\n"
    assert rawscan(b"%PDF-1.7\n" + body, set()) == []
    orphan = b"%PDF-1.7\n" + body + b"7 0 obj << /S /JavaScript /JS (x) >> endobj\n"
    f = rawscan(orphan, set())[0]
    assert (f["code"], f["severity"], f["check"], f["detail"]) == (
        "RAW_KEYWORD",
        "QUARANTINE",
        "rawscan",
        "tokens=JS,JavaScript",
    )


def test_skip_streams_false_scans_bodies():
    body = b"5 0 obj << /Length 10 >>\nstream\n/JS xx /AA\nendstream\nendobj\n"
    assert rawscan(body, set(), skip_streams=False)[0]["detail"] == "tokens=AA,JS"
    assert b"/JS" not in syntax_bytes(body)


@pytest.mark.parametrize(
    "data",
    [
        b"1 0 obj << /a (stream\n) /S /JavaScript /JS (x) /b (endstream) >> endobj",
        b"1 0 obj << /a (x>>stream\n) /S /JavaScript /JS (x) /b (endstream endobj) >> endobj",
        b"1 0 obj << /S /J#61vaScript /J#53 (x) >> endobj",
        b"5 0 obj << /Length 6 0 R >>\nstream\n/JS x\nendstream\nendobj",
    ],
)
def test_rawscan_evasions_are_caught(data: bytes):
    assert rawscan(data, set())[0]["code"] == "RAW_KEYWORD"


def test_rawscan_on_corpus(corpus: Path):
    manifest = json.loads((corpus / "manifest.json").read_text())
    flagged = set()
    for fx in manifest["fixtures"]:
        found = bool(rawscan((corpus / fx["id"]).read_bytes(), set()))
        if fx["cls"] == "genuine":
            assert not found, fx["id"]
        if found:
            flagged.add(fx["cls"])
    assert {"openaction", "embedded_file"} <= flagged


def _marker_flood(size: int) -> bytes:
    """Many 'stream' markers after object headers, none proven by a /Length."""
    unit = b"1 0 obj 2 0 obj 3 0 obj <<>>stream\n"
    return b"%PDF-1.4\n" + unit * (size // len(unit)) + b"\n%%EOF\n"


# Budgets are CPU seconds of this process: they do not move when a busy CI host runs other
# jobs, and the sandboxed parse (a child process) is not counted. The old quadratic scan
# needed hours for 2 MiB; the linear one takes well under a second.
CPU_BUDGET_S = 2.0
WALL_CAP_S = 60.0  # catches a hang only


def test_syntax_bytes_is_linear_in_stream_markers():
    data = _marker_flood(2 * 1024 * 1024)
    t = time.process_time()
    assert syntax_bytes(data) == data  # nothing proven, nothing skipped
    assert time.process_time() - t < CPU_BUDGET_S


def test_one_header_many_markers_is_linear():
    data = b"%PDF-1.4\n1 0 obj\n" + b"<< /Length 99 >>stream\n" * 90000 + b"\n%%EOF\n"
    t = time.process_time()
    assert syntax_bytes(data) == data
    assert time.process_time() - t < CPU_BUDGET_S


def test_engine_verify_survives_stream_marker_flood(tmp_path: Path):
    engine = Engine(TemplateStore(tmp_path, load_library()), Settings())
    wall, cpu = time.perf_counter(), time.process_time()
    v = engine.verify(_marker_flood(2 * 1024 * 1024))
    assert time.process_time() - cpu < 2 * CPU_BUDGET_S  # parent side: intake, tlsh, raw checks
    assert time.perf_counter() - wall < WALL_CAP_S
    assert v["status"] != "PASS"


def test_pipeline_computes_syntax_bytes_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    calls = []
    real = rs._stream_bodies

    def counting(data: bytes) -> list[tuple[int, int]]:
        calls.append(len(data))
        return real(data)

    monkeypatch.setattr(rs, "_stream_bodies", counting)
    engine = Engine(TemplateStore(tmp_path, load_library()), Settings())
    data = minimal_pdf(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] >>",
        ]
    )
    engine.verify(data)
    assert len(calls) == 1


SPANS_CASES = [
    b"5 0 obj << /Length 10 >>\nstream\n/JS xx /AA\nendstream\nendobj\n",
    b"5 0 obj << /Length 6 0 R >>\nstream\n/JS x\nendstream\nendobj",
    b"5 0 obj << /Length 12 0 R >>\nstream\n/JS x\nendstream\nendobj",
    b"1 0 obj << /Length 3 >>\nstream\nabc\nendstream endobj "
    b"2 0 obj << /Length 2 /Length 4 >>\r\nstream\r\nabcd endstream",
    b"x" * 70000 + b"5 0 obj << /Length 3 >>\nstream\nabc\nendstream",
    b"5 0 obj " + b" " * 70000 + b"<< /Length 3 >>\nstream\nabc\nendstream",
    b"9 0 obj << /Length 3 >>\nstream\nabcendstream 10 0 obj << /Length 100 >>\nstream\nshort",
    b"5 0 obj << /Length 12 0 R >>\nstream\nX\nendstream\nendobj",
]


def _indirect_length_doc() -> bytes:
    """An indirect /Length 1012 0 R whose body is exactly 101 bytes and holds /JS."""
    body = b"/JS (x)".ljust(101, b" ")
    return b"5 0 obj << /Length 1012 0 R >>\nstream\n" + body + b"\nendstream\nendobj"


@pytest.mark.parametrize("text", [b"/Length 12 0 R", b"/Length 1012 0 R", b"/Length  7\n0 R"])
def test_indirect_length_is_never_direct(text: bytes):
    assert DIRECT_LENGTH.search(text) is None


def test_indirect_length_body_is_scanned():
    data = _indirect_length_doc()
    assert _stream_bodies(data) == []
    assert _stream_bodies(b"5 0 obj << /Length 12 0 R >>\nstream\nX\nendstream\nendobj") == []
    assert rawscan(data, set())[0]["detail"] == "tokens=JS"
    # a direct length still proves the body
    assert _stream_bodies(data.replace(b"1012 0 R", b"101")) != []


@pytest.mark.parametrize("data", SPANS_CASES)
def test_stream_spans_semantics(data: bytes):
    assert _stream_bodies(data) == _reference_spans(data)


def _reference_spans(data: bytes) -> list[tuple[int, int]]:
    """The original windowed algorithm (quadratic, kept here as the oracle)."""
    spans: list[tuple[int, int]] = []
    pos = 0
    while True:
        m = STREAM_START.search(data, pos)
        if not m:
            return spans
        hdrs = list(OBJ_HEADER.finditer(data, max(0, m.start() - 65536), m.start()))
        lengths = DIRECT_LENGTH.findall(data[hdrs[-1].end() : m.start()] if hdrs else b"")
        if lengths:
            end = m.end() + int(lengths[-1])
            tail = re.match(rb"\s*endstream", data[end : end + 32])
            if end <= len(data) and tail:
                spans.append((m.end(), end))
                pos = end + tail.end()
                continue
        pos = m.end()


def test_stream_spans_match_reference_on_corpus(corpus: Path):
    for p in sorted(corpus.glob("*.pdf")):
        data = p.read_bytes()
        assert _stream_bodies(data) == _reference_spans(data), p.name
