# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Generate docs/findings.md from the signal policy and the code-to-category table.

Sources: sealgate/data/signals.yaml (level and handling per category and per code) and
sealgate.signals.CATEGORY (which category a code belongs to). The one-line meanings live in
MEANINGS below. Every known code needs a meaning and every meaning needs a known code.

    uv run python scripts/gen_findings_doc.py            # write docs/findings.md
    uv run python scripts/gen_findings_doc.py --check    # exit 1 when the file is out of date
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sealgate.signals import CODE_CATEGORY, SignalConfig, _policy, load_signal_config

DEFAULT_OUT = Path(__file__).resolve().parent.parent / "docs" / "findings.md"

MEANINGS: dict[str, str] = {
    "RISK_KEY": "A risky dictionary key (script, launch, attachment, form submit and similar) is present.",
    "RAW_KEYWORD": "A risky name appears in the raw file syntax outside stream bodies.",
    "ENCRYPTED": "The file is encrypted and the template does not allow that.",
    "FONT_TABLES": (
        "A font program differs from the learned one in its tables, has bytes its glyphs do not use, "
        "has checksums or a table layout its writer would not leave, or the font's widths do not "
        "follow it or are not written the producer's way."
    ),
    "FONT_ERROR": "A font program could not be read for comparison.",
    "CONTENT_OPS": (
        "Page content uses an operator that the learned samples never used, or an operator with "
        "operands its definition does not take."
    ),
    "CONTENT_LAYOUT": "Page content has a different layout of drawing instructions than learned.",
    "CONTENT_SIZE": "Page content is larger than the learned samples allow.",
    "RESOURCE_UNKNOWN": "An embedded resource is not in the learned samples, or uses an unseen encoding.",
    "RESOURCE_COUNT": "The number of embedded resources of a kind is outside the learned range.",
    "IMAGE_PROFILE": "An image differs from the learned profile (size, depth, color space, filter).",
    "SIG_CMS": (
        "The signature's CMS structure or sub-filter differs from what the samples had, or its "
        "certificates or revocation data differ in count, size or chain."
    ),
    "OBJECT_KEYWORD": "A risky name was found inside an object, including objects in object streams.",
    "FLATE_TRAILING": "Bytes follow the end of a stream's compressed data.",
    "GAP_BYTES": (
        "Comments, stray bytes, extra whitespace or other syntax room exceed what the samples had, "
        "separators are not spelled the producer's way, or pinned comments, the header, the /ID "
        "form, old bodies, xref rows or generation numbers changed."
    ),
    "GAP_WHITESPACE_KIND": "A tab or CR the samples never had, within the whitespace budget.",
    "HARDENING_INCOMPLETE": "A hardening check could not read this document, so its checks did not run.",
    "FLATE_PADDING": (
        "A stream is compressed far larger than its data needs, or encoded differently from the "
        "producer's encoder, which points to padding or a covert choice."
    ),
    "FILE_SIZE": "The file size is outside the range of the learned samples.",
    "OBJECT_BUDGET": (
        "The count, written size or value shape of an object is outside the learned budget of its "
        "kind or structural role, or a pinned value changed."
    ),
    "UNREFERENCED_OBJECT": "An object exists that nothing in the document references.",
    "GLYPH_MAPPING": (
        "A glyph shape maps to a different character than in the learned samples, or the text map "
        "has more entries that no glyph uses than the samples had."
    ),
    "FONT_GLYPH_UNVERIFIED": (
        "New glyphs of a subset font without a reference font exceed what the samples' glyphs bound."
    ),
    "SIGNER_CERT_UNSEEN": (
        "A signer certificate no sample had, in a template that pins signer certificates "
        "(pinSignerCerts); the chain is known."
    ),
    "UNSEEN_METADATA_KEY": (
        "A harmless metadata key no sample had (Info /Title, /Author, /Subject, /Keywords, /Trapped; "
        "catalog /Lang, /PageLabels, /MarkInfo, /ViewerPreferences) whose value keeps to its rule."
    ),
    "FONT_GLYPH": (
        "A glyph in an embedded font differs from the reference font or from the glyph the samples "
        "showed for the same character, or no code maps it."
    ),
    "CONTENT_SEQUENCE": "The order of page drawing instructions differs from the learned template.",
    "CONTENT_OPERANDS": (
        "A pinned operand of a drawing instruction differs from the learned one (a visible change "
        "such as a line width), or a field text operand has more digits than the samples had."
    ),
    "EXPECTED_MISSING": "The caller did not supply a value for a field that must be cross-checked.",
    "PARSER_REPAIR": "The parser had to repair the file structure (for example a rebuilt cross-reference).",
    "DUPLICATE_OBJECT": "Two bodies exist for one object number inside one revision.",
    "ORPHAN_OBJECT": "An object body exists that the cross-reference does not list.",
    "SIG_MISSING": "Fewer signature values than every approved version expects.",
    "SIG_PADDING": "The signature value has non-zero bytes after its CMS data, or no readable CMS data.",
    "SIG_COVERAGE": (
        "A signed byte range does not start at 0 or does not end where a revision ends; without a "
        "profile, also when the last signature does not reach the end of the file."
    ),
    "SIG_SLOT": "The reserved signature slot is malformed or has a size the samples never had.",
    "SIG_COUNT": "The number of signature fields or byte ranges differs from the learned samples.",
    "TAIL_MISMATCH": "Bytes after the last end-of-file marker differ from the learned tail.",
    "EOF_COUNT": "The number of end-of-file markers differs from the learned samples.",
    "TRAILING_DATA": "More than two non-whitespace bytes follow the last end-of-file marker.",
    "UNKNOWN_TEMPLATE": "The structure matches no approved template version.",
    "BOILERPLATE_MISMATCH": "The fixed text outside the field rectangles differs from the approved text.",
    "NO_POLICY": "No template could be chosen to apply field rules.",
    "FIELD_MISSING": "A required field has no text in its rectangle.",
    "FIELD_PATTERN": "A field value fails its pattern, length, script, host or date format rule.",
    "FIELD_ENUM": "A field value is not one of the allowed values.",
    "FIELD_DATE_RANGE": "A date is outside the allowed window (too old, too far ahead, too early).",
    "EXPECTED_MISMATCH": "A field value differs from the value the caller supplied.",
    "PARSE_ERROR": "The sandboxed parser could not read the document.",
    "CHECK_ERROR": "A check failed to run (sandbox limit, timeout or internal error). The run fails closed.",
    "HARDENING_ERROR": "The profile cannot be used: another key, no key, or an unsupported version.",
    "EMPTY": "The file has no bytes.",
    "TOO_LARGE": "The file is larger than the configured limit.",
    "BAD_HEADER": "The file does not start with the PDF header at offset 0.",
    "NO_EOF": "The file has no end-of-file marker.",
}

HEADER = """\
# Finding codes

This file is generated. Do not edit it by hand.
Run `uv run python scripts/gen_findings_doc.py` after changing `signals.yaml`,
`CATEGORY` in `sealgate/signals.py` or the meanings in the script.
`make lint` fails when the file is out of date.

Level and handling come from the default policy in `sealgate/data/signals.yaml`.
A policy file given in the settings can change them. See [verdict.md](verdict.md)
for how codes become a signal.

`TEMPLATE_HINT` (severity INFO) is not listed. It names the nearest known template
version and never counts toward the signal.

`FONT_GLYPH_UNVERIFIED` with severity INFO never counts toward the signal: a subset font has
glyphs no sample had, for characters no sample showed, and the template has no reference
font for the family, so the glyphs cannot be verified. When the new glyphs exceed what the
samples' glyphs bound (count, points, contours, program, box, bytes), it has severity
QUARANTINE and the level below. See the template format.

`UNSEEN_METADATA_KEY` is a warning: the producer may start writing a harmless metadata key.
The allowlist is `METADATA_ALLOWLIST` in `sealgate/hardening/facts.py`; each key has a value
rule (text of at most 256 bytes, a language tag, booleans, the PDF 32000 names), and a value
outside its rule, an indirect value or any other unseen key stays critical (`OBJECT_BUDGET`).
`allowUnseenMetadataKeys: false` in a version's profile makes them critical. See the template
format.

`SIGNER_CERT_UNSEEN` is a warning: with `pinSignerCerts` the issuer's signer certificates
are pinned, and a renewed certificate under a known chain goes to human review. A certificate
under a chain no sample had stays critical (`SIG_CMS`).

`BOILERPLATE_MISMATCH` and `CONTENT_OPERANDS` are warnings by design: a visible change to the
fixed text or graphics is a content forgery that goes to human review. Covert data is critical.

`CHECK_ERROR` and `PARSE_ERROR` with the check name `worker` report a failure of the
sandboxed worker. On a request bound to a template (a template id or inline rules with a field)
they are critical with malware analysis, unless the failure is the host's (`spawn_failed`,
`isolation_unavailable`, `cancelled`) or the code has its own entry in the signal config.

| Code | Category | Level | Handling | Meaning |
| --- | --- | --- | --- | --- |
"""


class MissingMeaningError(Exception):
    """A known code has no meaning, or a meaning names no known code."""


def _check_meanings() -> None:
    missing = sorted(c for c in CODE_CATEGORY if not MEANINGS.get(c, "").strip())
    unknown = sorted(c for c in MEANINGS if c not in CODE_CATEGORY)
    if missing or unknown:
        parts = []
        if missing:
            parts.append("no meaning for: " + ", ".join(missing))
        if unknown:
            parts.append("meaning for unknown code: " + ", ".join(unknown))
        raise MissingMeaningError("; ".join(parts))


def render(cfg: SignalConfig | None = None) -> str:
    """Return the full text of findings.md."""
    _check_meanings()
    cfg = cfg or load_signal_config(None)
    rows = []
    for code in sorted(CODE_CATEGORY, key=lambda c: (CODE_CATEGORY[c], c)):
        cat, level, handling = _policy(code, cfg)
        rows.append(f"| `{code}` | {cat} | {level} | {handling} | {MEANINGS[code]} |")
    return HEADER + "\n".join(rows) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    ap.add_argument("--check", action="store_true", help="fail when the file is out of date")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)
    try:
        text = render()
    except MissingMeaningError as e:
        print(f"gen_findings_doc: {e}", file=sys.stderr)
        return 1
    if args.check:
        current = args.out.read_text(encoding="utf-8") if args.out.is_file() else None
        if current != text:
            print(
                f"{args.out}: out of date; run: uv run python scripts/gen_findings_doc.py",
                file=sys.stderr,
            )
            return 1
        return 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
