# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Check security-insights.yml against the vendored OpenSSF Security Insights schema.

The schema (scripts/data/security-insights-2.2.0.schema.json) is a translation of the official
CUE schema; see security-insights-2.2.0.SOURCE.txt next to it. Besides the schema, this script
checks that every link into this repository points at a file that exists. With --strict it also
fails while the `<owner>` placeholder or the word "placeholder" is still in the file
(use that before publishing).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import jsonschema
import yaml

SCHEMA = Path("scripts/data/security-insights-2.2.0.schema.json")
FILE = Path("security-insights.yml")
PLACEHOLDER = "<owner>"
WORD = "placeholder"
# Links like https://github.com/<owner>/sealgate/blob/main/docs/design.md#anchor
LOCAL_LINK = re.compile(r"^https://github\.com/[^/]+/sealgate/blob/main/([^#\s]+)")


def _strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


def validate(doc: Any, schema: dict[str, Any] | None = None) -> list[str]:
    """Return one message per schema violation, each starting with the path of the value."""
    if schema is None:
        schema = json.loads((Path(__file__).resolve().parent.parent / SCHEMA).read_text(encoding="utf-8"))
    # YAML turns an unquoted 2026-12-02 into a date object. The schema wants the text.
    plain = json.loads(json.dumps(doc, default=str))
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    out = []
    for err in sorted(validator.iter_errors(plain), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in err.absolute_path) or "(root)"
        out.append(f"{where}: {err.message}")
    return out


def check(root: Path, *, strict: bool = False) -> list[str]:
    """Return every problem found in root/security-insights.yml."""
    path = root / FILE
    text = path.read_text(encoding="utf-8")
    doc = yaml.safe_load(text)
    schema = json.loads((root / SCHEMA).read_text(encoding="utf-8"))
    problems = [f"{FILE}: {p}" for p in validate(doc, schema)]
    for s in _strings(doc):
        m = LOCAL_LINK.match(s)
        if m and not (root / m.group(1)).exists():
            problems.append(f"{FILE}: {m.group(1)}: linked file is missing")
    if strict:
        for n, line in enumerate(text.splitlines(), 1):
            if PLACEHOLDER in line and not line.lstrip().startswith("#"):
                problems.append(f"{FILE}:{n}: {PLACEHOLDER} placeholder")
            elif WORD in line.lower():
                problems.append(f"{FILE}:{n}: the word '{WORD}' is still in the file")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true", help=f"fail while {PLACEHOLDER} is still present")
    args = parser.parse_args(argv)
    problems = check(Path(__file__).resolve().parent.parent, strict=args.strict)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
