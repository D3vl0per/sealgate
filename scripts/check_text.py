# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Repository text checks: no en/em dashes in Markdown, the exact SPDX header in every source file,
no invisible format characters (Unicode category Cf) written literally in code or config.

Source files are tracked ``.py`` files, and ``.js``, ``.css`` and ``.html`` files under
``packages/``. The header must sit in the first 3 lines.
"""

from __future__ import annotations

import subprocess
import sys
import unicodedata
from pathlib import Path

DASHES = (chr(0x2013), chr(0x2014))
SPDX = "SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause"
WEB_SOURCES = (".js", ".css", ".html")
# invisible format characters (zero-width joiners, bidi controls) must be written as escapes
NO_INVISIBLE = (".py", ".js", ".css", ".html", ".yaml", ".yml", ".toml")


def tracked_files(root: Path) -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],  # noqa: S607
        cwd=root,
        check=True,
        capture_output=True,
    ).stdout.decode()
    return [root / p for p in out.split("\0") if p and (root / p).is_file()]


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def check(root: Path) -> list[str]:
    problems: list[str] = []
    for path in tracked_files(root):
        rel = path.relative_to(root)
        if path.suffix == ".md":
            problems += [
                f"{rel}:{n}: en or em dash"
                for n, line in enumerate(_lines(path), 1)
                if any(d in line for d in DASHES)
            ]
        if path.suffix in NO_INVISIBLE:
            problems += [
                f"{rel}:{n}: invisible character; write it as an escape"
                for n, line in enumerate(_lines(path), 1)
                if any(unicodedata.category(c) == "Cf" for c in line)
            ]
        source = path.suffix == ".py" or (path.suffix in WEB_SOURCES and rel.parts[0] == "packages")
        if source and not any(SPDX in line for line in _lines(path)[:3]):
            problems.append(f"{rel}: missing '{SPDX}' in first 3 lines")
    return problems


def main() -> int:
    problems = check(Path(__file__).resolve().parent.parent)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
