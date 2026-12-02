# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Check that each package carries byte-identical copies of the root license files.

The root LICENSE, NOTICE and licenses/* are the source. Every directory under packages/
must hold the same files, so sdists and wheels ship the right text.
"""

from __future__ import annotations

import sys
from pathlib import Path


def _files(base: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for name in ("LICENSE", "NOTICE"):
        if (base / name).is_file():
            out[name] = base / name
    lic = base / "licenses"
    if lic.is_dir():
        out.update({f"licenses/{p.name}": p for p in sorted(lic.iterdir()) if p.is_file()})
    return out


def check(root: Path) -> list[str]:
    """Return one message per missing, extra or differing license copy."""
    source = _files(root)
    problems: list[str] = []
    for pkg in sorted(p for p in (root / "packages").iterdir() if p.is_dir()):
        copies = _files(pkg)
        rel = pkg.relative_to(root)
        for name, src in source.items():
            dst = copies.get(name)
            if dst is None:
                problems.append(f"{rel}/{name}: missing")
            elif dst.read_bytes() != src.read_bytes():
                problems.append(f"{rel}/{name}: differs from root {name}")
        problems += [f"{rel}/{name}: not in root" for name in copies if name not in source]
    return problems


def main() -> int:
    problems = check(Path(__file__).resolve().parent.parent)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
