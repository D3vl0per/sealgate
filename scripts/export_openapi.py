# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Write docs/openapi.json from the server's own routes.

The app is built from a minimal config: no tokens file, no secrets, an empty temporary
templates directory. The interactive docs routes are off in the server, so the schema is
exported here instead.

    uv run python scripts/export_openapi.py            # write docs/openapi.json
    uv run python scripts/export_openapi.py --check    # exit 1 when the file is out of date
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from sealgate_server.app import SERVER_VERSION, create_app
from sealgate_server.config import ServerConfig

DEFAULT_OUT = Path(__file__).resolve().parent.parent / "docs" / "openapi.json"
DESCRIPTION = "Route list of sealgate-server. Request and response details are in docs/api.md."


def build_schema() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        cfg = ServerConfig.model_validate(
            {"auth": {"mode": "none"}, "engine": {"templates_dir": tmp}, "logging": {"access_log": False}}
        )
        schema: dict[str, Any] = create_app(cfg).openapi()
    schema["info"] = {"title": "sealgate-server", "version": SERVER_VERSION, "description": DESCRIPTION}
    return schema


def render() -> str:
    return json.dumps(build_schema(), indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    ap.add_argument("--check", action="store_true", help="exit 1 when the file is out of date")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)
    text = render()
    if args.check:
        current = args.out.read_text(encoding="utf-8") if args.out.is_file() else None
        if current != text:
            print(f"{args.out}: out of date; run: uv run python scripts/export_openapi.py", file=sys.stderr)
            return 1
        return 0
    args.out.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
