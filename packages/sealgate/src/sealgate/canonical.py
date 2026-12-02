# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Canonical JSON used for every hashed identity.

Keys sorted, no insignificant whitespace, non-ASCII emitted as-is.
"""

import hashlib
import json
from typing import Any


def dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_json(obj: Any) -> str:
    return sha256_text(dumps(obj))
