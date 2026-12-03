# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""YAML template store.

Files are `<id>.yaml` under one root (`.json` files are read too, YAML is a superset).
Writes go to `<id>.yaml.tmp`, are fsynced and renamed into place, serialised by a lock.
Ids are restricted so a template id can never name a path outside the root.
"""

import copy
import math
import os
import re
import threading
from pathlib import Path
from typing import Any, cast

import yaml

from sealgate.canonical import sha256_json
from sealgate.matchers import MatcherError, MatcherLibrary, validate_template
from sealgate.templates.approval import TemplateError, approval_digest
from sealgate.types import Template, Version

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
STATUSES = ("pending", "approved")
LIST_KEYS = ("allowedRawKeywords", "allowedRiskPaths", "versions", "fields")
STRING_LIST_KEYS = ("allowedRawKeywords", "allowedRiskPaths")
BOOL_KEYS = ("fieldChecks", "allowEncrypted", "pinSignerCerts")
RECT_LEN = 4  # [x, y, w, h]


def check_id(tid: object) -> str:
    """Return ``tid`` if it is a valid template id, else raise TemplateError.

    Ids are 2 to 63 characters of ``a-z``, ``0-9`` and ``-``, starting with a letter or digit.
    """
    if not isinstance(tid, str) or not ID_RE.fullmatch(tid):
        raise TemplateError("invalid template id")
    return tid


def _check_versions(tpl: dict[str, Any], tid: str) -> None:
    seen: set[str] = set()
    for v in tpl.get("versions", []):
        if not isinstance(v, dict) or not isinstance(v.get("id"), str):
            raise TemplateError(f"{tid}: version must be a mapping with an id")
        if v["id"] in seen:
            raise TemplateError(f"{tid}: duplicate version id {v['id']}")
        seen.add(v["id"])
        if v.get("status") == "approved":
            ap = v.get("approval")
            if not isinstance(ap, dict):
                raise TemplateError(f"approval digest mismatch: {tid}/{v['id']}")
            try:
                ok = ap.get("digest") == approval_digest(cast(Template, tpl), cast(Version, v))
            except (TypeError, ValueError):
                raise TemplateError(f"{tid}/{v['id']}: values must be plain JSON types") from None
            if not ok:
                raise TemplateError(f"approval digest mismatch: {tid}/{v['id']}")
        elif v.get("status") != "pending":
            raise TemplateError(f"unknown status in {tid}/{v['id']}")


def _is_number(x: object) -> bool:
    """A number that converts to a finite float (an int too large for a float is refused)."""
    if not isinstance(x, (int, float)) or isinstance(x, bool):
        return False
    try:
        return math.isfinite(x)
    except OverflowError:
        return False


def _check_fields(fields: list[Any], tid: str) -> None:
    """Every field has a unique non-empty name and a rect of four finite numbers with w, h > 0."""
    seen: set[str] = set()
    for f in fields:
        if not isinstance(f, dict):
            raise TemplateError(f"{tid}: field entry must be a mapping")
        name = f.get("name")
        if not isinstance(name, str) or not name:
            raise TemplateError(f"{tid}: field name must be a non-empty string")
        if name in seen:
            raise TemplateError(f"{tid}: duplicate field name {name}")
        seen.add(name)
        rect = f.get("rect")
        if not (isinstance(rect, list) and len(rect) == RECT_LEN and all(_is_number(x) for x in rect)):
            raise TemplateError(f"{tid}: field {name}: rect must be four finite numbers [x, y, w, h]")
        _, _, width, height = rect
        if width <= 0 or height <= 0:
            raise TemplateError(f"{tid}: field {name}: rect width and height must be positive")


def _check_policy_types(tpl: dict[str, Any], tid: str) -> None:
    for k in LIST_KEYS:
        if k in tpl and not isinstance(tpl[k], list):
            raise TemplateError(f"{tid}: '{k}' must be a list")
    for k in STRING_LIST_KEYS:
        if not all(isinstance(x, str) for x in tpl.get(k, [])):
            raise TemplateError(f"{tid}: '{k}' must be a list of strings")
    for k in BOOL_KEYS:
        if k in tpl and not isinstance(tpl[k], bool):
            raise TemplateError(f"{tid}: '{k}' must be true or false")


def validate(tpl: object, lib: MatcherLibrary) -> Template:
    """Structure, matcher rules and approval digests. Raises TemplateError only."""
    if not isinstance(tpl, dict):
        raise TemplateError("template must be a mapping")
    tid = check_id(tpl.get("id"))
    _check_policy_types(tpl, tid)
    _check_fields(tpl.get("fields", []), tid)
    try:
        validate_template(cast(Template, tpl), lib)
    except MatcherError as e:
        raise TemplateError(f"{tid}: {e}") from None
    _check_versions(tpl, tid)
    try:
        sha256_json(tpl)
    except (TypeError, ValueError):
        raise TemplateError(f"{tid}: values must be plain JSON types") from None
    return cast(Template, tpl)


def load_template(path: Path, lib: MatcherLibrary) -> Template:
    """Read and validate one template file (YAML or JSON).

    Raises:
        TemplateError: Unreadable file, invalid YAML, bad rules or a digest mismatch.
    """
    try:
        text = Path(path).read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise TemplateError(f"cannot read template: {type(e).__name__}") from None
    try:
        data: Any = yaml.safe_load(text)
    except yaml.YAMLError:
        raise TemplateError("template is not valid YAML") from None
    return validate(data, lib)


def dump(tpl: Template) -> str:
    """Serialise a template to YAML text, keeping key order."""
    return yaml.safe_dump(tpl, sort_keys=False, allow_unicode=True)


class TemplateStore:
    """Templates as ``<id>.yaml`` files under one directory, validated on load.

    Writes are atomic and serialised by a lock. Reads return deep copies.
    """

    def __init__(self, root: Path, lib: MatcherLibrary) -> None:
        """Open the directory (created when missing) and load every template.

        Args:
            root: Directory that holds the template files.
            lib: Matcher library used to validate rules.

        Raises:
            TemplateError: A file is invalid, its name does not match its id, or an id repeats.
        """
        self.root = Path(root)
        self.lib = lib
        self._lock = threading.Lock()
        self._cache: dict[str, Template] = {}
        self.root.mkdir(parents=True, exist_ok=True)
        self.reload()

    def _path(self, tid: str) -> Path:
        return self.root / f"{check_id(tid)}.yaml"

    def reload(self) -> None:
        """Re-read all files. On any error the previous contents stay."""
        found: dict[str, Template] = {}
        files = sorted([*self.root.glob("*.yaml"), *self.root.glob("*.json")])
        for p in files:
            tpl = load_template(p, self.lib)
            if p.stem != tpl.get("id"):
                raise TemplateError(f"file name does not match template id: {p.name}")
            if tpl["id"] in found:
                raise TemplateError(f"duplicate template id: {tpl['id']}")
            found[tpl["id"]] = tpl
        with self._lock:
            self._cache = found

    def refresh(self, id: str) -> None:
        """Re-read one template's file into the cache (``<id>.yaml``, else ``<id>.json``).

        A missing file drops the template from the cache. A file that does not validate,
        or whose id differs from its name, is dropped too (fail closed) and reported.

        Raises:
            TemplateError: Invalid id, or the file is invalid.
        """
        path = self._path(id)
        if not path.exists():
            path = self.root / f"{id}.json"
        if not path.exists():
            with self._lock:
                self._cache.pop(id, None)
            return
        try:
            tpl = load_template(path, self.lib)
            if tpl.get("id") != id:
                raise TemplateError(f"file name does not match template id: {path.name}")
        except TemplateError:
            with self._lock:
                self._cache.pop(id, None)
            raise
        with self._lock:
            self._cache[id] = tpl

    def list(self) -> list[Template]:
        """All templates, sorted by id."""
        with self._lock:
            return [copy.deepcopy(t) for _, t in sorted(self._cache.items())]

    def get(self, id: str) -> Template:
        """One template by id. Raises TemplateError when it does not exist."""
        check_id(id)
        with self._lock:
            tpl = self._cache.get(id)
            if tpl is None:
                raise TemplateError(f"no such template: {id}")
            return copy.deepcopy(tpl)

    def put(self, tpl: Template) -> None:
        """Validate and write a template atomically (create or replace)."""
        tpl = copy.deepcopy(tpl)
        validate(tpl, self.lib)
        path = self._path(tpl["id"])
        tmp = path.with_name(path.name + ".tmp")
        text = dump(tpl)
        with self._lock:
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(text)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, path)
                self._fsync_dir()
                # a template that came from <id>.json now lives in <id>.yaml only
                self.root.joinpath(f"{tpl['id']}.json").unlink(missing_ok=True)
            except OSError as e:
                tmp.unlink(missing_ok=True)
                raise TemplateError(f"cannot write template: {type(e).__name__}") from e
            self._cache[tpl["id"]] = tpl

    def _fsync_dir(self) -> None:
        fd = os.open(self.root, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def delete(self, id: str) -> None:
        """Remove a template. Raises TemplateError when it does not exist."""
        with self._lock:
            if id not in self._cache:
                raise TemplateError(f"no such template: {id}")
            self._path(id).unlink(missing_ok=True)
            self.root.joinpath(f"{id}.json").unlink(missing_ok=True)
            del self._cache[id]
