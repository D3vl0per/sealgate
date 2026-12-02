# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Tests for the repository scripts that back `make lint` (docs drift, license copies)."""

import importlib.util
import shutil
import subprocess
import tomllib
from pathlib import Path
from types import ModuleType

import pytest
from sealgate.signals import CODE_CATEGORY

ROOT = Path(__file__).resolve().parents[3]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gen = _load("gen_findings_doc")
lic = _load("check_license_sync")


def test_findings_doc_is_current() -> None:
    assert (ROOT / "docs" / "findings.md").read_text(encoding="utf-8") == gen.render()


def test_every_code_has_a_row_and_a_meaning() -> None:
    text = gen.render()
    for code in CODE_CATEGORY:
        assert f"| `{code}` |" in text
    assert set(gen.MEANINGS) == set(CODE_CATEGORY)


def test_missing_meaning_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(gen.MEANINGS, "RISK_KEY", "")
    with pytest.raises(gen.MissingMeaningError):
        gen.render()
    monkeypatch.delitem(gen.MEANINGS, "RISK_KEY")
    with pytest.raises(gen.MissingMeaningError):
        gen.render()


def test_unknown_meaning_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(gen.MEANINGS, "NOT_A_CODE", "stale entry")
    with pytest.raises(gen.MissingMeaningError):
        gen.render()


def test_check_mode_detects_drift(tmp_path: Path) -> None:
    out = tmp_path / "findings.md"
    assert gen.main(["--check", "--out", str(out)]) == 1  # missing file counts as drift
    assert gen.main(["--out", str(out)]) == 0
    assert gen.main(["--check", "--out", str(out)]) == 0
    out.write_text(out.read_text(encoding="utf-8") + "edit\n", encoding="utf-8")
    assert gen.main(["--check", "--out", str(out)]) == 1


def _mini_repo(tmp_path: Path) -> Path:
    (tmp_path / "licenses").mkdir()
    (tmp_path / "LICENSE").write_text("a")
    (tmp_path / "NOTICE").write_text("b")
    (tmp_path / "licenses" / "X.txt").write_text("c")
    pkg = tmp_path / "packages" / "p"
    pkg.mkdir(parents=True)
    shutil.copy(tmp_path / "LICENSE", pkg / "LICENSE")
    shutil.copy(tmp_path / "NOTICE", pkg / "NOTICE")
    shutil.copytree(tmp_path / "licenses", pkg / "licenses")
    return tmp_path


def test_license_sync_ok(tmp_path: Path) -> None:
    assert lic.check(_mini_repo(tmp_path)) == []


def test_license_sync_detects_drift_missing_and_extra(tmp_path: Path) -> None:
    root = _mini_repo(tmp_path)
    (root / "packages" / "p" / "NOTICE").write_text("changed")
    (root / "packages" / "p" / "licenses" / "X.txt").unlink()
    (root / "packages" / "p" / "licenses" / "Y.txt").write_text("extra")
    problems = lic.check(root)
    assert any("NOTICE" in p and "differs" in p for p in problems)
    assert any("X.txt" in p and "missing" in p for p in problems)
    assert any("Y.txt" in p and "not in root" in p for p in problems)


def test_license_sync_on_this_repo() -> None:
    assert lic.check(ROOT) == []


# ------------------------------------------------------------------------- SPDX headers

text = _load("check_text")
HEADER = "SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause"


def _git_repo(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(body)
    subprocess.run(["git", "init", "-q", str(root)], check=True)  # noqa: S603, S607
    return root


def test_spdx_header_must_be_exact(tmp_path: Path) -> None:
    root = _git_repo(
        tmp_path,
        {
            "packages/p/good.py": f"# {HEADER}\n",
            "packages/p/mpl_only.py": "# SPDX-License-Identifier: MPL-2.0\n",
            "packages/p/none.py": "x = 1\n",
            "scripts/tool.py": "# SPDX-License-Identifier: MIT\n",
            "packages/p/ui/a.js": f"// {HEADER}\n",
            "packages/p/ui/b.css": "body {}\n",
            "packages/p/ui/c.html": f"<!doctype html>\n<!-- {HEADER} -->\n",
            "packages/p/ui/d.html": "<!doctype html>\n",
        },
    )
    problems = "\n".join(text.check(root))
    for bad in ("mpl_only.py", "none.py", "scripts/tool.py", "b.css", "d.html"):
        assert bad in problems
    for good in ("good.py", "a.js", "c.html"):
        assert good not in problems


def test_invisible_characters_are_refused(tmp_path: Path) -> None:
    head = f"# {HEADER}\n"
    root = _git_repo(
        tmp_path,
        {
            "packages/p/joiner.py": head + 'J = "\u200d"\n',
            "packages/p/escaped.py": head + 'J = "\\u200d"\n',
            "packages/p/data.yaml": "x: \u2060\n",
        },
    )
    problems = "\n".join(text.check(root))
    assert "joiner.py:2" in problems and "data.yaml:1" in problems
    assert "escaped.py" not in problems


def test_spdx_headers_on_this_repo() -> None:
    assert text.check(ROOT) == []


# ------------------------------------------------------------------- package versions


def test_server_pins_the_core_package_version() -> None:
    core = tomllib.loads((ROOT / "packages" / "sealgate" / "pyproject.toml").read_text())["project"]
    server = tomllib.loads((ROOT / "packages" / "sealgate-server" / "pyproject.toml").read_text())
    assert server["project"]["version"] == core["version"]
    assert f"sealgate[integrity]=={core['version']}" in server["project"]["dependencies"]
    assert server["tool"]["uv"]["sources"]["sealgate"] == {"workspace": True}


def test_readme_installs_both_wheels_in_one_command() -> None:
    readme = (ROOT / "README.md").read_text()
    assert (
        "pip install sealgate-<version>-py3-none-any.whl sealgate_server-<version>-py3-none-any.whl" in readme
    )
