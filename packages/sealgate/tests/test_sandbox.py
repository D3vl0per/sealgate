# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from sealgate import sandbox
from sealgate.sandbox import SandboxError, run_worker, sandbox_features
from sealgate.settings import SandboxLimits

pytestmark = pytest.mark.sandbox
KILL_BUDGET_S = 8


def _entry(corpus: Path, cls: str) -> dict[str, Any]:
    manifest = json.loads((corpus / "manifest.json").read_text())
    return next(e for e in manifest["fixtures"] if e["cls"] == cls)


def test_genuine_pdf_parses(corpus: Path) -> None:
    entry = _entry(corpus, "genuine")
    data = (corpus / entry["id"]).read_bytes()
    result = run_worker(data, {"fieldSets": {}}, SandboxLimits())
    assert result["ok"] is True
    assert result["skeleton"]["alg"] == "skeleton-v2"
    assert "textBySet" in result and "objectTokens" in result


def test_garbage_is_parse_error_not_crash() -> None:
    result = run_worker(b"not a pdf", {"fieldSets": {}}, SandboxLimits())
    assert result["ok"] is False and result["error"] == "PARSE_ERROR"


def test_flate_bomb_fails_closed(corpus: Path) -> None:
    entry = _entry(corpus, "flate_bomb")
    data = (corpus / entry["id"]).read_bytes()
    limits = SandboxLimits(timeout_s=10, cpu_s=3, mem_bytes=200 << 20)
    try:
        result = run_worker(data, {"fieldSets": {}}, limits)
    except SandboxError:
        return
    assert result["ok"] is False


def test_timeout_fails_closed(corpus: Path) -> None:
    data = (corpus / _entry(corpus, "genuine")["id"]).read_bytes()
    with pytest.raises(SandboxError, match="timeout"):
        run_worker(data, {"fieldSets": {}}, SandboxLimits(timeout_s=0.05))


def test_output_limit_fails_closed(corpus: Path) -> None:
    data = (corpus / _entry(corpus, "genuine")["id"]).read_bytes()
    with pytest.raises(SandboxError, match="output_limit"):
        run_worker(data, {"fieldSets": {}}, SandboxLimits(max_output_bytes=100))


def test_memory_limit_fails_closed(corpus: Path) -> None:
    data = (corpus / _entry(corpus, "genuine")["id"]).read_bytes()
    with pytest.raises(SandboxError, match=r"exit_|bad_output"):
        run_worker(data, {"fieldSets": {}}, SandboxLimits(mem_bytes=32 << 20))


def test_required_isolation_without_unshare_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    real = shutil.which

    def fake_which(name: str, *args: Any, **kwargs: Any) -> str | None:
        return None if name == "unshare" else real(name, *args, **kwargs)

    monkeypatch.setattr(shutil, "which", fake_which)
    limits = SandboxLimits(network_isolation="required")
    with pytest.raises(SandboxError, match="isolation_unavailable"):
        run_worker(b"%PDF-1.4", {}, limits)
    assert sandbox_features(limits)["networkNamespace"] is False


def test_features_and_isolation_off() -> None:
    off = sandbox_features(SandboxLimits(network_isolation="off"))
    assert off["networkNamespace"] is False and off["stdinInput"] is True
    assert sandbox._net_prefix(SandboxLimits(network_isolation="off")) == []


# --- discriminating tests ---------------------------------------------------------------


def _use_script(monkeypatch: pytest.MonkeyPatch, code: str) -> None:
    monkeypatch.setattr(sandbox, "WORKER_CMD", [sys.executable, "-c", code])


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # a zombie still answers kill(0); check its state
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


class _PidSpy:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.pids: list[int] = []
        real = subprocess.Popen

        def spy(*a: Any, **k: Any) -> Any:
            p = real(*a, **k)
            self.pids.append(p.pid)
            return p

        monkeypatch.setattr(subprocess, "Popen", spy)


def test_bomb_hits_memory_limit_not_wall_clock(corpus: Path) -> None:
    data = (corpus / _entry(corpus, "flate_bomb")["id"]).read_bytes()
    limits = SandboxLimits(timeout_s=60, cpu_s=30, mem_bytes=200 << 20)
    result = run_worker(data, {"fieldSets": {}}, limits)
    assert result["ok"] is False and result["error"] == "PARSE_ERROR"


def test_cpu_limit_kills_by_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    _use_script(monkeypatch, "while True: pass")
    with pytest.raises(SandboxError, match=r"exit_-\d+"):
        run_worker(b"x", {}, SandboxLimits(timeout_s=30, cpu_s=1))


def test_address_space_limit_applied_with_prlimit(monkeypatch: pytest.MonkeyPatch) -> None:
    if not shutil.which("prlimit"):
        pytest.skip("prlimit missing")
    _use_script(
        monkeypatch,
        "import resource,json;print(json.dumps({'as':resource.getrlimit(resource.RLIMIT_AS)[0]}))",
    )
    assert run_worker(b"x", {}, SandboxLimits(mem_bytes=500 << 20))["as"] == 500 << 20


def test_preexec_fallback_without_prlimit(monkeypatch: pytest.MonkeyPatch) -> None:
    real = shutil.which
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: None if n == "prlimit" else real(n, *a, **k))
    _use_script(
        monkeypatch,
        "import resource,json;print(json.dumps({'as':resource.getrlimit(resource.RLIMIT_AS)[0],"
        "'cpu':resource.getrlimit(resource.RLIMIT_CPU)[0]}))",
    )
    out = run_worker(b"x", {}, SandboxLimits(mem_bytes=500 << 20, cpu_s=7))
    assert out == {"as": 500 << 20, "cpu": 7}
    assert sandbox_features(SandboxLimits())["prlimit"] is False


LIMITS_SCRIPT = (
    "import resource as r,json;print(json.dumps({k:r.getrlimit(getattr(r,'RLIMIT_'+k))"
    " for k in ('CORE','FSIZE','NOFILE')}))"
)
EXTRA_LIMITS = {"CORE": [0, 0], "FSIZE": [0, 0], "NOFILE": [64, 64]}


def test_core_fsize_nofile_limits_with_prlimit(monkeypatch: pytest.MonkeyPatch) -> None:
    if not shutil.which("prlimit"):
        pytest.skip("prlimit missing")
    _use_script(monkeypatch, LIMITS_SCRIPT)
    assert run_worker(b"x", {}, SandboxLimits()) == EXTRA_LIMITS


def test_core_fsize_nofile_limits_without_prlimit(monkeypatch: pytest.MonkeyPatch) -> None:
    real = shutil.which
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: None if n == "prlimit" else real(n, *a, **k))
    _use_script(monkeypatch, LIMITS_SCRIPT)
    assert run_worker(b"x", {}, SandboxLimits()) == EXTRA_LIMITS


def test_worker_cannot_write_files(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    target = tmp_path / "out.bin"
    _use_script(
        monkeypatch,
        "import json,os\ntry:\n"
        f"    os.write(os.open({str(target)!r},os.O_WRONLY|os.O_CREAT),b'x'*10)\n"
        "    print(json.dumps({'wrote':True}))\n"
        "except OSError as e:\n    print(json.dumps({'wrote':False,'err':e.errno}))",
    )
    out = run_worker(b"x", {}, SandboxLimits())
    assert out["wrote"] is False
    assert not target.exists() or target.stat().st_size == 0


def test_real_worker_runs_under_the_file_limits(corpus: Path) -> None:
    e = _entry(corpus, "genuine")
    facts = run_worker((corpus / e["id"]).read_bytes(), {"fieldSets": {}}, SandboxLimits())
    assert facts["ok"] is True


def test_child_env_is_path_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SEALGATE_SECRET", "x")
    _use_script(monkeypatch, "import os,json;print(json.dumps({'keys':sorted(os.environ)}))")
    keys = run_worker(b"x", {}, SandboxLimits())["keys"]
    assert "SEALGATE_SECRET" not in keys and set(keys) <= {"PATH", "LC_CTYPE"}


def test_child_killed_and_reaped_after_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    spy = _PidSpy(monkeypatch)
    t0 = time.monotonic()
    _use_script(monkeypatch, "import time;time.sleep(15)")
    with pytest.raises(SandboxError, match="timeout"):
        run_worker(b"x", {}, SandboxLimits(timeout_s=0.5))
    # a child left running would make wait() block for the full sleep
    assert time.monotonic() - t0 < KILL_BUDGET_S
    assert spy.pids and not any(_alive(p) for p in spy.pids)


def test_child_killed_and_reaped_after_output_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    spy = _PidSpy(monkeypatch)
    t0 = time.monotonic()
    _use_script(
        monkeypatch, "import sys,time\nsys.stdout.write('a'*100000);sys.stdout.flush();time.sleep(15)"
    )
    with pytest.raises(SandboxError, match="output_limit"):
        run_worker(b"x", {}, SandboxLimits(timeout_s=20, max_output_bytes=1000))
    # a child left running would make wait() block for the full sleep
    assert time.monotonic() - t0 < KILL_BUDGET_S
    assert spy.pids and not any(_alive(p) for p in spy.pids)


def test_child_killed_on_unexpected_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    spy = _PidSpy(monkeypatch)
    t0 = time.monotonic()
    _use_script(monkeypatch, "import time;time.sleep(15)")

    def boom(*a: Any, **k: Any) -> list[Any]:
        raise OSError("select failed")

    monkeypatch.setattr(sandbox.selectors.DefaultSelector, "select", boom)
    with pytest.raises(SandboxError, match="io_error"):
        run_worker(b"x", {}, SandboxLimits(timeout_s=20))
    # a child left running would make wait() block for the full sleep
    assert time.monotonic() - t0 < KILL_BUDGET_S
    assert spy.pids and not any(_alive(p) for p in spy.pids)


def test_keyboard_interrupt_kills_child(monkeypatch: pytest.MonkeyPatch) -> None:
    spy = _PidSpy(monkeypatch)
    t0 = time.monotonic()
    _use_script(monkeypatch, "import time;time.sleep(15)")

    def interrupt(*a: Any, **k: Any) -> list[Any]:
        raise KeyboardInterrupt

    monkeypatch.setattr(sandbox.selectors.DefaultSelector, "select", interrupt)
    with pytest.raises(KeyboardInterrupt):
        run_worker(b"x", {}, SandboxLimits(timeout_s=20))
    # a child left running would make wait() block for the full sleep
    assert time.monotonic() - t0 < KILL_BUDGET_S
    assert spy.pids and not any(_alive(p) for p in spy.pids)


def test_bad_output(monkeypatch: pytest.MonkeyPatch) -> None:
    _use_script(monkeypatch, "print('not json')")
    with pytest.raises(SandboxError, match="bad_output"):
        run_worker(b"x", {}, SandboxLimits())


def test_non_dict_output(monkeypatch: pytest.MonkeyPatch) -> None:
    _use_script(monkeypatch, "print('[1, 2]')")
    with pytest.raises(SandboxError, match="bad_output"):
        run_worker(b"x", {}, SandboxLimits())


def test_nonzero_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    _use_script(monkeypatch, "import sys;sys.exit(3)")
    with pytest.raises(SandboxError, match="exit_3"):
        run_worker(b"x", {}, SandboxLimits())


@pytest.mark.parametrize("exc", [OSError("nope"), subprocess.SubprocessError("preexec")])
def test_spawn_failed(monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    def fail(*a: Any, **k: Any) -> None:
        raise exc

    monkeypatch.setattr(subprocess, "Popen", fail)
    with pytest.raises(SandboxError, match="spawn_failed"):
        run_worker(b"x", {}, SandboxLimits())


def test_cancel_event_kills_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    procs: list[subprocess.Popen[Any]] = []
    real_popen = subprocess.Popen

    def recording_popen(*a: Any, **kw: Any) -> subprocess.Popen[Any]:
        procs.append(real_popen(*a, **kw))
        return procs[-1]

    monkeypatch.setattr(sandbox, "WORKER_CMD", [sys.executable, "-c", "import time; time.sleep(120)"])
    monkeypatch.setattr(sandbox.subprocess, "Popen", recording_popen)
    cancel = threading.Event()
    timer = threading.Timer(0.3, cancel.set)
    timer.start()
    t0 = time.monotonic()
    with pytest.raises(SandboxError, match="cancelled"):
        run_worker(b"%PDF-1.4\n", {"fieldSets": {}}, SandboxLimits(timeout_s=60), cancel=cancel)
    assert time.monotonic() - t0 < KILL_BUDGET_S
    assert procs and procs[0].poll() is not None


def test_cancel_before_start_never_spawns(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_spawn(*a: Any, **kw: Any) -> None:
        raise AssertionError("spawned")

    monkeypatch.setattr(sandbox.subprocess, "Popen", no_spawn)
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(SandboxError, match="cancelled"):
        run_worker(b"%PDF-1.4\n", {"fieldSets": {}}, SandboxLimits(), cancel=cancel)
