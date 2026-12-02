# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Runs the parse worker in a resource-limited child process.

- input on stdin: one JSON request line, then the PDF bytes. No PDF is written to disk.
- limits via ``prlimit`` (address space, CPU, no core dumps, no file writes, at most 64 open
  files), with ``setrlimit`` in the child as a fallback. The worker writes no files.
- no network: the child runs in its own network namespace when the host allows it.
- wall-clock timeout covering writing, parsing and reading.
- output cap enforced while reading, so the parent never buffers unbounded output.
- stderr is discarded: parser messages may contain document values.

Any failure here is a SandboxError. Callers map it to a fail-closed finding.
"""

from __future__ import annotations

import contextlib
import functools
import json
import os
import resource
import selectors
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

from .settings import SandboxLimits

WORKER_CMD = [sys.executable, "-I", "-m", "sealgate.worker"]


class SandboxError(Exception):
    """Timeout, crash, output over budget or unavailable isolation."""


@functools.lru_cache(maxsize=8)
def _probe_net_prefix(unshare: str) -> tuple[str, ...]:
    for prefix in ([unshare, "--net"], [unshare, "--net", "--map-root-user"]):
        try:
            if subprocess.run([*prefix, "true"], capture_output=True, timeout=5, check=False).returncode == 0:  # noqa: S603
                return tuple(prefix)
        except (OSError, subprocess.SubprocessError):
            pass
    return ()


def _net_prefix(limits: SandboxLimits) -> list[str]:
    if limits.network_isolation == "off":
        return []
    unshare = shutil.which("unshare")
    prefix = list(_probe_net_prefix(unshare)) if unshare else []
    if not prefix and limits.network_isolation == "required":
        raise SandboxError("isolation_unavailable")
    return prefix


def sandbox_features(limits: SandboxLimits) -> dict[str, bool]:
    """Which protections a run with these limits gets."""
    unshare = shutil.which("unshare")
    net = limits.network_isolation != "off" and bool(unshare and _probe_net_prefix(unshare))
    return {"prlimit": bool(shutil.which("prlimit")), "networkNamespace": net, "stdinInput": True}


MAX_OPEN_FILES = 64
# (resource, prlimit option, value): no core dumps (they would hold document bytes), no file
# writes, few descriptors. Address space and CPU come from SandboxLimits.
_FIXED_LIMITS = (
    (resource.RLIMIT_CORE, "--core", 0),
    (resource.RLIMIT_FSIZE, "--fsize", 0),
    (resource.RLIMIT_NOFILE, "--nofile", MAX_OPEN_FILES),
)


def _prlimit_args(limits: SandboxLimits) -> list[str]:
    fixed = [f"{opt}={value}" for _, opt, value in _FIXED_LIMITS]
    return [f"--as={limits.mem_bytes}", f"--cpu={limits.cpu_s}:{limits.cpu_s + 1}", *fixed]


def _rlimits(mem_bytes: int, cpu_s: int) -> Callable[[], None]:
    def apply() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s + 1))
        for res, _, value in _FIXED_LIMITS:
            resource.setrlimit(res, (value, value))

    return apply


def _reap(proc: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(OSError):
        proc.kill()
    proc.wait()


def run_worker(  # noqa: PLR0912, PLR0915
    pdf: bytes,
    request: dict[str, Any],
    limits: SandboxLimits,
    cancel: threading.Event | None = None,
) -> dict[str, Any]:
    """Parse ``pdf`` in the sandboxed worker and return its facts.

    ``cancel``, when given, is polled while the worker runs: once set, the child is killed
    and reaped and ``SandboxError("cancelled")`` is raised.
    """
    if cancel is not None and cancel.is_set():
        raise SandboxError("cancelled")
    payload = json.dumps(request).encode("utf-8") + b"\n" + bytes(pdf)
    net = _net_prefix(limits)
    cmd = list(WORKER_CMD)
    preexec = None
    prlimit = shutil.which("prlimit")
    if prlimit:
        cmd = [prlimit, *_prlimit_args(limits), "--", *cmd]
    else:
        preexec = _rlimits(limits.mem_bytes, limits.cpu_s)
    cmd = net + cmd
    env = {"PATH": os.environ.get("PATH", "")}
    deadline = time.monotonic() + limits.timeout_s
    try:
        proc = subprocess.Popen(  # noqa: S603
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            preexec_fn=preexec,  # noqa: PLW1509 (fallback only, when prlimit is missing)
            close_fds=True,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise SandboxError("spawn_failed") from e
    stdin, stdout = proc.stdin, proc.stdout
    if stdin is None or stdout is None:
        _reap(proc)
        raise SandboxError("spawn_failed")

    def feed() -> None:
        try:
            stdin.write(payload)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                stdin.close()

    threading.Thread(target=feed, daemon=True).start()
    chunks: list[bytes] = []
    size = 0
    poll_s = 0.5 if cancel is None else 0.05
    sel = selectors.DefaultSelector()
    sel.register(stdout, selectors.EVENT_READ)
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise SandboxError("timeout")
            if cancel is not None and cancel.is_set():
                raise SandboxError("cancelled")
            if not sel.select(timeout=min(left, poll_s)):
                if proc.poll() is not None and not sel.select(timeout=0):
                    break
                continue
            block = os.read(stdout.fileno(), 1 << 16)
            if not block:
                break
            size += len(block)
            if size > limits.max_output_bytes:
                raise SandboxError("output_limit")
            chunks.append(block)
        try:
            proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise SandboxError("timeout") from None
    except SandboxError:
        _reap(proc)
        raise
    except OSError as e:
        _reap(proc)
        raise SandboxError("io_error") from e
    except BaseException:
        _reap(proc)
        raise
    finally:
        sel.close()
        stdout.close()
    if proc.returncode != 0:
        # negative: killed by a signal (SIGKILL or SIGXCPU from the limits)
        raise SandboxError(f"exit_{proc.returncode}")
    try:
        result = json.loads(b"".join(chunks).decode("utf-8"))
    except ValueError as e:
        raise SandboxError("bad_output") from e
    if not isinstance(result, dict):
        raise SandboxError("bad_output")
    return result
