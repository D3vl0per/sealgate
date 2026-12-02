# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Optional observation hook. The core never imports a metrics or tracing library.

An observer sees each timed check and the final verdict. It runs outside the fail-closed
path: an exception in an observer is logged once per observer type (type name only, so no
value can leak) and never changes the verdict.
"""

import copy
import logging
import threading
from collections.abc import Sequence
from typing import Protocol

from sealgate.types import Verdict

log = logging.getLogger("sealgate.observer")
_reported: set[type] = set()
_lock = threading.Lock()


class Observer(Protocol):
    def check_done(self, check: str, start_ns: int, end_ns: int) -> None:
        """One timed check ended. Times are wall-clock nanoseconds since the epoch."""
        ...

    def verdict(self, v: Verdict) -> None:
        """The run ended with this verdict."""
        ...


def _failed(obs: object) -> None:
    kind = type(obs)
    with _lock:
        first = kind not in _reported
        _reported.add(kind)
    if first:
        log.error("observer %s failed; further failures of this type are not logged", kind.__name__)


def notify_check(observers: Sequence[Observer], check: str, start_ns: int, end_ns: int) -> None:
    for obs in observers:
        try:
            obs.check_done(check, start_ns, end_ns)
        except Exception:
            _failed(obs)


def notify_verdict(observers: Sequence[Observer], v: Verdict) -> None:
    for obs in observers:
        try:
            obs.verdict(copy.deepcopy(v))  # a mutating observer must not change the result
        except Exception:
            _failed(obs)
