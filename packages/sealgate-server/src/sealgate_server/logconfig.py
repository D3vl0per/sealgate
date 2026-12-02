# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Logging setup from the ``logging`` config section, for sealgate and uvicorn alike.

Records go to stderr as JSON lines or plain text. An exception is shown by its type name
only: exception messages and tracebacks can quote request data, so they are never written.
The access log (``sealgate_server.access``) is switched by ``logging.access_log`` alone, not by
the level. uvicorn's own access log stays off: it would print raw paths with query strings.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
from typing import Any

from sealgate_server.config import LoggingSection

ACCESS_LOGGER = "sealgate_server.access"
# fields the access log passes with ``extra=``; JSON lines carry them as top-level keys
ACCESS_FIELDS = ("method", "route", "status", "durationMs", "token", "requestId")


def _exc_name(exc_info: object) -> str | None:
    if isinstance(exc_info, tuple) and exc_info and isinstance(exc_info[0], type):
        return exc_info[0].__name__
    return None


class JsonFormatter(logging.Formatter):
    """One JSON object per line: time, level, logger, message and the access fields."""

    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "time": dt.datetime.fromtimestamp(record.created, dt.UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in ACCESS_FIELDS:
            if hasattr(record, key):
                out[key] = getattr(record, key)
        name = _exc_name(record.exc_info)
        if name is not None:
            out["exception"] = name
        return json.dumps(out, separators=(",", ":"))


class TextFormatter(logging.Formatter):
    """``time level logger: message``; an exception adds its type name, never its text."""

    def __init__(self) -> None:
        super().__init__("%(asctime)s %(levelname)s %(name)s: %(message)s")

    def format(self, record: logging.LogRecord) -> str:
        saved = record.exc_info, record.exc_text, record.stack_info
        record.exc_info = record.exc_text = record.stack_info = None
        try:
            line = super().format(record)
        finally:
            name = _exc_name(saved[0])
            record.exc_info, record.exc_text, record.stack_info = saved
        return f"{line} [{name}]" if name else line


def logging_config(section: LoggingSection) -> dict[str, Any]:
    """A ``logging.config.dictConfig`` mapping; also passed to uvicorn as ``log_config``."""
    level = section.level.upper()
    formatter = "json" if section.format == "json" else "text"
    stderr = {"class": "logging.StreamHandler", "stream": "ext://sys.stderr", "formatter": formatter}
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "json": {"()": JsonFormatter},
            "text": {"()": TextFormatter},
        },
        "handlers": {"stderr": stderr},
        "loggers": {
            "sealgate": {"level": level},
            "sealgate_server": {"level": level},
            ACCESS_LOGGER: {
                "level": "INFO" if section.access_log else "CRITICAL",
                "handlers": ["stderr"] if section.access_log else [],
                "propagate": False,
            },
            "uvicorn": {"level": level},
            "uvicorn.error": {"level": level},
            "uvicorn.access": {"handlers": [], "propagate": False},
        },
        "root": {"level": level, "handlers": ["stderr"]},
    }
