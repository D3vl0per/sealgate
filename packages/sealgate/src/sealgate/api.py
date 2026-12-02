# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Public API: the Engine and a one-call verify()."""

import datetime as dt
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sealgate import pipeline
from sealgate.hardening import ProfileKeyError, load_key
from sealgate.inventory import build_inventory
from sealgate.matchers import load_library
from sealgate.observer import Observer
from sealgate.settings import Settings
from sealgate.signals import load_signal_config
from sealgate.templates import TemplateError, TemplateStore
from sealgate.templates.store import validate
from sealgate.types import Expected, RulesSource, Template, Verdict

DEFAULT_SETTINGS = Settings()


@dataclass(frozen=True)
class VerifyResult:
    """A verdict with the rules snapshot the run used.

    Attributes:
        verdict: The verdict.
        template: The matched template (None without a match), taken from ``rules``.
        rules: The templates the run considered; ``verdict["rulesDigest"]`` is their digest.
        facts: Allow-listed structure facts of the parsed document (None when it could not be
            parsed): counts, names, sizes and keyed (HMAC) hashes only, never plain inner hashes.
            Input for ``Engine.build_inventory``; it holds no text or field values.
    """

    verdict: Verdict
    template: Template | None
    rules: list[Template]
    facts: dict[str, Any] | None = None


class Engine:
    """Verifies documents against the store's templates (or inline ones).

    The profile key, matcher library and signal policy are loaded once here. Without
    ``matchers_path`` the store's own library is used. A profile key is required when an
    approved version in the store carries a hardening profile; a missing key fails here.
    The engine holds no mutable state besides the store, so ``verify`` is thread-safe.
    """

    def __init__(
        self,
        store: TemplateStore,
        settings: Settings = DEFAULT_SETTINGS,
        observers: Sequence[Observer] = (),
    ) -> None:
        """Load the profile key, matcher library and signal policy.

        Args:
            store: Template store holding the rules to verify against.
            settings: Engine settings. Defaults use the packaged matcher library and signal policy.
            observers: Called for every timed check and every verdict. Their failures are
                logged once per type and never change a verdict.

        Raises:
            ProfileKeyError: An approved version carries a hardening profile and no readable
                profile key is configured.
            MatcherError: The matcher library cannot be loaded.
            SignalConfigError: The signal policy cannot be loaded.
        """
        self.store = store
        self.settings = settings
        lib = load_library(settings.matchers_path) if settings.matchers_path else store.lib
        key = load_key(settings.profile_key_path) if settings.profile_key_path else None
        if key is None and any(
            v.get("status") == "approved" and v.get("hardening")
            for t in store.list()
            for v in t.get("versions", [])
        ):
            raise ProfileKeyError("a profile key is required: approved versions carry hardening profiles")
        self._cfg = pipeline.RunConfig(
            lib=lib,
            signals=load_signal_config(settings.signals_path),
            limits=settings.sandbox,
            max_bytes=settings.max_bytes,
            key=key,
            observers=tuple(observers),
        )

    def verify(  # noqa: PLR0913 (keyword-only options of the public API)
        self,
        data: bytes,
        *,
        expected: Expected | None = None,
        template_id: str | None = None,
        templates: list[Template] | None = None,
        today: dt.date | None = None,
        cancel: threading.Event | None = None,
    ) -> Verdict:
        """Verify one document.

        Args:
            data: The PDF bytes.
            expected: What the caller expects: its request id and field values to cross-check.
            template_id: Only consider this template id.
            templates: Inline rules that replace the store for this call. They are validated like
                stored ones. The verdict then has ``rulesSource`` ``"inline"``.
            today: Date that anchors date rules. Defaults to the current date.
            cancel: Set it from another thread to stop the parse worker; the run then ends
                with a CHECK_ERROR finding (QUARANTINE).

        Returns:
            The verdict. Errors inside a check become findings, never exceptions.

        Raises:
            TemplateError: Inline templates are invalid.
        """
        return self.verify_detailed(
            data, expected=expected, template_id=template_id, templates=templates, today=today, cancel=cancel
        ).verdict

    def verify_detailed(  # noqa: PLR0913 (keyword-only options of the public API)
        self,
        data: bytes,
        *,
        expected: Expected | None = None,
        template_id: str | None = None,
        templates: list[Template] | None = None,
        today: dt.date | None = None,
        cancel: threading.Event | None = None,
    ) -> VerifyResult:
        """Like ``verify``; also returns the matched template and the rules from the same snapshot.

        Use it when something must be consistent with the verdict, such as an attestation:
        the store may change while a run is in progress, so reading it again afterwards could
        give another version.

        Raises:
            TemplateError: Inline templates are invalid.
        """
        source: RulesSource
        if templates is None:
            source, rules = "store", self.store.list()
        else:
            source, rules = "inline", [validate(t, self._cfg.lib) for t in templates]
        considered = [t for t in rules if not template_id or t["id"] == template_id]
        req = pipeline.Request(
            templates=considered,
            rules_source=source,
            expected=expected or {},
            template_id=template_id,
            today=today,
            cancel=cancel,
        )
        verdict, matched, facts = pipeline.run_detailed(data, self._cfg, req)
        return VerifyResult(verdict=verdict, template=matched, rules=considered, facts=facts)

    @property
    def can_inventory(self) -> bool:
        """True when a profile key is loaded, so ``build_inventory`` works."""
        return self._cfg.key is not None

    def build_inventory(self, result: VerifyResult) -> dict[str, Any]:
        """The CycloneDX 1.6 inventory of a verified document (structure only, keyed hashes).

        Args:
            result: From ``verify_detailed``; no second parse is run.

        Raises:
            ProfileKeyError: The engine has no profile key (inner hashes are keyed with it).
        """
        if self._cfg.key is None:
            raise ProfileKeyError("an inventory needs a profile key")
        return build_inventory(result.facts, result.verdict)


def verify(  # noqa: PLR0913 (keyword-only options of the public API)
    data: bytes,
    templates_dir: Path | str,
    *,
    settings: Settings = DEFAULT_SETTINGS,
    expected: Expected | None = None,
    template_id: str | None = None,
    today: dt.date | None = None,
) -> Verdict:
    """Verify one document against the templates in a directory.

    Builds an Engine for the call. Use an Engine directly when verifying many documents.

    Args:
        data: The PDF bytes.
        templates_dir: Directory of template files.
        settings: Engine settings.
        expected: What the caller expects: its request id and field values to cross-check.
        template_id: Only consider this template id.
        today: Date that anchors date rules. Defaults to the current date.

    Returns:
        The verdict.

    Raises:
        TemplateError: The directory is missing or a template is invalid.
        ProfileKeyError: A profile key is needed and not readable.
    """
    root = Path(templates_dir)
    if not root.is_dir():
        raise TemplateError("templates directory not found")
    lib = load_library(settings.matchers_path)
    engine = Engine(TemplateStore(root, lib), settings)
    return engine.verify(data, expected=expected, template_id=template_id, today=today)
