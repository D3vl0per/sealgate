# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""The ``sealgate`` command line.

Exit codes: 0 PASS, 10 QUARANTINE, 20 REJECT, 2 usage or config error. Output holds structure
only (field names, hashes, counts, ids), never field values or document text. An unexpected
exception exits 2 with its type name on stderr and never prints a verdict.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as dt
import hashlib
import json
import os
import secrets
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from sealgate.api import Engine
from sealgate.attest import AttestationError, attest, verify_envelope
from sealgate.canonical import sha256_json
from sealgate.checks.intake import eof_positions
from sealgate.checks.rawscan import RAW_TOKEN
from sealgate.checks.similarity import tlsh_hash
from sealgate.hardening import ProfileKeyError
from sealgate.hardening.facts import reference_glyphs
from sealgate.hardening.profile import (
    FEW_SAMPLES_WARNING,
    LAYOUT_WARNING,
    MIN_PIN_SAMPLES,
    NO_REFERENCE_WARNING,
    profile_status,
    profile_version,
    unbounded_layout,
    unverified_fonts,
)
from sealgate.integrity import IntegrityError, SigningKey, VerifyKey, signed_keyid, verify_response
from sealgate.matchers import MatcherError, load_library
from sealgate.sandbox import SandboxError, run_worker
from sealgate.settings import Settings, SettingsError, load_settings
from sealgate.signals import SignalConfigError, summarize
from sealgate.templates import (
    LearnError,
    TemplateError,
    TemplateStore,
    approve,
    learn,
    load_template,
    refresh_summary,
)
from sealgate.templates.induce import InduceError, induce
from sealgate.templates.store import dump
from sealgate.tools.evaluate import cases_from_dir, evaluate, render_markdown
from sealgate.tools.mutate import MUTATIONS, run_mutations

EXIT = {"PASS": 0, "QUARANTINE": 10, "REJECT": 20}
USAGE = 2
KEY_BYTES = 32
DEFAULT_KID = "sealgate-2026-1"

# Errors whose messages are written by sealgate and never carry document content.
_KNOWN = (TemplateError, ProfileKeyError, LearnError, SettingsError, MatcherError, SignalConfigError)


class CliError(Exception):
    """A usage or config error with a message that is safe to print."""


def _settings(args: argparse.Namespace) -> Settings:
    s = load_settings(args.config) if getattr(args, "config", None) else Settings()
    key = getattr(args, "profile_key", None)
    if key:
        s = dataclasses.replace(s, profile_key_path=Path(key))
    return s


def _templates_dir(args: argparse.Namespace, settings: Settings) -> Path:
    d = getattr(args, "templates", None) or settings.templates_dir
    if not d:
        raise CliError("no templates directory: pass --templates or set engine.templates_dir in --config")
    return Path(d)


def _store(args: argparse.Namespace, settings: Settings, *, must_exist: bool = True) -> TemplateStore:
    root = _templates_dir(args, settings)
    if must_exist and not root.is_dir():
        raise CliError("templates directory not found")
    return TemplateStore(root, load_library(settings.matchers_path))


def _engine(args: argparse.Namespace) -> Engine:
    settings = _settings(args)
    store = _store(args, settings)
    if not store.list():
        raise CliError("no templates in the templates directory")
    return Engine(store, settings)


def _read(path: str) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as e:
        raise CliError(f"cannot read {path}: {e.strerror}") from None


def _emit(obj: object) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=1))


def _date(text: str) -> dt.date:
    try:
        return dt.date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError("expected YYYY-MM-DD") from None


def cmd_verify(args: argparse.Namespace) -> int:
    data = _read(args.file)
    expected: Any = None
    if args.expected:
        try:
            expected = json.loads(_read(args.expected))
        except ValueError:
            raise CliError("expected file is not valid JSON") from None
        if not isinstance(expected, dict):
            raise CliError("expected file must be a JSON object")
    attest_key = _attest_key(args)
    engine = _engine(args)
    options: dict[str, Any] = {"expected": expected, "template_id": args.template, "today": args.today}
    envelope: dict[str, Any] | None = None
    if attest_key is None:
        verdict = engine.verify(data, **options)
    else:  # the matched template comes from the run's own snapshot
        result = engine.verify_detailed(data, **options)
        verdict, envelope = result.verdict, attest(result, attest_key)
    status = verdict["status"]
    if status not in EXIT:
        raise CliError("engine returned no verdict")
    if envelope is not None:
        _create(args.attest_out, (json.dumps(envelope, indent=1) + "\n").encode(), 0o644)
    print(json.dumps(verdict, ensure_ascii=False, indent=None if args.jsonl else 1))
    return EXIT[status]


def _attest_key(args: argparse.Namespace) -> SigningKey | None:
    """The attestation signing key, checked before any work (both flags or neither)."""
    if bool(args.attest_key) != bool(args.attest_out):
        raise CliError("--attest-key and --attest-out go together")
    if not args.attest_key:
        return None
    if os.path.lexists(args.attest_out):
        raise CliError(f"{args.attest_out} already exists; not overwriting")
    try:
        return SigningKey.ed25519_pem(args.attest_kid, _read(args.attest_key))
    except ValueError as e:
        raise CliError(f"--attest-key: {e}") from None


def cmd_inventory(args: argparse.Namespace) -> int:
    """Print the CycloneDX inventory of a PDF (templates are optional: they only add the match)."""
    data = _read(args.file)
    settings = _settings(args)
    if not settings.profile_key_path:
        raise CliError("an inventory needs a profile key: pass --profile-key or set it in --config")
    directory = getattr(args, "templates", None) or settings.templates_dir
    if directory and not Path(directory).is_dir():
        raise CliError("templates directory not found")
    with contextlib.ExitStack() as stack:
        # without templates, an empty temporary store: nothing is created in the working directory
        root = Path(directory) if directory else Path(stack.enter_context(tempfile.TemporaryDirectory()))
        engine = Engine(TemplateStore(root, load_library(settings.matchers_path)), settings)
        _emit(engine.build_inventory(engine.verify_detailed(data, today=args.today)))
    return 0


def cmd_skeleton(args: argparse.Namespace) -> int:
    data = _read(args.file)
    settings = _settings(args)
    out: dict[str, Any] = {"skeletonSha256": None, "tlsh": tlsh_hash(data)}
    try:
        facts = run_worker(data, {"fields": []}, settings.sandbox)
    except SandboxError as e:
        out["error"] = str(e)
        _emit(out)
        return USAGE
    if not facts.get("ok"):
        out["error"] = facts.get("error")
        _emit(out)
        return USAGE
    out["skeletonSha256"] = sha256_json(facts["skeleton"])
    out["riskPaths"] = facts["riskPaths"]
    out["eofCount"] = len(eof_positions(data))
    out["rawKeywords"] = sorted({m.group(1).decode() for m in RAW_TOKEN.finditer(data)})
    if args.full:
        out["skeleton"] = facts["skeleton"]
    _emit(out)
    return 0


def _samples(directory: str) -> list[bytes]:
    root = Path(directory)
    if not root.is_dir():
        raise CliError("sample directory not found")
    return [p.read_bytes() for p in sorted(root.rglob("*.pdf")) if p.is_file()]


def cmd_induce(args: argparse.Namespace) -> int:
    settings = _settings(args)
    res = induce(
        _samples(args.dir),
        template_id=args.id,
        lib=load_library(settings.matchers_path),
        limits=settings.sandbox,
        largest_group=args.largest_group,
    )
    text = dump(res["template"])
    if args.out:
        try:
            Path(args.out).write_text(text, encoding="utf-8")
        except OSError as e:
            raise CliError(f"cannot write {args.out}: {e.strerror}") from None
        _emit({"template": args.id, "out": args.out, "groups": res["groups"], "fields": res["report"]})
    else:
        sys.stdout.write(text)
    return 0


def _reference_fonts(specs: Sequence[str] | None) -> dict[str, Any]:
    refs: dict[str, Any] = {}
    for spec in specs or []:
        fam, sep, path = spec.partition("=")
        if not sep or not fam or not path:
            raise CliError("--reference-font expects FAMILY=PATH")
        refs["/" + fam.lstrip("/")] = reference_glyphs(path)
    return refs


def cmd_learn(args: argparse.Namespace) -> int:
    settings = _settings(args)
    store = _store(args, settings, must_exist=False)
    existing = next((t for t in store.list() if t["id"] == args.id), None)
    res = learn(
        _samples(args.dir),
        template=existing,
        template_id=args.id,
        settings=settings,
        reference_fonts=_reference_fonts(args.reference_font),
        harden=not args.no_hardening,
        refresh=args.refresh,
        pin_signer_certs=True if args.pin_signer_certs else None,
    )
    store.put(res["template"])
    _emit(
        {
            "template": args.id,
            "added": res["added_candidates"],
            "skipped": res["skipped"],
            "fields": res["report"],
            "warnings": res.get("warnings", []),
        }
    )
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    store = _store(args, _settings(args))
    tpl = store.get(args.id)
    summary = refresh_summary(tpl, args.candidate)
    if summary is not None and summary["loosens"] and not args.accept_loosening:
        _emit({"approved": None, "refresh": summary})  # the diff, before anything is approved
        raise CliError(
            f"the refresh loosens {summary['loosens']} budget(s): review it, then pass --accept-loosening"
        )
    version = approve(tpl, args.candidate, args.as_id, args.by, accept_loosening=args.accept_loosening)
    store.put(tpl)
    out: dict[str, Any] = {
        "approved": version["id"],
        "by": version["approval"]["by"],
        "at": version["approval"]["at"],
    }
    if summary is not None:
        out["refresh"] = summary  # the version removed and what the profile changes
    _emit(out)
    return 0


def cmd_templates_check(args: argparse.Namespace) -> int:
    """List each template version with its profile version and what it needs. Exit 1 when a
    version must be learned again, needs a newer sealgate, or a template does not load."""
    root = Path(args.dir)
    if not root.is_dir():
        raise CliError("templates directory not found")
    lib = load_library(_settings(args).matchers_path)
    out: list[dict[str, Any]] = []
    action = False
    for path in sorted([*root.glob("*.yaml"), *root.glob("*.json")]):
        try:
            tpl = load_template(path, lib)
        except TemplateError as e:
            out.append({"file": path.name, "error": str(e)})
            action = True
            continue
        rows = []
        for v in tpl.get("versions", []):
            prof = v.get("hardening")
            status = profile_status(prof)
            notes = [FEW_SAMPLES_WARNING] if prof and prof.get("samples", 3) < MIN_PIN_SAMPLES else []
            notes += [NO_REFERENCE_WARNING.format(fam) for fam in unverified_fonts(prof)]
            notes += [LAYOUT_WARNING.format(fam, ts) for fam, ts in unbounded_layout(prof)]
            action = action or status in ("learn again", "upgrade sealgate")
            rows.append(
                {
                    "id": v["id"],
                    "status": v["status"],
                    "profileVersion": profile_version(prof) if prof else None,
                    "learnedWith": (prof or {}).get("learnedWith"),
                    "profile": status,
                    **({"warning": "; ".join(notes)} if notes else {}),
                }
            )
        out.append({"id": tpl["id"], "versions": rows})
    _emit({"templates": out, "needsAction": action})
    return 1 if action else 0


def cmd_mutate(args: argparse.Namespace) -> int:
    base = _read(args.file)
    names = [n for n in args.only.split(",") if n] if args.only else None
    out = Path(args.out)
    try:
        run = run_mutations(base, names)
    except KeyError as e:
        raise CliError(str(e.args[0])) from None
    except ValueError as e:
        raise CliError(str(e)) from None
    if not run.variants:
        raise CliError("no mutation could be applied to this input")
    out.mkdir(parents=True, exist_ok=True)
    for name, data in run.variants:
        (out / f"{name}.pdf").write_bytes(data)
    # what each variant must give, for `sealgate eval` against a template learned from the base
    fixtures = [
        {
            "id": f"{n}.pdf",
            "cls": "genuine" if MUTATIONS[n].status == "PASS" else "mutation",
            "expect_status": MUTATIONS[n].status,
            "expect_codes": list(MUTATIONS[n].codes),
        }
        for n, _ in run.variants
    ]
    (out / "manifest.json").write_text(json.dumps({"fixtures": fixtures}, indent=1) + "\n")
    _emit(
        {
            "written": [f"{n}.pdf" for n, _ in run.variants],
            "skipped": [{"name": s.name, "reason": s.reason} for s in run.skipped],
            "dir": str(out),
        }
    )
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    engine = _engine(args)
    root = Path(args.dir)
    if not root.is_dir():
        raise CliError("evaluation directory not found")
    try:
        cases = cases_from_dir(root)
    except ValueError as e:
        raise CliError(f"cannot read evaluation set: {e}") from None
    report = evaluate(engine, cases, today=args.today)
    if args.format == "md":
        sys.stdout.write(render_markdown(report))
    else:
        _emit(report)
    return 0


def cmd_signals(args: argparse.Namespace) -> int:
    verdicts: list[Any] = []
    if args.file:
        try:
            fh = open(args.file, encoding="utf-8")  # noqa: SIM115 (closed below)
        except OSError as e:
            raise CliError(f"cannot read {args.file}: {e.strerror}") from None
    else:
        fh = sys.stdin
    try:
        for n, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except ValueError:
                raise CliError(f"line {n}: not valid JSON") from None
            if not isinstance(item, dict):
                raise CliError(f"line {n}: not a JSON object")
            verdicts.append(item)
    finally:
        if fh is not sys.stdin:
            fh.close()
    out = summarize(verdicts, window=args.window, warn_threshold=args.warn_threshold)
    _emit(out)
    return EXIT["QUARANTINE"] if out["attackSuspected"] else 0


def _create(path: str, data: bytes, mode: int) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except FileExistsError:
        raise CliError(f"{path} already exists; not overwriting") from None
    except OSError as e:
        raise CliError(f"cannot create {path}: {e.strerror}") from None
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _ed25519_pair() -> tuple[bytes, bytes]:
    try:
        from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: PLC0415
    except ImportError:
        raise CliError("signing keys need the 'cryptography' package: install sealgate[integrity]") from None
    key = ed25519.Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private, public


def cmd_keygen(args: argparse.Namespace) -> int:
    if args.signing == "ed25519":
        pub_path = f"{args.path}.pub"
        if os.path.lexists(pub_path):
            raise CliError(f"{pub_path} already exists; not overwriting")
        private, public = _ed25519_pair()
        _create(args.path, private, 0o600)
        try:
            _create(pub_path, public, 0o644)
        except CliError:
            os.unlink(args.path)
            raise
        print(f"wrote {args.path} and {pub_path}")
        return 0
    if args.signing == "hmac-sha256":
        _create(args.path, secrets.token_bytes(KEY_BYTES), 0o600)
    else:
        _create(args.path, (secrets.token_bytes(KEY_BYTES).hex() + "\n").encode(), 0o600)
    print(f"wrote {args.path}")
    return 0


def _read_headers(path: str) -> dict[str, str]:
    """A JSON object, or header lines as ``curl -D`` writes them (status lines are skipped)."""
    text = _read(path).decode("latin-1")
    if text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            raise CliError("headers file is not valid JSON") from None
        if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
            raise CliError("headers file must be a JSON object of strings")
        return data
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("HTTP/"):
            continue
        name, sep, value = line.partition(":")
        if not sep:
            raise CliError("headers file: expected 'Name: value' lines")
        key = name.strip().lower()
        out[key] = f"{out[key]}, {value.strip()}" if key in out else value.strip()
    return out


def cmd_verify_response(args: argparse.Namespace) -> int:
    headers = _read_headers(args.headers)
    kid = args.kid or signed_keyid(headers) or "-"
    try:
        key = VerifyKey.ed25519_pem(kid, _read(args.pubkey))
    except ValueError as e:
        raise CliError(f"--pubkey: {e}") from None
    try:
        v = verify_response(
            status=args.status,
            headers=headers,
            body=_read(args.body),
            sent_method=args.method,
            sent_path=args.path,
            sent_body=_read(args.sent_body) if args.sent_body else None,
            keys={kid: key},
            received_at=args.at,
            max_skew_s=args.max_skew,
            expected_nonce=args.nonce,
        )
    except IntegrityError as e:
        print(e.code)
        return 1
    print(f"valid keyid={v.kid} alg={v.alg} created={v.created}")
    return 0


def cmd_verify_attestation(args: argparse.Namespace) -> int:
    pem = _read(args.pubkey)
    raw = _read(args.envelope)
    pdf_sha256 = hashlib.sha256(_read(args.file)).hexdigest() if args.file else None
    try:
        envelope = json.loads(raw)
    except (ValueError, RecursionError):
        envelope = None
    sigs = envelope.get("signatures") if isinstance(envelope, dict) else None
    first = sigs[0].get("keyid") if isinstance(sigs, list) and sigs and isinstance(sigs[0], dict) else None
    kid = args.kid or (first if isinstance(first, str) and first else "-")
    try:
        key = VerifyKey.ed25519_pem(kid, pem)
    except ValueError as e:
        raise CliError(f"--pubkey: {e}") from None
    if not isinstance(envelope, dict):
        print("malformed")
        return 1
    try:
        statement = verify_envelope(envelope, {kid: key}, pdf_sha256=pdf_sha256)
    except AttestationError as e:
        print(e.code)
        return 1
    p = statement.get("predicate")
    pred: dict[str, Any] = p if isinstance(p, dict) else {}
    subject = "checked" if pdf_sha256 else "not checked"
    shown = ("status", "rulesSource", "templateId", "templateVersion", "approvalDigest")
    print(f"valid keyid={kid} " + " ".join(f"{k}={pred.get(k)}" for k in shown) + f" subject {subject}")
    failed = _unmet_requirements(args, pred)
    for reason in failed:
        print(f"not accepted: {reason}")
    return 1 if failed else 0


def _unmet_requirements(args: argparse.Namespace, pred: dict[str, Any]) -> list[str]:
    """What a valid signature alone does not prove: the outcome, the rules and the approval."""
    out: list[str] = []
    if args.require_pass and pred.get("status") != "PASS":
        out.append(f"status is {pred.get('status')}, not PASS")
    if args.require_store and pred.get("rulesSource") != "store":
        out.append(f"rulesSource is {pred.get('rulesSource')}, not store")
    if args.approval_digest is not None and pred.get("approvalDigest") != args.approval_digest:
        out.append("approvalDigest differs from the pinned digest")
    return out


def _common(p: argparse.ArgumentParser, *, key: bool = False, templates: bool = False) -> None:
    p.add_argument("--config", help="config.yaml; the engine: section is used")
    if key:
        p.add_argument("--profile-key", help="profile key file (overrides the config)")
    if templates:
        p.add_argument("--templates", help="templates directory (default: engine.templates_dir)")


def _add_verify(v: argparse.ArgumentParser) -> None:
    v.add_argument("file")
    v.add_argument("--template", help="only consider this template id")
    v.add_argument("--expected", help="JSON file with requestId and expected field values")
    v.add_argument("--today", type=_date, help="date for date rules, YYYY-MM-DD (default: today)")
    v.add_argument("--jsonl", action="store_true", help="one-line JSON")
    v.add_argument("--attest-key", metavar="PEM", help="also write a signed attestation (Ed25519 key)")
    v.add_argument("--attest-out", metavar="PATH", help="where to write the attestation (DSSE JSON)")
    v.add_argument("--attest-kid", default=DEFAULT_KID, metavar="KID", help=f"key id (default {DEFAULT_KID})")
    _common(v, key=True, templates=True)


def _add_verify_attestation(va: argparse.ArgumentParser) -> None:
    va.add_argument("envelope", help="DSSE envelope (JSON)")
    va.add_argument("--pubkey", required=True, metavar="PEM", help="the signer's Ed25519 public key")
    va.add_argument("--kid", help="key id the public key belongs to (default: the envelope's keyid)")
    va.add_argument("--file", metavar="PDF", help="also check that the attestation is about this PDF")
    va.add_argument("--require-pass", action="store_true", help="exit 1 unless the status is PASS")
    va.add_argument(
        "--require-store", action="store_true", help="exit 1 unless rulesSource is store (not inline rules)"
    )
    va.add_argument(
        "--approval-digest", metavar="DIGEST", help="exit 1 unless approvalDigest equals this pinned digest"
    )


def _add_inventory(inv: argparse.ArgumentParser) -> None:
    inv.add_argument("file")
    inv.add_argument("--today", type=_date, help="date for date rules, YYYY-MM-DD (default: today)")
    _common(inv, key=True, templates=True)


def _add_keygen(k: argparse.ArgumentParser) -> None:
    k.add_argument("path")
    k.add_argument(
        "--signing",
        choices=("ed25519", "hmac-sha256"),
        help="response signing key: ed25519 writes PATH (PKCS#8 PEM) and PATH.pub; hmac writes raw bytes",
    )


def _add_verify_response(vr: argparse.ArgumentParser) -> None:
    vr.add_argument("--pubkey", required=True, metavar="PEM", help="the server's Ed25519 public key")
    vr.add_argument("--kid", help="key id the public key belongs to (default: the signature's keyid)")
    vr.add_argument("--status", type=int, required=True, metavar="N")
    vr.add_argument("--headers", required=True, metavar="FILE", help="'Name: value' lines or a JSON object")
    vr.add_argument("--body", required=True, metavar="FILE", help="the response body as received")
    vr.add_argument("--sent-body", metavar="FILE", help="the request body as sent (omit for no body)")
    vr.add_argument("--method", required=True)
    vr.add_argument("--path", required=True)
    vr.add_argument("--at", type=int, required=True, metavar="UNIX_TIME", help="time of receipt")
    vr.add_argument("--nonce", help="the Sealgate-Nonce the request carried")
    vr.add_argument("--max-skew", type=int, default=60, metavar="SECONDS")


def _add_templates(tp: argparse.ArgumentParser) -> None:
    tsub = tp.add_subparsers(dest="templates_cmd", required=True)
    tc = tsub.add_parser(
        "check", help="profile version of every template version; exit 1 when one needs action"
    )
    tc.set_defaults(fn=cmd_templates_check)
    tc.add_argument("dir")
    _common(tc)


def build_parser() -> argparse.ArgumentParser:  # noqa: PLR0915 (one parser, every command)
    ap = argparse.ArgumentParser(prog="sealgate", description="Check PDFs against learned layouts.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name: str, fn: Callable[[argparse.Namespace], int], help_: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help_)
        p.set_defaults(fn=fn)
        return p

    _add_verify(add("verify", cmd_verify, "verify a PDF; exit 0 PASS, 10 QUARANTINE, 20 REJECT, 2 error"))

    s = add("skeleton", cmd_skeleton, "print the structural fingerprint of a PDF")
    s.add_argument("file")
    s.add_argument("--full", action="store_true")
    _common(s)

    i = add("induce", cmd_induce, "draft a template from genuine samples of one layout")
    i.add_argument("dir")
    i.add_argument("--id", required=True)
    i.add_argument("--out", help="write the YAML here instead of stdout")
    i.add_argument("--largest-group", action="store_true", help="use the largest layout group")
    _common(i)

    le = add("learn", cmd_learn, "add pending candidates from genuine samples")
    le.add_argument("dir")
    le.add_argument("--id", required=True)
    le.add_argument(
        "--reference-font", action="append", help="FAMILY=PATH, adds the font's glyphs to the profile"
    )
    le.add_argument("--no-hardening", action="store_true")
    le.add_argument(
        "--refresh",
        action="store_true",
        help="add a candidate that replaces the approved version of each layout found "
        "(automatic when a profile must be learned again)",
    )
    le.add_argument(
        "--pin-signer-certs",
        action="store_true",
        help="set the template option pinSignerCerts: pin the samples' signer certificates and chains",
    )
    _common(le, key=True, templates=True)

    a = add("approve", cmd_approve, "approve a pending candidate")
    a.add_argument("--id", required=True)
    a.add_argument("--candidate", required=True)
    a.add_argument("--as", dest="as_id", required=True, metavar="VERSION")
    a.add_argument("--by", required=True, metavar="NAME")
    a.add_argument(
        "--accept-loosening",
        action="store_true",
        help="approve a refresh whose profile loosens budgets (the diff is shown first)",
    )
    _common(a, templates=True)

    _add_templates(add("templates", lambda _: USAGE, "template maintenance"))

    m = add("mutate", cmd_mutate, "write attack variants of a genuine PDF")
    m.add_argument("file")
    m.add_argument("--out", required=True)
    m.add_argument("--only", help="comma-separated mutation names")

    e = add("eval", cmd_eval, "run a labelled directory through the engine")
    e.add_argument("dir")
    e.add_argument("--format", choices=("json", "md"), default="json")
    e.add_argument("--today", type=_date)
    _common(e, key=True, templates=True)

    sg = add("signals", cmd_signals, "assess a stream of verdicts (JSON lines) for an attack")
    sg.add_argument("file", nargs="?", help="default: stdin")
    sg.add_argument("--window", type=int, default=200)
    sg.add_argument("--warn-threshold", type=int, default=5)

    _add_keygen(add("keygen", cmd_keygen, "write a new 32-byte profile key, or a signing key (mode 0600)"))
    _add_verify_response(
        add("verify-response", cmd_verify_response, "check a signed server response; exit 0 valid, 1 not")
    )
    inv = add("inventory", cmd_inventory, "print the CycloneDX inventory of a PDF (keyed hashes, no text)")
    _add_inventory(inv)
    va = add(
        "verify-attestation",
        cmd_verify_attestation,
        "check a signed attestation; exit 0 when the signature is valid and every --require holds",
    )
    _add_verify_attestation(va)
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else USAGE
    try:
        return int(args.fn(args))
    except InduceError as e:
        print(f"induce: {e.code}: {e}", file=sys.stderr)
    except (CliError, *_KNOWN) as e:
        print(f"error: {e}", file=sys.stderr)
    except Exception as e:  # a failed run must never look like a pass
        print(f"error: {type(e).__name__}", file=sys.stderr)
    return USAGE
