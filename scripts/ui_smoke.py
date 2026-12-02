# SPDX-License-Identifier: LicenseRef-MPL-2.0-with-Commons-Clause
"""Browser smoke test for the web UI (Playwright, Chromium).

Starts the server on a free port with a temp config, a copy of the example templates and one
admin token, opens the UI, sets the token and checks that the template list shows, that an
approval is bound to the reviewed digest, and the samples and test tabs. Exit codes:
0 = passed, 1 = failed, 77 = skipped (Playwright or its Chromium is not installed; run
``uv run playwright install chromium``).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "SmokeTestToken_0123456789abcdefghijklmnopq"  # noqa: S105
SKIP = 77
SCOPES = "verify,templates:read,templates:write,templates:approve"


class SmokeError(Exception):
    """A check failed."""


def check(ok: object, message: object) -> None:
    if not ok:
        raise SmokeError(str(message))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def write_setup(tmp: Path, port: int) -> Path:
    templates = tmp / "templates"
    shutil.copytree(ROOT / "examples" / "templates", templates)
    (tmp / "profile.key").write_text(bytes(range(32)).hex())
    digest = hashlib.sha256(TOKEN.encode()).hexdigest()
    (tmp / "tokens").write_text(f"smoke {SCOPES} sha256:{digest}\n")
    cfg = tmp / "config.yaml"
    cfg.write_text(
        f"server: {{host: 127.0.0.1, port: {port}}}\n"
        f"auth: {{tokens_file: {tmp / 'tokens'}}}\n"
        f"engine: {{templates_dir: {templates}, profile_key_file: {tmp / 'profile.key'}}}\n"
    )
    return cfg


def wait_ready(base: str, proc: subprocess.Popen[bytes]) -> bool:
    for _ in range(100):
        if proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(base + "/healthz", timeout=1):  # noqa: S310
                return True
        except (urllib.error.URLError, OSError):
            time.sleep(0.2)
    return False


def build_corpus_dir(tmp: Path) -> Path:
    """Build the synthetic corpus (six genuine files per layout) and return its directory."""
    from sealgate.tools.fixtures import build_corpus  # noqa: PLC0415

    out = tmp / "corpus"
    build_corpus(out, genuine_per_layout=6, today=dt.date(2026, 12, 1))
    return out


def corpus_samples(corpus: Path, count: int = 5) -> list[str]:
    """The first ``count`` genuine v1 files (the samples the template is learned from)."""
    return sorted(str(p) for p in (corpus / "genuine").glob("v1_g*.pdf"))[:count]


def api_json(base: str, method: str, path: str, body: object = None) -> Any:
    """Call the API with the smoke token (JSON in, JSON out)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)  # noqa: S310
    req.add_header("Authorization", f"Bearer {TOKEN}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
        return json.loads(r.read())


def change_pending_candidate(base: str, tid: str) -> None:
    """Edit only the pending candidate (allowed by PUT), as another user would meanwhile."""
    tpl = api_json(base, "GET", f"/v1/templates/{tid}")
    pending = next(v for v in tpl["versions"] if v["status"] == "pending")
    pending["count"] = int(pending.get("count", 0)) + 1
    api_json(base, "PUT", f"/v1/templates/{tid}", tpl)


def approve_first_pending(page: Any) -> None:
    row = page.locator("#tpl-versions tbody tr", has_text="pending")
    check(row.count() >= 1, "pending candidate listed")
    row.first.get_by_role("button", name="Approve").click()
    page.fill("#approve-as", "v1")
    page.fill("#approve-by", "Smoke Tester")
    page.click("#approve-form button[type=submit]")


def check_approval_is_bound_to_review(page: Any, base: str, problems: list[str]) -> None:
    """A candidate changed after the page showed it is not approved; a reload shows the change."""
    change_pending_candidate(base, "smoke-generated")
    approve_first_pending(page)
    page.wait_for_selector("#banner:not([hidden])")
    check("changed since you opened it" in page.inner_text("#banner"), page.inner_text("#banner"))
    expected = [m for m in problems if "409" in m]  # the browser logs the refused request
    check(len(expected) == 1, problems)
    problems.remove(expected[0])
    check(page.locator("#tpl-versions tbody tr", has_text="approved").count() == 0, "nothing approved")
    page.click("#tpl-list button:has-text('smoke-generated')")  # reload the review
    page.wait_for_selector("#tpl-detail[aria-busy='false']")  # set to true by the click handler
    check(page.locator("#banner").is_hidden(), "banner cleared on reload")
    approve_first_pending(page)


def evaluate(page: Any, pdf: Path, expected: str) -> None:
    """Run the Test file form on one fixture with the given expected-values JSON text."""
    page.click("#tab-test")
    page.wait_for_selector("#tst-run:not([disabled])")
    page.wait_for_selector("#tst-template option[value='smoke-generated']", state="attached")
    page.select_option("#tst-template", "smoke-generated")
    page.set_input_files("#tst-file", str(pdf))
    page.fill("#tst-expected", expected)
    page.click("#tst-run")
    page.wait_for_selector("#tst-result:not([hidden])")


def check_fast_switch_drops_stale_template(page: Any) -> None:
    """A slow answer for the template opened first never replaces the one opened last."""
    held: list[Any] = []

    def hold_first(route: Any) -> None:
        if held:
            route.continue_()
        else:
            held.append(route)  # the first request of the slow template waits

    pattern = "**/v1/templates/inspection-report"
    page.route(pattern, hold_first)
    page.click("#tpl-list button:has-text('inspection-report')")
    for _ in range(100):
        if held:
            break
        page.wait_for_timeout(50)
    check(held, "slow template request held")
    page.click("#tpl-list button:has-text('smoke-generated')")
    page.wait_for_selector("#tpl-title:text-is('smoke-generated')")
    page.wait_for_selector("#tpl-detail[aria-busy='false']")
    stale = held[0].request
    with page.expect_response(lambda r: r.request == stale) as info:
        held[0].continue_()
    info.value.finished()
    # the stale load resumes right after its body is read; give it one short turn to (not) render
    page.wait_for_timeout(100)
    page.unroute(pattern)
    check(page.inner_text("#tpl-title") == "smoke-generated", page.inner_text("#tpl-title"))
    check("id: smoke-generated" in page.input_value("#tpl-yaml"), "yaml of the selected template")
    current = page.locator("#tpl-list button[aria-current='true']").all_inner_texts()
    check(len(current) == 1 and "smoke-generated" in current[0], current)


def check_test_tab(page: Any, corpus: Path) -> None:
    """A genuine file passes; an openaction attack is quarantined with RISK_KEY."""
    genuine = corpus / "genuine" / "v1_g05.pdf"
    # the learned template names its fields itself, so only the request id is cross-checked
    request_id = json.loads(genuine.with_name(genuine.name + ".expected.json").read_text())["requestId"]
    evaluate(page, genuine, json.dumps({"requestId": request_id}))
    check(page.inner_text("#tst-badge").strip() == "PASS", page.inner_text("#tst-findings"))
    check(page.locator("#tst-badge.pass").count() == 1, "pass badge class")
    check(page.locator("#tst-durations rect").count() >= 1, "duration bars")
    check('"status": "PASS"' in page.inner_text("#tst-raw"), "raw verdict")
    wrong = json.dumps({"requestId": request_id, "fields": {"report_no": "WRONG"}})
    evaluate(page, genuine, wrong)
    check(page.locator("#tst-findings tbody tr", has_text="EXPECTED_MISMATCH").count() >= 1, "mismatch row")
    check(page.locator("#tst-fields tbody tr", has_text="fail").count() >= 1, "failed field row")
    attack = corpus / "attacks" / "openaction_00.pdf"
    evaluate(page, attack, "{}")
    check(page.inner_text("#tst-badge").strip() == "QUARANTINE", "quarantine badge")
    check(
        page.locator("#tst-findings tbody tr", has_text="RISK_KEY").count() >= 1,
        page.inner_text("#tst-findings"),
    )


def check_overwrite_refused(page: Any, samples: list[str]) -> None:
    """Saving a draft under the approved template's id is refused and nothing is replaced."""
    page.click("#tab-samples")
    page.fill("#smp-id", "smoke-generated")
    page.set_input_files("#smp-files", samples)
    page.click("#smp-generate")
    page.wait_for_selector("#smp-report tbody tr")
    page.click("#smp-save")
    page.wait_for_selector("#smp-error:not([hidden])")
    check("approved versions" in page.inner_text("#smp-error"), "overwrite refusal message")
    page.click("#tab-templates")
    page.wait_for_selector("#tpl-versions tbody tr:has-text('approved')")
    check(page.locator("#tpl-versions tbody tr", has_text="approved").count() >= 1, "approved kept")


def run_browser(base: str, corpus: Path) -> int:
    samples = corpus_samples(corpus)
    try:
        from playwright.sync_api import Error as PlaywrightError  # noqa: PLC0415
        from playwright.sync_api import sync_playwright  # noqa: PLC0415
    except ImportError:
        print("SKIP: playwright is not installed")
        return SKIP
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except PlaywrightError as e:
            print(f"SKIP: chromium is not installed ({str(e).splitlines()[0]})")
            return SKIP
        try:
            page = browser.new_page()
            problems: list[str] = []
            page.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: problems.append(str(e)))
            page.goto(base + "/ui/")
            page.fill("#token-input", TOKEN)
            page.click("#token-form button[type=submit]")
            page.wait_for_selector("#tpl-list button")
            names = page.locator("#tpl-list button").all_inner_texts()
            check(any("inspection-report" in n for n in names), names)
            page.click("#tpl-list button")
            page.wait_for_selector("#tpl-fields tbody tr")
            check("id: inspection-report" in page.input_value("#tpl-yaml"), "yaml editor")

            # Samples: upload, generate, save and learn, approve the pending candidate.
            page.click("#tab-samples")
            page.fill("#smp-id", "smoke-generated")
            page.set_input_files("#smp-files", samples)
            check(page.locator("#smp-chosen li").count() == len(samples), "chosen files listed")
            page.click("#smp-generate")
            page.wait_for_selector("#smp-report tbody tr")
            check(page.locator("#smp-sketch rect.box").count() >= 1, "sketch has field rects")
            page.click("#smp-save")
            page.wait_for_selector("#tpl-versions tbody tr")
            check(page.locator("#panel-templates").is_visible(), "switched to Templates")
            check_approval_is_bound_to_review(page, base, problems)
            page.wait_for_selector("#tpl-versions tbody tr:has-text('approved')")
            check("Smoke Tester" in page.locator("#tpl-versions").inner_text(), "approver shown")
            check_fast_switch_drops_stale_template(page)

            check_overwrite_refused(page, samples)
            check_test_tab(page, corpus)
            check(not problems, problems)
        finally:
            browser.close()
    print("PASS: UI smoke")
    return 0


def main() -> int:
    try:
        import playwright  # noqa: F401, PLC0415
    except ImportError:
        print("SKIP: playwright is not installed")
        return SKIP
    with tempfile.TemporaryDirectory() as d:
        port = free_port()
        cfg = write_setup(Path(d), port)
        code = "import sys; from sealgate_server.run import main; sys.exit(main(['serve', '--config', sys.argv[1]]))"  # noqa: E501
        proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-c", code, str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            base = f"http://127.0.0.1:{port}"
            if not wait_ready(base, proc):
                print("FAIL: server did not start")
                return 1
            return run_browser(base, build_corpus_dir(Path(d)))
        except SmokeError as e:
            print(f"FAIL: {e}")
            return 1
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == "__main__":
    sys.exit(main())
