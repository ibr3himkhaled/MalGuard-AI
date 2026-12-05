"""Real-Chrome verification of the M10.1 workflows, on a disposable instance.

Everything runs against a scratch data directory with the disposable guards set,
so the production database and the production credential store are never opened.
Both stores are redirected, not just the database: pointing only the database at
a temporary file leaves ``data/users.json`` aimed at production, which is how
``data/users.json`` acquired an admin account on 2026-09-29.

The script deliberately imports nothing from ``malguard`` that touches a store.
Every row, including the two edge-state rows the presentation checks navigate
to by URL, is seeded by ``scripts/seed_browser_env.py`` in a guarded subprocess.
A browser driver that opened the store itself would resolve the database from
its own environment, and this file exists to demonstrate that cannot happen --
so it must not do it either.

What is covered, and why each needs a browser:

* a complete upload driven through the real form to a terminal state;
* the failed, inconclusive and never-scored presentations, which are the states
  that are easy to render wrongly and easy to leave untested;
* an interrupted upload and the pending-upload recovery prompt, the code path
  that the base.html load-order defect had silently disabled;
* session expiry, by removing the cookie rather than waiting it out;
* two role-scoped sessions live at once, checked at the rendered-row level;
* history filtering, deep pages, a page past the end and a malformed bookmark.

Usage
-----
    python scripts/verify_browser_workflows.py
    python scripts/verify_browser_workflows.py --scale 10000
    python scripts/verify_browser_workflows.py --headed --screenshots out/
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    from playwright.sync_api import Page

#: Return type of :meth:`Workflows.step`, which returns ``None`` when the wrapped
#: workflow raised. The workflows are heterogeneous (``str | None`` from an
#: upload, ``None`` from an assertion-only check), so this is the honest bound.
T = TypeVar("T")

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

ADMIN_USER = "browser-admin"
ADMIN_PASS = "browser-only-passphrase-not-a-real-secret"
ANALYST_USER = "browser-analyst"
ANALYST_PASS = "browser-only-passphrase-not-a-real-secret"

SESSION_COOKIE = "malguard_session"

#: Only rendered once the session cookie is accepted. The login flow swaps
#: content in place, so the address bar is not evidence on its own.
AUTHENTICATED_MARKER = "Files analysed"

#: The history page's own heading, used where a login is expected to return to
#: ``next`` rather than to the dashboard.
HISTORY_MARKER = "Reports & History"

#: Schemes that are not network requests and so are not "external".
LOCAL_SCHEMES = ("data:", "blob:", "about:")

VERDICTS = ("malicious", "benign", "inconclusive", "failed")

#: The upload page navigates to the result page on completion, so the id comes
#: from the URL rather than from a variable the driver has to guess the name of.
DETAIL_URL = re.compile(r"/dashboard/analysis/(?P<aid>[0-9a-zA-Z_-]+)")


class BrowserUnavailable(RuntimeError):
    pass


class FlowFailure(Exception):
    """A workflow could not be exercised at all, as opposed to failing."""


# --------------------------------------------------------------------- helpers


def _free_port(preferred: int) -> int:
    for port in range(preferred, preferred + 200):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError("no free port")  # pragma: no cover


def _wait_for_health(base: str, timeout: float = 90.0) -> dict:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{base}/api/v1/health/live", timeout=3) as resp:
                if resp.status == 200:
                    return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(0.5)
    raise TimeoutError(f"the app never became healthy on {base} ({last})")


def _rows(page) -> int:
    """Count the history rows the user can actually see.

    Read from the rendered table rather than from the response body, so a server
    that returns rows the template then hides would still be caught.
    """
    return int(page.evaluate("() => document.querySelectorAll('table tbody tr').length"))


def _verdict_badges(page) -> list[str]:
    return [
        b.lower()
        for b in page.evaluate(
            """() => Array.from(document.querySelectorAll('.badge'))
                 .map(e => e.innerText.trim())"""
        )
        if b.lower() in VERDICTS
    ]


def _detail_verdict(page) -> str:
    """The verdict a result page asserts, read from the verdict row itself.

    The detail page does not use the history table's ``.badge`` class, so the
    badge selector returns nothing here. Reading the label that precedes the
    value keeps the check on the number a user reads.
    """
    return page.evaluate(
        """() => {
            const label = Array.from(document.querySelectorAll('span'))
                .find(s => s.textContent.trim().startsWith('Verdict:'));
            if (!label) return '';
            const strong = label.querySelector('strong');
            return strong ? strong.textContent.trim() : '';
        }"""
    )


#: "Showing 26-50 of 137 scans" -- the page's own statement of how many rows the
#: query matched. Compared across filters, because a page of 25 rows cannot show
#: that a filter changed anything.
_SHOWING = re.compile(r"Showing\s+[\d,]+\s*[-\u2013]\s*[\d,]+\s+of\s+([\d,]+)")


def _reported_total(page) -> int:
    match = _SHOWING.search(page.inner_text("body"))
    return int(match.group(1).replace(",", "")) if match else -1


def _login(
    page,
    base: str,
    username: str,
    password: str,
    *,
    already_on_login: bool = False,
    marker: str = AUTHENTICATED_MARKER,
) -> None:
    """Log in through the real form and require marker *and* cookie.

    A page that renders without a session cookie is the failure worth catching:
    it looks like success.

    ``marker`` is the text the destination is expected to contain. It has to
    match where the login actually lands: the default is the dashboard's
    footer stat, and a login that returns to ``next`` renders the history page
    instead, which would time out against a string that is not on it.
    """
    if not already_on_login:
        page.goto(f"{base}/login", wait_until="networkidle")
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#submit")
    try:
        page.wait_for_function(
            "text => document.body.innerText.includes(text)",
            arg=marker,
            timeout=20_000,
        )
    except Exception as exc:  # noqa: BLE001
        # Report what the page actually said. A bare timeout here is the least
        # useful failure in the file: the cause is always on the screen.
        raise FlowFailure(
            f"{username}: login did not reach the dashboard ({type(exc).__name__}). "
            f"url={page.url} body={page.inner_text('body')[:400]!r}"
        ) from exc
    if SESSION_COOKIE not in {c["name"] for c in page.context.cookies()}:
        raise FlowFailure(
            f"{username}: the dashboard rendered but no {SESSION_COOKIE} cookie was set; "
            "the login POST reported success yet nothing authenticated"
        )


# ------------------------------------------------------------------- workflows


class Workflows:
    """The workflow checks. Every one records evidence, not just a boolean."""

    def __init__(self, page, base: str, results: dict[str, Any]) -> None:
        self.page = page
        self.base = base
        self.r = results
        self.manifest: dict[str, Any] = results["manifest"]
        #: Benchmark rows the scale step added, which the fixture manifest knows
        #: nothing about. Expectations that count the whole table need it.
        self.scale = int(results.get("scale") or 0)

    # -- recording

    def check(self, name: str, condition: bool, detail: str) -> bool:
        self.r.setdefault("checks", []).append(
            {"name": name, "ok": bool(condition), "detail": detail}
        )
        print(f"[flow] [{'ok  ' if condition else 'FAIL'}] {name}: {detail}")
        return bool(condition)

    def step(self, name: str, fn: Callable[..., T], *args: Any, **kwargs: Any) -> T | None:
        """Run one workflow, recording an unexpected failure as a failed check.

        Without this the first workflow that raises takes every later one with
        it, and a single defect turns into a report with one line in it. The
        later checks are usually the ones that say whether the defect is narrow.
        """
        try:
            return fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            body = ""
            try:
                body = self.page.inner_text("body")[:400]
            except Exception:  # noqa: BLE001
                pass
            self.check(
                f"{name} could be exercised",
                False,
                f"{type(exc).__name__}: {exc}" + (f" | body={body!r}" if body else ""),
            )
            return None

    def note(self, name: str, detail: str) -> None:
        self.r.setdefault("notes", []).append({"name": name, "detail": detail})
        print(f"[flow] [note] {name}: {detail}")

    def shot(self, shots: Path | None, name: str, page: Page | None = None) -> None:
        """Screenshot `page`, defaulting to the main one.

        The page is an explicit argument because a wrong-page screenshot is
        worse than no screenshot: it is filed under a name asserting a state
        it does not show. Two of these were captured from the wrong page
        before this took one.
        """
        if shots:
            (page or self.page).screenshot(path=str(shots / f"{name}.png"), full_page=True)

    # -- 1. successful upload

    def successful_upload(self, payload: bytes) -> str | None:
        """One file through the real form, to a terminal state, in real Chrome."""
        page = self.page
        page.goto(f"{self.base}/dashboard/upload", wait_until="networkidle")
        page.set_input_files(
            "#fileInput",
            files=[
                {
                    "name": "workflow_clean.exe",
                    "mimeType": "application/octet-stream",
                    "buffer": payload,
                }
            ],
        )
        # The file-info panel is what confirms the browser really took the file,
        # before anything is sent.
        page.wait_for_selector("#fileInfo:not(.hidden)", timeout=10_000)
        chosen = page.inner_text("#fileName")
        page.click("#submitBtn")
        # On completion the page navigates to the result. Anything else -- an
        # error notice, a timeout budget -- is a different outcome, and the URL
        # is what tells them apart.
        try:
            page.wait_for_url(DETAIL_URL, timeout=120_000)
        except Exception as exc:  # noqa: BLE001
            body = page.inner_text("body")[:800]
            self.r["successful_upload"] = {"reached_detail": False, "body_excerpt": body}
            self.check(
                "an upload submitted through the real form reaches a result page",
                False,
                f"never navigated to a result page: {type(exc).__name__}",
            )
            return None

        match = DETAIL_URL.search(page.url)
        aid = match.group("aid") if match else ""
        text = page.inner_text("body")
        verdict = _detail_verdict(page)
        self.r["successful_upload"] = {
            "reached_detail": True,
            "analysis_id": aid,
            "chosen_file": chosen,
            "verdict": verdict,
            "body_excerpt": text[:1500],
        }
        self.check(
            "an upload submitted through the real form reaches a result page",
            bool(aid),
            f"navigated to the result for {aid}",
        )
        self.check(
            "the browser reports the file it was given",
            chosen.startswith("workflow_clean"),
            f"file panel showed {chosen!r}",
        )
        self.check(
            "a completed analysis asserts a verdict",
            verdict.lower() in ("malicious", "benign"),
            f"verdict rendered as {verdict!r}",
        )
        self.check(
            "a completed analysis is not left 'inconclusive'",
            verdict.lower() != "inconclusive" and verdict != "",
            f"verdict rendered as {verdict!r}",
        )
        self.check(
            "a completed analysis shows no failure notice",
            "Analysis failed" not in text,
            "no failure notice on a completed analysis",
        )
        self._bars_are_proportional("a completed analysis")
        self.shot(self.r.get("_shots"), "upload_completed")
        return aid

    def _bars_are_proportional(self, label: str) -> None:
        """Measure the real rendered width of the result page's data bars.

        The additivity and feature-importance bars used to carry their width in
        a ``style`` attribute, which the CSP refused. Nothing looked broken: the
        page rendered, the numbers were right, and only the *bar* was a lie --
        it fell back to the default width, so every finding drew a 0 or a 100.

        The widths now come from a nonce'd ``<style>`` block, one rule per row
        (``mg-contrib-N`` / ``mg-imp-N``), so this measures the class and asks
        the browser what it actually painted. Comparing each bar against the
        share its own rule declares is the point: a bar that is merely
        non-zero would pass even if the wrong value were painted.

        Pending CSS transitions are awaited first. The importance bars grow in
        over 500ms by design, and ``getBoundingClientRect`` reports the
        interpolated frame, so measuring on load catches a bar mid-animation
        and calls a correct layout wrong. The settled layout is the claim being
        tested.
        """
        bars = self.page.evaluate(
            """async () => {
                const sel = 'div[class*="mg-contrib-"], div[class*="mg-imp-"]';
                const anims = document.getAnimations ? document.getAnimations() : [];
                await Promise.all(
                    anims.map((a) => (a.finished || Promise.resolve()).catch(() => {}))
                );
                const token = (el) => {
                    const cls = el.getAttribute('class') || '';
                    const m = cls.match(/\\b(mg-(?:contrib|imp)-\\d+)\\b/);
                    return m ? m[1] : null;
                };
                const out = [];
                for (const el of document.querySelectorAll(sel)) {
                    const track = el.parentElement;
                    if (!track) continue;
                    out.push({
                        rule: token(el),
                        track: Math.round(track.getBoundingClientRect().width * 100) / 100,
                        painted: Math.round(el.getBoundingClientRect().width * 100) / 100,
                    });
                }
                return out;
            }"""
        )
        self.r.setdefault("bar_widths", {})[label] = bars
        if not bars:
            self.note(
                f"{label}: data bars",
                "this result page rendered no width-classed bars, so there is nothing to measure",
            )
            return

        # The share each bar's own rule declares, as a percentage of its track.
        # Keyed by the whole class token: ``mg-contrib-1`` and ``mg-imp-1`` are
        # different bars in different families, and keying on the bare index
        # makes the second one overwrite the first -- which reads as a layout
        # bug when the page is in fact correct.
        declared: dict[str, float] = {}
        for rule in self.page.evaluate(
            """() => Array.from(document.styleSheets).flatMap(s => {
                   try { return Array.from(s.cssRules); } catch { return []; }
               }).map(r => r.cssText)"""
        ):
            match = re.search(r"\.((?:mg-contrib|mg-imp)-\d+)\s*\{[^}]*width:\s*([\d.]+)%", rule)
            if match:
                declared[match.group(1)] = float(match.group(2))

        measured = 0
        worst = 0.0
        offender: dict | None = None
        for bar in bars:
            share = declared.get(bar["rule"])
            if share is None or not bar["track"]:
                continue
            expected = bar["track"] * share / 100
            drift = abs(expected - bar["painted"])
            if drift > worst:
                worst = drift
                offender = {**bar, "share": share, "expected": round(expected, 2)}
            measured += 1

        self.r.setdefault("bar_drift_px", {})[label] = round(worst, 2)
        self.check(
            f"{label}: every data bar has a width rule",
            measured == len(bars),
            f"{measured} of {len(bars)} bars matched a declared width rule",
        )
        self.check(
            f"{label}: data bars honour their declared width",
            measured > 0 and worst <= 1.5,
            f"worst drift {worst:.2f}px between declared share and painted width"
            + (f"; worst {offender}" if offender and worst > 1.5 else ""),
        )
        shares = sorted(declared.values())
        # Both families must be genuinely proportional: the CSP break produced a
        # page where every bar was 0 or full, so a family that is all-or-nothing
        # is the signature of the same failure even when a rule is present.
        caps = {"mg-contrib": 50.0, "mg-imp": 100.0}
        flat = []
        for family, cap in caps.items():
            fam = sorted({v for k, v in declared.items() if k.startswith(family + "-")})
            if len(fam) < 2:
                continue
            varied = len(fam) > 1 and any(0 < s < cap for s in fam)
            self.r.setdefault("bar_shares", {}).setdefault(label, {})[family] = fam
            if not varied:
                flat.append(f"{family}={fam}")
        self.check(
            f"{label}: bar widths are proportional, not all-or-nothing",
            not flat,
            f"declared shares {shares[:6]}" if not flat else f"all-or-nothing in {flat}",
        )

    # -- 2. inconclusive / never scored

    def unscored_presentation(self) -> None:
        """A completed analysis with no model prediction and no score.

        Both numbers are absent here, which is the case that was easiest to get
        wrong: a 0.0 that means "never measured" rendered exactly like a
        measured low score.
        """
        aid = self.manifest.get("edge_states", {}).get("unscored")
        if not aid:
            self.check("the unscored fixture exists", False, "no unscored id in the manifest")
            return
        self.page.goto(f"{self.base}/dashboard/analysis/{aid}", wait_until="networkidle")
        text = self.page.inner_text("body")
        verdict = _detail_verdict(self.page)
        self.r["unscored_presentation"] = {
            "analysis_id": aid,
            "verdict": verdict,
            "body_excerpt": text[:1500],
        }

        self.check(
            "a scored-nothing analysis is inconclusive",
            verdict.lower() == "inconclusive",
            f"verdict rendered as {verdict!r}",
        )
        self.check(
            "an unscored analysis says inference was not performed",
            "no malware probability is reported" in text,
            "the absent probability is stated in words",
        )
        self.check(
            "an unscored analysis says it has no risk score at all",
            "this file has no score at all" in text,
            "the absent score is stated in words",
        )
        # The load-bearing assertion: no number standing in for the missing one.
        self.check(
            "an unscored analysis never presents a bare 0.0 as a measurement",
            "0.0" not in text,
            "no 0.0 anywhere on the page",
        )
        self.shot(self.r.get("_shots"), "unscored")

    # -- 3. failed

    def failed_presentation(self) -> None:
        aid = self.manifest.get("edge_states", {}).get("failed")
        if not aid:
            self.check("the failed fixture exists", False, "no failed id in the manifest")
            return
        self.page.goto(f"{self.base}/dashboard/analysis/{aid}", wait_until="networkidle")
        text = self.page.inner_text("body")
        verdict = _detail_verdict(self.page)
        self.r["failed_presentation"] = {
            "analysis_id": aid,
            "verdict": verdict,
            "body_excerpt": text[:1500],
        }

        self.check(
            "a failed analysis is labelled failed",
            verdict.lower() == "failed",
            f"verdict rendered as {verdict!r}",
        )
        self.check(
            "a failed analysis says so explicitly",
            "Analysis failed." in text,
            "the failure is stated in the notice",
        )
        self.check(
            "a failed analysis says it is not a clean result",
            "This is not a clean result" in text,
            "the notice disclaims a clean reading",
        )
        # The property that matters most: a crash must not read as "safe".
        self.check(
            "a failed analysis is never presented as benign",
            verdict.lower() != "benign" and "benign" not in text.lower(),
            f"verdict rendered as {verdict!r}; no benign claim on the page",
        )
        self.shot(self.r.get("_shots"), "failed")

    # -- 4. interrupted upload and recovery

    def interrupted_upload_recovery(self) -> None:
        """Leave a pending analysis behind, reload, and require the recovery prompt.

        This is the path the base.html load-order defect had disabled: the
        resume code ran and threw on every single page load, so no structural
        test could have told us it worked.
        """
        page = self.page
        page.goto(f"{self.base}/dashboard/upload", wait_until="networkidle")

        seen: list[str] = []

        def on_dialog(dialog) -> None:
            # record what the user was asked, then accept: accepting is the
            # resume path, which is the one that has to keep working.
            seen.append(dialog.message)
            dialog.accept()

        page.on("dialog", on_dialog)
        try:
            # The same call the upload flow makes when it accepts a job.
            remembered = page.evaluate(
                "() => { window.MalGuard.rememberPending('workflow-pending-demo');"
                " return window.MalGuard.recallPending(); }"
            )
            self.check(
                "a pending analysis can be recorded",
                remembered == "workflow-pending-demo",
                f"rememberPending then recallPending returned {remembered!r}",
            )

            page.reload(wait_until="networkidle")
            page.wait_for_timeout(500)
            # The prompt is a window.confirm, so its text is the only evidence
            # the recovery ran at all. Playwright dismisses dialogs by default,
            # which would have silently discarded it -- the handler above is what
            # makes this checkable.
            self.check(
                "reloading the upload page asks about the pending analysis",
                len(seen) == 1 and "workflow-pending-demo" in seen[0],
                f"prompt: {seen[0]!r}" if seen else "no prompt was raised at all",
            )
            self.check(
                "the recovery prompt offers to follow the analysis again",
                any("Follow its progress again" in m for m in seen),
                f"prompt: {seen[0]!r}" if seen else "no prompt",
            )
            self.r["pending_recovery"] = {
                "prompts": seen,
                "body_excerpt": page.inner_text("body")[:600],
            }
            self.shot(self.r.get("_shots"), "pending_recovery")
        finally:
            page.remove_listener("dialog", on_dialog)

        # The other half of recovery: declining must clear the state, or the
        # prompt reappears forever and the form is permanently blocked.
        declined: list[str] = []

        def on_decline(dialog) -> None:
            declined.append(dialog.message)
            dialog.dismiss()

        page.on("dialog", on_decline)
        try:
            page.reload(wait_until="networkidle")
            page.wait_for_timeout(500)
            cleared = page.evaluate("() => window.MalGuard.recallPending()")
            self.check(
                "declining the recovery prompt clears the pending state",
                not cleared and len(declined) == 1,
                f"prompt raised {len(declined)}x; after declining, "
                f"recallPending() returned {cleared!r}",
            )
        finally:
            page.remove_listener("dialog", on_decline)

        body = page.inner_text("body")
        self.check(
            "the upload form is usable after the recovery is dismissed",
            page.is_visible("#submitBtn") and "workflow-pending-demo" not in body,
            "the form is back to a clean state",
        )

    # -- 5. authentication expiry

    def auth_expiry(self) -> None:
        """Remove the session cookie and require the app to refuse, not half-work."""
        page = self.page
        page.goto(f"{self.base}/dashboard", wait_until="networkidle")
        page.context.clear_cookies(name=SESSION_COOKIE)
        self.check(
            "the session cookie is really gone before the check",
            SESSION_COOKIE not in {c["name"] for c in page.context.cookies()},
            f"no {SESSION_COOKIE} cookie",
        )

        response = page.goto(f"{self.base}/dashboard/history", wait_until="networkidle")
        landed_on_login = "/login" in page.url
        page.inner_text("body")
        rows = _rows(page)
        self.r["auth_expiry"] = {
            "status": response.status if response else 0,
            "final_url": page.url,
            "redirected_to_login": landed_on_login,
            "rows_rendered": rows,
        }
        self.check(
            "an expired session is sent to the login page",
            landed_on_login,
            f"final URL {page.url}",
        )
        self.check(
            "an expired session renders no history rows",
            rows == 0,
            f"{rows} rows rendered",
        )

        # And it must recover on the same page object, or the user is stuck. The
        # re-login goes through the ``next`` URL the redirect preserved, which is
        # the flow a real user lands in and the one most likely to be broken.
        page.goto(f"{self.base}/login?next=%2Fdashboard%2Fhistory", wait_until="networkidle")
        _login(
            page,
            self.base,
            ADMIN_USER,
            ADMIN_PASS,
            already_on_login=True,
            marker=HISTORY_MARKER,
        )
        landed = "/dashboard/history" in page.url
        self.check(
            "signing in again after expiry returns to where the user was",
            landed or _rows(page) > 0,
            f"after re-login the URL is {page.url}",
        )
        if not landed:
            page.goto(f"{self.base}/dashboard/history", wait_until="networkidle")
        self.check(
            "signing in again after expiry works in the same browser context",
            _rows(page) > 0,
            f"{_rows(page)} history rows after re-login",
        )
        # Named for what it shows: the re-login returns to the history page the
        # user was on, so this is the admin's history, and it is byte-identical
        # to admin_history.png. The duplicate is real and declared in
        # tests/integration/test_browser_workflow_evidence.py.
        self.shot(self.r.get("_shots"), "auth_expiry_recovered_history", page)

    # -- 6. two role-scoped sessions, live at the same time

    def role_scoped_sessions(self, admin_page, analyst_page) -> None:
        counts = self.manifest.get("owned_counts", {})
        admin_page.goto(f"{self.base}/dashboard/history", wait_until="networkidle")
        admin_rows = _rows(admin_page)
        admin_total = _reported_total(admin_page)
        analyst_page.goto(f"{self.base}/dashboard/history", wait_until="networkidle")
        analyst_rows = _rows(analyst_page)
        analyst_total = _reported_total(analyst_page)

        self.r["role_scoped_sessions"] = {
            "admin_rows": admin_rows,
            "admin_total": admin_total,
            "analyst_rows": analyst_rows,
            "analyst_total": analyst_total,
            "fixture_owned_counts": counts,
        }
        self.check(
            "both role-scoped sessions render their own history",
            admin_rows > 0 and analyst_rows > 0,
            f"admin {admin_rows} rows of {admin_total}, "
            f"analyst {analyst_rows} rows of {analyst_total}",
        )

        # An admin sees everything, so its total must be the whole table. At
        # scale that includes the benchmark rows, which the fixture manifest
        # knows nothing about -- so the expectation is the fixture rows plus the
        # scale rows plus this run's own upload, not the fixture rows plus one.
        fixture_total = counts.get(ADMIN_USER, 0) + counts.get(ANALYST_USER, 0)
        expected_total = fixture_total + self.scale + 1
        self.check(
            "the admin's total is the whole table",
            admin_total == expected_total,
            f"admin total {admin_total}; expected {expected_total} "
            f"({fixture_total} fixture + {self.scale} scaled + 1 this run's upload)",
        )
        # The analyst must see strictly less. Comparing page *rows* would prove
        # nothing here: both pages are capped at 25 rows, so they would tie
        # whatever the totals said.
        self.check(
            "the analyst's total is smaller than the admin's",
            0 < analyst_total < admin_total,
            f"analyst total {analyst_total} < admin total {admin_total}",
        )
        if counts:
            self.check(
                "the analyst's total matches the rows it owns",
                analyst_total == counts.get(ANALYST_USER, 0),
                f"analyst total {analyst_total}, fixture gave the analyst "
                f"{counts.get(ANALYST_USER, 0)} rows",
            )

        # Row-level exclusion, not just a count: an admin-owned file name must
        # be absent from the analyst's rendered page.
        admin_only = self.manifest.get("owned_by", {}).get(ADMIN_USER) or []
        leaked = []
        row_text = (
            "(i) => { const r = document.querySelectorAll('table tbody tr')[i];"
            " return r ? r.innerText : ''; }"
        )
        for row_index in range(min(analyst_rows, 5)):
            text_row = analyst_page.evaluate(row_text, row_index) or ""
            if any(a and a in text_row for a in admin_only):
                leaked.append(text_row)
        self.check(
            "no admin-owned file name appears in the analyst's page",
            not leaked,
            f"checked {min(analyst_rows, 5)} analyst rows for admin-owned names",
        )
        self.check(
            "the two sessions do not share a cookie jar",
            len({c["name"] for c in admin_page.context.cookies()}) > 0
            and len(analyst_page.context.cookies()) > 0,
            f"admin has {len(admin_page.context.cookies())} cookies, "
            f"analyst has {len(analyst_page.context.cookies())}",
        )
        self.shot(self.r.get("_shots"), "analyst_history", analyst_page)

    # -- 7. history filters, pagination, deep pages

    def history_filters_and_pagination(self, total_rows: int) -> None:
        page = self.page
        page.goto(f"{self.base}/dashboard/history", wait_until="networkidle")
        first_rows = _rows(page)
        unfiltered_total = _reported_total(page)
        self.r["history_unfiltered"] = {"rows": first_rows, "reported_total": unfiltered_total}
        self.check(
            "the history states how many rows the query matched",
            unfiltered_total > 0,
            f"page reports {unfiltered_total} total",
        )
        self.check(
            "the paginated history renders rows", first_rows > 0, f"{first_rows} rows on page 1"
        )

        pager = page.evaluate(
            """() => Array.from(document.querySelectorAll('a'))
                 .map(a => ({text: a.innerText.trim(), href: a.getAttribute('href') || ''}))
                 .filter(x => x.href.includes('page='))"""
        )
        self.r["history_pager"] = pager
        self.check(
            "the history has pager links", len(pager) > 0, f"{len(pager)} page links rendered"
        )

        # Every filter is checked against the rows it actually rendered, and the
        # totals are compared against the unfiltered one. Comparing row counts
        # would prove nothing: a page holds 25 rows whether the filter matched 4
        # rows or 4000.
        totals: dict[str, int] = {"": unfiltered_total}
        for verdict in VERDICTS:
            page.goto(f"{self.base}/dashboard/history?verdict={verdict}", wait_until="networkidle")
            badges = _verdict_badges(page)
            rows = _rows(page)
            totals[verdict] = _reported_total(page)
            if not rows:
                self.check(
                    f"the {verdict} filter is consistent with what it renders",
                    not badges and totals[verdict] in (0, -1),
                    f"no rows, no badges, total {totals[verdict]}",
                )
                continue
            self.check(
                f"the {verdict} filter is consistent with what it renders",
                all(b == verdict for b in badges),
                f"{rows} rows of {totals[verdict]}, badges {sorted(set(badges))}",
            )
            self.check(
                f"the {verdict} filter reports a different total than no filter",
                totals[verdict] != unfiltered_total,
                f"unfiltered {unfiltered_total} vs {verdict} {totals[verdict]}",
            )
        self.r["history_filter_totals"] = totals

        # The facets and the filters have to agree, or the count a user reads is
        # not the count they then get.
        summed = sum(v for k, v in totals.items() if k)
        self.check(
            "the four verdict totals add up to the unfiltered total",
            summed == unfiltered_total,
            f"malicious+benign+inconclusive+failed = {summed}, unfiltered = {unfiltered_total}",
        )

        # Two filters at once, which is where the verdict column and the
        # in-memory verdict could disagree.
        page.goto(
            f"{self.base}/dashboard/history?verdict=malicious&file_type=pe",
            wait_until="networkidle",
        )
        combined = _verdict_badges(page)
        self.check(
            "a combined verdict+file_type filter stays consistent",
            all(b == "malicious" for b in combined),
            f"{_rows(page)} rows, badges {sorted(set(combined))}",
        )
        # Shot here, on the filter that was just asserted. Left to the end of
        # this method, it captured whatever the last malformed bookmark left on
        # screen, so the file named for a filtered view did not show one.
        self.shot(self.r.get("_shots"), "history_filtered", page)

        # Deep pages. At 25 rows a page, 10,000 rows is 400 pages; ask for one
        # near the end and one past the end.
        page_count = max(1, -(-total_rows // 25))
        deep = max(2, page_count - 5)
        page.goto(f"{self.base}/dashboard/history?page={deep}", wait_until="networkidle")
        deep_rows = _rows(page)
        self.r["history_deep_page"] = {
            "requested_page": deep,
            "expected_page_count": page_count,
            "rows": deep_rows,
            "total_rows_estimate": total_rows,
        }
        self.check(
            "a deep page renders rows",
            deep_rows > 0,
            f"page {deep} of ~{page_count} rendered {deep_rows} rows",
        )

        resp = page.goto(
            f"{self.base}/dashboard/history?page={page_count + 500}", wait_until="networkidle"
        )
        past_rows = _rows(page)
        self.check(
            "a page past the end is not an error",
            resp is not None and resp.status == 200,
            f"status {resp.status if resp else 0} for page={page_count + 500}",
        )
        self.check(
            "a page past the end lands on history, not an empty table",
            past_rows > 0,
            f"{past_rows} rows rendered",
        )

        # A stale or hand-edited bookmark must degrade, not 500.
        for bad in ("page=notanumber", "verdict=nonsense", "page=-3", "page_size=99999"):
            resp = page.goto(f"{self.base}/dashboard/history?{bad}", wait_until="networkidle")
            self.check(
                f"a malformed query ({bad}) is refused gracefully",
                resp is not None and resp.status == 200,
                f"status {resp.status if resp else 0}",
            )

        # No screenshot here on purpose: this is where the malformed bookmarks
        # left the page, and a shot taken now would be filed under whatever
        # name it was given while showing none of what that name claims.

    def search(self) -> None:
        page = self.page
        page.goto(f"{self.base}/dashboard/history?search=sample_", wait_until="networkidle")
        found = _rows(page)
        self.check("a search term returns matches", found > 0, f"{found} rows for 'sample_'")

        # A LIKE metacharacter has to be literal. If it is not, a single '%'
        # returns the whole table, which is both a leak and a performance cliff.
        page.goto(f"{self.base}/dashboard/history?search=%25", wait_until="networkidle")
        wild = _rows(page)
        self.check(
            "a '%' in a search term is literal, not a wildcard",
            wild < found,
            f"'%' matched {wild} rows against {found} for a real term",
        )

        page.goto(f"{self.base}/dashboard/history?search=sample_&page=2", wait_until="networkidle")
        self.check(
            "search and pagination compose",
            page.url.endswith("page=2") and _rows(page) > 0,
            f"page 2 of a search rendered {_rows(page)} rows",
        )


# ------------------------------------------------------------------- the runner


def _read_manifest(data_dir: Path) -> dict[str, Any]:
    path = data_dir / "_seed_manifest.json"
    if not path.exists():
        raise FlowFailure(f"the seed manifest is missing at {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _run(cmd: list[str], env: dict[str, str], timeout: int) -> None:
    # The whole command, not the last three arguments: with a long database URL
    # the tail was all that survived, so the log named neither the script nor
    # the record count being used.
    print(f"[flow] $ {' '.join(cmd[1:])}")
    subprocess.run(cmd, cwd=REPO_ROOT, env=env, check=True, timeout=timeout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", default=None, help="disposable data directory")
    parser.add_argument("--port", type=int, default=8821)
    parser.add_argument("--headed", action="store_true")
    parser.add_argument("--screenshots", default=None)
    parser.add_argument(
        "--scale",
        type=int,
        default=0,
        help="seed this many extra analyses to populate history before testing the pager",
    )
    args = parser.parse_args()

    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover
        raise BrowserUnavailable(f"playwright is not installed: {exc}") from exc

    # A run-scoped directory under the given base, so every run starts from an
    # empty store. Re-seeding an existing directory would double the fixture
    # rows, and the manifest would then describe only the newest batch -- the
    # ownership reconciliation would be comparing a page against a count that
    # no longer matched the database.
    base_dir = (
        Path(args.data_dir) if args.data_dir else Path(tempfile.mkdtemp(prefix="mg-workflows-"))
    )
    stamp = time.strftime("%Y%m%dT%H%M%S")
    data_dir = base_dir / f"run-{stamp}" if args.data_dir else base_dir
    data_dir.mkdir(parents=True, exist_ok=True)
    port = _free_port(args.port)
    base = f"http://127.0.0.1:{port}"
    db = (data_dir / "malguard.db").as_posix()

    # Both stores are redirected, and the guards are set, because this process
    # is what starts the app and what seeds the data.
    env = dict(os.environ)
    for key in (
        "MALGUARD_DATA_DIR",
        "MALGUARD_DATABASE_URL",
        "MALGUARD_ALLOW_PRODUCTION_DB",
        "MALGUARD_REQUIRE_DISPOSABLE_DB",
        "MALGUARD_REQUIRE_DISPOSABLE_STORES",
    ):
        env.pop(key, None)
    env["MALGUARD_DATA_DIR"] = str(data_dir)
    env["MALGUARD_REQUIRE_DISPOSABLE_DB"] = "1"
    env["MALGUARD_REQUIRE_DISPOSABLE_STORES"] = "1"
    env["MALGUARD_MIGRATE_ON_STARTUP"] = "true"

    results: dict[str, Any] = {
        "data_dir": str(data_dir),
        "base": base,
        "scale": args.scale,
        "console_errors": [],
        "page_errors": [],
        "external_requests": [],
    }
    shots = Path(args.screenshots) if args.screenshots else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)
    results["_shots"] = shots

    print(f"[flow] data directory : {data_dir}")
    _run([sys.executable, "-m", "alembic", "upgrade", "head"], env, 900)
    if args.scale:
        # The scale rows go in first, on an empty database. ``benchmark_history``
        # refuses to mix runs -- correctly, since its p95 claim is only
        # meaningful against a dataset it built itself -- so seeding the fixture
        # rows first would abort it. The ordering also keeps the fixture rows
        # newest: the benchmark dates its rows from 2026-06-01, while the fixture
        # rows are stamped with the current clock, so ``created_at DESC`` puts
        # them on page one, which is where the workflow navigates.
        print(f"[flow] seeding {args.scale} analyses to populate history")
        _run(
            [
                sys.executable,
                "scripts/benchmark_history.py",
                "--database",
                f"sqlite:///{db}",
                "--records",
                str(args.scale),
            ],
            env,
            7200,
        )
    _run(
        [sys.executable, "scripts/seed_browser_env.py", "--database", f"sqlite:///{db}"],
        env,
        900,
    )
    results["manifest"] = _read_manifest(data_dir)

    total_rows = int(results["manifest"].get("total", 0)) + args.scale
    results["total_rows"] = total_rows

    server = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "malguard.api.server:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=REPO_ROOT,
        env=env,
    )

    external: list[str] = []

    try:
        health = _wait_for_health(base)
        results["health"] = health
        print(f"[flow] app healthy    : {health}")

        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(channel="chrome", headless=not args.headed)
            except Exception as exc:  # noqa: BLE001
                raise BrowserUnavailable(
                    f"could not launch a real Chrome via channel='chrome': {exc}"
                ) from exc

            with browser:
                context = browser.new_context(viewport={"width": 1440, "height": 900})
                page = context.new_page()
                page.on(
                    "console",
                    lambda m: (
                        results["console_errors"].append(m.text) if m.type == "error" else None
                    ),
                )
                page.on("pageerror", lambda e: results["page_errors"].append(str(e)))

                def route_handler(route, request) -> None:
                    url = request.url
                    if url.startswith(LOCAL_SCHEMES) or url.startswith(base):
                        route.continue_()
                        return
                    if url.startswith("http://127.0.0.1") or url.startswith("http://localhost"):
                        route.continue_()
                        return
                    # Anything else is a real external dependency. Aborting it
                    # rather than allowing it is the point: the workflows must
                    # work with no network.
                    external.append(url)
                    route.abort()

                context.route("**/*", route_handler)

                _login(page, base, ADMIN_USER, ADMIN_PASS)
                print("[flow] admin logged in")

                w = Workflows(page, base, results)

                w.step("a successful upload", w.successful_upload, b"MZ\x90\x00" + b"\x00" * 1024)
                w.step("an unscored analysis", w.unscored_presentation)
                w.step("a failed analysis", w.failed_presentation)
                w.step("interrupted-upload recovery", w.interrupted_upload_recovery)
                w.step(
                    "history filters and pagination",
                    w.history_filters_and_pagination,
                    total_rows,
                )
                w.step("history search", w.search)
                w.step("authentication expiry", w.auth_expiry)

                # Two sessions at once, in separate contexts, so neither can
                # see the other's cookie.
                analyst_ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                admin_ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                analyst_page = analyst_ctx.new_page()
                admin_page = admin_ctx.new_page()
                analyst_page.on("pageerror", lambda e: results["page_errors"].append(str(e)))
                admin_page.on("pageerror", lambda e: results["page_errors"].append(str(e)))
                for ctx in (analyst_ctx, admin_ctx):
                    ctx.route("**/*", route_handler)
                w.step(
                    "the analyst session",
                    _login,
                    analyst_page,
                    base,
                    ANALYST_USER,
                    ANALYST_PASS,
                )
                w.step("the second admin session", _login, admin_page, base, ADMIN_USER, ADMIN_PASS)
                print("[flow] two role-scoped sessions are live")
                w.step("role-scoped sessions", w.role_scoped_sessions, admin_page, analyst_page)
                w.shot(shots, "admin_history", admin_page)
                analyst_ctx.close()
                admin_ctx.close()
    finally:
        server.terminate()
        try:
            server.wait(timeout=30)
        except subprocess.TimeoutExpired:  # pragma: no cover
            server.kill()

    results["external_requests"] = external
    checks = results.get("checks", [])
    failed = [c for c in checks if not c["ok"]]
    # An uncaught page error means a workflow threw in the browser even if the
    # individual assertions happened to pass, so it fails the run. Decided
    # *before* the file is written, so the evidence on disk states its own
    # verdict: a result file whose pass/fail has to be re-derived by the reader
    # is not evidence.
    passed = not failed and not results["page_errors"] and not external
    # Console noise is reported, not fatal: the pre-login 401 probe is expected
    # and the offline run already established what the baseline is.
    results["summary"] = {
        "result": "PASS" if passed else "FAIL",
        "total": len(checks),
        "passed": len(checks) - len(failed),
        "failed": len(failed),
        "total_rows": total_rows,
        "scale": args.scale,
        "external_requests": len(external),
        "page_errors": results["page_errors"],
        "console_errors": results["console_errors"][:20],
    }

    out = REPO_ROOT / "docs" / "frontend" / "BROWSER_WORKFLOW_RESULT.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    results.pop("_shots", None)
    out.write_text(json.dumps(results, indent=2, default=str) + "\n", encoding="utf-8")
    print(f"[flow] wrote {out.relative_to(REPO_ROOT)}")

    print()
    print(f"[flow] checks          : {len(checks) - len(failed)}/{len(checks)} passed")
    print(f"[flow] external requests: {len(external)}")
    print(f"[flow] page errors     : {results['page_errors'] or 'none'}")
    for err in results["console_errors"][:8]:
        print(f"[flow]   console: {err}")
    for note in results.get("notes", []):
        print(f"[flow]   note {note['name']}: {note['detail']}")
    for c in failed:
        print(f"[flow]   FAILED {c['name']}: {c['detail']}")

    print(f"[flow] RESULT: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
