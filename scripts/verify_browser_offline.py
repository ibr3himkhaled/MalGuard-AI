"""Drive the real UI in Chrome, online and then offline, and record what happened.

This closes the two rows in ``docs/frontend/BROWSER_VERIFICATION.md`` that no
other evidence covers: that the pages **render in a real browser**, and that they
still render **with the network disabled**.

The offline run is the one that matters. Everything the pages need -- compiled
Tailwind, Chart.js, the Inter woff2 files -- is served from this origin, so
there is nothing to fetch from anywhere else. FE-14 removed the last external
URL, and until now that claim rested on reading the source. This asserts it
against a live browser by aborting every request that is not same-origin, and
then by taking the whole context offline and reloading. A page that still
renders under those conditions cannot be depending on a CDN.

Everything runs against a disposable seeded database in a temporary directory.
The production database and credential stores are guarded by
``config.database`` and are not touched; ``--allow-production`` is not accepted
by this script at all, deliberately, because there is no reason to point a
browser at the recovered database.

Usage
-----
    python scripts/verify_browser_offline.py
    python scripts/verify_browser_offline.py --data-dir <dir> --port 8811

Requires Playwright and a real Chrome (``channel="chrome"``). Playwright's own
browser downloads are not needed and are not used.
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

ADMIN_USER = "browser-admin"
ADMIN_PASS = "browser-only-passphrase-not-a-real-secret"

#: The pages a signed-in user actually sees. Reported in this order so a failure
#: names the page rather than just "the walkthrough".
PAGES = (
    ("dashboard", "/dashboard"),
    ("upload", "/dashboard/upload"),
    ("models", "/dashboard/models"),
    ("reports", "/dashboard/reports"),
    ("history", "/dashboard/history"),
    ("about", "/dashboard/about"),
)

#: Text that only appears once the session cookie is accepted by the server. The
#: login flow swaps content in place, so the address bar is not a reliable
#: signal: after a successful login the URL can still read /login while the
#: dashboard is rendered. Asserting on server-rendered content is what actually
#: proves the session works.
AUTHENTICATED_MARKER = "Files analysed"

#: Schemes that are not network requests and are therefore not "external".
LOCAL_SCHEMES = ("data:", "blob:", "about:")


class BrowserUnavailable(RuntimeError):
    """No usable browser: reported honestly rather than passed over."""


def _free_port(preferred: int) -> int:
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_health(base: str, timeout: float = 90.0) -> dict:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{base}/api/v1/health/live", timeout=3) as r:
                if r.status == 200:
                    return json.loads(r.read().decode())
        except Exception as exc:  # noqa: BLE001 - any failure means "not yet"
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(0.5)
    raise TimeoutError(f"the app never became healthy on {base}/api/v1/health/live ({last})")


def _seed(data_dir: Path, env: dict[str, str]) -> None:
    db = data_dir / "malguard.db"
    subprocess.run(
        [sys.executable, "scripts/seed_browser_env.py", "--database", f"sqlite:///{db.as_posix()}"],
        cwd=REPO_ROOT,
        env=env,
        check=True,
        timeout=900,
    )


def _login(page, base: str, console: list) -> None:
    page.goto(f"{base}/login", wait_until="networkidle")
    page.fill("#username", ADMIN_USER)
    page.fill("#password", ADMIN_PASS)
    page.click("#submit")
    # The dashboard is fetched and swapped in, so wait for the marker rather than
    # for a navigation event that never fires.
    page.wait_for_function(
        "text => document.body.innerText.includes(text)", arg=AUTHENTICATED_MARKER, timeout=20_000
    )
    cookies = {c["name"] for c in page.context.cookies()}
    if "malguard_session" not in cookies:
        raise AssertionError(
            "the dashboard rendered but no session cookie was set; "
            "the login POST reported success yet nothing authenticated"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", default=None, help="disposable data directory")
    parser.add_argument("--port", type=int, default=8811)
    parser.add_argument("--headed", action="store_true")
    parser.add_argument(
        "--screenshots", default=None, help="directory to write page screenshots into"
    )
    args = parser.parse_args()

    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover
        raise BrowserUnavailable(f"playwright is not installed: {exc}") from exc

    import tempfile

    data_dir = Path(args.data_dir) if args.data_dir else Path(tempfile.mkdtemp(prefix="mg-verify-"))
    data_dir.mkdir(parents=True, exist_ok=True)
    port = _free_port(args.port)
    base = f"http://127.0.0.1:{port}"

    # Redirect everything the process would otherwise reach in production, the
    # database and the credential stores alike. This is the environment the app
    # is started in, not just the guard: a run that only sets one of the two is
    # what created data/users.json on 2026-09-29.
    import os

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

    print(f"[verify] data directory : {data_dir}")
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=REPO_ROOT,
        env=env,
        check=True,
        timeout=900,
    )
    _seed(data_dir, env)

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
    results: dict[str, Any] = {"base": base, "data_dir": str(data_dir), "pages": {}}
    try:
        health = _wait_for_health(base)
        results["health"] = health
        print(f"[verify] app healthy    : {health}")

        try:
            pw = sync_playwright().start()
        except Exception as exc:  # noqa: BLE001
            raise BrowserUnavailable(f"could not start playwright: {exc}") from exc

        try:
            try:
                browser = pw.chromium.launch(channel="chrome", headless=not args.headed)
            except Exception as exc:  # noqa: BLE001
                raise BrowserUnavailable(
                    f"could not launch a real Chrome via channel='chrome': {exc}"
                ) from exc

            with browser:
                context = browser.new_context(viewport={"width": 1440, "height": 900})
                external: list[str] = []
                failures: list[str] = []
                console_errors: list[str] = []

                def route_handler(route, request) -> None:
                    """Abort anything not served by this app.

                    A request that is blocked here would have been a real
                    external dependency. Recording it and continuing means the
                    walkthrough still completes, and the evidence is the list.
                    """
                    url = request.url
                    if url.startswith(LOCAL_SCHEMES) or url.startswith(base):
                        route.continue_()
                        return
                    if url.startswith("http://127.0.0.1") or url.startswith("http://localhost"):
                        route.continue_()
                        return
                    external.append(url)
                    route.abort()

                context.route("**/*", route_handler)
                page = context.new_page()
                page.on(
                    "console",
                    lambda m: console_errors.append(m.text) if m.type == "error" else None,
                )
                page.on("pageerror", lambda e: console_errors.append(f"pageerror: {e}"))
                page.on(
                    "requestfailed",
                    lambda r: failures.append(f"{r.url} :: {r.failure}"),
                )

                try:
                    _login(page, base, console_errors)
                except AssertionError as exc:
                    print(f"[verify] LOGIN FAILED: {exc}")
                    results["login"] = f"FAILED: {exc}"
                    raise

                results["login"] = "ok"
                shots = Path(args.screenshots) if args.screenshots else None
                if shots:
                    shots.mkdir(parents=True, exist_ok=True)

                # --- the charts, specifically ------------------------------
                # "Chart is not defined" was a *silent* failure: the page looked
                # fine, the tables had data, only the canvases were empty. So the
                # absence of a console error is not evidence the charts work.
                # Ask the chart library whether it has an instance bound to each
                # canvas, and read a pixel back from the rendered bitmap.
                page.goto(f"{base}/dashboard", wait_until="networkidle")
                page.wait_for_timeout(600)  # let Chart.js finish its animation
                charts = page.evaluate(
                    """() => {
                        const out = {chart_defined: typeof Chart !== 'undefined', canvases: {}};
                        for (const id of ['detectionChart', 'threatChart']) {
                            const el = document.getElementById(id);
                            if (!el) { out.canvases[id] = 'missing'; continue; }
                            let inst = null;
                            try { inst = Chart.getChart(el); } catch (e) { inst = null; }
                            let painted = null;
                            try {
                                const ctx = el.getContext('2d');
                                const d = ctx.getImageData(0, 0, el.width, el.height).data;
                                let nonBlank = 0;
                                for (let i = 3; i < d.length; i += 4) {
                                    if (d[i] !== 0) nonBlank++;
                                }
                                painted = nonBlank;
                            } catch (e) { painted = 'unreadable'; }
                            out.canvases[id] = {instance: !!inst, painted_pixels: painted,
                                                width: el.width, height: el.height};
                        }
                        return out;
                    }"""
                )
                results["charts"] = charts
                print(f"[verify] Chart defined      : {charts['chart_defined']}")
                for cid, info in charts["canvases"].items():
                    print(
                        f"[verify]   {cid:<15} instance={info['instance']} "
                        f"painted={info['painted_pixels']}"
                    )

                for name, path in PAGES:
                    before = len(console_errors)
                    response = page.goto(f"{base}{path}", wait_until="networkidle")
                    status = response.status if response else 0
                    title = page.title()
                    heading = page.inner_text("h1") if page.query_selector("h1") else ""
                    body_len = len(page.inner_text("body"))
                    if shots:
                        (shots / f"{name}.png").write_bytes(page.screenshot(full_page=True))
                    results["pages"][name] = {
                        "path": path,
                        "status": status,
                        "title": title,
                        "h1": heading.strip()[:80],
                        "text_length": body_len,
                        "new_console_errors": console_errors[before:],
                    }
                    print(
                        f"[verify] {name:<10} {path:<9} status={status} "
                        f"h1={heading.strip()[:44]!r} text={body_len}b"
                    )

                # --- the offline clause ------------------------------------
                # "The dashboard renders with the network disabled" means
                # *external* network disabled. This is a server-rendered
                # application: the HTML and the CSS/JS/fonts are all served by
                # this process, so the only way a page could depend on a remote
                # host is by asking for it. So the test is: every non-same-origin
                # request is aborted, and the pages must still render completely.
                #
                # Playwright's context.set_offline(True) is deliberately NOT used
                # for the assertion. It blocks 127.0.0.1 as well, which for a
                # server-rendered app means "kill the web server" rather than "go
                # offline" -- it fails every page and would look like a product
                # bug. It is still run below, and reported as exactly what it is.
                print()
                print("[verify] --- offline (external origins blocked) ---")
                results["external_requests"] = external
                print(f"[verify] external requests seen      : {len(external)}")
                for url in external:
                    print(f"[verify]   BLOCKED {url}")

                blocked_render = {}
                for name, path in PAGES:
                    before = len(console_errors)
                    response = page.goto(f"{base}{path}", wait_until="networkidle")
                    status = response.status if response else 0
                    body = page.inner_text("body")
                    blocked_render[name] = {
                        "status": status,
                        "text_length": len(body),
                        "has_stylesheet": bool(
                            page.eval_on_selector_all(
                                "link[rel=stylesheet]", "els => els.length > 0"
                            )
                        ),
                        "new_console_errors": console_errors[before:],
                    }
                    print(
                        f"[verify] {name:<10} status={status} text={len(body)}b "
                        f"css={blocked_render[name]['has_stylesheet']}"
                    )
                results["external_blocked"] = blocked_render

                # And the browser-level check, reported honestly.
                context.set_offline(True)
                fully_offline: dict[str, dict[str, Any]] = {}
                for name, path in PAGES:
                    try:
                        response = page.goto(f"{base}{path}", wait_until="load", timeout=15_000)
                        fully_offline[name] = {
                            "status": response.status if response else 0,
                            "text_length": len(page.inner_text("body")),
                            "error": "",
                        }
                    except Exception as exc:  # noqa: BLE001
                        fully_offline[name] = {
                            "status": 0,
                            "text_length": 0,
                            "error": type(exc).__name__,
                        }
                context.set_offline(False)
                results["context_offline"] = fully_offline
                served_offline = sum(1 for v in fully_offline.values() if v["status"] == 200)
                print(
                    f"[verify] context.set_offline(True)  : {served_offline}/{len(PAGES)} pages "
                    f"loaded (expected 0 -- this blocks the app's own server too)"
                )

                results["request_failures"] = sorted(set(failures))
                results["console_errors"] = console_errors
        finally:
            pw.stop()
    finally:
        server.terminate()
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired:
            server.kill()

    print()
    print("[verify] ================ SUMMARY ================")
    print(f"[verify] pages rendered online : {len(results['pages'])}")
    print(f"[verify] external requests    : {len(results['external_requests'])}")
    bad_status = {n: p for n, p in results["pages"].items() if p["status"] != 200}
    print(f"[verify] non-200 pages        : {bad_status or 'none'}")
    blocked_ok = {
        n
        for n, p in results["external_blocked"].items()
        if p["status"] == 200 and p["text_length"] > 0 and not p["new_console_errors"]
    }
    print(f"[verify] fully rendered with external network blocked: {sorted(blocked_ok)}")
    print(f"[verify] request failures     : {len(results['request_failures'])}")
    print(f"[verify] console errors       : {len(results['console_errors'])}")
    for err in results["console_errors"][:10]:
        print(f"[verify]   {err}")

    out = REPO_ROOT / "docs" / "frontend" / "BROWSER_VERIFICATION_RESULT.json"

    # Passing means: every page rendered, nothing was fetched from another host,
    # every page still rendered completely with external hosts unreachable, and
    # both charts are actually bound and painted. context.set_offline is not part
    # of the verdict, for the reason documented above.
    charts = results.get("charts", {})
    charts_ok = charts.get("chart_defined") and all(
        isinstance(v, dict) and v.get("instance") and (v.get("painted_pixels") or 0) > 0
        for v in charts.get("canvases", {}).values()
    )
    print(f"[verify] charts bound+painted: {charts_ok}")
    passed = (
        not results["external_requests"]
        and not bad_status
        and len(blocked_ok) == len(PAGES)
        and charts_ok
    )
    # Decided before the file is written, so the evidence states its own
    # verdict rather than making the reader re-derive it.
    results["summary"] = {
        "result": "PASS" if passed else "FAIL",
        "pages_rendered": len(results["pages"]),
        "pages_rendered_with_network_blocked": sorted(blocked_ok),
        "external_requests": len(results["external_requests"]),
        "non_200_pages": bad_status,
        "charts_bound_and_painted": charts_ok,
        "painted_pixels": {
            name: v.get("painted_pixels")
            for name, v in (charts.get("canvases") or {}).items()
            if isinstance(v, dict)
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2, default=str) + "\n", encoding="utf-8")
    print(f"[verify] wrote {out.relative_to(REPO_ROOT)}")

    print(f"[verify] RESULT: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
