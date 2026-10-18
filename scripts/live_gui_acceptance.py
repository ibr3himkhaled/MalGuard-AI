"""Live GUI acceptance: drive the real browser UI through the six signature-first
validation cases on a disposable instance.

Browser automation without a new framework. Playwright is the tool the
repository's M10.1 browser flows use, but it is not installed in this
environment and installing a browser framework is out of scope here. The system
Google Chrome is therefore driven directly over the Chrome DevTools Protocol
(``websockets`` is present in every uvicorn install). That is a real browser
rendering the real frontend: navigation, the real login form, the real
``<input type="file">`` (``DOM.setFileInputFiles`` is the same mechanism
Playwright uses) and real clicks. No case is satisfied by calling the API from
outside the browser -- HTTP responses are only *observed* on the way through, as
evidence, never as a substitute for the workflow.

Everything writes outside the repository. Data, uploads, screenshots and the
Chrome profile live in a scratch directory created for this run; the database and
both credential stores are redirected to it and guarded as disposable
(``MALGUARD_REQUIRE_DISPOSABLE_*``), exactly as the M10.1 browser verification
does. The production database, the ``models/`` artifacts and every other store
are never opened for writing.

Credentials come from the disposable fixture account declared in
``scripts/seed_browser_env.py`` -- that is the established temporary test-account
mechanism, and its passphrase is a fixed fixture constant scoped to scratch
stores. No credential is printed or written to the report or the JSON record.

Usage::

    python scripts/live_gui_acceptance.py            # headless Chrome
    python scripts/live_gui_acceptance.py --base E:/scratch/gui
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import websockets

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.verify_browser_workflows import (  # noqa: E402
    _free_port,
    _run,
    _wait_for_health,
)

CHROME_CANDIDATES = (
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
)

#: Fixed staging root used by the earlier validation sprints. The staged samples
#: are re-used (never re-downloaded) after their hashes are re-checked.
STAGED_SAMPLES = Path("E:/MalGuard-data/real_file_validation/samples")

SESSION_COOKIE = "malguard_session"
AUTH_MARKER = "Files Analyzed"

#: (id, label, staged key, upload name, expected detected family, expected path)
CASE_SPECS: tuple[tuple[str, str, str, str, str, str], ...] = (
    ("S1", "valid APK", "S1", "app-release.apk", "apk", "production-ml-path"),
    ("S2", "valid PDF", "S2", "0001-pdf.pdf", "pdf", "production-ml-path"),
    ("S3", "real PE executable", "S3", "where.exe", "pe", "experimental-blocked-path"),
    ("S4", "plain text named .pdf", "S4", "notreally.pdf", "referrer: pdf",
     "rejected-before-inference"),
    ("S5", "empty file named .pdf", "S5", "empty.pdf", "referrer: pdf",
     "rejected-before-inference"),
    ("S6", "ZIP archive named .pdf", "S6", "zip-renamed.pdf", "archive", "archive-static-path"),
)


class CdpError(RuntimeError):
    """A CDP call failed, or a browser step could not be carried out."""


# --------------------------------------------------------------------- CDP driver


class Page:
    """One browser tab: its own websocket connection and its own event pump."""

    def __init__(self, target: dict[str, Any]) -> None:
        self.target = target
        self.http: dict[str, dict[str, Any]] = {}
        self.bodies: dict[str, str] = {}
        self.dialogs: list[str] = []
        self._ws: Any = None
        self._next = 0
        self._pending: dict[int, asyncio.Future[dict]] = {}

    async def start(self) -> "Page":
        self._ws = await websockets.connect(self.target["webSocketDebuggerUrl"], max_size=None)
        asyncio.create_task(self._pump())
        for method in ("Page.enable", "Runtime.enable", "DOM.enable", "Network.enable"):
            await self._send(method)
        return self

    async def _pump(self) -> None:
        try:
            async for raw in self._ws:
                message = json.loads(raw)
                if "id" in message:
                    future = self._pending.pop(message["id"], None)
                    if future and not future.done():
                        future.set_result(message)
                    continue
                self._on_event(message)
        except Exception as exc:  # noqa: BLE001 - a dead tab fails every wait
            for ident, future in list(self._pending.items()):
                if not future.done():
                    future.set_exception(CdpError(f"tab closed: {exc}"))
                    self._pending.pop(ident, None)

    def _on_event(self, message: dict) -> None:
        method = message.get("method")
        params = message.get("params") or {}
        if method == "Network.responseReceived":
            response = params.get("response") or {}
            self.http[str(params.get("requestId"))] = {
                "url": response.get("url", ""),
                "status": response.get("status", 0),
                "type": params.get("type", ""),
            }
            # Analysis responses are the evidence of record: fetch them as soon
            # as they exist, because the response buffer is released as soon as
            # the page navigates to the result page.
            if "/api/v1/analyze/" in response.get("url", ""):
                self._track_body(str(params.get("requestId")))
        elif method == "Network.loadingFinished":
            self._track_body(str(params.get("requestId")))
        elif method == "Page.javascriptDialogOpening":
            self.dialogs.append(params.get("message", ""))
            # The reload-recovery prompt is answered "no": a fresh tab must not
            # silently re-attach to an analysis left over from an earlier case.
            asyncio.create_task(self._dismiss_dialog())

    async def _dismiss_dialog(self) -> None:
        try:
            await self._send("Page.handleJavaScriptDialog", accept=False)
        except Exception:  # noqa: BLE001 - the dialog may already be gone
            pass

    def _track_body(self, request_id: str) -> None:
        async def _fetch() -> None:
            try:
                result = await self._send("Network.getResponseBody", requestId=request_id)
                body = result.get("body", "")
                if isinstance(body, str):
                    self.bodies[request_id] = body
            except Exception:  # noqa: BLE001 - bodies are optional evidence
                pass

        asyncio.create_task(_fetch())

    async def _send(self, method: str, **params: Any) -> dict:
        self._next += 1
        ident = self._next
        future: asyncio.Future[dict] = asyncio.get_running_loop().create_future()
        self._pending[ident] = future
        await self._ws.send(json.dumps({"id": ident, "method": method, "params": params}))
        message = await asyncio.wait_for(future, 60)
        if message.get("error"):
            raise CdpError(f"{method}: {message['error']}")
        return message.get("result", {})

    # ---------------------------------------------------------------- page API

    async def goto(self, url: str, timeout: float = 30.0) -> None:
        self.http.clear()
        self.bodies.clear()
        await self._send("Page.navigate", url=url)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                ready = await self.evaluate("document.readyState === 'complete'")
            except Exception:  # noqa: BLE001 - context is rebuilding
                ready = False
            if ready:
                return
            await asyncio.sleep(0.2)
        raise CdpError(f"navigation never completed: {url}")

    async def evaluate(self, expression: str) -> Any:
        try:
            result = await self._send(
                "Runtime.evaluate",
                expression=expression,
                returnByValue=True,
                awaitPromise=True,
            )
        except CdpError as exc:  # evaluation context can briefly vanish on navigate
            if "No target with given id" in str(exc) or "Cannot find context" in str(exc):
                return None
            if "Object reference chain is too long" in str(exc):
                return None
            raise
        if result.get("exceptionDetails"):
            description = str(
                result["exceptionDetails"].get("exception", {}).get("description", "")
            )
            if "Cannot read properties of null" in description:
                return None
            raise CdpError(f"page evaluation failed: {description[:400]}")
        return result.get("result", {}).get("value")

    async def wait_js(self, expression: str, timeout: float, poll: float = 0.4) -> Any:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                value = await self.evaluate(expression)
            except Exception:  # noqa: BLE001 - keep polling; the page is mid-load
                await asyncio.sleep(poll)
                continue
            if value:
                return value
            await asyncio.sleep(poll)
        raise CdpError(f"condition never became true within {timeout:.0f}s: {expression[:140]}")

    async def select_file(self, selector: str, path: Path) -> int:
        document = await self._send("DOM.getDocument", depth=-1)
        root = document.get("root", {})
        node = await self._send("DOM.querySelector", nodeId=root["nodeId"], selector=selector)
        if not node.get("nodeId"):
            raise CdpError(f"file input not found: {selector}")
        await self._send(
            "DOM.setFileInputFiles", files=[str(path.resolve())], nodeId=node["nodeId"]
        )
        await asyncio.sleep(0.25)
        count = int(await self.evaluate(f"document.querySelector({selector!r}).files.length") or 0)
        if count != 1:
            raise CdpError(f"the browser registered {count} files for {selector}")
        # The upload page updates its own display on 'change'; firing it is the
        # same event a real file picker produces.
        await self.evaluate(
            f"document.querySelector({selector!r}).dispatchEvent(new Event('change'))"
        )
        await asyncio.sleep(0.25)
        return count

    async def click(self, selector: str) -> None:
        await self.evaluate(f"document.querySelector({selector!r}).click()")
        await asyncio.sleep(0.3)

    async def screenshot(self, path: Path) -> None:
        data = (await self._send("Page.captureScreenshot", format="png")).get("data")
        if data:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(base64.b64decode(data))

    async def url_statuses(self, needle: str) -> list[dict[str, Any]]:
        return [dict(entry) for entry in self.http.values() if needle in entry.get("url", "")]

    async def response_body(self, needle: str) -> Any:
        """The last JSON body captured for a request whose URL contains *needle*."""
        match: str | None = None
        for request_id, entry in self.http.items():
            if needle in entry.get("url", "") and request_id in self.bodies:
                match = request_id
        if match is None:
            return None
        raw = self.bodies[match]
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return raw

    async def terminal_body(self, needle: str) -> Any:
        """The LAST captured JSON body that reports a terminal analysis state.

        The upload page polls the same URL while the analysis runs, so the
        bodies are responses at different moments. The poll that captured the
        terminal state is the one that describes what the result page shows.
        """
        captured: list[Any] = []
        for request_id, entry in self.http.items():
            if needle not in entry.get("url", "") or request_id not in self.bodies:
                continue
            try:
                captured.append(json.loads(self.bodies[request_id]))
            except json.JSONDecodeError:
                continue
        for body in reversed(captured):
            if isinstance(body, dict) and body.get("status") in (
                "completed",
                "failed",
                "cancelled",
            ):
                return body
        return captured[-1] if captured else None

    async def cookies(self, url: str) -> list[str]:
        return [
            cookie.get("name", "")
            for cookie in (await self._send("Network.getCookies", urls=[url])).get(
                "cookies", []
            )
        ]

    async def page_json(self, path: str) -> Any:
        """Fetch a same-origin JSON document from inside the page context.

        Evidence-only reading of what the session can already see; the UI
        remains the source of truth for presentation.
        """
        expression = (
            "(async () => { const r = await fetch(%r, {credentials: 'same-origin'});"
            " return {status: r.status, body: await r.text()}; })()" % path
        )
        result = await self.evaluate(expression)
        if not isinstance(result, dict):
            return None
        try:
            return json.loads(result.get("body") or "")
        except json.JSONDecodeError:
            return None

    async def close(self) -> None:
        try:
            await self._ws.close()
        except Exception:  # noqa: BLE001 - the tab may already be gone
            if self._ws is not None:
                self._ws.abort()


class Browser:
    """A disposable headless Chrome."""

    def __init__(self, port: int, profile_dir: Path) -> None:
        self.port = port
        self.profile_dir = profile_dir
        self.process: subprocess.Popen | None = None
        self.pages: list[Page] = []

    def start(self) -> None:
        chrome = next((path for path in CHROME_CANDIDATES if path.is_file()), None)
        if chrome is None:
            raise CdpError(
                "Google Chrome was not found on this machine, so the browser step cannot run"
            )
        self.process = subprocess.Popen(  # noqa: S603 - pinned binary, argument list, no shell
            [
                str(chrome),
                "--headless=new",
                f"--remote-debugging-port={self.port}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--window-size=1440,900",
                str(self.profile_dir),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def _json(self, path: str, method: str = "GET") -> Any:
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method)
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)

    async def new_page(self) -> Page:
        for _ in range(60):
            try:
                target = self._json("/json/new?about:blank", method="PUT")
            except (urllib.error.HTTPError, urllib.error.URLError):
                await asyncio.sleep(0.25)
                continue
            page = await Page(target).start()
            self.pages.append(page)
            return page
        raise CdpError("chrome did not answer /json/new")

    def stop(self) -> None:
        # Terminating the process closes every tab socket; the per-page sockets
        # are closed by the caller while the loop is still alive.
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:  # pragma: no cover
                self.process.kill()


# --------------------------------------------------------------- instance setup


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _prepare_samples(base_dir: Path) -> dict[str, dict[str, Any]]:
    """Re-verify the staged samples and derive the S6 control locally."""
    samples: dict[str, dict[str, Any]] = {}
    for case_id, filename in (
        ("S1", "app-release.apk"),
        ("S2", "0001-pdf.pdf"),
        ("S3", "where.exe"),
        ("S4", "notreally.pdf"),
        ("S5", "empty.pdf"),
    ):
        path = STAGED_SAMPLES / filename
        if not path.is_file():
            samples[case_id] = {"available": False, "reason": f"staged file missing: {filename}"}
            continue
        samples[case_id] = {
            "available": True,
            "file_name": filename,
            "sha256": _sha256(path),
            "bytes": path.stat().st_size,
            "path": path,
        }

    # S6 needs a ZIP container carrying a .pdf name. Building it locally from a
    # few text entries is the honest control: no dataset is downloaded and the
    # file lives outside the repository like every other sample.
    sample_dir = base_dir / "samples"
    sample_dir.mkdir(parents=True, exist_ok=True)
    local_zip = sample_dir / "zip-renamed.pdf"
    if not local_zip.is_file():
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("sheet1.csv", "a,b,c\n1,2,3\n")
            archive.writestr("notes.txt", "rows extracted from a spreadsheet export\n")
        local_zip.write_bytes(buffer.getvalue())
    samples["S6"] = {
        "available": True,
        "file_name": "zip-renamed.pdf",
        "sha256": _sha256(local_zip),
        "bytes": local_zip.stat().st_size,
        "path": local_zip,
        "provenance": "locally built ZIP container renamed to .pdf (negative control)",
    }
    return samples


def _prepare_instance(port: int, data_dir: Path) -> tuple[subprocess.Popen, str, dict]:
    """Stand up a disposable instance the way the M10.1 browser flows do."""
    from scripts.seed_browser_env import ADMIN_USER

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

    db = (data_dir / "malguard.db").as_posix()
    _run([sys.executable, "-m", "alembic", "upgrade", "head"], env, 900)
    _run(
        [sys.executable, "scripts/seed_browser_env.py", "--database", f"sqlite:///{db}"],
        env,
        900,
    )

    server = subprocess.Popen(  # noqa: S603 - repository entry point, env-pinned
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
    base = f"http://127.0.0.1:{port}"
    health = _wait_for_health(base)
    # The fixture account is documented in seed_browser_env.py; only the name is
    # recorded and never the passphrase.
    return server, base, {"fixture_admin_user": ADMIN_USER, "health": health}


# ------------------------------------------------------------------ page helpers

_UPLOAD_RENDER_JS = """(() => ({
    url: location.pathname,
    hasForm: !!document.getElementById('uploadForm'),
    hasFileInput: !!document.getElementById('fileInput'),
    hasDropZone: !!document.getElementById('dropZone'),
    submitDisabled: !!(document.getElementById('submitBtn') || {}).disabled,
    initialProgressHidden: document.getElementById('progressSection').classList.contains('hidden')
}))()"""

_SELECTED_JS = """(() => ({
    name: document.getElementById('fileName').textContent,
    size: document.getElementById('fileSize').textContent,
    submitEnabled: !(document.getElementById('submitBtn') || {}).disabled
}))()"""

_PROCESSING_JS = """(() => ({
    visible: !document.getElementById('progressSection').classList.contains('hidden'),
    stage: document.getElementById('progressStage').textContent,
    badge: document.getElementById('progressBadge').textContent
}))()"""

_TERMINAL_JS = """(() => {
    const onDetail = location.pathname.indexOf('/dashboard/analysis/') === 0;
    const alert = document.querySelector('#resultSection [role="alert"]');
    if (onDetail) return {kind: 'detail', path: location.pathname};
    if (alert) return {kind: 'alert', text: alert.innerText.slice(0, 500)};
    return null;
})()"""

_DETAIL_FACTS_JS = """(() => {
    const text = document.body.innerText;
    const pick = (needle) => {
        const index = text.indexOf(needle);
        return index < 0 ? null : text.slice(index, index + nibble).trim();
    };
    const nibble = 160;
    return {
        path: location.pathname,
        title: document.title,
        format: pick('Format:'),
        verdict: pick('Verdict:'),
        model: pick('Model:'),
        capability: pick('Model capability:'),
        shows_model_score: text.indexOf('Model score:') >= 0,
        risk_breakdown: text.indexOf('Risk Factors Breakdown') >= 0,
        score_basis: pick('Score basis:'),
        no_risk_score_block: text.indexOf('No risk score was produced') >= 0,
        inconclusive_block: text.indexOf('No model verdict for this file.') >= 0,
        pe_declined_block:
            text.indexOf('No registered model has been validated on PE subtype') >= 0,
        failed_block: text.indexOf('Analysis failed.') >= 0,
        static_hold_text: text.indexOf('come from static analysis and hold regardless') >= 0,
        body_chars: text.length
    };
})()"""


def _presentational_issue(api: dict, facts: dict) -> str | None:
    """Nothing on the page may claim ML ran when the backend says it did not."""
    confidence = api.get("ml_confidence")
    if (facts.get("shows_model_score") is True) != (confidence is not None):
        return (
            f"page shows a model score when the recorded confidence is {confidence!r} "
            "or omits one that exists"
        )
    # The model identity is shown with or without a score, so what is honest is
    # that both agree on which model it is.
    api_model = api.get("model_name")
    api_version = api.get("model_version")
    page_model = facts.get("model") or ""
    if api_model and page_model:
        expected = f"Model: {api_model}" + (f" v{api_version}" if api_version else "")
        if not page_model.startswith(expected):
            return f"page names {page_model[:80]!r} but the recorded model is {api_model!r}"
    return None


def _leak_scan(text: str, markers: tuple[str, ...]) -> list[str]:
    return [marker for marker in markers if marker in text]


def _sensitive_markers(base_dir: Path) -> tuple[str, ...]:
    """Strings that must never surface on a rendered page, by design."""
    markers = [
        "Traceback (most recent call last)",
        "SyntaxError",
        "Internal Server Error",
        "postgresql://",
        "sqlite:///",
        "malguard.db",
        "users.json",
        "X-CSRF-Token",
        "csrf_token",
        str(base_dir),
        str(REPO_ROOT),
    ]
    return tuple(marker for marker in markers if marker)


# ---------------------------------------------------------------------- the run


async def _login(page: Page, base: str, fixture: dict[str, Any]) -> dict[str, Any]:
    """Log in through the rendered form and require the dashboard marker."""
    started = time.time()
    await page.goto(f"{base}/login")
    pre_state = await page.evaluate(
        "(() => ({user: !!document.getElementById('username'),"
        " pass: !!document.getElementById('password'),"
        " submit: !!document.getElementById('submit')}))()"
    )
    username_field = "document.getElementById('username')"
    password_field = "document.getElementById('password')"
    await page.evaluate(
        "%s.value = %s" % (username_field, json.dumps(fixture["fixture_admin_user"]))
    )
    await page.evaluate(
        "%s.dispatchEvent(new Event('input', {bubbles: true}))" % username_field
    )
    await page.evaluate(
        "%s.value = %s" % (password_field, json.dumps(_fixture_password()))
    )
    await page.evaluate(
        "%s.dispatchEvent(new Event('input', {bubbles: true}))" % password_field
    )
    await page.click("#submit")
    await page.wait_js(
        "document.body.innerText.indexOf(%r) >= 0" % AUTH_MARKER, timeout=25
    )
    cookie_names = await page.cookies(base)
    reached = await page.evaluate("location.pathname")
    statuses = await page.url_statuses("/api/v1/auth/login")
    login_status = max([e["status"] for e in statuses], default=0)
    return {
        "status": "passed",
        "login_http": login_status,
        "credentials_rendered": pre_state,
        "landed_on": reached,
        "authenticated_marker_seen": AUTH_MARKER,
        "session_cookie_present": SESSION_COOKIE in cookie_names,
        "seconds": round(time.time() - started, 2),
    }


def _fixture_password() -> str:
    """Read the fixture passphrase from the module that owns it, not from here."""
    from scripts.seed_browser_env import ADMIN_PASS

    return ADMIN_PASS


async def _run_case(
    page: Page,
    base: str,
    case: dict[str, Any],
    sample: dict[str, Any],
    shots_dir: Path,
    leak_markers: tuple[str, ...],
    terminal_timeout: float = 240.0,
) -> dict[str, Any]:
    """Upload one sample through the rendered form and record everything it does."""
    case_id, expected = case["id"], case["expected_detected"]
    record: dict[str, Any] = {
        "id": case_id,
        "label": case["label"],
        "sample": {k: v for k, v in sample.items() if k != "path"},
        "expected_detected": expected,
        "expected_path": case["expected_path"],
        "status": "not_tested",
    }
    if not sample.get("available"):
        record["status"] = "not_tested"
        record["reason"] = sample.get("reason", "sample unavailable")
        return record

    started = time.time()
    try:
        await page.goto(f"{base}/dashboard/upload")
        render = await page.evaluate(_UPLOAD_RENDER_JS)
        record["upload_screen"] = render

        await page.select_file("#fileInput", sample["path"])
        await page.screenshot(shots_dir / f"{case_id}-1-selected.png")
        record["selected"] = await page.evaluate(_SELECTED_JS)

        await page.click("#submitBtn")
        await asyncio.sleep(1.2)
        record["processing_state"] = await page.evaluate(_PROCESSING_JS)

        terminal = await page.wait_js(_TERMINAL_JS, timeout=terminal_timeout)
        post_statuses = await page.url_statuses("/api/v1/analyze/analyze")
        record["upload_http"] = max(e["status"] for e in post_statuses) if post_statuses else None
        accept_body = await page.response_body("/api/v1/analyze/analyze")

        if terminal["kind"] == "alert":
            rejected = case["expected_path"] == "rejected-before-inference"
            record["status"] = "passed" if rejected else "failed"
            record["ui_error_notice"] = terminal["text"]
            record["no_analysis_created"] = "analysis_id" not in (accept_body or {})
            detail = (accept_body or {}).get("detail") or ""
            record["api_detail"] = detail[:300]
            record["detected_file_type"] = "not classified (rejected before analysis)"
            await page.screenshot(shots_dir / f"{case_id}-2-rejected.png")
            record["rejection_message_honours_validation"] = (
                "Unsupported file type" in detail or "file_type_not_supported" in detail
            )
        else:
            analysis_id = terminal["path"].rsplit("/", 1)[-1]
            # The captured bodies race the fetch: poll until one of them
            # describes the finished analysis rather than an in-flight one.
            api_result = None
            for _ in range(12):
                api_result = await page.terminal_body("/api/v1/analyze/" + analysis_id)
                if isinstance(api_result, dict) and api_result.get("is_scored") is not None:
                    break
                await asyncio.sleep(0.5)
            if not isinstance(api_result, dict) or api_result.get("is_scored") is None:
                api_result = await page.page_json("/api/v1/analyze/" + analysis_id)
            facts = await _stable_facts(page)
            scored = case["expected_path"] != "rejected-before-inference"
            record["status"] = "passed" if scored else "failed"
            record["detected_file_type"] = (accept_body or {}).get("file_type")
            record["analysis_id_present"] = bool((accept_body or {}).get("analysis_id"))
            record["detail_path"] = terminal["path"]
            record["rendered"] = {k: v for k, v in facts.items() if k != "body_chars"}
            record["page_model_present"] = facts.get("model")
            leak = _leak_scan((await page.evaluate("document.body.innerText")) or "", leak_markers)
            record["leaked_sensitive_content"] = leak
            await page.screenshot(shots_dir / f"{case_id}-3-result.png")

            last_poll_url = "/api/v1/analyze/" + analysis_id
            poll_statuses = await page.url_statuses(last_poll_url)
            record["detail_http"] = (
                max(e["status"] for e in poll_statuses) if poll_statuses else None
            )
            record["ml"] = {
                "is_scored": (api_result or {}).get("is_scored"),
                "ml_prediction": (api_result or {}).get("ml_prediction"),
                "ml_confidence": (api_result or {}).get("ml_confidence"),
                "model_name": (api_result or {}).get("model_name"),
                "model_version": (api_result or {}).get("model_version"),
                "ml_error_present": bool((api_result or {}).get("ml_error")),
            }
            presentation_issue = _presentational_issue(api_result or {}, facts)
            record["presentation_issue"] = presentation_issue
            record["risk_score"] = (api_result or {}).get("risk_score")
            # An active-model claim that names anything other than the universal
            # model would be a misattribution; check it on every scored page.
            model_name = (api_result or {}).get("model_name")
            record["model_matches_active_universal"] = (
                model_name == "xgboost" if model_name else None
            )
            if presentation_issue:
                record["status"] = "failed"
            unexpected = record["detected_file_type"] != case["expected_detected"]
            if unexpected and expected != "referrer: pdf":
                record["status"] = "failed"
                record["reason"] = (
                    f"detected {record['detected_file_type']!r} but expected {expected!r}"
                )
    except Exception as exc:  # noqa: BLE001 - recorded, never raised past the case
        record["status"] = "failed"
        record["failure"] = f"{type(exc).__name__}: {exc}"[:500]
    record["seconds"] = round(time.time() - started, 2)
    return record


HISTORY_ROWS_JS = (
    "Array.from("
    "document.querySelectorAll('a[href*=\"/dashboard/analysis/\"]'))"
    ".map(a => ({text: a.innerText.trim(), href: a.getAttribute('href')}))"
)

_INNER_TEXT = "document.body.innerText"


async def _stable_facts(page: Page, attempts: int = 8) -> dict:
    """Detail-page facts, retried while the click's navigation settles."""
    for attempt in range(attempts):
        facts = await page.evaluate(_DETAIL_FACTS_JS)
        if facts:
            return facts
        await asyncio.sleep(0.5)
    raise CdpError("the detail page never rendered readable facts")


async def _history_support(
    page: Page, base: str, shots_dir: Path, leak_markers: tuple[str, ...]
) -> dict[str, Any]:
    """History rows, the detail page reachable from one of them, and isolation."""
    outcome: dict[str, Any] = {}
    await page.goto(f"{base}/dashboard/history")
    leak = _leak_scan((await page.evaluate(_INNER_TEXT)) or "", leak_markers)
    rows = await page.evaluate(HISTORY_ROWS_JS)
    outcome["history_rows_total"] = len(rows)
    outcome["history_leaked_sensitive_content"] = leak
    outcome["row_names"] = sorted({r["text"] for r in rows if r["text"]})

    apk_row = next((r for r in rows if r["text"].startswith("app-release.apk")), None)
    if apk_row:
        click_apk = (
            "Array.from(document.querySelectorAll("
            "'a[href*=\"/dashboard/analysis/\"]'))"
            ".find(a => a.innerText.trim().indexOf('app-release.apk') === 0)"
            ".click()"
        )
        await page.evaluate(click_apk)
        await page.wait_js(_TERMINAL_JS, timeout=30)
        facts = await _stable_facts(page)
        outcome["detail_from_history"] = {
            "row": apk_row["text"],
            "path": facts.get("path"),
            "http": max(
                (e["status"] for e in await page.url_statuses("/dashboard/analysis/")),
                default=None,
            ),
            "verdict_line": facts.get("verdict"),
            "format_line": facts.get("format"),
            "leaked_sensitive_content": _leak_scan(
                (await page.evaluate(_INNER_TEXT)) or "", leak_markers
            ),
        }
        await page.screenshot(shots_dir / "support-detail-from-history.png")
    else:
        outcome["detail_from_history"] = {"row": None, "status": "not_tested"}
    return outcome


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8841)
    parser.add_argument("--base", default="E:/MalGuard-data/live_gui_acceptance")
    parser.add_argument("--output", default="experiments/live_gui_acceptance.json")
    parser.add_argument("--terminal-timeout", type=float, default=240.0)
    args = parser.parse_args()

    base_dir = Path(args.base)
    stamp = time.strftime("%Y%m%dT%H%M%S")
    run_dir = base_dir / f"run-{stamp}"
    data_dir = run_dir / "data"
    shots_dir = run_dir / "screenshots"
    data_dir.mkdir(parents=True, exist_ok=True)
    chrome_profile = run_dir / "chrome-profile"

    record: dict[str, Any] = {
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "browser": {
            "engine": "Google Chrome, system install",
            "protocol": "chromedevtools",
            "headless": True,
            "no_new_dependency": True,
        },
        "samples": {},
        "support": {},
        "cases": [],
    }

    samples = _prepare_samples(base_dir)
    # The record keeps identity evidence, never an absolute local path.
    record["samples"] = {
        key: {k: v for k, v in sample.items() if k != "path"} for key, sample in samples.items()
    }

    leak_markers = _sensitive_markers(base_dir)
    port = _free_port(args.port)
    server, base, instance = _prepare_instance(port, data_dir)
    record["instance"] = {
        "entry_point": "uvicorn malguard.api.server:app (documented browser start)",
        "base_url": base,
        "data_store": "external scratch run directory, isolated from the normal application data",
        "disposable_guards": [
            "MALGUARD_REQUIRE_DISPOSABLE_DB=1",
            "MALGUARD_REQUIRE_DISPOSABLE_STORES=1",
        ],
        "fixture_account": instance.get("fixture_admin_user"),
        "health": instance.get("health"),
    }
    browser = Browser(_free_port(9333), chrome_profile)
    browser.start()
    support: dict[str, Any] = {}
    try:
        page = await browser.new_page()
        support["login"] = await _login(page, base, instance)
        # Still no ML anywhere: the login check lands on the dashboard, then the
        # upload screen is opened through real navigation before the cases run.
        await page.goto(f"{base}/dashboard/upload")
        support["upload_screen_renders"] = await page.evaluate(_UPLOAD_RENDER_JS)
        await page.screenshot(shots_dir / "support-upload-screen.png")
        await page.close()

        for case in CASE_SPECS:
            case_dict = {
                "id": case[0],
                "label": case[1],
                "expected_detected": case[4],
                "expected_path": case[5],
            }
            page = await browser.new_page()
            record["cases"].append(
                await _run_case(
                    page,
                    base,
                    case_dict,
                    samples[case[2]],
                    shots_dir,
                    leak_markers,
                    args.terminal_timeout,
                )
            )
            await page.close()

        # The browser remains usable after every case, including the rejections.
        history_page = await browser.new_page()
        support["history_and_detail"] = await _history_support(
            history_page, base, shots_dir, leak_markers
        )
        await history_page.close()
        support["health_after"] = _wait_for_health(base, timeout=20)

        # History must show the successful analyses and must not contain a row
        # for anything the validation gate refused.
        row_blob = " ".join(support["history_and_detail"].get("row_names") or [])
        successful = [
            case["sample"]["file_name"]
            for case in record["cases"]
            if case["status"] == "passed" and "rendered" in case
        ]
        rejected = [
            case["sample"]["file_name"]
            for case in record["cases"]
            if case["expected_path"] == "rejected-before-inference"
        ]
        support["successful_files_in_history"] = {
            name: name.split("\n")[0] in row_blob or name in row_blob for name in successful
        }
        support["rejected_files_absent_from_history"] = {
            name: name not in row_blob for name in rejected
        }

        record["support"] = support
        record["screenshots"] = {
            "location": "external scratch run directory, outside the repository",
            "count": len([p for p in shots_dir.glob("*.png")]),
        }
        record["ended_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")

        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(record, indent=2), encoding="utf-8")
        _print_summary(record)
    finally:
        browser.stop()
        server.terminate()
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover
            server.kill()
    return 0


def _print_summary(record: dict[str, Any]) -> None:
    login = record["support"].get("login", {})
    print()
    print(f"[gui] login              : {login.get('status')}")
    print(f"[gui] session cookie set : {login.get('session_cookie_present')}")
    for case in record["cases"]:
        line = f"[gui] {case['id']:3} {case['label']:26} -> {case['status']}"
        if case.get("detected_file_type"):
            line += f"  detected={case['detected_file_type']!r}"
        if case.get("upload_http"):
            line += f"  http={case['upload_http']}"
        if case.get("failure"):
            line += f"  | {case['failure'][:120]}"
        print(line)
    history = record["support"].get("history_and_detail", {})
    print(f"[gui] history rows       : {history.get('history_rows_total')}")
    detail = history.get("detail_from_history") or {}
    print(f"[gui] detail from history: path={detail.get('path')}")
    print(f"[gui] health after       : {record['support'].get('health_after')}")


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
