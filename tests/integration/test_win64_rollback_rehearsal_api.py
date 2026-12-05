"""Isolated production-like rollback rehearsal through the real API process.

The unit-level rollback simulation in
``test_win64_rollback_simulation_isolated.py`` calls the registry directly and
never exercises HTTP, the first-run setup, CSRF, the analysis worker pool, the
deployment gate or the response serializer. This module closes that gap.

It starts the *real* application under Uvicorn in a separate native Windows
process, pointed only at a temporary deployment:

1. a byte-identical copy of the reviewed Win64 v0.3.0 artifact/sidecar, staged
   inactive in a temporary ``models/`` directory;
2. an ordinary admin session created through the real first-run setup, login
   and CSRF flow;
3. ``POST /api/v1/models/activate-exact`` with the full reviewed identity;
4. a real Win64 PE upload through ``POST /api/v1/analyze/upload``, which must
   reach the activated model and produce a genuine verdict;
5. ``POST /api/v1/models/deactivate-subtype`` for ``win64``;
6. the same upload again, which must be ``inconclusive`` with ``model_name``
   absent and an explicit ``withheld ... is_active=false`` explanation -- the
   rollback must never fabricate a verdict;
7. proof that the unrelated Win32, ELF and universal models stayed active and
   byte-unchanged;
8. re-activation, a third successful prediction, then a final deactivation
   whose sidecar equals the original parsed document.

Nothing here writes to the repository ``models/`` or ``experiments/``, and the
child process is given its own database, upload, report and log directories.
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from tests.conftest import requires_model_artifacts
from tests.model_lifecycle_fixtures import (
    WIN64_ARTIFACT,
    WIN64_ARTIFACT_SHA256,
    WIN64_CONTRACT_SCHEMA_ID,
    WIN64_FEATURE_COUNT,
    WIN64_NAME,
    WIN64_SCHEMA_ID,
    WIN64_SIDECAR,
    WIN64_VERSION,
    build_isolated_deployment,
    copy_reviewed_candidate,
    read_sidecar,
    sha256,
)
from tests.win64_pe_fixture import build_win64_pe

pytestmark = [
    pytest.mark.skipif(os.name != "nt", reason="native Windows API-process rehearsal"),
    requires_model_artifacts(str(WIN64_ARTIFACT), str(WIN64_SIDECAR)),
]

REPO_ROOT = Path(__file__).resolve().parents[2]

USERNAME = "rehearsal"
PASSWORD = "Isolated-Rehearsal-Passw0rd!2026"

TERMINAL_STATUSES = {"completed", "failed"}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _multipart(filename: str, payload: bytes) -> tuple[str, bytes]:
    boundary = "----MalGuardRollbackRehearsalBoundary"
    header = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        "Content-Type: application/x-msdownload\r\n\r\n"
    ).encode("ascii")
    footer = f"\r\n--{boundary}--\r\n".encode("ascii")
    return boundary, header + payload + footer


class _ApiClient:
    """Minimal cookie-aware HTTP client for the rehearsal.

    Standard library only. The cookie jar is what makes the session and CSRF
    cookies survive across requests exactly as a browser's would.
    """

    def __init__(self, base_url: str) -> None:
        self._base_url = base_url
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )
        self.csrf_token: str | None = None

    def _call(
        self,
        method: str,
        path: str,
        *,
        data: bytes | None = None,
        json_body: dict | None = None,
        content_type: str | None = None,
        csrf: bool = False,
        timeout: float = 60.0,
    ) -> tuple[int, dict, dict]:
        headers: dict[str, str] = {}
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if content_type is not None:
            headers["Content-Type"] = content_type
        if csrf:
            assert self.csrf_token, "CSRF token requested before it was issued"
            headers["X-CSRF-Token"] = self.csrf_token

        request = urllib.request.Request(
            self._base_url + path, data=data, headers=headers, method=method
        )
        try:
            with self._opener.open(request, timeout=timeout) as response:
                raw = response.read()
                payload = json.loads(raw) if raw else {}
                return response.status, dict(response.headers), payload
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                detail = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError):
                detail = raw.decode("utf-8", errors="replace")
            raise AssertionError(f"{method} {path} returned {exc.code}: {detail!r}") from exc

    def get(self, path: str, *, timeout: float = 60.0) -> tuple[int, dict, dict]:
        return self._call("GET", path, timeout=timeout)

    def post_json(
        self, path: str, body: dict, *, csrf: bool = True, timeout: float = 60.0
    ) -> tuple[int, dict, dict]:
        return self._call("POST", path, json_body=body, csrf=csrf, timeout=timeout)

    def post_file(
        self, path: str, filename: str, payload: bytes, *, timeout: float = 120.0
    ) -> tuple[int, dict, dict]:
        boundary, body = _multipart(filename, payload)
        return self._call(
            "POST",
            path,
            data=body,
            content_type=f"multipart/form-data; boundary={boundary}",
            csrf=True,
            timeout=timeout,
        )


class _Deployment:
    """A Uvicorn child process and the temporary directories it may touch."""

    def __init__(self, tmp_path: Path, models: Path, experiments: Path) -> None:
        self.tmp_path = tmp_path
        self.models = models
        self.experiments = experiments
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.stdout_path = tmp_path / "api.stdout.log"
        self.stderr_path = tmp_path / "api.stderr.log"
        self._stdout = self.stdout_path.open("w", encoding="utf-8")
        self._stderr = self.stderr_path.open("w", encoding="utf-8")
        self._process: subprocess.Popen | None = None

    def _environment(self) -> dict[str, str]:
        data = self.tmp_path / "data"
        uploads = self.tmp_path / "uploads"
        reports = self.tmp_path / "reports"
        datasets = self.tmp_path / "datasets"
        quarantine = self.tmp_path / "quarantine"
        logs = self.tmp_path / "logs"
        for directory in (data, uploads, reports, datasets, quarantine, logs):
            directory.mkdir(parents=True, exist_ok=True)

        database = data / "malguard.db"
        env = os.environ.copy()
        env.update(
            {
                "PYTHONPATH": str(REPO_ROOT),
                "MALGUARD_ENV": "development",
                "MALGUARD_DEBUG": "false",
                # A real key keeps sessions and CSRF tokens stable for the
                # child's lifetime instead of relying on the development
                # ephemeral fallback.
                "MALGUARD_SECRET_KEY": "rehearsal-" + "x" * 48,
                "MALGUARD_HOST": "127.0.0.1",
                "MALGUARD_PORT": str(self.port),
                "MALGUARD_MODEL_DIR": str(self.models),
                "MALGUARD_EXPERIMENTAL_MODEL_DIR": str(self.experiments),
                "MALGUARD_DATA_DIR": str(data),
                "MALGUARD_DATABASE_URL": f"sqlite:///{database.as_posix()}",
                "MALGUARD_UPLOAD_DIR": str(uploads),
                "MALGUARD_REPORT_DIR": str(reports),
                "MALGUARD_DATASET_DIR": str(datasets),
                "MALGUARD_QUARANTINE_DIR": str(quarantine),
                "MALGUARD_LOG_FILE": str(logs / "malguard.log"),
                "MALGUARD_ENABLE_FIRST_RUN_SETUP": "true",
                # Deterministic generation checks for this single process.
                "MALGUARD_REFRESH_POLL_INTERVAL_SECONDS": "0",
                # The rehearsal sends a handful of requests; do not let a
                # leftover limiter state from a prior scenario mask a failure.
                "MALGUARD_RATE_LIMIT_PER_MINUTE": "600",
                "MALGUARD_LOGIN_RATE_LIMIT_PER_MINUTE": "30",
                "MALGUARD_UPLOAD_RATE_LIMIT_PER_MINUTE": "30",
                "MALGUARD_ANALYSIS_RATE_LIMIT_PER_MINUTE": "30",
                "MALGUARD_ADMIN_RATE_LIMIT_PER_MINUTE": "60",
            }
        )
        return env

    def start(self) -> None:
        self._process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "malguard.api.server_entry",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
            ],
            cwd=str(REPO_ROOT),
            env=self._environment(),
            stdout=self._stdout,
            stderr=self._stderr,
            # Own process group, so shutdown can be a graceful Ctrl+Break
            # rather than a kill that abandons worker processes.
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
            text=True,
        )

    def wait_until_live(self, timeout: float = 90.0) -> None:
        assert self._process is not None
        deadline = time.monotonic() + timeout
        client = _ApiClient(self.base_url)
        last: str = ""
        while time.monotonic() < deadline:
            if self._process.poll() is not None:
                raise AssertionError(
                    "API process exited before becoming live; "
                    f"stdout={self._tail(self.stdout_path)!r} "
                    f"stderr={self._tail(self.stderr_path)!r}"
                )
            try:
                status, _headers, _body = client.get("/api/v1/health/live", timeout=2)
                if status == 200:
                    return
            except (urllib.error.URLError, ConnectionError, OSError) as exc:
                last = repr(exc)
            time.sleep(0.25)
        raise AssertionError(
            f"API process did not become live within {timeout}s; last={last!r}; "
            f"stdout={self._tail(self.stdout_path)!r} "
            f"stderr={self._tail(self.stderr_path)!r}"
        )

    @staticmethod
    def _tail(path: Path, limit: int = 4000) -> str:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return text[-limit:]

    def stop(self) -> None:
        process = self._process
        if process is not None and process.poll() is None:
            try:
                # Uvicorn installs SIGBREAK handling on Windows, so this asks
                # for the same bounded drain a service manager would.
                process.send_signal(signal.CTRL_BREAK_EVENT)
                process.wait(timeout=45)
            except (ProcessLookupError, ValueError):
                pass
            except subprocess.TimeoutExpired:  # pragma: no cover - defensive
                process.kill()
                process.wait(timeout=15)
        self._stdout.close()
        self._stderr.close()


def _wait_for_terminal(client: _ApiClient, analysis_id: str, *, timeout: float = 180.0) -> dict:
    deadline = time.monotonic() + timeout
    last: dict | None = None
    while time.monotonic() < deadline:
        status, _headers, payload = client.get(f"/api/v1/analyze/{analysis_id}")
        assert status == 200
        last = payload
        if payload.get("status") in TERMINAL_STATUSES:
            return payload
        time.sleep(0.25)
    raise AssertionError(f"analysis {analysis_id} never reached a terminal status; last={last!r}")


def _upload_and_wait(client: _ApiClient, filename: str, payload: bytes) -> dict:
    status, _headers, body = client.post_file("/api/v1/analyze/upload", filename, payload)
    assert status == 200, f"upload failed: {body!r}"
    analysis_id = body["analysis_id"]
    return _wait_for_terminal(client, analysis_id)


def _reviewed_identity() -> dict:
    # ``sidecar_sha256`` is deliberately omitted: activation legitimately
    # rewrites only ``is_active``, so the sidecar digest changes by design.
    return {
        "name": WIN64_NAME,
        "version": WIN64_VERSION,
        "target_analyzer": "win64",
        "artifact_sha256": WIN64_ARTIFACT_SHA256,
        "schema_id": WIN64_SCHEMA_ID,
        "contract_schema_id": WIN64_CONTRACT_SCHEMA_ID,
        "feature_count": WIN64_FEATURE_COUNT,
        "supported_pe_subtypes": ["win64"],
    }


def _protection_snapshot(deployment: dict) -> dict[str, dict[str, str]]:
    snapshot: dict[str, dict[str, str]] = {}
    for label in ("win32", "elf", "universal"):
        sidecar = deployment[label]
        artifact = Path(str(sidecar)).with_suffix(".joblib")
        snapshot[label] = {
            "sidecar": sha256(Path(str(sidecar))),
            "artifact": sha256(artifact),
            "active": read_sidecar(Path(str(sidecar)))["is_active"],
        }
    return snapshot


def test_win64_rollback_rehearsal_through_real_api_process(tmp_path: Path) -> None:
    deployment = build_isolated_deployment(tmp_path)
    models = deployment["models"]
    experiments = deployment["experiments"]
    assert isinstance(models, Path)
    assert isinstance(experiments, Path)

    # Stage the byte-identical reviewed candidate into the temporary production
    # registry. ``copy_reviewed_candidate`` asserts both published digests.
    artifact, sidecar = copy_reviewed_candidate(models)
    assert sha256(artifact) == WIN64_ARTIFACT_SHA256
    original_sidecar = read_sidecar(sidecar)
    assert original_sidecar["is_active"] is False
    assert "drift_reference" not in (original_sidecar.get("provenance") or {})

    protection_before = _protection_snapshot(deployment)
    assert all(item["active"] is True for item in protection_before.values())

    api = _Deployment(tmp_path, models, experiments)
    api.start()
    client = _ApiClient(api.base_url)
    try:
        api.wait_until_live()

        # ---------------------------------------------------------- auth flow
        status, _headers, csrf = client.get("/api/v1/auth/csrf")
        assert status == 200
        client.csrf_token = csrf["csrf_token"]

        status, _headers, _created = client.post_json(
            "/api/v1/auth/setup",
            {"username": USERNAME, "password": PASSWORD},
            csrf=True,
        )
        assert status == 201

        status, _headers, login = client.post_json(
            "/api/v1/auth/login",
            {"username": USERNAME, "password": PASSWORD},
            csrf=True,
        )
        assert status == 200
        # Login replaces the pre-session token with the session-bound one.
        client.csrf_token = login["csrf_token"]

        status, _headers, me = client.get("/api/v1/auth/me")
        assert status == 200
        assert me["authenticated"] is True
        assert me["is_admin"] is True

        # -------------------------------------------------- initial inactive
        assert read_sidecar(sidecar)["is_active"] is False

        # ------------------------------------------------------- activation
        status, _headers, activated = client.post_json(
            "/api/v1/models/activate-exact", _reviewed_identity()
        )
        assert status == 200
        assert activated["action"] == "activate_exact"
        assert activated["status"] == "activated"
        assert activated["ok"] is True
        assert activated["verified"] is True
        assert activated["active"] is True
        assert activated["identity"]["artifact_sha256"] == WIN64_ARTIFACT_SHA256
        assert activated["refresh"] == "ok"
        assert activated["refresh_scope"] == "api_process"
        assert read_sidecar(sidecar)["is_active"] is True
        generation_after_activation = (
            (models / "model_refresh.gen").read_text(encoding="utf-8").strip()
        )

        # ------------------------------------------- real Win64 prediction
        payload = build_win64_pe()
        active_result = _upload_and_wait(client, "rollback_active_sample.exe", payload)
        assert active_result["status"] == "completed", active_result
        assert active_result["file_type"] == "pe"
        assert active_result["pe_subtype"] == "win64"
        assert active_result["model_name"] == WIN64_NAME
        assert active_result["model_version"] == WIN64_VERSION
        # The candidate is experimental without explicit enforcement approval:
        # it answers, but the answer stays advisory.
        if active_result["ml_enforcement_eligible"]:
            assert active_result["verdict"] in {"benign", "malicious"}
            assert active_result["is_malicious"] in {True, False}
        else:
            assert active_result["verdict"] == "inconclusive"
            assert active_result["is_malicious"] is None
        assert active_result["ml_prediction"] is not None
        assert active_result["ml_confidence"] is not None
        assert 0.0 <= float(active_result["ml_confidence"]) <= 1.0
        assert active_result["ml_error"] is None

        # ------------------------------------------------------- rollback
        status, _headers, deactivated = client.post_json(
            "/api/v1/models/deactivate-subtype", {"subtype": "win64"}
        )
        assert status == 200
        assert deactivated["action"] == "deactivate_subtype"
        assert deactivated["ok"] is True
        assert deactivated["verified"] is True
        assert deactivated["active"] is False
        assert deactivated["refresh"] == "ok"
        assert deactivated["refresh_scope"] == "api_process"
        assert read_sidecar(sidecar)["is_active"] is False
        generation_after_rollback = (
            (models / "model_refresh.gen").read_text(encoding="utf-8").strip()
        )
        assert int(generation_after_rollback) > int(generation_after_activation)

        rolled_back_result = _upload_and_wait(client, "rollback_inactive_sample.exe", payload)
        assert rolled_back_result["status"] == "completed", rolled_back_result
        assert rolled_back_result["file_type"] == "pe"
        assert rolled_back_result["pe_subtype"] == "win64"
        # The rollback must not fabricate a verdict, and must not quietly fall
        # back to a different model.
        assert rolled_back_result["verdict"] == "inconclusive"
        assert rolled_back_result["is_malicious"] is None
        assert rolled_back_result["ml_prediction"] is None
        assert rolled_back_result["ml_confidence"] is None
        assert rolled_back_result["model_name"] is None
        assert rolled_back_result["model_version"] is None
        assert rolled_back_result["ml_error"] is not None
        ml_error = rolled_back_result["ml_error"]
        assert "withheld" in ml_error.lower()
        assert f"{WIN64_NAME} v{WIN64_VERSION}" in ml_error
        assert "is_active=false" in ml_error
        # Static indicators are still scored; only ML is withheld.
        assert rolled_back_result["is_scored"] is True

        # ----------------------------------------- unrelated models intact
        protection_after = _protection_snapshot(deployment)
        for label, before in protection_before.items():
            after = protection_after[label]
            assert after["active"] is True, label
            assert after["sidecar"] == before["sidecar"], label
            assert after["artifact"] == before["artifact"], label

        # -------------------------------------------------------- restoration
        status, _headers, restored = client.post_json(
            "/api/v1/models/activate-exact", _reviewed_identity()
        )
        assert status == 200
        assert restored["ok"] is True
        assert restored["active"] is True
        assert read_sidecar(sidecar)["is_active"] is True

        restored_result = _upload_and_wait(client, "rollback_restored_sample.exe", payload)
        assert restored_result["status"] == "completed", restored_result
        assert restored_result["model_name"] == WIN64_NAME
        assert restored_result["model_version"] == WIN64_VERSION
        if restored_result["ml_enforcement_eligible"]:
            assert restored_result["verdict"] in {"benign", "malicious"}
        else:
            assert restored_result["verdict"] == "inconclusive"
        assert restored_result["ml_error"] is None

        # ----------------------------------------------- final clean restore
        status, _headers, final = client.post_json(
            "/api/v1/models/deactivate-subtype", {"subtype": "win64"}
        )
        assert status == 200
        assert final["ok"] is True
        assert final["active"] is False

        final_sidecar = read_sidecar(sidecar)
        assert final_sidecar == original_sidecar
        assert final_sidecar["is_active"] is False
        assert "drift_reference" not in (final_sidecar.get("provenance") or {})
        assert sha256(artifact) == WIN64_ARTIFACT_SHA256
    finally:
        api.stop()
