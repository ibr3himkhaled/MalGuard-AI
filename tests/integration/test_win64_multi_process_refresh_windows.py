"""Multi-process refresh validation on native Windows.

Starts two independent Python processes, each with its own InferenceService
and registry snapshot. Both read the same isolated temporary directory over a
stdin/stdout JSON line protocol -- no network, no external dependencies, no
fork-only assumptions. The test proves that refreshing one process does not
change the other's cached view.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from malguard.ml.registry.model_registry import ModelIdentity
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
)

pytestmark = requires_model_artifacts(str(WIN64_ARTIFACT), str(WIN64_SIDECAR))

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKER = REPO_ROOT / "tests" / "native_refresh_worker.py"


def _identity() -> ModelIdentity:
    return ModelIdentity(
        name=WIN64_NAME,
        version=WIN64_VERSION,
        target_analyzer="win64",
        artifact_sha256=WIN64_ARTIFACT_SHA256,
        schema_id=WIN64_SCHEMA_ID,
        contract_schema_id=WIN64_CONTRACT_SCHEMA_ID,
        feature_count=WIN64_FEATURE_COUNT,
        supported_pe_subtypes=("win64",),
    )


class _Worker:
    def __init__(self, models: Path, experiments: Path, stderr_path: Path) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT)
        self._stderr = stderr_path.open("w", encoding="utf-8")
        self._proc = subprocess.Popen(
            [sys.executable, str(WORKER), str(models), str(experiments)],
            cwd=str(REPO_ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
            text=True,
            bufsize=1,
        )

    def ask(self, action: str) -> dict:
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        self._proc.stdin.write(json.dumps({"action": action}) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        assert line, f"worker exited; stderr={self._stderr.name}"
        return json.loads(line)

    def close(self) -> None:
        if self._proc.stdin is not None:
            self._proc.stdin.close()
        try:
            self._proc.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover - defensive
            self._proc.terminate()
            self._proc.wait(timeout=10)
        self._stderr.close()


def test_two_processes_refresh_independently(tmp_path: Path):
    deployment = build_isolated_deployment(tmp_path)
    models = deployment["models"]
    experiments = deployment["experiments"]
    production = deployment["production"]
    assert isinstance(models, Path)
    assert isinstance(experiments, Path)

    # The reviewed candidate is staged into the isolated production registry so
    # exact activation can be exercised; the experimental copy stays inactive.
    copy_reviewed_candidate(models)
    workers = [_Worker(models, experiments, tmp_path / f"worker-{index}.err") for index in range(2)]
    try:
        first = [worker.ask("status") for worker in workers]
        assert len({response["pid"] for response in first}) == 2
        assert all(response["active"] is False for response in first)
        assert all(response["win32_active"] is True for response in first)

        # Controlled change in the shared temporary registry.
        result = production.activate_exact(_identity())
        assert result.ok is True

        # Both existing snapshots are stale.
        stale = [worker.ask("status") for worker in workers]
        assert all(response["active"] is False for response in stale)

        # Refresh only process A.
        refreshed_a = workers[0].ask("refresh")
        assert refreshed_a["refreshed"] is True
        assert refreshed_a["active"] is True

        # Process B has not refreshed and must not claim the new state.
        stale_b = workers[1].ask("status")
        assert stale_b["active"] is False
        assert stale_b["win32_active"] is True

        # Refresh process B explicitly.
        refreshed_b = workers[1].ask("refresh")
        assert refreshed_b["active"] is True

        # Rollback in the shared registry.
        rollback = production.deactivate_exact(_identity())
        assert rollback.ok is True

        # Both processes still show the old active state until each refreshes.
        assert workers[0].ask("status")["active"] is True
        assert workers[1].ask("status")["active"] is True

        rolled_back_a = workers[0].ask("refresh")
        rolled_back_b = workers[1].ask("refresh")
        assert rolled_back_a["active"] is False
        assert rolled_back_b["active"] is False
        assert rolled_back_a["win32_active"] is True
        assert rolled_back_b["win32_active"] is True

        # Persisted state agrees with both snapshots.
        sidecar = models / f"{WIN64_NAME}_v{WIN64_VERSION}.json"
        assert read_sidecar(sidecar)["is_active"] is False
    finally:
        for worker in workers:
            worker.close()

    # Cross-model isolation: the temporary Win32 sidecar was never rewritten.
    win32 = models / "win32_candidate_v0.3.0.json"
    assert read_sidecar(win32)["is_active"] is True


def test_restart_reinitialises_from_persisted_state_without_activating(tmp_path: Path):
    """A fresh process must read the persisted state, never activate on its own."""
    deployment = build_isolated_deployment(tmp_path)
    models = deployment["models"]
    experiments = deployment["experiments"]
    production = deployment["production"]
    assert isinstance(models, Path)
    assert isinstance(experiments, Path)

    copy_reviewed_candidate(models)
    worker = _Worker(models, experiments, tmp_path / "restart.err")
    try:
        assert worker.ask("status")["active"] is False

        production.activate_exact(_identity())
        # A restart (a brand new process) observes the persisted activation.
        restarted = _Worker(models, experiments, tmp_path / "restart-2.err")
        try:
            assert restarted.ask("status")["active"] is True
        finally:
            restarted.close()

        production.deactivate_exact(_identity())
        # A second restart observes the persisted rollback, without any refresh.
        rolled_back = _Worker(models, experiments, tmp_path / "restart-3.err")
        try:
            status = rolled_back.ask("status")
            assert status["active"] is False
            assert status["win32_active"] is True
        finally:
            rolled_back.close()
    finally:
        worker.close()
