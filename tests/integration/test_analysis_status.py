from __future__ import annotations

import os
import time
from pathlib import Path

from fastapi.testclient import TestClient

from malguard.api.analysis_store import analysis_store


def test_status_is_retrievable_while_queued(client: TestClient) -> None:
    """Regression coverage for GAP C4.

    ``AnalysisStore.create()`` used to insert ``None``, which the route turned
    into a 404 for the whole queued/processing window. Since M7 the store writes
    a real row, and the per-test fixture already points it at a private database,
    so no patching of internals is needed (or possible) here.
    """
    created = analysis_store.create(
        "probe-queued",
        file_name="probe.exe",
        file_type="pe",
        sha256="c" * 64,
        file_size=1024,
    )
    assert created.status == "queued"

    response = client.get("/api/v1/analyze/probe-queued")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "queued"
    assert payload["completed_at"] is None
    assert payload["risk_level"] == "inconclusive"


def test_unknown_analysis_id_still_returns_404(client: TestClient) -> None:
    response = client.get("/api/v1/analyze/definitely-not-an-id")
    assert response.status_code == 404


def test_upload_completes_with_status_and_null_ml_error(client: TestClient) -> None:
    from tests.conftest import wait_for_analysis

    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("benign.ps1", b'Write-Host "hello world"', "text/plain")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "queued"
    assert body["analysis_id"]

    detail = client.get(f"/api/v1/analyze/{body['analysis_id']}")
    assert detail.status_code == 200
    queued = detail.json()
    assert queued["status"] in ("queued", "processing", "completed", "failed")
    assert queued["risk_level"] in ("low", "medium", "high", "critical", "inconclusive")

    payload = wait_for_analysis(client, body["analysis_id"])
    assert payload["status"] == "completed"
    assert payload["completed_at"] is not None
    assert payload["risk_level"] in ("low", "medium", "high", "critical", "inconclusive")
    assert "ml_error" in payload


def test_health_reports_real_dependency_checks(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code in (200, 503)
    payload = response.json()
    # ``database`` joined the set in M7: a schema behind the migration head is a
    # failure an operator must see here rather than at the next deploy.
    assert set(payload["checks"]) == {
        "model",
        "storage",
        "history",
        "database",
        "reports",
    }
    assert all("ok" in c for c in payload["checks"].values())
    if response.status_code == 200:
        assert payload["status"] == "healthy"
        assert payload["checks"]["model"]["active_model"]


def test_health_database_check_discloses_no_dsn_or_path(client: TestClient) -> None:
    """A health payload is the kind of thing that ends up on a public status page.

    The database check may say which backend it is and whether the schema is
    current, but it must never disclose the DSN or the filesystem path.
    """
    from malguard.db.session import effective_url

    check = client.get("/api/v1/health").json()["checks"]["database"]

    assert check["ok"] is True
    assert check["connected"] is True
    assert check["schema_current"] is True
    assert check["backend"] in {"sqlite", "postgresql"}
    assert check["tables"] >= 16

    serialised = repr(check)
    assert "://" not in serialised, f"a DSN leaked into the health payload: {check!r}"
    assert "malguard.db" not in serialised, (
        f"the database filename leaked into the health payload: {check!r}"
    )
    dsn = effective_url()
    assert dsn not in serialised, f"the configured DSN leaked into {check!r}"
    assert str(Path("data").resolve()) not in serialised, (
        f"a filesystem path leaked into the health payload: {check!r}"
    )


def test_a_schema_behind_head_is_reported_as_degraded(client: TestClient, monkeypatch) -> None:
    """The check must be able to say 'not current', not just 'connected'."""
    import malguard.api.routes.health as health_route

    monkeypatch.setattr(
        health_route,
        "database_status",
        lambda: {
            "backend": "sqlite",
            "connected": True,
            "tables": 16,
            "schema_revision": "000000000000",
            "schema_current": False,
        },
    )
    response = client.get("/api/v1/health")
    assert response.status_code == 503
    assert response.json()["status"] == "degraded"
    assert response.json()["checks"]["database"]["schema_current"] is False


def test_startup_sweeps_orphaned_uploads(tmp_path: Path, monkeypatch) -> None:
    """Regression coverage for the orphaned 37.5 MB audit artefact in ``uploads/``."""
    import config.settings as settings_module
    from malguard.api.server import app

    orphan = tmp_path / "abandoned_sample.bin"
    orphan.write_bytes(b"MZ leftover")
    # Startup keeps uploads younger than one analysis timeout plus a grace
    # window (another worker may still hold them), so an orphan from an
    # interrupted run is an old file. Backdate it to model that.
    old = time.time() - 3600
    os.utime(orphan, (old, old))
    keep_dir = tmp_path / "subdir"
    keep_dir.mkdir()

    real_settings = settings_module.settings

    class _SettingsShim:
        def __getattr__(self, name: str):
            if name == "upload_path":
                return tmp_path
            return getattr(real_settings, name)

    import malguard.api.server as server_module

    monkeypatch.setattr(server_module, "settings", _SettingsShim())

    with TestClient(app, base_url="https://testserver") as probe:
        # /api/v1/health/live is the public liveness probe: it needs no
        # session, so this raw client (which never signs in) can use it. The
        # detailed /health is authenticated as of M5.
        assert probe.get("/api/v1/health/live").json() == {"status": "alive"}

    assert not orphan.exists()
    assert keep_dir.is_dir()
