"""Tests for dedicated inference capability reporting (APK).

These tests verify that the UI accurately reports ML capability for formats
served by dedicated inference services. APK is a central route now; its
dedicated capability object is still the one the report renderer describes.
The PowerShell candidate is a central ``powershell`` route and is reported from
central selection instead of a dedicated overlay.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from malguard.ml.dedicated_inference import (
    DedicatedCapability,
    _repo_root,
    apk_capability,
    dedicated_capabilities,
)
from malguard.ml.model_selection import PRODUCTION_ROUTES

REPO_ROOT = _repo_root()

APK_ARTIFACT = REPO_ROOT / "models" / "apk_candidate_v0.3.0.joblib"
APK_SIDECAR = REPO_ROOT / "models" / "apk_candidate_v0.3.0.json"
SCRIPT_ARTIFACT = REPO_ROOT / "models" / "powershell_candidate_v0.1.0.joblib"
SCRIPT_SIDECAR = (
    REPO_ROOT / "models" / "powershell_candidate_v0.1.0.sidecar.json"
)


def _artifacts_present() -> bool:
    return APK_ARTIFACT.is_file() and APK_SIDECAR.is_file() and SCRIPT_ARTIFACT.is_file() and SCRIPT_SIDECAR.is_file()


needs_artifacts = pytest.mark.skipif(
    not _artifacts_present(),
    reason="dedicated inference artifacts not present under models/",
)


# ---------------------------------------------------------------------------
# APK capability
# ---------------------------------------------------------------------------

@needs_artifacts
def test_apk_capability_is_dedicated_with_verified_artifact():
    cap = apk_capability()
    assert cap is not None
    assert cap.file_type == "apk"
    assert cap.state == "dedicated"
    assert cap.configured is True
    assert cap.artifact_verified is True
    assert cap.model_name == "apk_candidate"
    assert cap.model_version == "0.3.0"
    assert cap.algorithm == "XGBoost"
    assert cap.experimental is True
    assert cap.extensions == (".apk",)
    assert "dedicated" in cap.note.lower()
    assert "static analysis" in cap.note.lower()


@needs_artifacts
def test_apk_capability_reports_model_and_version():
    cap = apk_capability()
    assert cap is not None
    assert cap.ml_candidate if hasattr(cap, "ml_candidate") else True
    assert cap.model_name == "apk_candidate"
    assert cap.model_version == "0.3.0"


@needs_artifacts
def test_apk_capability_static_analysis_independent():
    """APK static analysis availability is separate from ML state."""
    cap = apk_capability()
    assert cap is not None
    # The dedicated capability doesn't carry static_analysis; that comes from
    # the capability registry in build_capabilities. The note must not claim
    # static analysis is unavailable.
    assert "static analysis only" not in cap.note.lower() or "static analysis always available" in cap.note.lower()


@needs_artifacts
def test_apk_model_capability_feeds_the_report_renderer():
    """The APK model that scored the file is the one the report describes."""
    from malguard.ml.capability_view import capability_view
    from malguard.ml.dedicated_inference import apk_model_capability
    from malguard.ml.inference import model_capability

    capability = apk_model_capability()
    assert capability is not None
    assert capability.artifact_state == "verified"
    assert capability.is_experimental is True

    via_name = model_capability("apk_candidate_v0.3.0", "0.3.0")
    assert via_name is not None
    view = capability_view(via_name)
    assert "APK" in view.headline or "apk" in view.coverage_scope.lower()
    assert view.model


# ---------------------------------------------------------------------------
# Script capability (now central)
# ---------------------------------------------------------------------------

@needs_artifacts
def test_script_supported_types_powershell_only():
    """Only PowerShell is in the script model's supported types."""
    import json

    sidecar = json.loads(SCRIPT_SIDECAR.read_text(encoding="utf-8"))
    supported = sidecar.get("supported_script_types") or []
    assert set(supported) == {"powershell"}


@needs_artifacts
def test_powershell_candidate_is_discovered_centrally():
    """The reviewed pair is presented as the first-class powershell route."""
    from malguard.ml.powershell_candidate import discover_powershell_candidates

    candidates = discover_powershell_candidates()
    assert candidates, "reviewed PowerShell candidate was not discovered"
    candidate = candidates[0]
    assert candidate["target_analyzer"] == "powershell"
    assert candidate["name"] == "powershell_candidate"
    assert candidate["version"] == "0.1.0"
    assert candidate["_sidecar_target_analyzer"] == "script"


def test_powershell_discovery_ignores_unreviewed_artifacts(tmp_path: Path):
    """A pair whose artifact digest is not the reviewed one is not a candidate."""
    from malguard.ml.powershell_candidate import discover_powershell_candidates

    sidecar = tmp_path / "powershell_candidate_v0.1.0.sidecar.json"
    sidecar.write_text(SCRIPT_SIDECAR.read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "powershell_candidate_v0.1.0.joblib").write_bytes(b"not the artifact")
    assert discover_powershell_candidates(tmp_path) == []


# ---------------------------------------------------------------------------
# Combined capabilities
# ---------------------------------------------------------------------------

@needs_artifacts
def test_dedicated_capabilities_returns_apk_only():
    caps = dedicated_capabilities()
    by_type = {c.file_type: c for c in caps}
    assert "apk" in by_type
    assert "script" not in by_type
    assert by_type["apk"].state == "dedicated"


# ---------------------------------------------------------------------------
# No model loading (lazy)
# ---------------------------------------------------------------------------

@needs_artifacts
def test_capability_discovery_does_not_load_model():
    """Verifying capability must not joblib.load the artifact."""
    with patch("joblib.load") as mock_load:
        apk_capability()
        dedicated_capabilities()
    mock_load.assert_not_called()


# ---------------------------------------------------------------------------
# build_capabilities integration
# ---------------------------------------------------------------------------

@needs_artifacts
def test_build_capabilities_includes_dedicated_formats():
    from malguard.dashboard.presentation import build_capabilities

    caps = build_capabilities()
    formats = {f["label"]: f for f in caps["formats"]}

    android = formats.get("Android")
    assert android is not None
    # APK is a central route now, so its central selection wins over the
    # dedicated capability overlay; the script format still overlays.
    assert android["ml_state"] == "selected"
    assert android["ml_candidate"] == "android_candidate_v3.0.0"
    assert android["ml_algorithm"] == "XGBoost"
    assert android["ml_version"] == "0.3.0"
    assert android["static_analysis"] is True
    assert android["ml_route"] == "apk"

    scripts = formats.get("Scripts")
    assert scripts is not None
    # The PowerShell candidate is a central route now: its selected state and
    # identity are backend-authoritative, not a dedicated overlay.
    assert scripts["ml_state"] == "selected"
    assert scripts["ml_candidate"] == "powershell_candidate"
    assert scripts["ml_algorithm"] == "XGBoost"
    assert scripts["ml_version"] == "0.1.0"
    assert scripts["ml_route"] == "powershell"
    assert scripts["static_analysis"] is True


# ---------------------------------------------------------------------------
# Regression: central routes unchanged
# ---------------------------------------------------------------------------

def test_production_routes_unchanged():
    """Dedicated inference adds no route; APK and PowerShell are central."""
    assert "apk" in PRODUCTION_ROUTES  # discovered via malguard.ml.apk_candidate
    assert "powershell" in PRODUCTION_ROUTES
    assert "script" not in PRODUCTION_ROUTES
    assert "pe" in PRODUCTION_ROUTES
    assert "pdf" in PRODUCTION_ROUTES


@needs_artifacts
def test_build_capabilities_preserves_central_routes():
    from malguard.dashboard.presentation import build_capabilities

    caps = build_capabilities()
    route_names = {r["route"] for r in caps["routes"]}
    assert "apk" in route_names  # first-class central route
    assert "powershell" in route_names
    assert "script" not in route_names
    assert "pe" in route_names
    assert "pdf" in route_names


# ---------------------------------------------------------------------------
# Unavailable when artifact missing / unverified
# ---------------------------------------------------------------------------

def test_apk_capability_unavailable_when_artifact_missing(tmp_path: Path, monkeypatch):
    from config.settings import settings

    monkeypatch.setattr(settings, "model_dir", str(tmp_path / "missing-models"))
    with patch("malguard.ml.dedicated_inference._repo_root", return_value=tmp_path):
        cap = apk_capability()
        assert cap is not None
        assert cap.state == "unavailable"
        assert cap.configured is False
        assert cap.artifact_verified is False


def test_dedicated_capability_dataclass_fields():
    cap = DedicatedCapability(
        file_type="apk",
        label="Android",
        extensions=(".apk",),
        model_name="apk_candidate_v0.3.0",
        model_version="0.3.0",
        algorithm="XGBoost",
        state="dedicated",
        evidence_class=None,
        enforcement_mode="full_enforcement",
        experimental=True,
        report_only=False,
        note="test note",
        configured=True,
        artifact_verified=True,
    )
    assert cap.file_type == "apk"
    assert cap.state == "dedicated"
    assert cap.configured is True
