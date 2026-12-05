"""Isolated active-prediction evidence for the Win64 candidate.

Purpose
-------
The upload-path integration suite proves the *inactive* deployment gate refuses
the Win64 candidate. It does not prove that the real artifact can produce a
prediction once the deployment flag says it may, because production must stay
inactive. This module closes that evidence gap **without touching production**:

* the real ``experiments/win64_candidate_v0.3.0.joblib`` artifact bytes are
  copied into a pytest ``tmp_path`` registry;
* the real sidecar is copied and only the *temporary copy* is marked
  ``is_active: true``; the production sidecar and artifact are never written;
* the real ``PEAnalyzer`` extracts the 2,964-feature vector from a benign
  system PE (``notepad.exe``), including the 2,568-column EMBER2024 contract;
* the real ``ModelRegistry``, ``MLEngine``, ``InferenceService.predict_pe`` and
  routing gate are used unchanged.

The temporary directory is the only writable model location. No production
gate, activation rule, schema check or inference behaviour is weakened or
bypassed. ``InferenceService`` reads ``is_active`` from the sidecar; an
experimental registry is accepted by discovery, so an explicitly active
candidate in a temporary registry is a supported configuration rather than a
test-only code path.

Evidence classification
-----------------------
This is **isolated active-deployment-path evidence**, not production evidence.
It demonstrates that the artifact, schema and routing compose correctly when a
future owner authorises activation. It does not demonstrate accuracy on
malware, and it does not authorise activation.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pytest

from tests.conftest import requires_model_artifacts

from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.core.exceptions import ModelNotFound
from malguard.ml.capability import InvalidActivationMetadata
from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA
from malguard.ml.engine import MLEngine
from malguard.ml.inference import (
    ExperimentalCandidateInactive,
    InferenceService,
    PESubtypeIndeterminate,
    PESubtypeNotValidated,
    UnsupportedFileType,
)
from malguard.ml.pe_subtypes import PESubtype, detect_pe_subtype
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.ml.routing import RoutingOutcome
from malguard.ml.schema import FeatureSchemaMismatch

pytestmark = requires_model_artifacts

REPO_ROOT = Path(__file__).resolve().parents[2]

WIN64_ARTIFACT = REPO_ROOT / "experiments" / "win64_candidate_v0.3.0.joblib"
WIN64_SIDECAR = REPO_ROOT / "experiments" / "win64_candidate_v0.3.0.json"
WIN32_ARTIFACT = REPO_ROOT / "models" / "win32_candidate_v0.3.0.joblib"
WIN32_SIDECAR = REPO_ROOT / "models" / "win32_candidate_v0.3.0.json"

#: Recorded protected identity. A change here is a finding, not a test tweak.
WIN64_ARTIFACT_SHA256 = (
    "8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa"
)
WIN64_SIDECAR_SHA256 = (
    "66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f"
)
WIN64_SCHEMA_ID = "b3c53a162dfdaeb7"
WIN64_CONTRACT_SCHEMA_ID = "362aac2dd40866ec"
WIN64_THRESHOLD = 0.468
WIN64_FEATURE_COUNT = 2568

#: A benign Microsoft-signed system binary, not downloaded and not executed.
BENIGN_PE = Path(r"C:\Windows\System32\notepad.exe")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_sidecar(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


@pytest.fixture(scope="module")
def benign_win64_features() -> dict:
    """Real extraction from a benign WIN64 PE, through the production analyzer."""
    if not BENIGN_PE.is_file():  # pragma: no cover - platform dependent
        pytest.skip(f"benign PE fixture unavailable: {BENIGN_PE}")
    features = PEAnalyzer().extract_features(BENIGN_PE)
    detection = detect_pe_subtype(features)
    assert detection.subtype is PESubtype.WIN64, detection
    ember = [k for k in features if k.startswith("ember_pe_")]
    assert len(ember) == WIN64_FEATURE_COUNT
    assert len(features) > WIN64_FEATURE_COUNT  # universal + PE + static layers
    return features


class PredictionSpy:
    """Count real ``predict``/``predict_proba`` calls at the registry boundary.

    Wraps a registry's ``load`` and, for one model identity, the loaded
    estimator's prediction methods. The same instrumentation is used for the
    active positive test and the inactive production test, so a zero count in
    the latter is evidence rather than an unexercised counter.
    """

    def __init__(self, registry: ModelRegistry, name: str, version: str) -> None:
        self.registry = registry
        self.name = name
        self.version = version
        self.predict_calls = 0
        self.predict_proba_calls = 0
        self.matching_loads = 0
        self.total_loads = 0
        self._original_load = None
        self._original_predict = None
        self._original_predict_proba = None
        self._wrapped_model = None

    def install(self) -> "PredictionSpy":
        self._original_load = self.registry.load

        def wrapped_load(name: str, version: str = "latest"):
            self.total_loads += 1
            record = self._original_load(name, version)
            if record is None or name != self.name or version != self.version:
                return record
            self.matching_loads += 1
            if self._wrapped_model is None:
                self._wrapped_model = record.model
                self._original_predict = record.model.predict
                self._original_predict_proba = record.model.predict_proba

                def wrapped_predict(*args, **kwargs):
                    self.predict_calls += 1
                    return self._original_predict(*args, **kwargs)

                def wrapped_predict_proba(*args, **kwargs):
                    self.predict_proba_calls += 1
                    return self._original_predict_proba(*args, **kwargs)

                record.model.predict = wrapped_predict
                record.model.predict_proba = wrapped_predict_proba
            return record

        self.registry.load = wrapped_load
        return self

    def uninstall(self) -> None:
        if self._original_load is not None:
            self.registry.load = self._original_load
        if self._wrapped_model is not None:
            self._wrapped_model.predict = self._original_predict
            self._wrapped_model.predict_proba = self._original_predict_proba

    def reset(self) -> None:
        self.predict_calls = 0
        self.predict_proba_calls = 0
        self.matching_loads = 0
        self.total_loads = 0

    def prove_it_detects_a_real_call(self) -> None:
        """Positive control: a direct call through this spy must be counted."""
        record = self.registry.load(self.name, self.version)
        assert record is not None, f"{self.name} v{self.version} not loadable"
        dummy = np.zeros((1, len(record.feature_names)), dtype=np.float64)
        record.model.predict(dummy)
        record.model.predict_proba(dummy)
        assert self.predict_calls >= 1, "spy did not detect a real predict() call"
        assert self.predict_proba_calls >= 1, (
            "spy did not detect a real predict_proba() call"
        )
        self.reset()

    def assert_zero(self, context: str) -> None:
        assert self.predict_calls == 0, (
            f"{context}: {self.name} predict() called {self.predict_calls} times"
        )
        assert self.predict_proba_calls == 0, (
            f"{context}: {self.name} predict_proba() called "
            f"{self.predict_proba_calls} times"
        )


@dataclass
class IsolatedHarness:
    service: InferenceService
    production_registry: ModelRegistry
    experimental_registry: ModelRegistry
    production_dir: Path
    experimental_dir: Path
    win64_sidecar: Path
    win32_sidecar: Path


def _build_harness(
    tmp_path: Path,
    *,
    win64_is_active: object = True,
    win32_decoy: bool = True,
) -> IsolatedHarness:
    """Copy the real artifacts into a temporary two-registry layout.

    ``experiments/win64_candidate_v0.3.0.json`` is copied and only the copy's
    ``is_active`` is changed. The artifact bytes are copied verbatim so the
    sidecar's ``provenance.artifact_sha256`` still binds.
    """
    production_dir = tmp_path / "production"
    experimental_dir = tmp_path / "experiments"
    production_dir.mkdir()
    experimental_dir.mkdir()

    if win32_decoy:
        shutil.copyfile(WIN32_ARTIFACT, production_dir / WIN32_ARTIFACT.name)
        shutil.copyfile(WIN32_SIDECAR, production_dir / WIN32_SIDECAR.name)

    shutil.copyfile(WIN64_ARTIFACT, experimental_dir / WIN64_ARTIFACT.name)
    shutil.copyfile(WIN64_SIDECAR, experimental_dir / WIN64_SIDECAR.name)

    temp_sidecar = experimental_dir / WIN64_SIDECAR.name
    sidecar = _read_sidecar(temp_sidecar)
    if win64_is_active is _MISSING:
        sidecar.pop("is_active", None)
    else:
        sidecar["is_active"] = win64_is_active
    temp_sidecar.write_text(json.dumps(sidecar, indent=2), encoding="utf-8")

    production_registry = ModelRegistry(production_dir, production=True)
    experimental_registry = ModelRegistry(experimental_dir, production=False)
    service = InferenceService(
        MLEngine(production_registry), MLEngine(experimental_registry)
    )
    return IsolatedHarness(
        service=service,
        production_registry=production_registry,
        experimental_registry=experimental_registry,
        production_dir=production_dir,
        experimental_dir=experimental_dir,
        win64_sidecar=WIN64_SIDECAR,
        win32_sidecar=WIN32_SIDECAR,
    )


_MISSING = object()


def _assert_temporary(harness: IsolatedHarness, tmp_path: Path) -> None:
    """The harness must never point at the repository's model directories."""
    for directory in (harness.production_dir, harness.experimental_dir):
        assert tmp_path in directory.parents or directory == tmp_path
        assert directory != REPO_ROOT / "models"
        assert directory != REPO_ROOT / "experiments"


class TestIsolatedActivePrediction:
    """The real artifact scores when the temporary deployment flag is active."""

    def test_artifact_identity_and_binding(
        self, tmp_path: Path, benign_win64_features: dict
    ) -> None:
        assert _sha256(WIN64_ARTIFACT) == WIN64_ARTIFACT_SHA256
        assert _sha256(WIN64_SIDECAR) == WIN64_SIDECAR_SHA256

        harness = _build_harness(tmp_path)
        _assert_temporary(harness, tmp_path)

        record = harness.experimental_registry.load("win64_candidate", "0.3.0")
        assert record is not None
        assert record.name == "win64_candidate"
        assert record.version == "0.3.0"
        assert record.target_analyzer == "win64"
        assert len(record.feature_names) == WIN64_FEATURE_COUNT
        assert record.provenance is not None
        assert record.provenance["artifact_sha256"] == WIN64_ARTIFACT_SHA256
        assert record.provenance["schema_id"] == WIN64_SCHEMA_ID
        assert record.provenance["n_features"] == WIN64_FEATURE_COUNT
        assert tuple(record.supported_pe_subtypes) == ("win64",)

    def test_active_prediction_reaches_real_win64_model(
        self, tmp_path: Path, benign_win64_features: dict, monkeypatch
    ) -> None:
        harness = _build_harness(tmp_path)
        _assert_temporary(harness, tmp_path)

        # Isolate the generation file for this test. monkeypatch restores both
        # the environment and the cached settings object: leaking either makes a
        # later Win64 test refresh against this test's deleted tmp_path, which
        # drops its prediction spy (and makes the API-rehearsal child write its
        # generation file outside the temporary model directory).
        gen_file = tmp_path / "model_refresh.gen"
        gen_file.write_text("0", encoding="utf-8")
        monkeypatch.setenv("MALGUARD_REFRESH_GENERATION_FILE", str(gen_file))
        from config.settings import settings
        monkeypatch.setattr(settings, "refresh_generation_file", str(gen_file))

        # Trigger initial refresh before installing spy, so the spy survives subsequent refreshes
        from malguard.ml.model_refresh import maybe_refresh_on_generation_change
        maybe_refresh_on_generation_change(harness.service)

        win64_spy = PredictionSpy(
            harness.experimental_registry, "win64_candidate", "0.3.0"
        ).install()
        win32_spy = PredictionSpy(
            harness.production_registry, "win32_candidate", "0.3.0"
        ).install()
        try:
            # Positive control: the instrumentation must see a real call.
            win64_spy.prove_it_detects_a_real_call()

            result = harness.service.predict_pe(benign_win64_features)

            assert result.model_name == "win64_candidate"
            assert result.model_version == "0.3.0"
            assert result.prediction in (0, 1)
            assert np.isfinite(result.confidence)
            assert 0.0 <= result.confidence <= 1.0
            assert result.schema_id == EMBER_PE_SCHEMA.schema_id == (
                WIN64_CONTRACT_SCHEMA_ID
            )
            assert result.feature_schema_id == WIN64_SCHEMA_ID
            # The model wrapper owns the declared operating point.
            record = harness.experimental_registry.load("win64_candidate", "0.3.0")
            assert record is not None
            assert float(record.model.threshold) == pytest.approx(WIN64_THRESHOLD)
            assert result.prediction == int(
                result.confidence >= WIN64_THRESHOLD
            ), "returned prediction does not match the declared 0.468 threshold"

            assert win64_spy.predict_calls >= 1
            assert win64_spy.predict_proba_calls >= 1
            assert win64_spy.matching_loads >= 1

            # Cross-model isolation: the unrelated production model never runs.
            win32_spy.assert_zero("WIN64 active prediction")
        finally:
            win64_spy.uninstall()
            win32_spy.uninstall()

        # The production source files were read, never written.
        assert _sha256(WIN64_ARTIFACT) == WIN64_ARTIFACT_SHA256
        assert _sha256(WIN64_SIDECAR) == WIN64_SIDECAR_SHA256
        assert _read_sidecar(WIN64_SIDECAR)["is_active"] is False


class TestInactiveProductionPath:
    """Production stays inactive and the same instrumentation reports zero."""

    def test_production_candidate_identity_is_unchanged(
        self, benign_win64_features: dict
    ) -> None:
        assert _sha256(WIN64_ARTIFACT) == WIN64_ARTIFACT_SHA256
        assert _sha256(WIN64_SIDECAR) == WIN64_SIDECAR_SHA256
        sidecar = _read_sidecar(WIN64_SIDECAR)
        assert sidecar["is_active"] is False
        assert sidecar["experimental"] is True
        assert sidecar["experimental_candidate"] is True
        assert sidecar["name"] == "win64_candidate"
        assert sidecar["version"] == "0.3.0"
        assert sidecar["target_analyzer"] == "win64"
        assert sidecar["supported_pe_subtypes"] == ["win64"]
        assert len(sidecar["feature_names"]) == WIN64_FEATURE_COUNT

    def test_production_inactive_path_refuses_and_never_predicts(
        self, tmp_path: Path, benign_win64_features: dict
    ) -> None:
        # Use isolated registry with INACTIVE Win64
        harness = _build_harness(tmp_path, win64_is_active=False)
        _assert_temporary(harness, tmp_path)

        production_spy = PredictionSpy(
            harness.production_registry, "win64_candidate", "0.3.0"
        ).install()
        experimental_spy = PredictionSpy(
            harness.experimental_registry, "win64_candidate", "0.3.0"
        ).install()
        try:
            with pytest.raises(ExperimentalCandidateInactive) as excinfo:
                harness.service.predict_pe(benign_win64_features)
            assert "win64_candidate" in str(excinfo.value)
            # A deployment refusal is a policy outcome, not a crash: the executor
            # records it as withheld while static findings remain.
            assert isinstance(excinfo.value, UnsupportedFileType)

            production_spy.assert_zero("production WIN64 upload path")
            experimental_spy.assert_zero("production WIN64 upload path")
        finally:
            production_spy.uninstall()
            experimental_spy.uninstall()

        # Static analysis did not depend on the ML decision.
        assert PEAnalyzer().validate(BENIGN_PE).valid is True
        assert len(benign_win64_features) >= WIN64_FEATURE_COUNT

    def test_no_model_is_loaded_for_the_refused_candidate(self, tmp_path: Path) -> None:
        # Use isolated registry with INACTIVE Win64
        harness = _build_harness(tmp_path, win64_is_active=False)
        _assert_temporary(harness, tmp_path)

        spy = PredictionSpy(
            harness.experimental_registry, "win64_candidate", "0.3.0"
        ).install()
        try:
            with pytest.raises(ExperimentalCandidateInactive):
                harness.service.predict_pe({"machine": 34404.0, "dd_15_size": 0.0})
            assert spy.matching_loads == 0
        finally:
            spy.uninstall()


class TestNegativeControls:
    """Routing, schema and metadata failures stay fail-closed."""

    def test_win32_routes_to_win32_and_not_win64(
        self, tmp_path: Path, benign_win64_features: dict
    ) -> None:
        harness = _build_harness(tmp_path)
        win64_spy = PredictionSpy(
            harness.experimental_registry, "win64_candidate", "0.3.0"
        ).install()
        win32_spy = PredictionSpy(
            harness.production_registry, "win32_candidate", "0.3.0"
        ).install()
        features = dict(benign_win64_features)
        features["machine"] = 332.0  # IMAGE_FILE_MACHINE_I386
        features["dd_15_size"] = 0.0
        try:
            result = harness.service.predict_pe(features)
            assert result.model_name == "win32_candidate"
            assert win32_spy.predict_calls >= 1
            win64_spy.assert_zero("WIN32 input")
        finally:
            win64_spy.uninstall()
            win32_spy.uninstall()

    def test_dotnet_is_refused_before_any_model(
        self, tmp_path: Path, benign_win64_features: dict
    ) -> None:
        harness = _build_harness(tmp_path)
        win64_spy = PredictionSpy(
            harness.experimental_registry, "win64_candidate", "0.3.0"
        ).install()
        win32_spy = PredictionSpy(
            harness.production_registry, "win32_candidate", "0.3.0"
        ).install()
        features = dict(benign_win64_features)
        features["dd_15_size"] = 72.0  # CLR runtime header present
        try:
            with pytest.raises(PESubtypeNotValidated) as excinfo:
                harness.service.predict_pe(features)
            assert excinfo.value.decision.subtype is PESubtype.DOTNET
            win64_spy.assert_zero("DOTNET input")
            win32_spy.assert_zero("DOTNET input")
        finally:
            win64_spy.uninstall()
            win32_spy.uninstall()

    def test_unknown_subtype_is_indeterminate_not_scored(
        self, tmp_path: Path, benign_win64_features: dict
    ) -> None:
        harness = _build_harness(tmp_path)
        win64_spy = PredictionSpy(
            harness.experimental_registry, "win64_candidate", "0.3.0"
        ).install()
        features = dict(benign_win64_features)
        features["machine"] = None
        try:
            with pytest.raises(PESubtypeIndeterminate) as excinfo:
                harness.service.predict_pe(features)
            assert excinfo.value.decision.subtype is PESubtype.UNKNOWN
            win64_spy.assert_zero("UNKNOWN subtype")
        finally:
            win64_spy.uninstall()

    def test_non_pe_is_not_routed_to_a_pe_model(
        self, tmp_path: Path, benign_win64_features: dict
    ) -> None:
        harness = _build_harness(tmp_path)
        win64_spy = PredictionSpy(
            harness.experimental_registry, "win64_candidate", "0.3.0"
        ).install()
        win32_spy = PredictionSpy(
            harness.production_registry, "win32_candidate", "0.3.0"
        ).install()
        try:
            decision = harness.service.route(benign_win64_features, file_type="pdf")
            assert decision.outcome is RoutingOutcome.UNSUPPORTED_FORMAT
            win64_spy.assert_zero("non-PE input")
            win32_spy.assert_zero("non-PE input")
        finally:
            win64_spy.uninstall()
            win32_spy.uninstall()

    def test_invalid_schema_fails_before_model_call(
        self, tmp_path: Path, benign_win64_features: dict
    ) -> None:
        harness = _build_harness(tmp_path)
        win64_spy = PredictionSpy(
            harness.experimental_registry, "win64_candidate", "0.3.0"
        ).install()
        features = dict(benign_win64_features)
        missing = next(name for name in features if name.startswith("ember_pe_"))
        del features[missing]
        try:
            with pytest.raises(FeatureSchemaMismatch):
                harness.service.predict_pe(features)
            win64_spy.assert_zero("invalid schema")
        finally:
            win64_spy.uninstall()

    @pytest.mark.parametrize(
        "bad_value",
        ["true", None, 1],
        ids=["string", "null", "integer"],
    )
    def test_malformed_activation_metadata_fails_closed(
        self, tmp_path: Path, benign_win64_features: dict, bad_value: object
    ) -> None:
        harness = _build_harness(tmp_path, win64_is_active=bad_value)
        spy = PredictionSpy(
            harness.experimental_registry, "win64_candidate", "0.3.0"
        ).install()
        try:
            with pytest.raises(InvalidActivationMetadata):
                harness.service.predict_pe(benign_win64_features)
            spy.assert_zero("malformed activation metadata")
        finally:
            spy.uninstall()

    def test_missing_activation_field_defaults_inactive(
        self, tmp_path: Path, benign_win64_features: dict
    ) -> None:
        harness = _build_harness(tmp_path, win64_is_active=_MISSING)
        spy = PredictionSpy(
            harness.experimental_registry, "win64_candidate", "0.3.0"
        ).install()
        try:
            with pytest.raises(ExperimentalCandidateInactive):
                harness.service.predict_pe(benign_win64_features)
            spy.assert_zero("missing is_active")
        finally:
            spy.uninstall()

    def test_harness_never_points_at_repository_model_dirs(
        self, tmp_path: Path
    ) -> None:
        harness = _build_harness(tmp_path)
        _assert_temporary(harness, tmp_path)
        assert harness.experimental_dir != WIN64_ARTIFACT.parent
        # Only the temporary copy carries the active test flag.
        assert _read_sidecar(harness.experimental_dir / WIN64_SIDECAR.name)[
            "is_active"
        ] is True
        assert _read_sidecar(WIN64_SIDECAR)["is_active"] is False


def test_registry_lookup_failure_is_not_a_prediction(tmp_path: Path) -> None:
    """A missing named model raises rather than falling back to any other."""
    registry = ModelRegistry(tmp_path / "production", production=True)
    engine = MLEngine(registry)
    with pytest.raises(ModelNotFound):
        engine.predict({}, model_name="win64_candidate", model_version="9.9.9")
