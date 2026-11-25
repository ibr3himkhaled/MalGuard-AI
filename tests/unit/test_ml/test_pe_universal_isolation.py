"""Regression gates for the PE model separation & universal retirement.

Five properties, all of which fail loudly if a PE route ever reaches the
universal model again:

1. The active production registry holds no universal model.
2. The universal compatibility record no longer declares ``pe``.
3. No PE subtype (win32, win64, dotnet, unknown) ever invokes a universal
   target_analyzer on the engine -- verified by instrumenting
   :meth:`malguard.ml.engine.MLEngine.predict`.
4. ``NO_PE_CAPABILITY`` (no model carries a PE capability record at all)
   refuses instead of falling back to the universal path.
5. The dedicated per-subtype models produce the exact baseline verdicts
   recorded in ``experiments/pe_separation_2026-11-13/baseline/``.

Features are extracted with the real PE analyzer from the exact baseline
sample bytes (never executed); refusals are recorded outcomes, not failures.
"""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from malguard.ml.engine import MLEngine
from malguard.ml.inference import (
    ExperimentalCandidateInactive,
    InferenceService,
    PESubtypeIndeterminate,
    PESubtypeNotValidated,
)
from malguard.ml.pe_routing import RoutingOutcome, route_pe
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.ml.schema import FeatureSchemaMismatch

REPO = Path(__file__).resolve().parents[3]
BASELINE_DIR = REPO / "experiments" / "pe_separation_2026-11-13" / "baseline"
BASELINE = BASELINE_DIR / "baseline_results.json"
SAMPLES = BASELINE_DIR / "samples"

WIN32 = "win32_candidate"
WIN64 = "win64_candidate"
DOTNET = "dotnet_candidate"
UNIVERSAL = "xgboost"


def _features_for(sample: str) -> dict[str, float]:
    """Extract features with the real analyzer from one exact baseline sample."""
    from malguard.core.analyzer_router import analyzer_router
    from malguard.analyzers.pe.analyzer import PEAnalyzer

    blob = (SAMPLES / f"{sample}.exe").read_bytes()
    analyzer = analyzer_router.get_analyzer("pe")
    assert isinstance(analyzer, PEAnalyzer)
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / f"{sample}.exe"
        path.write_bytes(blob)
        return analyzer.extract_features(path, defaults_out=set(), contract_defaults_out=set())


def _predict(sample: str):
    service = InferenceService()
    return service.predict(
        _features_for(sample), file_type="pe", target_analyzer="pe"
    )


# ------------------------------------------------------------------- isolation


class TestUniversalIsolation:
    def test_the_active_registry_holds_no_universal_model(self) -> None:
        registry = ModelRegistry()
        assert registry.get_active_name("universal") is None, (
            "the universal model was retired from production; an active "
            "universal sidecar re-arms the retired PE fallback"
        )

    def test_the_universal_compatibility_record_declares_no_pe(self) -> None:
        from malguard.ml.compatibility import get_compatibility

        record = get_compatibility("universal")
        assert record is not None
        assert "pe" not in record.supported_file_types
        assert not record.supported_file_types

    def test_no_pe_route_reaches_a_universal_target_analyzer(self) -> None:
        """Instrument the engine entry points and prove no PE subtype is
        ever scored with target_analyzer='universal', and that a refused
        route never reaches the estimator."""
        real_resolve = MLEngine._resolve_model
        calls: list[tuple[str, str]] = []
        predicted: list[str] = []

        def resolve_spy(self, name, version, target_analyzer):  # noqa: ANN001
            calls.append((f"{name}:{version}", str(target_analyzer)))
            return real_resolve(self, name, version, target_analyzer)

        real_predict = MLEngine.predict

        def predict_spy(self, features, **kwargs):  # noqa: ANN001
            predicted.append(str(kwargs.get("model_name")))
            return real_predict(self, features, **kwargs)

        with patch.object(MLEngine, "_resolve_model", resolve_spy), \
                patch.object(MLEngine, "predict", predict_spy):
            result = _predict("win32")
            assert result.model_name == WIN32
            result = _predict("win64")
            assert result.model_name == WIN64
            # Refused routes must not touch the engine at all.
            # dotnet_candidate v0.1.0 was ACTIVATED for production after the
            # 2026-11-13 baseline (candidate-C activation sprint). A managed
            # .NET file now routes to it; this 1024-byte synthetic stub
            # carries a CLR-header signal but its hybrid .NET feature block
            # is correctly withheld by fail-closed extraction, so the model
            # refuses the short vector BEFORE any model call (see
            # InferenceService._score_with). The refusal is still a refusal:
            # no verdict is produced and static analysis stands.
            with pytest.raises(FeatureSchemaMismatch) as exc_info:
                _predict("dotnet")
            assert "PE routing selected" in str(exc_info.value)
            with pytest.raises(PESubtypeIndeterminate):
                _predict("unknown_stub")

        assert calls, "expected the predicted routes to reach the engine"
        for loaded, _target in calls:
            assert not loaded.startswith(f"{UNIVERSAL}:"), (
                f"a PE route loaded the universal artifact: {calls}"
            )
        # The estimator itself is invoked only for the two native models;
        # the dotnet_candidate record is resolved (for the routing layer's
        # pre-inference schema check) but its estimator never runs.
        assert predicted == [WIN32, WIN64], (
            f"unexpected estimator invocations during PE scoring: {predicted}"
        )
        assert {name for name, _ in calls} <= {
            f"{WIN32}:0.3.0",
            f"{WIN64}:0.3.0",
            f"{DOTNET}:0.1.0",
        }, f"unexpected models resolved during PE scoring: {calls}"

    def test_no_pe_capability_refuses_instead_of_falling_back(self) -> None:
        """With zero PE-capable models in the registry, a PE upload must be
        refused -- never answered by the universal model."""
        service = InferenceService()
        with patch.object(service, "pe_models", return_value=[]):
            features = _features_for("win32")
            decision = route_pe(features, service.pe_models())
            assert decision.outcome is RoutingOutcome.NO_PE_CAPABILITY
            with pytest.raises(PESubtypeNotValidated):
                service.predict(features, file_type="pe", target_analyzer="pe")

    def test_universal_artifact_is_not_loaded_for_pe_scoring(self) -> None:
        """The universal joblib must not even be *loaded* while scoring PE."""
        loaded: list[str] = []
        real_resolve = MLEngine._resolve_model

        def spy(self, name, version, target_analyzer):  # noqa: ANN001
            loaded.append(f"{name}:{version}")
            return real_resolve(self, name, version, target_analyzer)

        service = InferenceService()
        with patch.object(MLEngine, "_resolve_model", spy):
            service.predict(
                _features_for("win32"), file_type="pe", target_analyzer="pe"
            )
            service.predict(
                _features_for("win64"), file_type="pe", target_analyzer="pe"
            )

        assert f"{WIN32}:0.3.0" in loaded
        assert f"{WIN64}:0.3.0" in loaded
        assert not any(name.startswith(f"{UNIVERSAL}:") for name in loaded)


# ------------------------------------------------------------------ capability


class TestDedicatedSubtypeCapabilities:
    @pytest.fixture
    def capabilities(self) -> dict[str, object]:
        return dict(InferenceService().pe_models())

    def test_win32_model_declares_only_win32(self, capabilities) -> None:
        cap = capabilities[f"{WIN32} v0.3.0"]
        assert cap.supported_subtypes == ("win32",)

    def test_win64_model_declares_only_win64(self, capabilities) -> None:
        cap = capabilities[f"{WIN64} v0.3.0"]
        assert cap.supported_subtypes == ("win64",)

    def test_dotnet_model_declares_only_dotnet(self, capabilities) -> None:
        cap = capabilities[f"{DOTNET} v0.1.0"]
        assert cap.supported_subtypes == ("dotnet",)


# --------------------------------------------------------------------- parity


@pytest.mark.skipif(
    not BASELINE.is_file(), reason="baseline capture has not been run yet"
)
class TestBaselineParity:
    """The dedicated models must reproduce the pre-change baseline exactly."""

    @pytest.fixture
    def baseline(self) -> dict:
        return json.loads(BASELINE.read_text(encoding="utf-8"))

    def _baseline_sample(self, baseline: dict, sample: str) -> dict:
        return next(s for s in baseline["samples"] if s["sample"] == sample)

    def test_win32_parity(self, baseline: dict) -> None:
        expected = self._baseline_sample(baseline, "win32")
        result = _predict("win32")
        assert result.model_name == expected["model_name"]
        assert result.model_version == expected["model_version"]
        assert result.prediction == expected["prediction"]
        assert result.confidence == pytest.approx(expected["confidence"], abs=1e-12)
        assert result.feature_schema_id == expected["feature_schema_id"]

    def test_win64_parity(self, baseline: dict) -> None:
        expected = self._baseline_sample(baseline, "win64")
        result = _predict("win64")
        assert result.model_name == expected["model_name"]
        assert result.model_version == expected["model_version"]
        assert result.prediction == expected["prediction"]
        assert result.confidence == pytest.approx(expected["confidence"], abs=1e-12)
        assert result.feature_schema_id == expected["feature_schema_id"]

    def test_dotnet_gate_unchanged(self, baseline: dict) -> None:
        """The managed-.NET gate still refuses an unscorable .NET vector.

        The 2026-11-13 baseline recorded ``ExperimentalCandidateInactive``
        because dotnet_candidate v0.1.0 was then an inactive experimental
        candidate. It was intentionally activated afterwards (candidate-C
        activation sprint, externally validated: recall 0.781, CI95
        0.737-0.822), so the *refusal type* changed - but the gate itself is
        unchanged: a managed .NET file whose hybrid feature block was
        withheld by fail-closed extraction is still refused BEFORE any model
        call, no verdict is produced, and static analysis stands. This stub
        (1024 bytes, synthetic CLR header) is exactly that case.
        """
        expected = self._baseline_sample(baseline, "dotnet")
        assert expected["error_type"] == "ExperimentalCandidateInactive", (
            "the recorded baseline must remain the pre-activation history; "
            "update the baseline file, not this assertion, if re-baselining"
        )
        with pytest.raises(FeatureSchemaMismatch) as exc_info:
            _predict("dotnet")
        # The refusal must be a routing-aware pre-inference rejection of the
        # dotnet model's schema, not a generic engine error.
        assert "PE routing selected dotnet_candidate v0.1.0" in str(exc_info.value)

    def test_unknown_gate_unchanged(self, baseline: dict) -> None:
        expected = self._baseline_sample(baseline, "unknown_stub")
        assert expected["error_type"] == "PESubtypeIndeterminate"
        with pytest.raises(PESubtypeIndeterminate):
            _predict("unknown_stub")

    def test_artifact_hashes_unchanged(self, baseline: dict) -> None:
        """Model artifacts must be byte-identical to the baseline."""

        def sha(path: Path) -> str | None:
            if not path.is_file():
                return None
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
            return digest.hexdigest()

        recorded = baseline["artifacts_sha256"]
        assert sha(REPO / "models" / "win32_candidate_v0.3.0.joblib") == (
            recorded["models/win32_candidate_v0.3.0.joblib"]
        )
        assert sha(REPO / "models" / "win64_candidate_v0.3.0.joblib") == (
            recorded["models/win64_candidate_v0.3.0.joblib"]
        )
        assert sha(REPO / "experiments" / "dotnet_candidate_v0.1.0.joblib") == (
            recorded["experiments/dotnet_candidate_v0.1.0.joblib"]
        )
        # The universal artifact itself is preserved untouched (retirement keeps
        # the weights; only the sidecar's is_active flag changed).
        assert sha(REPO / "models" / "xgboost_v1.0.joblib") == (
            recorded["models/xgboost_v1.0.joblib"]
        )
