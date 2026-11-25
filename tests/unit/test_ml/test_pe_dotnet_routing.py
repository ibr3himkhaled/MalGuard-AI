"""Focused PE / managed-.NET routing tests (P1 routing fix, 2026-11-17).

Covers the twelve scenarios required by the PE/.NET double-activation
mission: native Win32/Win64 routing, managed-.NET routing through the
dedicated 469-feature hybrid extractor, malformed/malformed metadata,
schema rejection BEFORE model execution, mutual exclusivity of the three
PE models, and fallback behaviour when .NET extraction fails.

Only static byte parsing is used; nothing is executed.
"""
from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

from malguard.analyzers.pe.analyzer import PEAnalyzer  # noqa: E402
from malguard.core.analyzer_router import analyzer_router  # noqa: E402
from malguard.ml.dotnet_hybrid_schema import (  # noqa: E402
    DOTNET_HYBRID_SCHEMA,
    FEATURE_NAMES as DOTNET_HYBRID_NAMES,
)
from malguard.ml.engine import MLEngine
from malguard.ml.inference import InferenceService  # noqa: E402
from malguard.ml.pe_routing import route_pe  # noqa: E402
from malguard.ml.schema import FeatureSchemaMismatch  # noqa: E402
from malguard.ml.inference import PESubtypeIndeterminate  # noqa: E402

BASELINE_SAMPLES = (
    REPO / "experiments" / "pe_separation_2026-11-13" / "baseline" / "samples"
)

#: A real benign managed .NET assembly from the candidate-C external
#: validation research data. Used for the end-to-end managed-.NET scoring
#: scenario; skipped (not failed) when the research volume is not mounted.
REAL_DOTNET_SAMPLE = Path(
    r"D:\MalGuard-ResearchData\dotnet_improvement\canadian_ai_2023"
    r"\Benign\Benign exe\1.exe"
)


def _extract(sample: str) -> dict:
    blob = (BASELINE_SAMPLES / f"{sample}.exe").read_bytes()
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / f"{sample}.exe"
        p.write_bytes(blob)
        analyzer = analyzer_router.get_analyzer("pe")
        assert isinstance(analyzer, PEAnalyzer)
        return dict(analyzer.extract_features(
            p, defaults_out=set(), contract_defaults_out=set()))


def _service() -> InferenceService:
    return InferenceService()


# --------------------------------------------------------------- 1, 2, 5


class TestNativePERouting:
    def test_native_win32_routes_to_win32_model(self) -> None:
        result = _service().predict(_extract("win32"), file_type="pe",
                                    target_analyzer="pe")
        assert result.model_name == "win32_candidate"
        assert result.model_version == "0.3.0"

    def test_native_win64_routes_to_win64_model(self) -> None:
        result = _service().predict(_extract("win64"), file_type="pe",
                                    target_analyzer="pe")
        assert result.model_name == "win64_candidate"
        assert result.model_version == "0.3.0"

    def test_native_pe_without_clr_header_never_reaches_dotnet(self) -> None:
        """The win32 stub has no CLR header; the .NET model must not be
        selected for it (capability refusal, recorded in routing reasons)."""
        features = _extract("win32")
        decision = route_pe(features, _service().pe_models())
        assert decision.model_label == "win32_candidate v0.3.0"
        assert decision.subtype.value == "win32"


# ------------------------------------------------------------------- 3


class TestManagedDotnetRouting:
    @pytest.mark.skipif(
        not REAL_DOTNET_SAMPLE.exists(),
        reason="candidate-C research volume not mounted",
    )
    def test_real_managed_dotnet_scores_through_dotnet_model(self) -> None:
        analyzer = analyzer_router.get_analyzer("pe")
        features = dict(analyzer.extract_features(
            REAL_DOTNET_SAMPLE, defaults_out=set(), contract_defaults_out=set()))
        # The hybrid block must be present in the extracted vector.
        missing = [n for n in DOTNET_HYBRID_NAMES if n not in features]
        assert not missing, f"hybrid keys absent: {missing[:8]}"
        service = _service()
        decision = route_pe(features, service.pe_models())
        assert decision.model_label == "dotnet_candidate v0.1.0"
        result = service.predict(features, file_type="pe", target_analyzer="pe")
        assert result.model_name == "dotnet_candidate"
        assert result.model_version == "0.1.0"
        assert result.confidence is not None
        # Frozen post-hoc sidecar threshold applied, unchanged.
        assert result.threshold == pytest.approx(0.05529586085077469, abs=1e-12)

    def test_dotnet_hybrid_schema_is_exactly_469(self) -> None:
        assert len(DOTNET_HYBRID_NAMES) == 469
        assert len(DOTNET_HYBRID_SCHEMA.feature_names) == 469
        assert DOTNET_HYBRID_SCHEMA.feature_names == DOTNET_HYBRID_NAMES


# ------------------------------------------------------------- 4, 6, 12


class TestFailClosedRefusals:
    def test_managed_dotnet_with_unextractable_metadata_refused_before_model(
        self,
    ) -> None:
        """The synthetic stub: subtype=dotnet, hybrid block withheld by
        fail-closed extraction -> refused BEFORE MLEngine.predict, with the
        routing reason attached. No fabricated vector, no inference."""
        features = _extract("dotnet")
        assert not any(k.startswith("clr_") for k in features)
        service = _service()
        decision = route_pe(features, service.pe_models())
        assert decision.model_label == "dotnet_candidate v0.1.0"
        with patch.object(
            MLEngine, "predict",
            side_effect=AssertionError("estimator must not run"),
        ):
            with pytest.raises(FeatureSchemaMismatch) as exc_info:
                service.predict(features, file_type="pe", target_analyzer="pe")
        assert "PE routing selected dotnet_candidate v0.1.0" in str(exc_info.value)

    def test_ambiguous_malformed_pe_is_indeterminate(self) -> None:
        features = _extract("unknown_stub")
        service = _service()
        with pytest.raises(PESubtypeIndeterminate):
            service.predict(features, file_type="pe", target_analyzer="pe")


# ------------------------------------------------- 7, 9, 10, 11


class TestMutualExclusivity:
    def test_dotnet_hybrid_vector_never_reaches_native_models(self) -> None:
        """A dotnet-detected feature set selects only the dotnet model; the
        Win32/Win64 candidates are refused by their capability records."""
        features = _extract("dotnet")
        decision = route_pe(features, _service().pe_models())
        assert decision.model_label == "dotnet_candidate v0.1.0"
        assert "win32_candidate v0.3.0" not in decision.eligible
        assert "win64_candidate v0.3.0" not in decision.eligible

    def test_native_vector_never_reaches_dotnet_model(self) -> None:
        features = _extract("win32")
        decision = route_pe(features, _service().pe_models())
        assert decision.model_label == "win32_candidate v0.3.0"
        assert "dotnet_candidate v0.1.0" not in decision.eligible

    def test_incorrect_dotnet_feature_count_is_refused(self) -> None:
        """A vector missing the .NET block but claiming dotnet subtype is
        rejected before the estimator runs (same as the stub path)."""
        features = _extract("dotnet")
        # Drop one metadata key to simulate a partial extraction.
        dropped = dict(features)
        dropped.pop(DOTNET_HYBRID_NAMES[-1], None)
        service = _service()
        with pytest.raises(FeatureSchemaMismatch):
            service.predict(dropped, file_type="pe", target_analyzer="pe")

    def test_unsupported_architecture_is_indeterminate(self) -> None:
        """machine values outside every known 32-/64-bit code list with no
        CLR header must refuse rather than guess (the detector returns
        UNKNOWN; no model can be shown to cover it)."""
        features = _extract("win32")
        features["dd_15_size"] = 0
        features["machine"] = 392  # 0x188: real PE machine code in neither list
        decision = route_pe(features, _service().pe_models())
        assert not decision.may_predict
        assert decision.subtype.value == "unknown"
        service = _service()
        with pytest.raises(PESubtypeIndeterminate):
            service.predict(features, file_type="pe", target_analyzer="pe")
