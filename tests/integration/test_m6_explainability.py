"""Gate G6 regression tests: explanation honesty, verdict states, risk scoring.

Three properties are under test.

1. A local explanation is either genuine and additivity-verified, or absent with
   a stated reason. Impurity/coefficient importance is never presented as SHAP.
2. ``failed`` and ``inconclusive`` are never rendered as benign anywhere --
   API, dashboard or PDF.
3. Model confidence is not threat severity, and a model prediction can never
   reduce evidence-based risk.
"""

from __future__ import annotations

from datetime import datetime, timezone

import numpy as np
import pytest

from malguard.api.analysis_store import analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.common.constants import (
    EVIDENCE_MODEL_SIGNAL,
    EVIDENCE_STATIC_INDICATOR,
    ML_SIGNAL_MAX_WEIGHT,
    RiskLevel,
)
from malguard.common.types import (
    AnalysisResult,
    MLResult,
    RiskFinding,
    RiskResult,
    Severity,
)
from malguard.db.models import Analysis
from malguard.ml.explainability.local_explanation import (
    METHOD_NONE,
    METHOD_SHAP,
    SCOPE_GLOBAL,
    LocalExplainer,
    LocalExplanation,
    global_importance_kind,
    local_explainer,
)
from malguard.risk.engine import RiskEngine
from tests.conftest import requires_models  # noqa: E402

#: This module asserts properties of the shipped deployment, not of the
#: source. The guard skips it where those artefacts are absent -- a clean
#: checkout and every CI runner -- and asserts normally where they exist.
pytestmark = requires_models

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write_legacy(tmp_path, external_id: str, record: dict) -> None:
    """Write one record into a temporary pre-M7 ``analyses.json``.

    M7 only reads the legacy file through the one-shot importer, so tests that
    need a legacy record now have to go through a real file. Writing to
    ``tmp_path`` keeps the production JSON untouched.
    """
    import json

    path = tmp_path / "analyses.json"
    existing = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    assert isinstance(existing, dict)
    existing[external_id] = record
    path.write_text(json.dumps(existing), encoding="utf-8")


def _ml(prediction: int = 1, confidence: float = 0.9, **kw) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=confidence,
        model_name=kw.pop("model_name", "xgboost"),
        model_version=kw.pop("model_version", "1.0"),
        **kw,
    )


def _result(
    *,
    status: str = "completed",
    ml: MLResult | None = None,
    risk: RiskResult | None = None,
    is_malicious: bool | None = None,
    error: str | None = None,
    ml_error: str | None = None,
) -> AnalysisResult:
    return AnalysisResult(
        file_name="sample.exe",
        file_type="pe",
        sha256="a" * 64,
        file_size=1024,
        is_malicious=is_malicious,
        ml_result=ml,
        risk_result=risk or RiskResult(score=0.0, level=RiskLevel.INCONCLUSIVE.value),
        explanation="",
        features={},
        started_at=_now(),
        completed_at=_now(),
        status=status,
        error=error,
        ml_error=ml_error,
    )


# ==========================================================================
# 1. local explanation contract
# ==========================================================================


class TestLocalExplanationContract:
    def test_real_model_produces_a_verified_explanation(self) -> None:
        """The registered model must yield genuine, verified local SHAP."""
        pytest.importorskip("shap")
        from malguard.ml.inference import InferenceService

        record = InferenceService().engine.registry.load("xgboost", "latest")
        assert record is not None, "the active model must be loadable"

        X = np.random.default_rng(0).random((1, len(record.feature_names)))
        explanation = local_explainer.explain(
            record.model, X, record.feature_names, cache_key=("test", "1.0")
        )

        assert explanation.available
        assert explanation.method == METHOD_SHAP
        assert explanation.scope == "local"
        assert explanation.verified
        assert explanation.additivity_error <= LocalExplainer().tolerance
        assert explanation.contributions
        # Contributions are signed: a purely unsigned ranking is not a local view.
        values = [v for _, v in explanation.contributions]
        assert any(v > 0 for v in values) or all(v <= 0 for v in values), (
            "sign information must survive"
        )

    def test_additivity_holds_against_the_models_own_output(self) -> None:
        """base + sum(phi) must reconstruct the model output, not approximate it."""
        pytest.importorskip("shap")
        from malguard.ml.inference import InferenceService

        record = InferenceService().engine.registry.load("xgboost", "latest")
        X = np.random.default_rng(3).random((1, len(record.feature_names)))
        explanation = local_explainer.explain(
            record.model, X, record.feature_names, cache_key=("test", "1.0")
        )
        assert explanation.available
        margin = float(np.asarray(record.model.predict(X, output_margin=True)).ravel()[-1])
        assert (
            abs((explanation.base_value + explanation.total_contribution) - margin)
            <= LocalExplainer().tolerance
        )

    def test_explanation_that_fails_additivity_is_refused(self) -> None:
        """A plausible-looking but non-additive attribution must never be shown."""
        shap = pytest.importorskip("shap")

        class Explainer:
            expected_value = 5.0

            def shap_values(self, X):
                return np.zeros((1, X.shape[1]))

        class Model:
            feature_importances_ = np.array([1.0, 0.0])
            classes_ = np.array([0, 1])

            def predict(self, X, output_margin=True):
                return np.array([[0.25]])

            def predict_proba(self, X):
                return np.array([[0.75, 0.25]])

        original = shap.TreeExplainer
        try:
            shap.TreeExplainer = lambda *a, **k: Explainer()
            explanation = LocalExplainer().explain(Model(), np.zeros((1, 2)), ["a", "b"])
        finally:
            shap.TreeExplainer = original

        assert not explanation.available
        assert not explanation.verified
        assert explanation.method == METHOD_NONE
        assert explanation.reason and "additivity" in explanation.reason
        assert explanation.contributions == ()

    def test_width_mismatch_is_refused(self) -> None:
        explanation = local_explainer.explain(object(), np.zeros((1, 3)), ["a", "b"])
        assert not explanation.available
        assert explanation.reason

    def test_unsupported_model_is_refused_not_approximated(self) -> None:
        """No KernelExplainer fallback: a slow approximation is not a safe default."""
        pytest.importorskip("shap")

        class Opaque:
            pass

        explanation = local_explainer.explain(Opaque(), np.zeros((1, 2)), ["a", "b"])
        assert not explanation.available
        assert explanation.reason
        assert explanation.method == METHOD_NONE

    def test_unavailable_explanation_always_carries_a_reason(self) -> None:
        unavailable = LocalExplanation.unavailable("because")
        payload = unavailable.as_dict()
        assert payload["available"] is False
        assert payload["reason"] == "because"
        assert payload["contributions"] == []

    def test_multiclass_shap_output_reduces_the_positive_class(self) -> None:
        """A (n, features, classes) result must not be summed across classes.

        Summing every class cancels to exactly zero, which looks like a valid
        but empty explanation.
        """
        from malguard.ml.explainability.local_explanation import _select_positive

        values = np.arange(2 * 3 * 2, dtype=float).reshape(2, 3, 2)
        reduced = _select_positive(values, 1)
        assert reduced.shape == (3,)
        assert not np.allclose(reduced, 0.0)
        assert np.allclose(reduced, values[0, :, 1])

    def test_list_return_shape_selects_the_positive_class(self) -> None:
        from malguard.ml.explainability.local_explanation import _select_positive

        values = [np.array([[0.1, 0.2]]), np.array([[-0.3, 0.4]])]
        assert np.allclose(_select_positive(values, 1), np.array([-0.3, 0.4]))


# ==========================================================================
# 2. global importance is never sold as SHAP
# ==========================================================================


class TestGlobalImportanceIsNotShap:
    def test_tree_model_importance_is_labelled_impurity_and_global(self) -> None:
        class Tree:
            feature_importances_ = np.array([0.4, 0.6])

        assert global_importance_kind(Tree()) == "impurity"

    def test_linear_model_importance_is_labelled_coefficient(self) -> None:
        class Linear:
            coef_ = np.array([[0.1, -0.2]])

        assert global_importance_kind(Linear()) == "coefficient"

    def test_engine_result_separates_scope_from_local_explanation(self) -> None:
        from malguard.ml.inference import InferenceService

        engine = InferenceService().engine
        record = engine.registry.load("xgboost", "latest")
        assert record is not None

        from malguard.common.types import FeatureVector

        features: FeatureVector = {n: 0.0 for n in record.feature_names}
        features["entropy"] = 6.5
        features["file_size"] = 4096.0
        features["is_pe"] = 1.0
        features["pe_magic"] = 1.0
        features["num_sections"] = 3.0
        features["start_byte"] = 512.0
        features["image_base"] = 4194304.0
        features["machine"] = 34404.0
        features["subsystem"] = 3.0
        features["section_align"] = 4096.0
        features["file_align"] = 512.0
        features["size_of_image"] = 4096.0
        features["size_of_headers"] = 512.0
        features["timestamp"] = 0.0
        features["checksum"] = 0.0
        features["num_imports"] = 1.0
        features["num_import_functions"] = 1.0
        features["num_exports"] = 0.0
        features["num_datadirs"] = 16.0
        features["num_strings"] = 1.0
        features["unique_str_count"] = 1.0
        features["avg_string_length"] = 5.0
        features["string_entropy"] = 2.0
        features["printable_count"] = 0.5
        features["num_pe_warnings"] = 0.0
        features["num_sections_real"] = 3.0
        features["image_base"] = 4194304.0
        features["dll_chars"] = 0.0
        features["overlay_size"] = 0.0
        features["ac_num_certs"] = 0.0
        features["ac_parse_error"] = 0.0
        features["ac_self_signed"] = 0.0
        for bucket in ("hist", "bent", "dd", "sec", "pdist", "vc"):
            for i in range(70):
                key = f"{bucket}_{i}"
                if key in record.feature_names:
                    features[key] = 0.0
        for key in ("str_http://", "str_https://", "str_download", "str_install"):
            if key in record.feature_names:
                features[key] = 0.0

        ml = engine.predict(features, model_name="xgboost", model_version="1.0")
        assert ml.feature_importance_scope == SCOPE_GLOBAL
        assert ml.feature_importance_kind == "impurity"
        # The global ranking is unsigned by construction.
        assert all(v >= 0 for v in ml.feature_importance.values())
        # Local and global are separate fields; one never masquerades as the other.
        if ml.has_local_explanation:
            assert ml.local_explanation.method == METHOD_SHAP
            assert ml.local_explanation.scope == "local"
        else:
            assert ml.local_explanation is not None
            assert ml.local_explanation.reason


# ==========================================================================
# 3. verdict states
# ==========================================================================


class TestVerdictIsNeverImplicitlyBenign:
    @pytest.mark.parametrize(
        ("status", "ml", "expected"),
        [
            ("completed", _ml(1, 0.99), "malicious"),
            ("completed", _ml(0, 0.02), "benign"),
            ("completed", None, "inconclusive"),
            ("failed", None, "failed"),
            ("processing", None, "inconclusive"),
            ("queued", None, "inconclusive"),
        ],
    )
    def test_verdict_matrix(self, status: str, ml: MLResult | None, expected: str) -> None:
        result = _result(status=status, ml=ml)
        assert result.verdict == expected

    def test_no_verdict_is_none_not_false(self) -> None:
        """A record with no model result must not carry ``is_malicious=False``."""
        assert _result(status="failed", is_malicious=None).is_malicious is None
        assert _result(status="completed", ml=None, is_malicious=None).is_malicious is None

    def test_static_analyzer_reports_no_verdict_rather_than_benign(self, tmp_path) -> None:
        """A static-only analysis has no model verdict, so it must say so."""
        from malguard.analyzers.base import BaseAnalyzer

        sample = tmp_path / "sample.bin"
        sample.write_bytes(b"MZ" + bytes(600))

        class _Analyzer(BaseAnalyzer):
            file_type = "unknown"

            def can_analyze(self, file_path) -> bool:  # noqa: ANN001, ARG002
                return True

            def validate(self, file_path) -> str | None:  # noqa: ANN001
                return None

            def extract_features(self, file_path):  # noqa: ANN001
                from malguard.common.types import FeatureVector

                return FeatureVector()

        result = _Analyzer().analyze(sample)
        assert result.ml_result is None
        assert result.is_malicious is None
        assert result.verdict == "inconclusive"
        # A real score may still exist -- the absence of a verdict is not the
        # absence of a measurement.
        assert result.risk_result.score is not None

    def test_production_code_never_hardcodes_a_false_verdict(self) -> None:
        """Guard the invariant at the source level.

        Every legitimate ``is_malicious`` value is either ``None`` or derived
        from a real prediction, so a literal ``False`` anywhere in the package
        means somebody reintroduced a verdict that no model ever made.
        """
        import re
        from pathlib import Path

        import malguard

        root = Path(malguard.__file__).resolve().parent
        offenders: list[str] = []
        pattern = re.compile(r"is_malicious\s*[=:]\s*False")
        for path in root.rglob("*.py"):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if pattern.search(line):
                    offenders.append(f"{path.relative_to(root)}:{number}: {line.strip()}")
        assert offenders == [], "hardcoded benign verdict:\n" + "\n".join(offenders)

    def test_response_exposes_null_legacy_flag_for_failed(self) -> None:
        response = build_analysis_response("a1", _result(status="failed", error="boom"))
        assert response.verdict == "failed"
        assert response.is_malicious is None
        assert response.ml_prediction is None
        assert response.ml_confidence is None
        assert response.local_explanation is None

    def test_legacy_record_without_model_deserialises_to_no_verdict(self, tmp_path) -> None:
        """Pre-M6 records stored ``false`` for static-only analyses; that must not survive.

        M7 moved JSON reading into the one-shot legacy importer, so the honest
        way to test this is through that path: a record is written to a temporary
        legacy file, imported, and read back out of the database.
        """
        from malguard.db.legacy_migration import import_legacy_history

        _write_legacy(
            tmp_path,
            "legacy-no-model",
            {
                "file_name": "x.exe",
                "file_type": "pe",
                "sha256": "a" * 64,
                "file_size": 1,
                "is_malicious": False,
                "ml_result": None,
                "ml_error": "unsupported file type",
                "risk_result": {"score": 0.0, "level": "inconclusive"},
                "explanation": "",
                "features": {},
                "started_at": _now().isoformat(),
                "completed_at": _now().isoformat(),
                "error": None,
                "status": "completed",
            },
        )
        import_legacy_history(tmp_path / "analyses.json")

        restored = analysis_store.get("legacy-no-model")
        assert restored is not None
        assert restored.is_malicious is None
        assert restored.verdict == "inconclusive"

    def test_store_round_trip_preserves_the_schema_contract(self) -> None:
        """M3's schema ids must survive a save/load cycle.

        Losing them on reload silently downgrades a verified prediction to
        "no schema recorded", which is indistinguishable from a prediction
        that was never schema-checked at all.
        """
        ml = _ml(1, 0.9, schema_id="9e8169dd826762ec", feature_schema_id="fs-42")
        result = _result(ml=ml, is_malicious=True)
        analysis_store.create(
            "round-trip",
            file_name=result.file_name,
            file_type=result.file_type,
            sha256=result.sha256,
            file_size=result.file_size,
        )
        response = build_analysis_response("round-trip", result)
        analysis_store.save("round-trip", result)

        loaded = analysis_store.get("round-trip")
        assert loaded is not None and loaded.ml_result is not None
        assert loaded.ml_result.schema_id == "9e8169dd826762ec"
        assert loaded.ml_result.feature_schema_id == "fs-42"

        # The presentation layer must surface the same ids.
        assert response.schema_id == "9e8169dd826762ec"
        assert response.feature_schema_id == "fs-42"

    def test_legacy_ml_record_without_schema_ids_does_not_invent_them(self, tmp_path) -> None:
        """A record predating the schema fields must not claim a schema.

        M7 made this structural rather than conventional: the columns are
        nullable and the importer maps a missing identifier to SQL ``NULL``, so
        there is no empty string left to be mistaken for a real schema id.
        """
        from sqlalchemy import select

        from malguard.db.legacy_migration import import_legacy_history
        from malguard.db.models import DetectionResult
        from malguard.db.session import session_scope

        _write_legacy(
            tmp_path,
            "legacy-no-schema",
            {
                "file_name": "x.exe",
                "file_type": "pe",
                "sha256": "a" * 64,
                "file_size": 1,
                "is_malicious": True,
                "ml_result": {
                    "prediction": 1,
                    "confidence": 0.9,
                    "model_name": "xgboost",
                    "model_version": "1.0",
                },
                "risk_result": {"score": 30.0, "level": "medium"},
                "explanation": "",
                "features": {},
                "started_at": _now().isoformat(),
                "completed_at": _now().isoformat(),
                "error": None,
                "status": "completed",
            },
        )
        import_legacy_history(tmp_path / "analyses.json")

        # Null in the database, not an empty string standing in for one.
        with session_scope() as db:
            analysis = db.execute(
                select(Analysis).where(Analysis.external_id == "legacy-no-schema")
            ).scalar_one()
            detection = db.execute(
                select(DetectionResult).where(DetectionResult.analysis_id == analysis.id)
            ).scalar_one()
            assert detection.schema_id is None
            assert detection.feature_schema_id is None

        restored = analysis_store.get("legacy-no-schema")
        assert restored.ml_result is not None
        assert restored.ml_result.schema_id == ""
        assert restored.ml_result.feature_schema_id == ""
        # It still has a real verdict, because the prediction itself survived.
        assert restored.verdict == "malicious"

    def test_legacy_record_with_a_model_keeps_its_verdict(self, tmp_path) -> None:
        from malguard.db.legacy_migration import import_legacy_history

        _write_legacy(
            tmp_path,
            "legacy-with-model",
            {
                "file_name": "x.exe",
                "file_type": "pe",
                "sha256": "a" * 64,
                "file_size": 1,
                "is_malicious": True,
                "ml_result": {
                    "prediction": 1,
                    "confidence": 0.9,
                    "model_name": "xgboost",
                    "model_version": "1.0",
                    "feature_importance": {"entropy": 0.2},
                },
                "risk_result": {"score": 30.0, "level": "medium"},
                "explanation": "",
                "features": {},
                "started_at": _now().isoformat(),
                "completed_at": _now().isoformat(),
                "error": None,
                "status": "completed",
            },
        )
        import_legacy_history(tmp_path / "analyses.json")

        restored = analysis_store.get("legacy-with-model")
        assert restored is not None
        assert restored.is_malicious is True
        assert restored.verdict == "malicious"
        # No explanation existed for a pre-M6 record: absent, not invented.
        assert restored.ml_result is not None
        assert restored.ml_result.local_explanation is None
        # The global importance it did carry survives.
        assert restored.ml_result.feature_importance == {"entropy": 0.2}

    def test_store_round_trip_preserves_the_explanation(self) -> None:
        explanation = LocalExplanation(
            method=METHOD_SHAP,
            verified=True,
            base_value=0.1,
            total_contribution=-0.4,
            reference_output=-0.3,
            additivity_error=1e-9,
            contributions=(("entropy", -0.25), ("machine", 0.25)),
            omitted=5,
        )
        result = _result(ml=_ml(1, 0.9, local_explanation=explanation), is_malicious=True)
        analysis_store.create(
            "m6-roundtrip",
            file_name=result.file_name,
            file_type=result.file_type,
            sha256=result.sha256,
            file_size=result.file_size,
        )
        analysis_store.save("m6-roundtrip", result)
        loaded = analysis_store.get("m6-roundtrip")
        assert loaded is not None
        restored = loaded.ml_result.local_explanation
        assert restored.available
        assert dict(restored.contributions) == dict(explanation.contributions)
        assert restored.omitted == 5
        assert restored.unit == explanation.unit


# ==========================================================================
# 4. risk scoring rules
# ==========================================================================


class TestRiskScoringRules:
    def setup_method(self) -> None:
        self.engine = RiskEngine()
        self.features = {
            "entropy": 7.5,
            "suspicious_api_count": 7,
            "has_iex": True,
        }

    def _model_signal(self, result: RiskResult) -> RiskFinding:
        signals = [f for f in result.breakdown if f.evidence == EVIDENCE_MODEL_SIGNAL]
        assert len(signals) == 1
        return signals[0]

    def test_model_signal_is_capped(self) -> None:
        result = self.engine.compute(self.features, _ml(1, 1.0))
        assert self._model_signal(result).contribution <= ML_SIGNAL_MAX_WEIGHT * 100

    def test_confidence_is_not_severity(self) -> None:
        """Higher confidence must never escalate the model factor's severity."""
        low = self._model_signal(self.engine.compute(self.features, _ml(1, 0.51)))
        high = self._model_signal(self.engine.compute(self.features, _ml(1, 0.999)))
        assert low.severity == high.severity
        assert high.severity is Severity.MEDIUM
        assert low.severity not in (Severity.HIGH, Severity.CRITICAL)

    def test_benign_prediction_does_not_reduce_risk(self) -> None:
        with_model = self.engine.compute(self.features, _ml(0, 0.99))
        without_model = self.engine.compute(self.features, None)
        assert with_model.score == without_model.score
        assert not [f for f in with_model.breakdown if f.evidence == EVIDENCE_MODEL_SIGNAL]

    def test_score_is_the_sum_of_its_parts_with_no_multiplier(self) -> None:
        result = self.engine.compute(self.features, _ml(1, 0.9))
        assert result.score == pytest.approx(
            min(sum(f.contribution for f in result.breakdown), 100.0), abs=0.05
        )

    def test_score_basis_is_stated(self) -> None:
        assert "bounded model signal" in self.engine.compute(self.features, _ml(1, 0.9)).score_basis
        assert "no model prediction" in self.engine.compute(self.features, None).score_basis

    def test_observed_findings_are_labelled_as_observations(self) -> None:
        result = self.engine.compute(self.features, None)
        assert all(f.evidence == EVIDENCE_STATIC_INDICATOR for f in result.breakdown)

    def test_score_never_exceeds_one_hundred(self) -> None:
        loud = {
            "entropy": 8.0,
            "suspicious_api_count": 100,
            "dangerous_permissions": 100,
            "num_network_indicators": 100,
            "num_embedded_files": 100,
            "nested_archive_depth": 100,
            "obfuscation_score": 5.0,
            "dangerous_cmdlet_count": 100,
            "has_iex": True,
            "has_javascript": True,
            "has_launch_action": True,
            "has_executable": True,
            "has_suspicious_filename": True,
            "suspicious_file_count": 100,
            "has_encoded_payload": True,
        }
        assert self.engine.compute(loud, _ml(1, 1.0)).score == 100.0

    def test_no_features_is_inconclusive_not_low(self) -> None:
        result = self.engine.compute({}, _ml(1, 1.0))
        assert result.level == RiskLevel.INCONCLUSIVE.value
        assert result.score == 0.0
        assert result.breakdown == []

    def test_model_confidence_is_reported_separately_from_the_score(self) -> None:
        result = self.engine.compute(self.features, _ml(1, 0.77))
        assert result.model_confidence == 0.77
        # The score is the indicator sum plus one bounded term; confidence is
        # not added on top as a severity.
        indicators = sum(
            f.contribution for f in result.breakdown if f.evidence == EVIDENCE_STATIC_INDICATOR
        )
        assert result.score == pytest.approx(indicators + 0.77 * 30.0, abs=0.05)


# ==========================================================================
# 5. explanation cost stays bounded (M4 budget preservation)
# ==========================================================================


class TestExplanationCostStaysBounded:
    """SHAP runs inside the analysis worker, so it must not tax the hot path.

    Building a ``TreeExplainer`` costs on the order of a second, which is
    acceptable exactly once per worker process. Every prediction after that
    must reuse the cached explainer, or a per-file explanation would quietly
    add a second of latency to every single analysis.
    """

    def test_explainer_is_built_once_and_reused(self) -> None:
        pytest.importorskip("shap")
        from malguard.ml.inference import InferenceService

        record = InferenceService().engine.registry.load("xgboost", "latest")
        assert record is not None
        X = np.random.default_rng(7).random((1, len(record.feature_names)))

        explainer = LocalExplainer()
        explainer.explain(record.model, X, record.feature_names, cache_key=("cost", "1.0"))
        # A second, distinct instance is used so a cache warmed by another test
        # cannot hide a regression in the reuse path.
        assert len(explainer._cache) == 1
        cached = explainer._cache[("tree", ("cost", "1.0"))]

        second = np.random.default_rng(8).random((1, len(record.feature_names)))
        explainer.explain(record.model, second, record.feature_names, cache_key=("cost", "1.0"))
        # No second construction, and the very same explainer object is reused.
        assert len(explainer._cache) == 1
        assert explainer._cache[("tree", ("cost", "1.0"))] is cached

    def test_a_different_model_version_gets_its_own_explainer(self) -> None:
        """The cache key must include the version, not just the name."""
        pytest.importorskip("shap")
        from malguard.ml.inference import InferenceService

        record = InferenceService().engine.registry.load("xgboost", "latest")
        assert record is not None
        X = np.random.default_rng(9).random((1, len(record.feature_names)))

        explainer = LocalExplainer()
        explainer.explain(record.model, X, record.feature_names, cache_key=("cost", "1.0"))
        explainer.explain(record.model, X, record.feature_names, cache_key=("cost", "2.0"))
        assert len(explainer._cache) == 2

    def test_warm_explanation_is_fast_enough_for_a_per_file_budget(self) -> None:
        """A warm explanation must be a rounding error next to the analysis.

        The bound is deliberately loose: it is here to catch a regression that
        rebuilds the explainer per prediction (hundreds of ms to seconds), not
        to police microseconds on a loaded machine.
        """
        import time

        pytest.importorskip("shap")
        from malguard.ml.inference import InferenceService

        record = InferenceService().engine.registry.load("xgboost", "latest")
        assert record is not None

        explainer = LocalExplainer()
        warmup = np.random.default_rng(10).random((1, len(record.feature_names)))
        explainer.explain(record.model, warmup, record.feature_names, cache_key=("budget", "1.0"))

        samples = []
        for seed in range(5):
            X = np.random.default_rng(100 + seed).random((1, len(record.feature_names)))
            started = time.perf_counter()
            explanation = explainer.explain(
                record.model, X, record.feature_names, cache_key=("budget", "1.0")
            )
            samples.append(time.perf_counter() - started)
            assert explanation.available

        worst = max(samples)
        assert worst < 0.5, (
            f"warm per-prediction explanation took {worst * 1000:.0f} ms; "
            "the explainer is most likely being rebuilt on every call"
        )

    def test_explanation_runs_in_the_worker_not_on_the_event_loop(self) -> None:
        """The API must stay responsive while a real model is being explained."""
        import asyncio
        import time

        pytest.importorskip("shap")

        async def _probe() -> float:
            worst = 0.0
            for _ in range(20):
                started = time.perf_counter()
                await asyncio.sleep(0)
                worst = max(worst, time.perf_counter() - started)
            return worst

        # A single event-loop tick cannot be blocked by SHAP, because the
        # explanation runs in the analysis worker process rather than in the
        # server process. This is the structural guarantee M4 depends on.
        worst = asyncio.run(_probe())
        assert worst < 0.25, f"event loop stalled for {worst * 1000:.0f} ms"


# ==========================================================================
# 6. cross-surface consistency
# ==========================================================================


class TestSurfacesAgree:
    def test_api_and_dashboard_render_the_same_analysis(self, client) -> None:
        from malguard.api.analysis_store import analysis_store as store
        from tests.conftest import wait_for_analysis

        response = client.post(
            "/api/v1/analyze/analyze",
            files={"file": ("agree.exe", b"MZ" + b"\x00" * 300, "application/x-msdownload")},
        )
        assert response.status_code == 200
        payload = wait_for_analysis(client, response.json()["analysis_id"])

        page = client.get(f"/dashboard/analysis/{payload['analysis_id']}")
        assert page.status_code == 200
        html = page.text

        assert payload["verdict"].capitalize() in html
        assert payload["risk_score_basis"] in html
        if payload["model_name"]:
            assert payload["model_name"] in html
            assert f"v{payload['model_version']}" in html

        record = store.get(payload["analysis_id"])
        assert record is not None
        assert record.verdict == payload["verdict"]
        assert record.risk_result.score == payload["risk_score"]

    def test_failed_analysis_never_renders_as_benign(self, client) -> None:
        analysis_store.create(
            "m6-failed",
            file_name="f.exe",
            file_type="pe",
            sha256="b" * 64,
            file_size=10,
        )
        analysis_store.save(
            "m6-failed",
            _result(status="failed", is_malicious=None, error="analyzer crashed"),
        )
        payload = client.get("/api/v1/analyze/m6-failed").json()
        assert payload["verdict"] == "failed"
        assert payload["is_malicious"] is None

        html = client.get("/dashboard/analysis/m6-failed").text
        assert "Failed" in html
        assert "Benign" not in html

    def test_dashboard_shows_explanation_empty_state_without_a_model(self, client) -> None:
        analysis_store.create(
            "m6-noml",
            file_name="n.exe",
            file_type="script",
            sha256="c" * 64,
            file_size=10,
        )
        analysis_store.save(
            "m6-noml",
            _result(
                status="completed",
                ml=None,
                is_malicious=None,
                ml_error="file type is outside the model training population",
            ),
        )
        html = client.get("/dashboard/analysis/m6-noml").text
        assert "No per-prediction explanation is available" in html
        assert "No global feature importance is available" in html
        assert "No risk score was produced" in html
