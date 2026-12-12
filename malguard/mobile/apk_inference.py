"""APK static inference service for v0.3.0.

Ties together the model loader and feature adapter to provide a complete
inference path: APK file -> static feature extraction -> 4,556-dim CSR
matrix -> v0.3.0 XGBoost prediction -> structured result.

The model is experimental and active: it is never the production default and
is never registered in the production model directory. It is served for APK
uploads through the dedicated ``apk`` capability contract, and only there.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import xgboost as xgb

from malguard.common.types import AnalysisResult, MLResult, RiskResult

from .apk_feature_adapter import (
    EXPECTED_V030_FEATURES,
    ApkFeatureAdapter,
    ApkFeatureAdapterError,
)
from .apk_model_loader import (
    ApkModelHandle,
    ApkModelLoadError,
    load_v030_model,
)

#: Result categories for user-facing display.
RESULT_SUSPICIOUS = "Suspicious"
RESULT_LIKELY_BENIGN = "Likely Benign"
RESULT_INCONCLUSIVE = "Inconclusive"

#: Disclaimer shown with every v0.3.0 result. The second sentence is the
#: disclosure required wherever this model's output is presented.
EXPERIMENTAL_DISCLAIMER = (
    "APK v0.3.0 is an experimental static malware assessment model. Independent "
    "validation against a representative corpus of real-world Android malware "
    "has not been completed. Its malware detection recall is unknown. This is "
    "not a definitive malware verdict."
)


@dataclass(frozen=True)
class ApkInferenceResult:
    """Structured result of APK static inference."""

    file_name: str
    sha256: str
    package_name: str | None
    version_name: str | None
    version_code: int | None
    model: str
    model_version: str
    analysis_type: str = "static"
    feature_count: int = EXPECTED_V030_FEATURES
    active_features: int = 0
    probability: float = 0.0
    threshold: float = 0.0
    prediction: str = RESULT_INCONCLUSIVE
    confidence_status: str = "experimental"
    status: str = "completed"
    error: str | None = None
    ml_error: str | None = None
    extraction_metadata: dict[str, Any] | None = None
    disclaimer: str = EXPERIMENTAL_DISCLAIMER
    #: Verified sidecar facts needed for the enforcement decision.
    governance: dict[str, Any] | None = None

    @property
    def is_malicious(self) -> bool | None:
        if self.status != "completed" or self.prediction == RESULT_INCONCLUSIVE:
            return None
        return self.prediction == RESULT_SUSPICIOUS

    def as_dict(self) -> dict[str, Any]:
        return {
            "file_name": self.file_name,
            "sha256": self.sha256,
            "package_name": self.package_name,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "model": self.model,
            "model_version": self.model_version,
            "analysis_type": self.analysis_type,
            "feature_count": self.feature_count,
            "active_features": self.active_features,
            "probability": round(self.probability, 6),
            "threshold": round(self.threshold, 6),
            "prediction": self.prediction,
            "confidence_status": self.confidence_status,
            "status": self.status,
            "is_malicious": self.is_malicious,
            "governance": self.governance,
            "error": self.error,
            "ml_error": self.ml_error,
            "extraction_metadata": self.extraction_metadata,
            "disclaimer": self.disclaimer,
        }


class ApkInferenceService:
    """End-to-end APK static inference for v0.3.0."""

    def __init__(
        self,
        *,
        model_handle: ApkModelHandle | None = None,
        feature_adapter: ApkFeatureAdapter | None = None,
    ) -> None:
        self._model_handle = model_handle
        self._feature_adapter = feature_adapter
        self._loaded = False

    def _ensure_loaded(self) -> None:
        """Load the model and adapter on first use."""
        if self._loaded:
            return
        if self._model_handle is None:
            self._model_handle = load_v030_model()
        if self._feature_adapter is None:
            self._feature_adapter = ApkFeatureAdapter()
        self._loaded = True

    @property
    def model_handle(self) -> ApkModelHandle:
        self._ensure_loaded()
        return self._model_handle

    @property
    def feature_adapter(self) -> ApkFeatureAdapter:
        self._ensure_loaded()
        return self._feature_adapter

    def _model_identity(self) -> tuple[str, str]:
        """Candidate name/version from the selected handle, never a literal."""
        handle = self._model_handle
        if handle is None:
            return "apk_candidate", "unknown"
        return handle.model_name, handle.version

    def _score(self, csr_matrix_input) -> tuple[float, int]:
        """Run XGBoost inference on a CSR matrix.

        Returns (probability, raw_prediction) where probability is the
        logistic output and raw_prediction is 0/1.
        """
        booster = self.model_handle.model
        dmat = xgb.DMatrix(csr_matrix_input)
        # The active artifact carries 4,556 ``feature_names`` on the Booster.
        # XGBoost would otherwise require the DMatrix to be named as well, but
        # the LAMDA vocabulary is not unique (some permission/API strings
        # repeat), and DMatrix rejects duplicate names. Column order is fixed
        # by the adapter, and the active and preserved artifacts were proven
        # to produce identical scores, so name validation is skipped.
        margin = booster.predict(dmat, output_margin=True, validate_features=False)
        prob = float(1.0 / (1.0 + np.exp(-float(margin[0]))))
        raw_pred = int(prob >= self.model_handle.threshold)
        return prob, raw_pred

    def _classify(self, probability: float) -> str:
        """Map a probability to a user-facing result category."""
        if probability >= self.model_handle.threshold:
            return RESULT_SUSPICIOUS
        return RESULT_LIKELY_BENIGN

    def analyze(self, apk_path: Path) -> ApkInferenceResult:
        """Run static analysis and ML inference on an APK file.

        Parameters
        ----------
        apk_path : Path
            Path to the APK file.

        Returns
        -------
        ApkInferenceResult
            Structured result with prediction, probability, threshold, and
            extraction metadata. On any failure, returns a result with
            ``status`` set to an error string and ``prediction`` set to
            ``Inconclusive``.
        """
        apk_path = Path(apk_path)
        file_name = apk_path.name
        model_name, model_version = self._model_identity()

        # Compute SHA-256 early for the result record.
        try:
            sha256 = hashlib.sha256(apk_path.read_bytes()).hexdigest()
        except OSError as exc:
            return ApkInferenceResult(
                file_name=file_name,
                sha256="",
                package_name=None,
                version_name=None,
                version_code=None,
                model=model_name,
                model_version=model_version,
                status="failed",
                prediction=RESULT_INCONCLUSIVE,
                error=f"cannot read file: {exc}",
                disclaimer=EXPERIMENTAL_DISCLAIMER,
            )

        # Load model + adapter.
        try:
            self._ensure_loaded()
        except ApkModelLoadError as exc:
            return ApkInferenceResult(
                file_name=file_name,
                sha256=sha256,
                package_name=None,
                version_name=None,
                version_code=None,
                model=model_name,
                model_version=model_version,
                status="failed",
                prediction=RESULT_INCONCLUSIVE,
                error=str(exc),
                disclaimer=EXPERIMENTAL_DISCLAIMER,
            )

        # Extract + project features.
        try:
            csr_matrix_input, extraction_result = self.feature_adapter.extract_and_project(
                apk_path
            )
        except ApkFeatureAdapterError as exc:
            return ApkInferenceResult(
                file_name=file_name,
                sha256=sha256,
                package_name=None,
                version_name=None,
                version_code=None,
                model=model_name,
                model_version=model_version,
                status="failed",
                prediction=RESULT_INCONCLUSIVE,
                error=str(exc),
                ml_error=str(exc),
                extraction_metadata=self.feature_adapter.feature_metadata(
                    extraction_result
                )
                if "extraction_result" in dir()
                else None,
                disclaimer=EXPERIMENTAL_DISCLAIMER,
            )

        # If extraction itself failed (not our adapter), report inconclusive.
        if not extraction_result.extraction_ok:
            return ApkInferenceResult(
                file_name=file_name,
                sha256=sha256,
                package_name=None,
                version_name=None,
                version_code=None,
                model=model_name,
                model_version=model_version,
                status="failed",
                prediction=RESULT_INCONCLUSIVE,
                error=f"feature extraction failed: {extraction_result.error_message}",
                ml_error=extraction_result.error_message,
                extraction_metadata=self.feature_adapter.feature_metadata(
                    extraction_result
                ),
                disclaimer=EXPERIMENTAL_DISCLAIMER,
            )

        # Count active features in the projected vector.
        active_features = int(csr_matrix_input.nnz)

        # Zero-active-feature shortcut: do not declare safe.
        if active_features == 0:
            return ApkInferenceResult(
                file_name=file_name,
                sha256=sha256,
                package_name=None,
                version_name=None,
                version_code=None,
                model=model_name,
                model_version=model_version,
                status="completed",
                prediction=RESULT_INCONCLUSIVE,
                probability=0.0,
                threshold=self.model_handle.threshold,
                active_features=0,
                feature_count=self.model_handle.n_features,
                error=(
                    "no LAMDA features extracted: the extractor found insufficient "
                    "information for a meaningful assessment. Result is inconclusive, "
                    "not benign."
                ),
                extraction_metadata=self.feature_adapter.feature_metadata(
                    extraction_result
                ),
                disclaimer=EXPERIMENTAL_DISCLAIMER,
            )

        # Run inference.
        try:
            probability, raw_pred = self._score(csr_matrix_input)
        except Exception as exc:  # noqa: BLE001 - inference failure is a hard error
            return ApkInferenceResult(
                file_name=file_name,
                sha256=sha256,
                package_name=None,
                version_name=None,
                version_code=None,
                model=model_name,
                model_version=model_version,
                status="failed",
                prediction=RESULT_INCONCLUSIVE,
                active_features=active_features,
                feature_count=self.model_handle.n_features,
                error=f"inference failed: {type(exc).__name__}: {exc}",
                ml_error=str(exc),
                extraction_metadata=self.feature_adapter.feature_metadata(
                    extraction_result
                ),
                disclaimer=EXPERIMENTAL_DISCLAIMER,
            )

        prediction_label = self._classify(probability)

        return ApkInferenceResult(
            file_name=file_name,
            sha256=sha256,
            package_name=None,
            version_name=None,
            version_code=None,
            model=model_name,
            model_version=model_version,
            status="completed",
            prediction=prediction_label,
            probability=probability,
            threshold=self.model_handle.threshold,
            active_features=active_features,
            feature_count=self.model_handle.n_features,
            extraction_metadata=self.feature_adapter.feature_metadata(
                extraction_result
            ),
            disclaimer=EXPERIMENTAL_DISCLAIMER,
            governance=dict(self.model_handle.sidecar),
        )

    def analyze_to_analysis_result(self, apk_path: Path) -> AnalysisResult:
        """Run inference and return a MalGuard ``AnalysisResult``.

        This integrates with the existing AnalysisResult type used by the
        API and dashboard. The ML result is attached when a prediction was
        produced; otherwise ``ml_result`` is None and the verdict is
        ``inconclusive``.
        """
        inf = self.analyze(apk_path)

        ml_result = None
        if inf.status == "completed" and inf.prediction != RESULT_INCONCLUSIVE:
            ml_result = MLResult(
                prediction=1 if inf.prediction == RESULT_SUSPICIOUS else 0,
                confidence=inf.probability,
                model_name=inf.model,
                model_version=inf.model_version,
                feature_importance={},
                feature_importance_kind="unknown",
                feature_importance_scope="global",
                local_explanation=None,
                feature_schema_id="apk_lamda_v030",
                schema_id="apk_lamda_v030",
                active_features=inf.active_features,
                feature_count=inf.feature_count,
            )

        return AnalysisResult(
            file_name=inf.file_name,
            file_type="apk",
            sha256=inf.sha256,
            file_size=0,
            is_malicious=inf.is_malicious,
            ml_result=ml_result,
            risk_result=RiskResult(
                score=inf.probability,
                level="high" if inf.prediction == RESULT_SUSPICIOUS else "low",
                score_basis=(
                    f"experimental APK static model (v{inf.model_version})"
                ),
                model_confidence=inf.probability,
                model_name=inf.model,
                model_version=inf.model_version,
            ),
            explanation=inf.disclaimer,
            features={},
            ml_error=inf.ml_error,
            error=inf.error,
            status=inf.status,
        )
