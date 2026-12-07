"""Static script inference for powershell_candidate v0.1.0.

Loads the experimental script candidate v0.1.0 artifact with hash verification,
reads its sidecar, validates feature dimensions against the v0.1.0 script schema,
and exposes a ready-to-score model handle. The artifact is kept isolated from
the production model registry: it is never registered, never activated, and is
served for script uploads only, through the dedicated ``script`` capability
contract.

The PowerShell-only model is gated by a language eligibility check: only
content-detected PowerShell scripts are scored. Python, JavaScript, Batch,
VBScript, unknown, and ambiguous languages safely abstain from AI inference.
Everything here operates on raw bytes only. No script is ever executed, imported,
handed to an interpreter, or passed to a subprocess.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib

from malguard.analyzers.script.risk_analyzer import (
    analyze_script_file,
    static_result_to_dict,
)
from malguard.ml.script_features import (
    extract_script_features,
    sample_identity,
)
from malguard.ml.script_schema import FEATURE_COUNT, FEATURE_NAMES

#: Protected artifact SHA-256 of the powershell_candidate v0.1.0 release.
SCRIPT_MODEL_SHA256 = "c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2"

if getattr(sys, "frozen", False):
    _PACKAGE_ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
else:
    _PACKAGE_ROOT = Path(__file__).resolve().parents[2]

#: Default location of the experimental script candidate artifacts.
DEFAULT_ARTIFACT_DIR = _PACKAGE_ROOT / "experiments" / "exp-009-script-model"

#: Artifact filename beside the sidecar.
ARTIFACT_NAME = "powershell_candidate_v0.1.0.joblib"
SIDECAR_NAME = "powershell_candidate_v0.1.0.sidecar.json"

#: Required disclaimer shown with every script result.
EXPERIMENTAL_DISCLAIMER = (
    "Experimental static script malware assessment. Results are not a "
    "definitive malware verdict and may produce false positives or false "
    "negatives. Detection performance varies by script language and available "
    "validation data."
)

#: Inference statuses.
RESULT_COMPLETED = "completed"
RESULT_INCONCLUSIVE = "Inconclusive"
RESULT_SUSPICIOUS = "Suspicious"
RESULT_LIKELY_BENIGN = "Likely Benign"

#: Non-AI statuses for scripts the PowerShell model cannot score.
STATUS_UNSUPPORTED_LANGUAGE = "unsupported_language"
STATUS_UNKNOWN_LANGUAGE = "unknown_language"
STATUS_AMBIGUOUS_LANGUAGE = "ambiguous_language"
STATUS_INFERENCE_ERROR = "inference_error"

#: Languages the v0.1.0 model was trained on and may score.
SCRIPT_AI_ELIGIBLE_LANGUAGES = frozenset({"powershell"})

#: Detection score threshold below which language is considered ambiguous.
#: The detector returns a fraction of matched markers (0..1); a score this low
#: means the content doesn't clearly indicate any language.
LANGUAGE_AMBIGUOUS_SCORE_THRESHOLD = 0.15

#: Required disclaimer shown with every script result.


@dataclass
class ScriptInferenceResult:
    """Structured result for one script upload."""

    file_name: str
    sha256: str
    detected_language: str | None = None
    detection_score: float = 0.0
    detection_evidence: str = ""
    model: str = "powershell_candidate_v0.1.0"
    model_version: str = "0.1.0"
    analysis_type: str = "static"
    feature_count: int = FEATURE_COUNT
    active_features: int = 0
    probability: float | None = None
    threshold: float = 0.0
    prediction: str = RESULT_INCONCLUSIVE
    confidence_status: str = "experimental"
    status: str = RESULT_COMPLETED
    inference_status: str = RESULT_COMPLETED
    language_eligible: bool = False
    ai_model_available: bool = False
    ai_model_active: bool = False
    error: str | None = None
    ml_error: str | None = None
    disclaimer: str = EXPERIMENTAL_DISCLAIMER
    #: Verified sidecar facts needed for the enforcement decision.
    governance: dict[str, Any] | None = None
    #: Heuristic static risk analysis (all languages). Always populated,
    #    regardless of AI eligibility.
    heuristic_severity: str = "informational"
    heuristic_score: float = 0.0
    heuristic_high_risk: bool = False
    heuristic_categories: list[str] = field(default_factory=list)
    heuristic_findings: list[dict[str, Any]] = field(default_factory=list)

    @property
    def is_malicious(self) -> bool | None:
        if self.status != RESULT_COMPLETED or self.prediction == RESULT_INCONCLUSIVE:
            return None
        return self.prediction == RESULT_SUSPICIOUS

    @property
    def ai_scored(self) -> bool:
        """True when the PowerShell AI model actually produced a prediction."""
        return (
            self.status == RESULT_COMPLETED
            and self.inference_status == RESULT_COMPLETED
            and self.ai_model_active
            and self.prediction != RESULT_INCONCLUSIVE
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "file_name": self.file_name,
            "sha256": self.sha256,
            "detected_language": self.detected_language,
            "detection_score": self.detection_score,
            "detection_evidence": self.detection_evidence,
            "model": self.model,
            "model_version": self.model_version,
            "analysis_type": self.analysis_type,
            "feature_count": self.feature_count,
            "active_features": self.active_features,
            "probability": self.probability,
            "threshold": self.threshold,
            "prediction": self.prediction,
            "confidence_status": self.confidence_status,
            "status": self.status,
            "inference_status": self.inference_status,
            "language_eligible": self.language_eligible,
            "ai_model_available": self.ai_model_available,
            "ai_model_active": self.ai_model_active,
            "ai_scored": self.ai_scored,
            "error": self.error,
            "ml_error": self.ml_error,
            "disclaimer": self.disclaimer,
            "governance": self.governance,
            # Heuristic static analysis results (all languages)
            "heuristic_severity": self.heuristic_severity,
            "heuristic_score": self.heuristic_score,
            "heuristic_high_risk": self.heuristic_high_risk,
            "heuristic_categories": self.heuristic_categories,
            "heuristic_findings": self.heuristic_findings,
        }


class ScriptModelLoadError(RuntimeError):
    """Raised when the powershell_candidate v0.1.0 artifact cannot be loaded or verified."""


def _load_script_model(
    artifact_dir: Path | None = None,
) -> tuple[Any, dict[str, Any], float]:
    """Load the powershell_candidate v0.1.0 model, sidecar and threshold.

    Returns ``(model, sidecar, threshold)``. The model is the XGBClassifier
    stored under the ``estimator`` key of the joblib payload. Raises
    :class:`ScriptModelLoadError` on any failure.
    """
    root = artifact_dir or DEFAULT_ARTIFACT_DIR
    artifact_path = root / ARTIFACT_NAME
    sidecar_path = root / SIDECAR_NAME

    if not artifact_path.is_file():
        raise ScriptModelLoadError(f"script v0.1.0 artifact not found: {artifact_path}")
    if not sidecar_path.is_file():
        raise ScriptModelLoadError(f"script v0.1.0 sidecar not found: {sidecar_path}")

    # Verify artifact hash before deserialization.
    actual_digest = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
    if actual_digest != SCRIPT_MODEL_SHA256:
        raise ScriptModelLoadError(
            f"script v0.1.0 artifact hash mismatch: expected "
            f"{SCRIPT_MODEL_SHA256[:16]}..., got {actual_digest[:16]}..."
        )

    try:
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScriptModelLoadError(f"script v0.1.0 sidecar is not valid JSON: {exc}") from exc

    for field_name in ("name", "version", "target_analyzer", "feature_names", "threshold"):
        if field_name not in sidecar:
            raise ScriptModelLoadError(
                f"script v0.1.0 sidecar missing required field: {field_name}"
            )

    try:
        payload = joblib.load(str(artifact_path))
    except Exception as exc:  # noqa: BLE001 - any load failure is a load error
        raise ScriptModelLoadError(f"script v0.1.0 artifact failed to load: {exc}") from exc

    if not isinstance(payload, dict) or "estimator" not in payload:
        raise ScriptModelLoadError(
            "script v0.1.0 artifact payload is not a model bundle with an 'estimator' key"
        )

    model = payload["estimator"]
    threshold = float(sidecar.get("threshold", 0.5))
    return model, sidecar, threshold


@dataclass
class ScriptInferenceService:
    """End-to-end static script inference for v0.1.0.

    The PowerShell-only model is gated by a language eligibility check.
    Non-PowerShell, unknown, and ambiguous languages safely abstain from AI
    inference while still receiving static feature extraction.
    """

    model: Any = field(default=None, init=False)
    sidecar: dict[str, Any] = field(default_factory=dict, init=False)
    threshold: float = field(default=0.5, init=False)
    _loaded: bool = field(default=False, init=False)

    def _ensure_loaded(self) -> None:
        """Load the model and sidecar on first use."""
        if self._loaded:
            return
        self.model, self.sidecar, self.threshold = _load_script_model()
        self._loaded = True

    def _score(self, features: dict[str, float]) -> tuple[float, int]:
        """Run XGBoost inference on a feature dict.

        Returns (probability, raw_prediction) where probability is the
        logistic output and raw_prediction is 0/1.
        """
        vec = [features[name] for name in FEATURE_NAMES]
        import numpy as np

        X = np.asarray([vec], dtype=np.float64)
        proba = float(self.model.predict_proba(X)[0][1])
        raw_pred = int(proba >= self.threshold)
        return proba, raw_pred

    def _classify(self, probability: float) -> str:
        """Map a probability to a user-facing result category."""
        if probability >= self.threshold:
            return RESULT_SUSPICIOUS
        return RESULT_LIKELY_BENIGN

    def _language_eligible(
        self, detected_language: str | None, detection_score: float
    ) -> tuple[bool, str]:
        """Determine whether the detected language is eligible for AI inference.

        Returns ``(eligible, status)`` where ``status`` is one of:
        - ``completed``: language is PowerShell and confident -> eligible
        - ``unsupported_language``: recognized but not PowerShell -> blocked
        - ``unknown_language``: no language could be identified -> blocked
        - ``ambiguous_language``: detection score too low to trust -> blocked
        """
        if detected_language is None or detected_language == "unknown":
            return False, STATUS_UNKNOWN_LANGUAGE

        if detection_score < LANGUAGE_AMBIGUOUS_SCORE_THRESHOLD:
            return False, STATUS_AMBIGUOUS_LANGUAGE

        if detected_language not in SCRIPT_AI_ELIGIBLE_LANGUAGES:
            return False, STATUS_UNSUPPORTED_LANGUAGE

        return True, RESULT_COMPLETED

    def analyze(self, script_path: Path) -> ScriptInferenceResult:
        """Run static analysis and ML inference on a script file.

        Parameters
        ----------
        script_path : Path
            Path to the script file.

        Returns
        -------
        ScriptInferenceResult
            Structured result with prediction, probability, threshold, and
            detected language. On any failure, returns a result with
            ``status`` set to an error string and ``prediction`` set to
            ``Inconclusive``. When the language is not eligible for PowerShell
            AI inference, ``inference_status`` names the reason and no model
            prediction is produced.
        """
        script_path = Path(script_path)
        file_name = script_path.name

        # Compute SHA-256 early for the result record.
        try:
            raw = script_path.read_bytes()
        except OSError as exc:
            return ScriptInferenceResult(
                file_name=file_name,
                sha256="",
                status=STATUS_INFERENCE_ERROR,
                prediction=RESULT_INCONCLUSIVE,
                error=f"cannot read file: {exc}",
            )

        sha256 = sample_identity(raw)

        # Extract features (static only, never executes the sample).
        try:
            features = extract_script_features(raw, file_name)
        except Exception as exc:  # noqa: BLE001 - extraction failure is reported
            return ScriptInferenceResult(
                file_name=file_name,
                sha256=sha256,
                status=STATUS_INFERENCE_ERROR,
                prediction=RESULT_INCONCLUSIVE,
                error=f"feature extraction failed: {exc}",
                ml_error=str(exc),
            )

        # Validate feature contract.
        missing = [name for name in FEATURE_NAMES if name not in features]
        if missing:
            return ScriptInferenceResult(
                file_name=file_name,
                sha256=sha256,
                status=STATUS_INFERENCE_ERROR,
                prediction=RESULT_INCONCLUSIVE,
                error=f"feature schema missing keys: {missing}",
            )

        # Detect language from content (not extension).
        from malguard.ml.script_features import detect_script_type

        detected_language, detection_score, detection_evidence = detect_script_type(
            raw, file_name
        )

        # Run heuristic static risk analysis on ALL scripts regardless of
        # language eligibility. This provides explainable findings for
        # Python, JavaScript, Batch, VBScript, and unknown-language content
        # that the PowerShell AI model cannot score.
        try:
            heuristic_result = analyze_script_file(
                script_path, language=detected_language or "unknown"
            )
        except Exception:  # noqa: BLE001 - heuristic failure must not block analysis
            heuristic_result = None

        # Language eligibility gate: only PowerShell content may be scored.
        eligible, inference_status = self._language_eligible(
            detected_language, detection_score
        )

        # The model belongs only to PowerShell. Static feature extraction,
        # language detection and heuristic findings must remain available for
        # every other script language even when the optional model artifact is
        # not provisioned on this host. Never deserialize the model for blocked
        # languages.
        language_eligible = eligible
        artifact_available = (
            (DEFAULT_ARTIFACT_DIR / ARTIFACT_NAME).is_file()
            and (DEFAULT_ARTIFACT_DIR / SIDECAR_NAME).is_file()
        )
        if eligible:
            try:
                self._ensure_loaded()
            except ScriptModelLoadError as exc:
                return ScriptInferenceResult(
                    file_name=file_name,
                    sha256=sha256,
                    detected_language=detected_language,
                    detection_score=detection_score,
                    detection_evidence=detection_evidence,
                    feature_count=FEATURE_COUNT,
                    active_features=int(sum(1 for v in features.values() if v != 0.0)),
                    prediction=RESULT_INCONCLUSIVE,
                    status=STATUS_INFERENCE_ERROR,
                    inference_status=STATUS_INFERENCE_ERROR,
                    language_eligible=True,
                    ai_model_available=False,
                    ai_model_active=False,
                    error=f"PowerShell AI model unavailable: {exc}",
                    ml_error=str(exc),
                    heuristic_severity=(
                        heuristic_result.severity.value if heuristic_result else "informational"
                    ),
                    heuristic_score=heuristic_result.score if heuristic_result else 0.0,
                    heuristic_high_risk=heuristic_result.high_risk if heuristic_result else False,
                    heuristic_categories=(
                        sorted(heuristic_result.categories) if heuristic_result else []
                    ),
                    heuristic_findings=(
                        static_result_to_dict(heuristic_result)["findings"]
                        if heuristic_result else []
                    ),
                )

        # A non-PowerShell script is never a reason to require the PowerShell
        # artifact. Availability is a filesystem fact here; the model is loaded
        # and its active flag verified only after the eligibility gate.
        model_active = self.sidecar.get("is_active", False) if self._loaded else False
        ai_model_available = self._loaded or artifact_available
        ai_can_score = eligible and model_active

        if not ai_can_score:
            # Determine the reason AI cannot score.
            if not eligible:
                inference_status = inference_status  # from _language_eligible
            elif not model_active:
                inference_status = "model_inactive"
            else:
                inference_status = "unavailable"

            # Abstain from AI inference. Return static findings only, no
            # fabricated probability or prediction.
            return ScriptInferenceResult(
                file_name=file_name,
                sha256=sha256,
                detected_language=detected_language,
                detection_score=detection_score,
                detection_evidence=detection_evidence,
                model="powershell_candidate_v0.1.0",
                model_version="0.1.0",
                feature_count=FEATURE_COUNT,
                active_features=int(sum(1 for v in features.values() if v != 0.0)),
                probability=None,
                threshold=self.threshold,
                prediction=RESULT_INCONCLUSIVE,
                status=RESULT_COMPLETED,
                inference_status=inference_status,
                language_eligible=language_eligible,
                ai_model_available=ai_model_available,
                ai_model_active=model_active,
                error=(
                    f"PowerShell AI inference skipped: {inference_status} "
                    f"(detected language: {detected_language or 'none'})"
                ),
                heuristic_severity=(
                    heuristic_result.severity.value if heuristic_result else "informational"
                ),
                heuristic_score=heuristic_result.score if heuristic_result else 0.0,
                heuristic_high_risk=heuristic_result.high_risk if heuristic_result else False,
                heuristic_categories=(
                    sorted(heuristic_result.categories) if heuristic_result else []
                ),
                heuristic_findings=(
                    static_result_to_dict(heuristic_result)["findings"]
                    if heuristic_result
                    else []
                ),
            )

        # Score (PowerShell only, past the eligibility gate).
        try:
            probability, raw_pred = self._score(features)
        except Exception as exc:  # noqa: BLE001 - inference failure is reported
            return ScriptInferenceResult(
                file_name=file_name,
                sha256=sha256,
                detected_language=detected_language,
                detection_score=detection_score,
                detection_evidence=detection_evidence,
                status=STATUS_INFERENCE_ERROR,
                prediction=RESULT_INCONCLUSIVE,
                error=f"inference failed: {exc}",
                ml_error=str(exc),
                ai_model_available=True,
                ai_model_active=False,
            )

        prediction = self._classify(probability)
        active_features = int(sum(1 for v in features.values() if v != 0.0))

        return ScriptInferenceResult(
            file_name=file_name,
            sha256=sha256,
            detected_language=detected_language,
            detection_score=detection_score,
            detection_evidence=detection_evidence,
            model="powershell_candidate_v0.1.0",
            model_version="0.1.0",
            feature_count=FEATURE_COUNT,
            active_features=active_features,
            probability=probability,
            threshold=self.threshold,
            prediction=prediction,
            status=RESULT_COMPLETED,
            inference_status=RESULT_COMPLETED,
            language_eligible=True,
            ai_model_available=True,
            ai_model_active=True,
            governance=dict(self.sidecar),
            heuristic_severity=(
                heuristic_result.severity.value
                if heuristic_result
                else "informational"
            ),
            heuristic_score=heuristic_result.score if heuristic_result else 0.0,
            heuristic_high_risk=heuristic_result.high_risk if heuristic_result else False,
            heuristic_categories=sorted(heuristic_result.categories) if heuristic_result else [],
            heuristic_findings=(
                static_result_to_dict(heuristic_result)["findings"]
                if heuristic_result
                else []
            ),
        )
