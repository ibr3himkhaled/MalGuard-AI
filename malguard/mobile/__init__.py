"""Static inference package for MalGuard.

Provides isolated, experimental inference paths for APK and script files.
Models are never registered in the production model directory; they are served
only through their dedicated capability contracts and this package's explicit
entry points.
"""

# ruff: noqa: I001 - aliased re-exports are grouped by source module on purpose.

from .apk_feature_adapter import (
    EXPECTED_V030_FEATURES,
    REMOVED_INDICES,
    ApkFeatureAdapter,
    ApkFeatureAdapterError,
)
from .apk_inference import (
    EXPERIMENTAL_DISCLAIMER as APK_EXPERIMENTAL_DISCLAIMER,
    RESULT_INCONCLUSIVE as APK_RESULT_INCONCLUSIVE,
    RESULT_LIKELY_BENIGN as APK_RESULT_LIKELY_BENIGN,
    RESULT_SUSPICIOUS as APK_RESULT_SUSPICIOUS,
    ApkInferenceResult,
    ApkInferenceService,
)
from .apk_model_loader import (
    V030_MODEL_SHA256,
    V030_MODEL_SHA256_ACTIVE,
    V030_SIDECAR_SHA256,
    V030_SIDECAR_SHA256_ACTIVE,
    VERIFIED_ARTIFACT_PROFILES,
    ApkModelHandle,
    ApkModelLoadError,
    load_v030_model,
)
from .script_inference import (
    EXPERIMENTAL_DISCLAIMER as SCRIPT_EXPERIMENTAL_DISCLAIMER,
    RESULT_COMPLETED as SCRIPT_RESULT_COMPLETED,
    RESULT_INCONCLUSIVE as SCRIPT_RESULT_INCONCLUSIVE,
    RESULT_LIKELY_BENIGN as SCRIPT_RESULT_LIKELY_BENIGN,
    RESULT_SUSPICIOUS as SCRIPT_RESULT_SUSPICIOUS,
    STATUS_AMBIGUOUS_LANGUAGE,
    STATUS_INFERENCE_ERROR,
    STATUS_UNKNOWN_LANGUAGE,
    STATUS_UNSUPPORTED_LANGUAGE,
    SCRIPT_AI_ELIGIBLE_LANGUAGES,
    ScriptInferenceResult,
    ScriptInferenceService,
    ScriptModelLoadError,
)

__all__ = [
    "ApkInferenceResult",
    "ApkInferenceService",
    "ApkModelHandle",
    "ApkModelLoadError",
    "ApkFeatureAdapter",
    "ApkFeatureAdapterError",
    "load_v030_model",
    "APK_RESULT_INCONCLUSIVE",
    "APK_RESULT_LIKELY_BENIGN",
    "APK_RESULT_SUSPICIOUS",
    "APK_EXPERIMENTAL_DISCLAIMER",
    "V030_MODEL_SHA256",
    "V030_MODEL_SHA256_ACTIVE",
    "V030_SIDECAR_SHA256",
    "V030_SIDECAR_SHA256_ACTIVE",
    "VERIFIED_ARTIFACT_PROFILES",
    "REMOVED_INDICES",
    "EXPECTED_V030_FEATURES",
    "ScriptInferenceResult",
    "ScriptInferenceService",
    "ScriptModelLoadError",
    "SCRIPT_RESULT_COMPLETED",
    "SCRIPT_RESULT_INCONCLUSIVE",
    "SCRIPT_RESULT_LIKELY_BENIGN",
    "SCRIPT_RESULT_SUSPICIOUS",
    "SCRIPT_EXPERIMENTAL_DISCLAIMER",
    "STATUS_AMBIGUOUS_LANGUAGE",
    "STATUS_INFERENCE_ERROR",
    "STATUS_UNKNOWN_LANGUAGE",
    "STATUS_UNSUPPORTED_LANGUAGE",
    "SCRIPT_AI_ELIGIBLE_LANGUAGES",
]
