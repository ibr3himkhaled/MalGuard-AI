"""Static inference package for MalGuard.

Provides isolated, experimental inference paths for APK and script files.
Models are never registered in the production model directory; they are served
only through their dedicated capability contracts and this package's explicit
entry points.

The package initializer is deliberately lazy. Importing
``malguard.mobile.script_inference`` must not import the APK stack (numpy,
xgboost, androguard), and importing the APK stack must not import the script
stack. Public names remain available as ``malguard.mobile.<Name>``.
"""

from __future__ import annotations

import importlib
from typing import Any

#: Public name -> (relative submodule, attribute in that submodule).
_EXPORTS: dict[str, tuple[str, str]] = {
    # APK feature adapter
    "EXPECTED_V030_FEATURES": (".apk_feature_adapter", "EXPECTED_V030_FEATURES"),
    "REMOVED_INDICES": (".apk_feature_adapter", "REMOVED_INDICES"),
    "ApkFeatureAdapter": (".apk_feature_adapter", "ApkFeatureAdapter"),
    "ApkFeatureAdapterError": (".apk_feature_adapter", "ApkFeatureAdapterError"),
    # APK inference
    "APK_EXPERIMENTAL_DISCLAIMER": (".apk_inference", "EXPERIMENTAL_DISCLAIMER"),
    "APK_RESULT_INCONCLUSIVE": (".apk_inference", "RESULT_INCONCLUSIVE"),
    "APK_RESULT_LIKELY_BENIGN": (".apk_inference", "RESULT_LIKELY_BENIGN"),
    "APK_RESULT_SUSPICIOUS": (".apk_inference", "RESULT_SUSPICIOUS"),
    "ApkInferenceResult": (".apk_inference", "ApkInferenceResult"),
    "ApkInferenceService": (".apk_inference", "ApkInferenceService"),
    # APK model loader
    "V030_MODEL_SHA256": (".apk_model_loader", "V030_MODEL_SHA256"),
    "V030_MODEL_SHA256_ACTIVE": (".apk_model_loader", "V030_MODEL_SHA256_ACTIVE"),
    "V030_SIDECAR_SHA256": (".apk_model_loader", "V030_SIDECAR_SHA256"),
    "V030_SIDECAR_SHA256_ACTIVE": (".apk_model_loader", "V030_SIDECAR_SHA256_ACTIVE"),
    "VERIFIED_ARTIFACT_PROFILES": (".apk_model_loader", "VERIFIED_ARTIFACT_PROFILES"),
    "ApkModelHandle": (".apk_model_loader", "ApkModelHandle"),
    "ApkModelLoadError": (".apk_model_loader", "ApkModelLoadError"),
    "load_v030_model": (".apk_model_loader", "load_v030_model"),
    # Script inference
    "SCRIPT_EXPERIMENTAL_DISCLAIMER": (".script_inference", "EXPERIMENTAL_DISCLAIMER"),
    "SCRIPT_RESULT_COMPLETED": (".script_inference", "RESULT_COMPLETED"),
    "SCRIPT_RESULT_INCONCLUSIVE": (".script_inference", "RESULT_INCONCLUSIVE"),
    "SCRIPT_RESULT_LIKELY_BENIGN": (".script_inference", "RESULT_LIKELY_BENIGN"),
    "SCRIPT_RESULT_SUSPICIOUS": (".script_inference", "RESULT_SUSPICIOUS"),
    "STATUS_AMBIGUOUS_LANGUAGE": (".script_inference", "STATUS_AMBIGUOUS_LANGUAGE"),
    "STATUS_INFERENCE_ERROR": (".script_inference", "STATUS_INFERENCE_ERROR"),
    "STATUS_UNKNOWN_LANGUAGE": (".script_inference", "STATUS_UNKNOWN_LANGUAGE"),
    "STATUS_UNSUPPORTED_LANGUAGE": (".script_inference", "STATUS_UNSUPPORTED_LANGUAGE"),
    "SCRIPT_AI_ELIGIBLE_LANGUAGES": (".script_inference", "SCRIPT_AI_ELIGIBLE_LANGUAGES"),
    "ScriptInferenceResult": (".script_inference", "ScriptInferenceResult"),
    "ScriptInferenceService": (".script_inference", "ScriptInferenceService"),
    "ScriptModelLoadError": (".script_inference", "ScriptModelLoadError"),
}

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> Any:
    try:
        module_name, attribute = _EXPORTS[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    value = getattr(importlib.import_module(module_name, __name__), attribute)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(__all__)
