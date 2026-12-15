"""One APK report: one governance decision, one feature accounting, one archive total.

The APK report exposes the same analysis through several views (decision trace,
model explanation, feature diagnostics, archive inspection). Each view has its
own narrow fields; these tests pin the facts they must agree on so a reader
never has to reconcile two numbers that describe the same run.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from malguard.analyzers.apk.analyzer import APKAnalyzer
from malguard.analyzers.apk.archive import MAX_REPORTED_ENTRIES, inspect_apk_archive
from malguard.analyzers.apk.features import APK_STATIC_FEATURE_NAMES
from malguard.common.types import MLResult
from malguard.evidence.diagnostics import diagnose_features
from malguard.evidence.trace import DecisionTrace
from malguard.execution.executor import AnalysisExecutor
from malguard.ml.enforcement import apply_decision, decide_enforcement
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
from malguard.security_intelligence.explanations import ModelExplainer
from malguard.validation.apk import validate_zip_container

MANIFEST = (
    b'<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
    b'<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>'
    b'<uses-permission android:name="android.permission.CAMERA"/>'
    b"</manifest>"
)


def _apk(path: Path, extra: list[tuple[str, bytes]] | None = None) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", MANIFEST)
        archive.writestr("classes.dex", b"dex\n035\x00")
        for name, data in extra or []:
            archive.writestr(name, data)
    return path


def _advisory_result() -> MLResult:
    """The reference APK shape: configured full, effective report-only."""
    return MLResult(
        prediction=0,
        confidence=0.020618,
        model_name="apk_candidate",
        model_version="0.3.0",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="apk_lamda_v030",
        schema_id="apk_lamda_v030",
        threshold=0.25,
        threshold_source="sidecar.threshold",
        enforcement_eligible=False,
        enforcement_reason=(
            "model is experimental and carries no explicit enforcement approval"
        ),
        configured_enforcement_mode="full_enforcement",
        effective_enforcement_mode="report_only",
        experimental=True,
        governance_applied=True,
    )


def test_configured_full_enforcement_resolves_to_effective_report_only() -> None:
    decision = decide_enforcement({"experimental": True, "is_active": True})

    assert decision.configured_mode == "full_enforcement"
    assert decision.effective_mode == "report_only"
    assert decision.enforceable is False

    governed = apply_decision(_advisory_result(), decision)
    assert governed.configured_enforcement_mode == "full_enforcement"
    assert governed.effective_enforcement_mode == "report_only"
    assert governed.enforcement_eligible is False


def test_trace_and_explanation_report_the_same_effective_governance() -> None:
    result = _advisory_result()
    trace = DecisionTrace("a" * 32)

    AnalysisExecutor._record_ml_outcome(trace, "predicted", result, None)
    events = trace.as_dict()["events"]
    details = next(
        event["details"] for event in events if event["stage"] == "ml_prediction"
    )

    assert details["configured_enforcement_mode"] == "full_enforcement"
    assert details["effective_enforcement_mode"] == "report_only"
    assert details["enforcement_eligible"] is False
    assert details["prediction_status"] == "advisory"
    # The shadow-serving flag keeps its own narrow meaning; it is not the
    # governance answer and must not be read as one.
    assert details["report_only"] is False

    explanation = ModelExplainer().explain_ml_result(result)
    assert explanation.configured_enforcement_mode == "full_enforcement"
    assert explanation.effective_enforcement_mode == details["effective_enforcement_mode"]
    assert explanation.prediction_status == details["prediction_status"]


def test_apk_extended_features_stay_outside_the_model_contract(tmp_path: Path) -> None:
    features = APKAnalyzer().extract_features(_apk(tmp_path / "sample.apk"))

    report = diagnose_features(
        features,
        contract=UNIVERSAL_SCHEMA,
        extended_names=APK_STATIC_FEATURE_NAMES,
    )
    contract_names = set(UNIVERSAL_SCHEMA.required_keys) | set(
        UNIVERSAL_SCHEMA.optional_keys
    )

    assert report.missing_required_count == 0
    assert report.unexpected_count == 0
    assert report.observed_count == report.expected_contracts + report.extended_count
    assert report.measured_count + report.policy_filled_count == (
        report.expected_contracts
    )
    assert report.extended_count == len(report.extended_names) or (
        report.extended_names_truncated
    )
    assert report.extended_names_truncated is (
        report.extended_count > len(report.extended_names)
    )
    # The two names added since the earlier report are declared APK
    # extensions, present in the vector, and absent from the model contract.
    assert {
        "declared_dangerous_count",
        "risk_eligible_dangerous_count",
    } <= set(features)
    assert {
        "declared_dangerous_count",
        "risk_eligible_dangerous_count",
    } <= set(APK_STATIC_FEATURE_NAMES)
    assert "declared_dangerous_count" in report.extended_names
    assert not set(report.extended_names) & contract_names


def test_policy_filled_values_are_not_counted_as_measured(tmp_path: Path) -> None:
    features = APKAnalyzer().extract_features(_apk(tmp_path / "filled.apk"))
    baseline = diagnose_features(
        features,
        contract=UNIVERSAL_SCHEMA,
        extended_names=APK_STATIC_FEATURE_NAMES,
    )
    filled = next(
        name
        for name in sorted(UNIVERSAL_SCHEMA.required_keys)
        if name in features
    )

    report = diagnose_features(
        features,
        contract=UNIVERSAL_SCHEMA,
        extended_names=APK_STATIC_FEATURE_NAMES,
        extraction={"status": "partial", "default_value_names": [filled]},
    )

    assert report.policy_filled_count == 1
    assert report.measured_count == baseline.measured_count - 1
    assert report.observed_count == baseline.observed_count
    assert report.extended_count == baseline.extended_count


def test_listing_truncation_does_not_change_structural_validation(
    tmp_path: Path,
) -> None:
    extra = [(f"res/asset-{index}.txt", b"x") for index in range(MAX_REPORTED_ENTRIES + 8)]
    apk = _apk(tmp_path / "many_entries.apk", extra)
    total = len(extra) + 2

    view = inspect_apk_archive(apk).to_dict()

    assert view["entry_count"] == total
    assert view["inspected_entry_count"] == total
    assert view["reported_entry_count"] == MAX_REPORTED_ENTRIES
    assert len(view["entries"]) == MAX_REPORTED_ENTRIES
    assert view["evidence_listing_limit"] == MAX_REPORTED_ENTRIES
    assert view["evidence_listing_truncated"] is True
    # The archive itself was read completely; only its detailed listing was cut.
    assert view["truncated"] is False

    validation = validate_zip_container(apk, "apk", max_entries=5000)
    assert validation.status.value == "validated"
    assert validation.complete is True
    assert any(
        check.name == "central_directory" and str(total) in check.evidence
        for check in validation.checks
    )
