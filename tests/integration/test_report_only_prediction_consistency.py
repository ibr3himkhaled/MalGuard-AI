"""Report-only serving reports the model's answer without enforcing it.

The API payload, the persisted store, the model explanation and the decision
trace used to disagree: the API said ``ml_prediction = 0`` beside
``ml_predicted_class = malicious``, the explanation said ``prediction = 0``
with a probability in a log-odds field, and the trace recorded only the
placeholder. This pins the corrected contract end to end, and the enforcement
boundary it must not cross.
"""

from __future__ import annotations

from malguard.api.analysis_store import AnalysisStore
from malguard.security_intelligence.explanations import ModelExplainer
from tests.integration.test_ooxml_validation import (
    DOC_CONTENT_TYPE,
    DOC_MACRO_CONTENT_TYPE,
    SYNTHETIC_VBA_BLOB,
    _analyze,
    _office_package,
    requires_model_artifacts,
)


def _ml_stage(done: dict) -> dict:
    for event in (done.get("decision_trace") or {}).get("events", []):
        if event.get("stage") == "ml_prediction" and event.get("kind") == "completed":
            return event
    raise AssertionError("the decision trace has no completed ml_prediction event")


def _assert_advisory_consistency(done: dict) -> None:
    prediction = done["ml_prediction"]
    status = done["ml_prediction_status"]
    assert status == "advisory"
    # Report-only stores the enforcement-safe placeholder, never the answer.
    assert done["ml_stored_prediction"] == 0
    assert prediction in (0, 1)
    assert done["ml_predicted_class"] == (
        "malicious" if prediction == 1 else "benign"
    )
    # The class is exactly the frozen threshold applied to the published
    # probability; it is never inferred from anything else.
    assert (done["ml_confidence"] >= done["ml_threshold"]) is (prediction == 1)
    assert done["ml_enforcement_eligible"] is False
    assert done["ml_effective_enforcement_mode"] == "report_only"


def _assert_explanation_and_trace(done: dict) -> None:
    analysis_id = done["analysis_id"]
    restored = AnalysisStore().get(analysis_id)
    assert restored is not None and restored.ml_result is not None
    # The reload keeps the advisory answer restorable rather than erasing it.
    assert restored.ml_result.prediction == 0
    assert restored.ml_result.report_only is True
    assert restored.ml_result.shadow_prediction == done["ml_prediction"]

    explanation = ModelExplainer().explain_ml_result(restored.ml_result)
    assert explanation.prediction == done["ml_prediction"]
    assert explanation.stored_prediction == 0
    assert explanation.shadow_prediction == done["ml_prediction"]
    assert explanation.report_only is True
    assert explanation.prediction_status == "advisory"
    assert explanation.positive_class_score == done["ml_confidence"]
    assert explanation.threshold == done["ml_threshold"]
    # SHAP fields keep their own scale; they are never the probability.
    local = done["local_explanation"]
    assert explanation.base_value == local["base_value"]
    assert explanation.reference_output == local["reference_output"]
    assert explanation.unit == local["unit"] == "log_odds"

    event = _ml_stage(done)
    detail = event["details"]
    assert detail["prediction"] == done["ml_prediction"]
    assert detail["stored_prediction"] == 0
    assert detail["shadow_prediction"] == done["ml_prediction"]
    assert detail["report_only"] is True
    assert detail["prediction_status"] == "advisory"
    assert detail["threshold_source"] == "sidecar.threshold"


@requires_model_artifacts
def test_docm_report_only_malicious_prediction_is_consistent_everywhere(
    client,
) -> None:
    data = _office_package(
        DOC_MACRO_CONTENT_TYPE,
        extra={"word/vbaProject.bin": SYNTHETIC_VBA_BLOB},
    )
    _submitted, done = _analyze(client, "sample-100kb.docm", data)

    assert done["status"] == "completed"
    assert done["ml_prediction"] == 1  # the model's actual, advisory answer
    _assert_advisory_consistency(done)
    _assert_explanation_and_trace(done)

    # The static verdict and risk are the system's authority, not the model's.
    assert done["risk_score"] == 12.0
    assert done["risk_level"] == "low"
    assert done["is_malicious"] is None


@requires_model_artifacts
def test_docx_report_only_prediction_is_consistent_everywhere(client) -> None:
    data = _office_package(DOC_CONTENT_TYPE)
    _submitted, done = _analyze(client, "report.docx", data)

    assert done["status"] == "completed"
    _assert_advisory_consistency(done)
    _assert_explanation_and_trace(done)
    assert done["ml_prediction"] == 0


@requires_model_artifacts
def test_explain_endpoint_reports_the_advisory_prediction(client) -> None:
    data = _office_package(
        DOC_MACRO_CONTENT_TYPE,
        extra={"word/vbaProject.bin": SYNTHETIC_VBA_BLOB},
    )
    _submitted, done = _analyze(client, "sample-100kb.docm", data)
    analysis_id = done["analysis_id"]

    response = client.get(f"/api/v1/security-intelligence/explain/{analysis_id}")
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["verdict"] == done["verdict"]
    explanation = body["model_explanation"]
    assert explanation["prediction"] == done["ml_prediction"] == 1
    assert explanation["stored_prediction"] == 0
    assert explanation["shadow_prediction"] == 1
    assert explanation["report_only"] is True
    assert explanation["prediction_status"] == "advisory"
    assert explanation["positive_class_score"] == done["ml_confidence"]
    assert explanation["unit"] == "log_odds"
