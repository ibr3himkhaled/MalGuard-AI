"""The explanation workspace must expose the stored per-prediction evidence.

Pinned properties:

* every persisted contribution is returned with its exact inference-time value;
* a historical explanation that never stored values reports none, not zeros;
* the model contract behind ``schema_id`` is resolvable, with its extractor;
* feature definitions cover only the features this prediction actually used;
* global model importance stays a separate field and never becomes a local
  contribution;
* every supported extension resolves to its capability row, so the explorer can
  state what the pipeline observes instead of assuming it.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from malguard.api.analysis_store import analysis_store
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.evidence.capabilities import capability_matrix
from malguard.ml.explainability.local_explanation import (
    UNIT_LOG_ODDS,
    FeatureProvenance,
    LocalExplanation,
)
from malguard.ml.powerpoint_schema import PPT_SCHEMA


def _store(analysis_id: str, explanation: LocalExplanation) -> None:
    analysis_store.create(
        analysis_id,
        file_name="deck.ppt",
        file_type="legacy_office",
        sha256="c" * 64,
        file_size=1024,
    )
    analysis_store.save(
        analysis_id,
        AnalysisResult(
            file_name="deck.ppt",
            file_type="legacy_office",
            sha256="c" * 64,
            file_size=1024,
            is_malicious=None,
            ml_result=MLResult(
                prediction=0,
                confidence=0.7618,
                model_name="legacy_powerpoint_xgboost_unified_candidate",
                model_version="1.0.0",
                feature_importance={"ppt_entropy_mean": 0.4, "global_only_feature": 0.1},
                feature_importance_kind="impurity",
                local_explanation=explanation,
                feature_schema_id=PPT_SCHEMA.names_id,
                schema_id=PPT_SCHEMA.schema_id,
                threshold=0.5,
                threshold_source="sidecar.threshold",
                calibration_status="not_recorded",
                enforcement_eligible=False,
                enforcement_reason="model is declared report_only",
                configured_enforcement_mode="report_only",
                effective_enforcement_mode="report_only",
            ),
            risk_result=RiskResult(score=0.0, level="low"),
            explanation="",
            features={},
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            status="completed",
        ),
    )


def _explanation(*, with_values: bool = True) -> LocalExplanation:
    return LocalExplanation(
        method="shap",
        base_value=1.8143,
        contributions=(("ppt_entropy_mean", 2.1795), ("ppt_stream_count", -1.4237)),
        feature_values=(
            (("ppt_entropy_mean", 7.6124), ("ppt_stream_count", 2.0794))
            if with_values
            else ()
        ),
        feature_provenance=(
            (
                FeatureProvenance(
                    feature="ppt_entropy_mean",
                    position=0,
                    value=7.6124,
                    value_type="float64",
                    measurement_status="measured",
                    transform="none (raw feature vector)",
                    schema_id=PPT_SCHEMA.schema_id,
                ),
                FeatureProvenance(
                    feature="ppt_stream_count",
                    position=3,
                    value=2.0794,
                    value_type="float64",
                    measurement_status="policy_default_zero",
                    transform="none (raw feature vector)",
                    schema_id=PPT_SCHEMA.schema_id,
                ),
            )
            if with_values
            else ()
        ),
        total_contribution=0.7558,
        reference_output=2.5701,
        verified=True,
        unit=UNIT_LOG_ODDS,
    )


def test_workspace_carries_values_contract_and_definitions(client: TestClient) -> None:
    _store("explain-values", _explanation())

    response = client.get("/api/v1/ui/analysis/explain-values")
    assert response.status_code == 200, response.text
    payload = response.json()

    local = payload["local_explanation"]
    assert local["available"] is True
    assert local["unit"] == UNIT_LOG_ODDS
    assert local["feature_values"] == [
        {"feature": "ppt_entropy_mean", "value": 7.6124},
        {"feature": "ppt_stream_count", "value": 2.0794},
    ]
    assert local["feature_provenance"][0] == {
        "feature": "ppt_entropy_mean",
        "position": 0,
        "value": 7.6124,
        "value_type": "float64",
        "measurement_status": "measured",
        "transform": "none (raw feature vector)",
        "schema_id": PPT_SCHEMA.schema_id,
    }
    assert local["feature_provenance"][1]["measurement_status"] == "policy_default_zero"

    schema = payload["model_schema"]
    assert schema is not None
    assert schema["schema_id"] == PPT_SCHEMA.schema_id
    assert schema["extractor"].endswith("extract_ppt_features")
    assert schema["feature_count"] == len(PPT_SCHEMA.feature_names)

    definitions = payload["feature_definitions"]
    assert set(definitions) == {"ppt_entropy_mean", "ppt_stream_count"}
    assert "entropy" in definitions["ppt_entropy_mean"].lower()

    # Global importance is present but is not a feature of this prediction.
    assert set(payload["top_features"]) == {"ppt_entropy_mean", "global_only_feature"}
    assert "global_only_feature" not in definitions


def test_historical_explanation_without_values_is_not_backfilled(
    client: TestClient,
) -> None:
    _store("explain-legacy", _explanation(with_values=False))

    payload = client.get("/api/v1/ui/analysis/explain-legacy").json()

    assert payload["local_explanation"]["feature_values"] == []
    assert payload["local_explanation"]["feature_provenance"] == []
    assert payload["local_explanation"]["contributions"]


@pytest.mark.parametrize("capability", capability_matrix(), ids=lambda row: str(row["extension"]))
def test_every_supported_extension_resolves_its_capability_row(
    client: TestClient, capability: dict[str, object]
) -> None:
    extension = str(capability["extension"])
    analysis_id = f"cap-{extension.lstrip('.').replace('7', 'seven')}"
    analysis_store.create(
        analysis_id,
        file_name=f"sample{extension}",
        file_type=str(capability["file_type"]),
        sha256="d" * 64,
        file_size=128,
    )
    analysis_store.save(
        analysis_id,
        AnalysisResult(
            file_name=f"sample{extension}",
            file_type=str(capability["file_type"]),
            sha256="d" * 64,
            file_size=128,
            is_malicious=None,
            ml_result=None,
            risk_result=RiskResult(score=0.0, level="low"),
            explanation="",
            features={},
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            status="completed",
        ),
    )

    payload = client.get(f"/api/v1/ui/analysis/{analysis_id}").json()

    resolved = payload["evidence_capability"]
    assert resolved is not None
    assert resolved["extension"] == extension
    assert resolved["family"] == capability["family"]
    assert resolved["analyzer"] == capability["analyzer"]


def test_unsupported_extension_reports_no_capability_row(client: TestClient) -> None:
    analysis_store.create(
        "cap-unsupported",
        file_name="sample.bin",
        file_type="unknown",
        sha256="e" * 64,
        file_size=16,
    )
    analysis_store.save(
        "cap-unsupported",
        AnalysisResult(
            file_name="sample.bin",
            file_type="unknown",
            sha256="e" * 64,
            file_size=16,
            is_malicious=None,
            ml_result=None,
            risk_result=RiskResult(score=0.0, level="low"),
            explanation="",
            features={},
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            status="completed",
        ),
    )

    payload = client.get("/api/v1/ui/analysis/cap-unsupported").json()

    assert payload["evidence_capability"] is None
