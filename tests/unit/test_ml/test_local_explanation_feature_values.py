"""Local explanations must carry the input values they were computed from.

A contribution alone cannot say "what the model saw": a positive push from a
feature that was absent, or a zero feature value, reads identically in the
report. ``feature_values`` is populated in the same order as
``contributions`` and must survive the API round trip.
"""

from __future__ import annotations

import numpy as np

from malguard.api.analysis_store import _explanation_from_dict
from malguard.ml.engine import MLEngine
from malguard.ml.explainability.local_explanation import (
    FeatureProvenance,
    LocalExplanation,
)


def _explanation() -> LocalExplanation:
    return LocalExplanation(
        method="shap",
        base_value=0.1,
        contributions=(("ppt_stream_count", 0.5), ("ppt_url_marker_count", -0.2)),
        feature_values=(("ppt_stream_count", 2.079), ("ppt_url_marker_count", 0.0)),
        feature_provenance=(
            FeatureProvenance(
                feature="ppt_stream_count",
                position=4,
                value=2.079,
                value_type="float64",
                measurement_status="measured",
                transform="none (raw feature vector)",
                schema_id="schema1",
            ),
            FeatureProvenance(
                feature="ppt_url_marker_count",
                position=17,
                value=0.0,
                value_type="float64",
                measurement_status="policy_default_zero",
                transform="none (raw feature vector)",
                schema_id="schema1",
            ),
        ),
        total_contribution=0.3,
        reference_output=0.4,
        verified=True,
    )


def test_feature_values_follow_contributions_in_order() -> None:
    explanation = _explanation()

    assert [name for name, _ in explanation.feature_values] == [
        name for name, _ in explanation.contributions
    ]


def test_feature_values_survive_serialization_and_reconstruction() -> None:
    payload = _explanation().as_dict()

    assert payload["feature_values"] == [
        {"feature": "ppt_stream_count", "value": 2.079},
        {"feature": "ppt_url_marker_count", "value": 0.0},
    ]

    restored = _explanation_from_dict(payload)
    assert restored is not None
    assert restored.feature_values == _explanation().feature_values


def test_inference_provenance_survives_serialization_and_reconstruction() -> None:
    payload = _explanation().as_dict()

    assert payload["feature_provenance"][0] == {
        "feature": "ppt_stream_count",
        "position": 4,
        "value": 2.079,
        "value_type": "float64",
        "measurement_status": "measured",
        "transform": "none (raw feature vector)",
        "schema_id": "schema1",
    }

    restored = _explanation_from_dict(payload)
    assert restored is not None
    assert restored.feature_provenance == _explanation().feature_provenance


def test_engine_captures_position_type_and_measurement_status() -> None:
    class Schema:
        preprocessing = "none (raw feature vector)"
        schema_id = "schema1"

    explanation = LocalExplanation(
        method="shap",
        contributions=(("a", 1.0), ("b", 2.0)),
        feature_values=(("a", 3.0), ("b", 0.0)),
        verified=True,
    )
    vector = np.array([[3.0, 0.0, 9.0]], dtype=np.float64)

    captured = MLEngine._with_feature_provenance(
        explanation, vector, ["a", "b", "c"], {"a": 3.0}, Schema()
    )

    assert [(p.feature, p.position) for p in captured.feature_provenance] == [
        ("a", 0),
        ("b", 1),
    ]
    assert [p.measurement_status for p in captured.feature_provenance] == [
        "measured",
        "policy_default_zero",
    ]
    assert all(p.value_type == "float64" for p in captured.feature_provenance)
    assert all(
        p.transform == "none (raw feature vector)" for p in captured.feature_provenance
    )
    assert [p.value for p in captured.feature_provenance] == [3.0, 0.0]
    assert captured.detail["model_feature_count"] == 3


def test_engine_does_not_attach_provenance_to_a_refusal() -> None:
    refused = LocalExplanation.unavailable("shap not installed")

    out = MLEngine._with_feature_provenance(
        refused, np.array([[1.0]]), ["a"], {"a": 1.0}, None
    )

    assert out is refused
    assert out.feature_provenance == ()
