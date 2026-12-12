"""Local explanations must carry the input values they were computed from.

A contribution alone cannot say "what the model saw": a positive push from a
feature that was absent, or a zero feature value, reads identically in the
report. ``feature_values`` is populated in the same order as
``contributions`` and must survive the API round trip.
"""

from __future__ import annotations

from malguard.api.analysis_store import _explanation_from_dict
from malguard.ml.explainability.local_explanation import LocalExplanation


def _explanation() -> LocalExplanation:
    return LocalExplanation(
        method="shap",
        base_value=0.1,
        contributions=(("ppt_stream_count", 0.5), ("ppt_url_marker_count", -0.2)),
        feature_values=(("ppt_stream_count", 2.079), ("ppt_url_marker_count", 0.0)),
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
