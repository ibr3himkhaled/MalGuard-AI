"""A verdict basis and its coverage label survive a database round trip.

Three defects in a row got through because the assertions only looked at an
object still in memory. A static-only verdict has to reach a reloaded analysis
and the API response, or a person reading the page after a restart cannot tell
it apart from a model verdict.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from malguard.api.analysis_store import AnalysisStore, analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, RiskResult


@pytest.fixture
def store() -> AnalysisStore:
    return analysis_store


def _script_result() -> AnalysisResult:
    return AnalysisResult(
        file_name="dropper.bat",
        file_type="script",
        sha256="b" * 64,
        file_size=64,
        is_malicious=False,
        ml_result=None,
        risk_result=RiskResult(score=2.0, level="low", breakdown=[]),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=AnalysisStatus.COMPLETED.value,
        system_outcome="low_risk",
        outcome_reason=(
            "Low risk from static indicators only (score 2.0); static analysis "
            "only: no batch model in this build."
        ),
        verdict_basis="static_only",
        ml_governance={
            "inference": {
                "inference_status": "unsupported_language",
                "detected_language": "batch",
            }
        },
    )


def test_a_static_only_verdict_survives_storage_and_the_api(store: AnalysisStore) -> None:
    store.create(
        "id-static", file_name="dropper.bat", file_type="script",
        sha256="b" * 64, file_size=64,
    )
    store.save("id-static", _script_result())

    reloaded = store.get("id-static")
    assert reloaded is not None
    # The persisted row, not the object we just wrote.
    assert reloaded.verdict_basis == "static_only"

    response = build_analysis_response("id-static", reloaded)
    assert response.verdict_basis == "static_only"
    assert response.verdict == "low_risk"
    assert response.completion.ml_coverage == "not_applicable_no_model"
    assert response.completion.ml_coverage_label == (
        "No model for this language in this build"
    )
