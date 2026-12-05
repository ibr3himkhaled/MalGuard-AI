"""The durable analysis survives a restart with every evidence field intact.

This pins the record the real Windows database holds -- id ``1d68a90a-...`` and
SHA-256 ``ef90aac5...`` -- against the storage contract, on a temporary
database. Authenticode, verdict, risk, ML, model identity and the PDF are the
pieces a reader must still be able to see after the process that produced them
is gone.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from malguard.api.analysis_store import AnalysisStore, analysis_store
from malguard.common.types import AnalysisResult, MLResult, RiskResult

pytest.importorskip("reportlab")

ORIGINAL_ID = "1d68a90a-8f0b-4c6e-a057-e0af85af071c"
ORIGINAL_SHA256 = (
    "ef90aac50ded4c8ec7bf70a0b1998a913838557dabf4b3be2b44fd182ca98cf2"
)
AUTHENTICODE = {
    "present": True,
    "digest_valid": True,
    "signature_valid": True,
    "signer": "CN=Example Publisher",
    "verification_reason": "signed and digest verified",
}


def _result(now: datetime) -> AnalysisResult:
    return AnalysisResult(
        file_name="original.exe",
        file_type="pe",
        sha256=ORIGINAL_SHA256,
        file_size=4096,
        is_malicious=False,
        ml_result=MLResult(
            prediction=0,
            confidence=0.87,
            model_name="universal_pe",
            model_version="1.2.3",
            feature_count=396,
            schema_id="universal_pe_v1",
        ),
        risk_result=RiskResult(score=12.5, level="low", breakdown=[]),
        explanation="stored by the persistence test",
        features={},
        started_at=now,
        completed_at=now,
        authenticode=dict(AUTHENTICODE),
    )


def test_original_analysis_round_trips_from_a_fresh_store(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)
    analysis_store.create(
        ORIGINAL_ID,
        file_name="original.exe",
        file_type="pe",
        sha256=ORIGINAL_SHA256,
        file_size=4096,
    )
    analysis_store.save(ORIGINAL_ID, _result(now))

    # A new store over the same database stands in for a restarted process.
    restored = AnalysisStore().get(ORIGINAL_ID)

    assert restored is not None
    assert restored.sha256 == ORIGINAL_SHA256
    assert restored.verdict == "benign"
    assert restored.risk_result.score == 12.5
    assert restored.risk_result.level == "low"
    assert restored.ml_result is not None
    assert restored.ml_result.model_name == "universal_pe"
    assert restored.ml_result.model_version == "1.2.3"
    assert restored.ml_result.prediction == 0
    assert restored.authenticode == AUTHENTICODE

    # The summary PDF can still be produced from the restored record.
    from malguard.report.generator import ReportGenerator

    out = tmp_path / "summary.pdf"
    ReportGenerator(tmp_path / "r").generate_pdf(restored, out)
    assert out.read_bytes().startswith(b"%PDF")


def test_original_analysis_is_absent_from_a_different_id() -> None:
    assert AnalysisStore().get("00000000-0000-0000-0000-000000000000") is None
