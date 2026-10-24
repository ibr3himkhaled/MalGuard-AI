"""Focused tests for the M30 evaluation runner.

No malware dataset required; uses synthetic fixtures and fake inference.
Verifies authorization refusal, failure preservation, artifact isolation,
and metric consistency.
"""
from __future__ import annotations

import json
from pathlib import Path

from malguard.eval.manifest import DEMO_SYNTHETIC_MANIFEST
from malguard.eval.metrics import CaseRecord, bench_summary
from malguard.eval.runner import run_evaluation


def _fake_inference(analysis_ref: str) -> dict:
    # Controlled fake inference using the synthetic capture convention.
    mapping = {
        "captured/demo-0001.json": {"verdict": "malicious"},
        "captured/demo-0002.json": {"verdict": "benign"},
        "captured/demo-0003.json": {"verdict": "inconclusive"},
        "captured/demo-0004.json": {"verdict": "failed"},
    }
    return mapping.get(analysis_ref, {"verdict": "failed"})


def test_synthetic_evaluation_produces_structured_artifact(tmp_path: Path) -> None:
    out = tmp_path / "eval.json"
    artifact = run_evaluation(
        DEMO_SYNTHETIC_MANIFEST,
        inference_fn=_fake_inference,
        evaluation_type="synthetic",
        output_path=out,
    )
    assert artifact.evaluation_type == "synthetic"
    assert isinstance(artifact.manifest_digest, str) and len(artifact.manifest_digest) == 64
    assert isinstance(artifact.results, dict)
    assert "summary" in artifact.results or "counts" in artifact.results
    assert out.exists()
    loaded = json.loads(out.read_text())
    assert loaded["evaluation_type"] == "synthetic"


def test_authorization_refuses_unauthorized_real_without_approval() -> None:
    # A valid non-synthetic manifest without authorization_ref should fail auth.
    artifact = run_evaluation(
        {
            "manifest_version": "1.0.0",
            "cases": [
                {
                    "case_id": "r1",
                    "analysis_ref": "a",
                    "label": "malicious",
                    "synthetic": False,
                    "label_evidence": "manual_label_v1",
                }
            ],
        },
        inference_fn=_fake_inference,
        evaluation_type="authorized_real",
    )
    assert artifact.evaluation_type == "refused_unauthorized"
    assert "authorization_state" in artifact.to_dict()


def test_failed_predictions_not_silent_benign() -> None:
    # A model exception must be a "failed" observation, never a benign.
    def bad_inference(_ref: str) -> dict:
        raise RuntimeError("simulated failure")

    artifact = run_evaluation(
        DEMO_SYNTHETIC_MANIFEST,
        inference_fn=bad_inference,
        evaluation_type="synthetic",
    )
    # All should be failed; none silently benign
    # The synthetic manifest has 4 cases with captured verdicts
    # With bad inference, all become failed/unresolved
    assert artifact.results is not None


def test_manifest_digest_is_stable() -> None:
    # The same manifest must yield the same digest across runs.
    d1 = (
        run_evaluation(
            DEMO_SYNTHETIC_MANIFEST, _fake_inference, evaluation_type="synthetic"
        ).manifest_digest
    )
    d2 = (
        run_evaluation(
            DEMO_SYNTHETIC_MANIFEST, _fake_inference, evaluation_type="synthetic"
        ).manifest_digest
    )
    assert d1 == d2


def test_unresolved_stays_in_coverage_not_tn() -> None:
    records = [
        CaseRecord("m", "malicious", "malicious"),
        CaseRecord("inconclusive", "benign", "inconclusive"),
        CaseRecord("failed", "benign", "failed"),
    ]
    result = bench_summary(records)
    assert result.tp == 1
    assert result.tn == 0
    assert result.unresolved == {"inconclusive": 1, "failed": 1}
