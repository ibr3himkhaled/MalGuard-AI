"""Automatic per-route champion: two-tier, comparable evidence, one winner."""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import json
from pathlib import Path

import malguard.ml.model_selection as selection_module
from malguard.ml.model_selection import (
    CandidateEvaluation,
    ModelSelectionManager,
    PRIMARY_ALGORITHM_FAMILIES,
    route_selections_path,
)
from malguard.ml.unified_matrix import PRIMARY_ALGORITHMS, build_matrix
from malguard.ml.verification import VerificationManifest, VerificationRecord


def _candidate(**overrides) -> CandidateEvaluation:
    base = dict(
        name="candidate",
        version="1.0.0",
        target_analyzer="zip",
        algorithm="XGBoost",
        artifact_sha256="a" * 64,
        schema_id="s",
        feature_count=3,
        is_active=True,
        experimental=False,
        report_only=True,
        status="active_report_only",
        validation_metrics={"mcc": 0.5, "recall": 0.8, "false_positive_rate": 0.05},
        evidence_class="provisional",
        ineligible_reason="",
        eligible=True,
        technical_available=True,
        comparison_status="comparable",
        validation_samples=100,
    )
    base.update(overrides)
    return CandidateEvaluation(**base)


def test_quality_pass_tier_beats_provisional_regardless_of_mcc() -> None:
    good = _candidate(name="pass", validation_metrics={"mcc": 0.2, "recall": 0.9})
    failing = _candidate(
        name="fail",
        eligible=False,
        ineligible_reason="false-positive rate exceeds the allowed 0.20",
        validation_metrics={"mcc": 0.99, "recall": 0.95},
    )
    assert selection_module._compare_candidates(good, failing) < 0


def test_comparable_evidence_beats_higher_mcc_from_incomparable_cohort() -> None:
    comparable = _candidate(
        name="same_split",
        comparison_status="comparable",
        validation_metrics={"mcc": 0.6},
    )
    incomparable = _candidate(
        name="other_split",
        comparison_status="incomparable",
        validation_metrics={"mcc": 0.99},
    )
    assert selection_module._compare_candidates(comparable, incomparable) < 0


def test_stronger_evidence_adequacy_beats_bare_higher_mcc() -> None:
    adequate = _candidate(name="adequate", validation_samples=800, validation_metrics={"mcc": 0.6})
    small = _candidate(name="small", validation_samples=5, validation_metrics={"mcc": 0.9})
    assert selection_module._compare_candidates(adequate, small) < 0


def test_real_matrix_derives_comparable_cohorts_from_recorded_fingerprints() -> None:
    cells = [c for c in build_matrix().cells if c.route == "zip"]
    assert len(cells) == 3
    assert all(c.evaluation_cohort_id for c in cells)
    assert len({c.evaluation_cohort_id for c in cells}) == 1
    assert all(c.comparison_status == "comparable" for c in cells)


def _write_sidecar(model_dir: Path, *, name: str, algorithm: str, fpr: float) -> VerificationRecord:
    model_type = {
        "Random Forest": "random_forest",
        "XGBoost": "xgboost",
        "LightGBM": "lightgbm",
    }[algorithm]
    payload = {
        "name": name,
        "version": "1.0.0",
        "model_type": model_type,
        "target_analyzer": "docm_ooxml",
        "feature_names": ["f0"],
        "metrics": {
            "validation": {
                "mcc": 0.4,
                "recall": 0.9,
                "false_positive_rate": fpr,
                "samples": 60,
            }
        },
        "activation_policy": {"mode": "report_only"},
        "provenance": {
            "worst_evidence_class": "C",
            "dataset_identity": "dataset-1",
            "split_fingerprint": "split-1",
            "artifact_sha256": "b" * 64,
            "feature_schema_sha256": "schema-1",
        },
    }
    (model_dir / f"{name}_v1.0.0.json").write_text(json.dumps(payload), encoding="utf-8")
    return VerificationRecord(
        route="docm_ooxml",
        algorithm=algorithm,
        candidate_id=f"docm_ooxml/{algorithm}/{name}@v1.0.0",
        candidate_version="1.0.0",
        artifact_sha256="b" * 64,
        schema_id="schema-1",
        feature_count=1,
        schema_match=True,
        load_success=True,
        inference_success=True,
        verified_at="2026-11-21T00:00:00Z",
        failure_reason="",
    )


def test_all_gates_failing_route_still_gets_provisional_winner(tmp_path, monkeypatch) -> None:
    records = []
    for algorithm in PRIMARY_ALGORITHMS:
        records.append(
            _write_sidecar(
                tmp_path,
                name=f"docm_{algorithm.lower().replace(' ', '_')}",
                algorithm=algorithm,
                fpr=1.0,
            )
        )
    monkeypatch.setattr(
        selection_module,
        "load_manifest",
        lambda *a, **kw: VerificationManifest(records, "2026-11-21T00:00:00Z"),
    )
    result = ModelSelectionManager(tmp_path).evaluate_candidates("docm_ooxml")

    assert result.selection is not None
    assert result.selection.algorithm in PRIMARY_ALGORITHMS
    assert result.selection.selection_tier == "provisional"
    assert result.selection.selection_status == "degraded"
    assert result.selection.quality_gate_failures
    assert "insufficient evidence" in result.selection.selection_reason.lower()
    assert "not validated" in result.selection.selection_reason.lower()


def test_recalculate_all_returns_one_winner_for_every_route() -> None:
    results = ModelSelectionManager().recalculate_all()
    assert len(results) == 18
    assert set(results) == set(selection_module.PRODUCTION_ROUTES)
    assert all(record is not None for record in results.values())
    assert all(record.algorithm in PRIMARY_ALGORITHMS for record in results.values())


def test_stale_policy_version_is_recomputed(tmp_path, monkeypatch) -> None:
    records = []
    for algorithm in PRIMARY_ALGORITHMS:
        records.append(
            _write_sidecar(
                tmp_path,
                name=f"docm_{algorithm.lower().replace(' ', '_')}",
                algorithm=algorithm,
                fpr=0.01,
            )
        )
    monkeypatch.setattr(
        selection_module,
        "load_manifest",
        lambda *a, **kw: VerificationManifest(records, "2026-11-21T00:00:00Z"),
    )
    mgr = ModelSelectionManager(tmp_path)
    path = route_selections_path(tmp_path)
    path.write_text(
        json.dumps(
            {
                "docm_ooxml": {
                    "selected_candidate": "stale",
                    "version": "0.0.1",
                    "algorithm": "Random Forest",
                    "artifact_sha256": "x",
                    "schema_id": "x",
                    "selection_policy_version": "2.0.0",
                    "selection_reason": "old",
                    "selected_at": "old",
                    "evidence_class": "provisional",
                    "enforcement_mode": "report_only",
                }
            }
        ),
        encoding="utf-8",
    )
    selection = mgr.get_route_selection("docm_ooxml")
    assert selection is not None
    assert selection.selected_candidate != "stale"
