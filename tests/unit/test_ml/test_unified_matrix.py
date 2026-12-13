"""Complete route × algorithm matrix — coverage and explicit-state guarantees."""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import json


from malguard.ml.unified_matrix import (
    PRIMARY_ALGORITHMS,
    build_matrix,
)

import malguard.ml.unified_matrix as unified_matrix
from malguard.ml.verification import VerificationManifest, VerificationRecord


def _sidecar(
    model_dir,
    *,
    name: str,
    version: str,
    route: str,
    model_type: str,
    accuracy: float,
    evidence: str = "C",
):
    payload = {
        "name": name,
        "version": version,
        "model_type": model_type,
        "target_analyzer": route,
        "feature_names": ["f0", "f1"],
        "n_features": 2,
        "is_active": True,
        "experimental": True,
        "report_only": True,
        "status": "active_report_only",
        "schema_id": "abc123",
        "metrics": {
            "validation": {
                "accuracy": accuracy,
                "mcc": accuracy,
                "recall": accuracy,
                "false_positive_rate": 0.01,
            }
        },
        "activation_policy": {"mode": "report_only"},
        "provenance": {
            "worst_evidence_class": evidence,
            "artifact_sha256": "0" * 64,
            "feature_schema_sha256": "f" * 64,
            "dataset_identity": "test-dataset",
            "split_description": "one recorded grouped split",
            "evaluation_report": {
                "split": {
                    "validation": {"benign": 15, "malicious": 5, "total": 20}
                }
            },
            "training_config": {"seed": 42},
        },
    }
    (model_dir / f"{name}_v{version}.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )


def test_matrix_exposes_exactly_three_primary_algorithms():
    assert PRIMARY_ALGORITHMS == ("Random Forest", "XGBoost", "LightGBM")


def test_matrix_has_one_cell_per_route_and_algorithm(tmp_path):
    _sidecar(
        tmp_path,
        name="demo_candidate",
        version="0.1.0",
        route="pdf",
        model_type="random_forest",
        accuracy=0.9,
    )
    cells = build_matrix(model_dir=tmp_path, routes=("pdf", "zip"))
    assert len(cells) == 6
    assert {(c.route, c.algorithm) for c in cells} == {
        (route, algo) for route in ("pdf", "zip") for algo in PRIMARY_ALGORITHMS
    }


def test_matrix_missing_algorithm_is_an_explicit_state(tmp_path):
    cells = build_matrix(model_dir=tmp_path, routes=("pdf",))
    by_algo = {c.algorithm: c for c in cells}
    missing = by_algo["XGBoost"]
    assert missing.state in {"UNAVAILABLE", "INSUFFICIENT_DATA"}
    assert missing.reason  # never silently absent


def test_blocked_route_uses_insufficient_data_with_recorded_reason(tmp_path, monkeypatch):
    """A dataset-blocked route reports INSUFFICIENT_DATA, not a silent gap."""
    monkeypatch.setattr(
        unified_matrix, "_blocked_routes", lambda: {"pdf": "no feature-ready matrix"}
    )
    cells = build_matrix(model_dir=tmp_path, routes=("pdf",))
    for cell in cells:
        assert cell.state == "INSUFFICIENT_DATA"
        assert cell.training_status == "INSUFFICIENT_DATA"
        assert cell.reason == "no feature-ready matrix"


def test_matrix_does_not_duplicate_historical_versions(tmp_path):
    _sidecar(
        tmp_path,
        name="demo_candidate",
        version="0.1.0",
        route="pdf",
        model_type="random_forest",
        accuracy=0.80,
    )
    _sidecar(
        tmp_path,
        name="demo_candidate",
        version="0.2.0",
        route="pdf",
        model_type="random_forest",
        accuracy=0.95,
    )
    cells = build_matrix(model_dir=tmp_path, routes=("pdf",))
    rf = [c for c in cells if c.algorithm == "Random Forest"]
    assert len(rf) == 1
    assert rf[0].candidate_version == "0.2.0"
    assert rf[0].historical_version_count == 1


def test_matrix_summary_counts_are_derived_from_cells(tmp_path):
    _sidecar(
        tmp_path,
        name="demo_candidate",
        version="0.1.0",
        route="pdf",
        model_type="xgboost",
        accuracy=0.9,
        evidence="A",
    )
    report = build_matrix(model_dir=tmp_path, routes=("pdf", "zip"))
    summary = report.summary()
    xgb = next(s for s in summary if s["algorithm"] == "XGBoost")
    assert xgb["candidate_records"] == 1
    assert xgb["validated_routes"] == 1
    xgb_cells = [c for c in report.cells if c.algorithm == "XGBoost"]
    # Compatible == technical availability now; an unverified synthetic
    # candidate is not counted, even though it is TRAINED and eligible.
    assert xgb["compatible_routes"] == sum(1 for c in xgb_cells if c.technical_availability)
    assert xgb["technically_available_routes"] == xgb["compatible_routes"]
    assert xgb["production_routes"] == len(xgb_cells)
    assert xgb["selected_routes"] == sum(1 for c in xgb_cells if c.selected)


def test_matrix_reports_legacy_baselines_separately(tmp_path):
    _sidecar(
        tmp_path,
        name="legacy_candidate",
        version="0.1.0",
        route="gzip",
        model_type="logistic_regression",
        accuracy=0.8,
    )
    report = build_matrix(model_dir=tmp_path, routes=("gzip",))
    assert report.legacy_baselines == ["Logistic Regression"]
    assert all(c.algorithm in PRIMARY_ALGORITHMS for c in report.cells)


def test_selected_cell_uses_the_policy_winner_not_the_newest_same_family(tmp_path):
    """The selected cell must name the exact candidate the policy chose.

    A newer report-only version of the same family must not be reported as the
    winner just because it has a higher version number.
    """
    _sidecar(
        tmp_path, name="winner_candidate", version="0.1.0", route="pdf",
        model_type="xgboost", accuracy=0.95,
    )
    _sidecar(
        tmp_path, name="newer_candidate", version="0.2.0", route="pdf",
        model_type="xgboost", accuracy=0.10,
    )
    cells = build_matrix(model_dir=tmp_path, routes=("pdf",))
    xgb = next(c for c in cells if c.algorithm == "XGBoost")
    assert xgb.selected is True
    assert xgb.candidate_name == "winner_candidate"
    assert xgb.candidate_version == "0.1.0"


def test_matrix_cells_have_unique_identity(tmp_path):
    _sidecar(
        tmp_path,
        name="demo_candidate",
        version="0.1.0",
        route="pdf",
        model_type="random_forest",
        accuracy=0.9,
    )
    cells = build_matrix(model_dir=tmp_path, routes=("pdf", "zip"))
    identities = [(c.route, c.algorithm, c.candidate_id) for c in cells]
    assert len(identities) == len(set(identities))


def test_technical_availability_counters_are_backend_derived() -> None:
    report = build_matrix()
    assert len(report.cells) == 60
    summary = {row["algorithm"]: row for row in report.summary()}
    # APK and PowerShell are real production routes with one XGBoost candidate
    # each; their other family cells stay explicitly unavailable rather than
    # being hidden.
    for family in PRIMARY_ALGORITHMS:
        row = summary[family]
        with_candidate = 20 if family == "XGBoost" else 18
        assert row["production_routes"] == 20
        assert row["model_route_combinations"] == with_candidate
        assert row["technically_available_routes"] == with_candidate
        assert row["compatible_routes"] == row["technically_available_routes"]
    assert sum(row["selected_routes"] for row in summary.values()) <= 20
    assert all(
        cell.technical_availability for cell in report.cells if cell.candidate_id
    )
    for staged_route in ("apk", "powershell"):
        assert {
            c.algorithm
            for c in report.cells
            if c.route == staged_route and c.candidate_id
        } == {"XGBoost"}


def test_matrix_exposes_separate_verification_components(tmp_path, monkeypatch):
    _sidecar(
        tmp_path,
        name="demo_candidate",
        version="0.1.0",
        route="pdf",
        model_type="random_forest",
        accuracy=0.9,
    )
    rec = VerificationRecord(
        route="pdf",
        algorithm="Random Forest",
        candidate_id="pdf/Random Forest/demo_candidate@v0.1.0",
        candidate_version="0.1.0",
        artifact_sha256="0" * 64,
        schema_id="f" * 64,
        feature_count=2,
        schema_match=False,
        load_success=True,
        inference_success=False,
        verified_at="2026-11-21T00:00:00+00:00",
        failure_reason="schema mismatch",
    )
    monkeypatch.setattr(
        unified_matrix,
        "load_manifest",
        lambda: VerificationManifest(
            records=[rec], generated_at="2026-11-21T00:00:00+00:00"
        ),
    )
    cell = next(
        c
        for c in build_matrix(model_dir=tmp_path, routes=("pdf",))
        if c.algorithm == "Random Forest"
    )
    assert cell.artifact_load_success is True
    assert cell.schema_match_success is False
    assert cell.inference_success is False
    assert cell.technical_availability is False


def test_matrix_exposes_validation_class_distribution_and_split(tmp_path):
    _sidecar(
        tmp_path,
        name="demo_candidate",
        version="0.1.0",
        route="pdf",
        model_type="random_forest",
        accuracy=0.9,
    )
    cell = next(
        c
        for c in build_matrix(model_dir=tmp_path, routes=("pdf",))
        if c.algorithm == "Random Forest"
    )
    assert cell.dataset_identity == "test-dataset"
    assert cell.split_description == "one recorded grouped split"
    assert cell.validation_class_distribution == {
        "benign": 15,
        "malicious": 5,
        "total": 20,
    }


def test_stale_manifest_never_claims_availability(monkeypatch) -> None:
    real = build_matrix()
    stale_records = [
        VerificationRecord(
            route=cell.route,
            algorithm=cell.algorithm,
            candidate_id=cell.candidate_id,
            candidate_version=cell.candidate_version,
            artifact_sha256="stale-digest",
            schema_id="stale-schema",
            feature_count=0,
            schema_match=False,
            load_success=False,
            inference_success=False,
            verified_at="old",
            failure_reason="stale",
        )
        for cell in real.cells
    ]
    monkeypatch.setattr(
        unified_matrix,
        "load_manifest",
        lambda *args, **kwargs: VerificationManifest(stale_records, "old"),
    )
    stale = build_matrix()
    assert all(cell.technical_availability is False for cell in stale.cells)
    assert stale.summary()[0]["technically_available_routes"] == 0
