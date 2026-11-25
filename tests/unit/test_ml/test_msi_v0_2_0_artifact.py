"""Artifact, dataset, split, and registry invariants for msi_candidate v0.2.0.

These tests are evidence-bound rather than shape-only: they tie the deployed
artifact to the exact digest that was evaluated, the sidecar threshold to the
validation-selected value, and the split/dataset manifests to the counts in the
report.  They do not score malware or execute any sample.
"""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pytest

from malguard.ml.msi_document_schema import MSI_FEATURE_NAMES, MSI_SCHEMA
from malguard.ml.registry.model_registry import ModelRegistry

REPO = Path(__file__).resolve().parents[3]
EVIDENCE = REPO / "experiments" / "msi_candidate" / "v0.2.0"
ARTIFACTS = EVIDENCE / "artifacts"
DATASETS = EVIDENCE / "datasets"
SPLITS = EVIDENCE / "splits"
TRAINING = EVIDENCE / "training"
MODELS = REPO / "models"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


class TestArtifactBinding:
    def test_experiment_and_deployed_artifacts_are_identical(self) -> None:
        experiment = ARTIFACTS / "msi_candidate_v0.2.0.joblib"
        deployed = MODELS / "msi_candidate_v0.2.0.joblib"
        assert experiment.is_file() and deployed.is_file()
        assert _sha256(experiment) == _sha256(deployed)

    def test_sidecar_is_bound_to_the_evaluated_artifact(self) -> None:
        sidecar = _json(MODELS / "msi_candidate_v0.2.0.json")
        artifact = MODELS / "msi_candidate_v0.2.0.joblib"
        assert sidecar["provenance"]["artifact_sha256"] == _sha256(artifact)

    def test_payload_contains_a_fitted_estimator(self) -> None:
        payload = joblib.load(MODELS / "msi_candidate_v0.2.0.joblib")
        assert isinstance(payload, dict)
        estimator = payload["estimator"]
        assert hasattr(estimator, "predict_proba")
        assert estimator.n_features_in_ == len(MSI_FEATURE_NAMES)
        probabilities = estimator.predict_proba(
            np.zeros((1, len(MSI_FEATURE_NAMES)), dtype=np.float64)
        )
        assert probabilities.shape == (1, 2)

    def test_feature_contract_and_order_are_frozen(self) -> None:
        sidecar = _json(MODELS / "msi_candidate_v0.2.0.json")
        assert sidecar["n_features"] == 97
        assert sidecar["feature_names"] == list(MSI_FEATURE_NAMES)
        assert sidecar["contract_schema_id"] == MSI_SCHEMA.schema_id
        assert sidecar["feature_schema_id"] == MSI_SCHEMA.schema_id
        assert sidecar["provenance"]["contract_schema_id"] == MSI_SCHEMA.schema_id
        assert len(MSI_FEATURE_NAMES) == 97

    def test_threshold_is_the_validation_selected_value(self) -> None:
        sidecar = _json(MODELS / "msi_candidate_v0.2.0.json")
        metrics = _json(TRAINING / "metrics.json")
        threshold = _json(TRAINING / "threshold_selection.json")["selected"]["threshold"]
        assert sidecar["threshold"] == pytest.approx(metrics["threshold"], abs=1e-12)
        assert sidecar["threshold"] == pytest.approx(threshold, abs=1e-12)
        assert 0.0 < sidecar["threshold"] < 1.0

    def test_report_only_is_declared_everywhere(self) -> None:
        sidecar = _json(MODELS / "msi_candidate_v0.2.0.json")
        assert sidecar["report_only"] is True
        assert sidecar["status"] == "active_report_only"
        assert sidecar["activation"]["mode"] == "report_only"
        assert sidecar["activation_policy"]["mode"] == "report_only"
        assert sidecar["activation_policy"]["report_only"] is True


class TestDatasetAndSplitEvidence:
    def test_dataset_counts_match_the_verified_manifests(self) -> None:
        summary = _json(DATASETS / "dataset_summary.json")
        assert summary["verified_total"]["total"] == 266
        assert summary["verified_total"]["benign"] == 131
        assert summary["verified_total"]["malicious"] == 135
        assert summary["primary"]["total"] == 187
        assert summary["primary"]["benign"] == 60
        assert summary["primary"]["malicious"] == 127
        assert summary["out_of_envelope"]["total"] == 42
        assert summary["unrepresentable"]["total"] == 37
        assert summary["primary_matrix"]["all_zero_rows"] == 0
        assert summary["primary_matrix"]["finite"] is True

    def test_primary_matrix_is_finite_and_has_no_zero_rows(self) -> None:
        data = np.load(DATASETS / "features_primary.npz", allow_pickle=True)
        assert data["X"].shape == (187, 97)
        assert np.isfinite(data["X"]).all()
        assert not np.any(np.all(data["X"] == 0.0, axis=1))
        assert list(data["feature_names"]) == list(MSI_FEATURE_NAMES)
        assert str(data["schema_id"]) == MSI_SCHEMA.schema_id

    def test_split_has_no_sha256_or_group_overlap(self) -> None:
        summary = _json(SPLITS / "split_summary.json")
        for key, value in summary["sha256_overlap"].items():
            assert value == [], key
        for key, value in summary["group_overlap"].items():
            assert value == [], key
        assert summary["splits"]["train"]["total"] == 131
        assert summary["splits"]["validation"]["total"] == 28
        assert summary["splits"]["test"]["total"] == 28
        assert summary["splits"]["train"]["benign"] == 42
        assert summary["splits"]["train"]["malicious"] == 89
        assert summary["splits"]["validation"]["benign"] == 9
        assert summary["splits"]["validation"]["malicious"] == 19
        assert summary["splits"]["test"]["benign"] == 9
        assert summary["splits"]["test"]["malicious"] == 19

    def test_excluded_samples_are_never_in_the_primary_matrix(self) -> None:
        primary = np.load(DATASETS / "features_primary.npz", allow_pickle=True)
        primary_sha = {str(value) for value in primary["sha256"]}
        excluded = _jsonl(DATASETS / "excluded_unrepresentable.jsonl") + _jsonl(
            DATASETS / "excluded_out_of_envelope.jsonl"
        )
        assert len(excluded) == 79
        assert not ({row["sha256"] for row in excluded} & primary_sha)


class TestRegistryActivation:
    def test_exactly_one_active_msi_candidate(self) -> None:
        registry = ModelRegistry()
        active = registry.get_active_for_analyzer("msi")
        assert active is not None
        assert (active.name, active.version) == ("msi_candidate", "0.2.0")
        assert len(active.feature_names) == 97
        assert active.provenance["contract_schema_id"] == MSI_SCHEMA.schema_id

    def test_v0_1_0_is_inactive_but_preserved(self) -> None:
        registry = ModelRegistry()
        old = registry.load("msi_candidate", "0.1.0")
        assert old is not None
        sidecar = _json(MODELS / "msi_candidate_v0.1.0.json")
        assert sidecar["is_active"] is False
        assert sidecar["status"] == "inactive_superseded"
        assert sidecar["report_only"] is True
        artifact = MODELS / "msi_candidate_v0.1.0.joblib"
        assert artifact.is_file()
        assert _sha256(artifact) == (
            "e64dd2c7c0a15123ef9dcda7e2b6e8193b7d9976a47a1eda59f142367fdac7b4"
        )
        preserved = EVIDENCE / "evidence" / "msi_candidate_v0.1.0_sidecar_pre_activation.json"
        assert preserved.is_file()
        assert _sha256(preserved) == (
            "e703b28827df751f84916505f6ce788993e5189c71e8e9f4c114af1ebe60c403"
        )

    def test_registry_state_evidence_lists_one_active_model(self) -> None:
        state = _json(EVIDENCE / "evidence" / "registry_state.json")
        assert len(state["active_msi_candidates"]) == 1
        assert state["active_msi_candidates"][0]["version"] == "0.2.0"
        assert state["v0_2_0"]["report_only"] is True
        assert state["v0_1_0"]["is_active"] is False


class TestTrainingMetricsEvidence:
    def test_test_partition_was_scored_once_with_the_frozen_threshold(self) -> None:
        metrics = _json(TRAINING / "metrics.json")
        assert metrics["test_used_once"] is True
        assert metrics["synthetic_fixtures_used"] is False
        assert metrics["test"]["sample_count"] == 28
        assert metrics["test"]["confusion_matrix"] == [[8, 1], [7, 12]]
        assert metrics["test"]["false_positive"] == 1
        assert metrics["test"]["false_negative"] == 7

    def test_metrics_are_finite_and_consistent(self) -> None:
        metrics = _json(TRAINING / "metrics.json")
        for split in ("train", "validation", "test"):
            row = metrics[split]
            for key in (
                "accuracy",
                "precision",
                "recall",
                "f1",
                "mcc",
                "false_positive_rate",
                "false_negative_rate",
                "roc_auc",
                "average_precision",
            ):
                assert 0.0 <= float(row[key]) <= 1.0, (split, key)
            tn, fp = row["confusion_matrix"][0]
            fn, tp = row["confusion_matrix"][1]
            assert tn + fp + fn + tp == row["sample_count"]
            assert row["true_negative"] == tn
            assert row["false_positive"] == fp
            assert row["false_negative"] == fn
            assert row["true_positive"] == tp

    def test_test_predictions_cover_the_test_partition_exactly(self) -> None:
        split = _jsonl(SPLITS / "split_manifest.jsonl")
        predictions = _jsonl(TRAINING / "test_predictions.jsonl")
        test_sha = sorted(row["sha256"] for row in split if row["split"] == "test")
        assert sorted(row["sha256"] for row in predictions) == test_sha
        assert all(
            row["threshold_prediction"] in (0, 1) for row in predictions
        )
        # 7 false negatives and 1 false positive were recorded; the test split
        # is small, so the evidence asserts the exact observed confusion matrix
        # rather than a flattering range.
        benign = [row for row in predictions if row["label"] == "benign"]
        malicious = [row for row in predictions if row["label"] == "malicious"]
        assert len(benign) == 9
        assert len(malicious) == 19
        assert sum(row["threshold_prediction"] for row in benign) == 1
        assert sum(row["threshold_prediction"] for row in malicious) == 12
