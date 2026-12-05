"""Register and activate msi_candidate v0.2.0 through the production registry.

This script refuses to activate unless the evidence is internally consistent:
the artifact matches its sidecar, the feature contract is the frozen 97-key
MSI schema, the split has no SHA-256 or group overlap, and the recorded test
predictions can be reproduced from the frozen artifact.

Registration and activation are separate calls.  The model is registered
inactive, its sidecar is augmented with the report-only threshold and
activation policy, and only then is ``activate_exact`` called.  v0.1.0 is
preserved on disk and is stood down by the registry, not deleted.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np

REPO = Path(__file__).resolve().parents[4]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.ml.msi_document_schema import MSI_FEATURE_NAMES, MSI_SCHEMA
from malguard.ml.registry.model_registry import (
    ModelIdentity,
    ModelRegistry,
)

OUT = REPO / "experiments" / "msi_candidate" / "v0.2.0"
DATASETS = OUT / "datasets"
SPLITS = OUT / "splits"
TRAINING = OUT / "training"
ARTIFACTS = OUT / "artifacts"
MODELS = REPO / "models"
VERSION = "0.2.0"
NAME = "msi_candidate"
ARTIFACT = ARTIFACTS / f"{NAME}_v{VERSION}.joblib"
DRAFT_SIDECAR = ARTIFACTS / f"{NAME}_v{VERSION}.json"
DEPLOYED_ARTIFACT = MODELS / f"{NAME}_v{VERSION}.joblib"
DEPLOYED_SIDECAR = MODELS / f"{NAME}_v{VERSION}.json"


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
    os.replace(tmp, path)


def main() -> None:
    if DEPLOYED_ARTIFACT.exists() or DEPLOYED_SIDECAR.exists():
        raise SystemExit(
            f"{DEPLOYED_ARTIFACT.name} or its sidecar already exists; refusing "
            "to overwrite a production artifact"
        )

    dataset_summary = json.loads((DATASETS / "dataset_summary.json").read_text(encoding="utf-8"))
    split_summary = json.loads((SPLITS / "split_summary.json").read_text(encoding="utf-8"))
    metrics = json.loads((TRAINING / "metrics.json").read_text(encoding="utf-8"))
    threshold_selection = json.loads(
        (TRAINING / "threshold_selection.json").read_text(encoding="utf-8")
    )
    draft = json.loads(DRAFT_SIDECAR.read_text(encoding="utf-8"))

    artifact_sha = sha256_file(ARTIFACT)
    if artifact_sha != draft["provenance"]["artifact_sha256"]:
        raise SystemExit("experiment artifact digest does not match the sidecar draft")
    if draft["provenance"].get("contract_schema_id") != MSI_SCHEMA.schema_id:
        raise SystemExit("sidecar draft contract id does not match the frozen MSI schema")
    if len(draft["feature_names"]) != len(MSI_FEATURE_NAMES):
        raise SystemExit("sidecar draft feature count is not 97")
    if list(draft["feature_names"]) != list(MSI_FEATURE_NAMES):
        raise SystemExit("sidecar draft feature order differs from the frozen schema")

    for key, value in split_summary["group_overlap"].items():
        if value:
            raise SystemExit(f"group overlap remains in split: {key}={value}")
    for key, value in split_summary["sha256_overlap"].items():
        if value:
            raise SystemExit(f"SHA-256 overlap remains in split: {key}={value}")
    if split_summary["vector_duplicate_audit"]["test"]["samples_with_vector_seen_in_train"] > 3:
        raise SystemExit("unexpected feature-vector duplication between train and test")

    primary = dataset_summary["primary"]
    if primary["benign"] < 50 or primary["malicious"] < 100:
        raise SystemExit("primary corpus no longer meets the report-only support floor")
    if primary["unique_sha256"] != primary["total"]:
        raise SystemExit("primary corpus contains duplicate SHA-256 values")

    # Reproduce the test predictions from the frozen artifact before deploying.
    data = np.load(DATASETS / "features_primary.npz", allow_pickle=True)
    split_rows = [
        json.loads(line)
        for line in (SPLITS / "split_manifest.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    split_by_sha = {row["sha256"]: row["split"] for row in split_rows}
    sha = [str(value) for value in data["sha256"]]
    test_mask = np.asarray([split_by_sha[digest] == "test" for digest in sha])
    X_test = np.asarray(data["X"], dtype=np.float64)[test_mask]
    recorded = [
        json.loads(line)
        for line in (TRAINING / "test_predictions.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    recorded = sorted(recorded, key=lambda row: row["sha256"])
    test_sha = sorted([digest for digest in sha if split_by_sha[digest] == "test"])
    if [row["sha256"] for row in recorded] != test_sha:
        raise SystemExit("recorded test predictions do not cover the test manifest exactly")

    payload = joblib.load(ARTIFACT)
    estimator = payload["estimator"] if isinstance(payload, dict) else payload
    reproduced = estimator.predict_proba(X_test)[:, 1]
    recorded_probabilities = np.asarray([row["probability"] for row in recorded], dtype=np.float64)
    if not np.allclose(reproduced, recorded_probabilities, atol=1e-12):
        raise SystemExit("frozen artifact does not reproduce the recorded test probabilities")
    threshold = float(draft["threshold"])
    recorded_predictions = np.asarray(
        [row["threshold_prediction"] for row in recorded], dtype=np.int8
    )
    if not np.array_equal((reproduced >= threshold).astype(np.int8), recorded_predictions):
        raise SystemExit("frozen artifact does not reproduce the recorded test decisions")

    # ---- provenance passed to the registry ------------------------------
    provenance = {
        "artifact_sha256": artifact_sha,
        "n_features": len(MSI_FEATURE_NAMES),
        "schema_id": MSI_SCHEMA.schema_id,
        "split_description": draft["provenance"]["split_description"],
        "worst_evidence_class": "C",
        "defects": draft["provenance"]["defects"],
        "to_reach_a": draft["provenance"]["to_reach_a"],
        "metrics": draft["provenance"]["metrics"],
        "dataset_manifest_digest": dataset_summary["dataset_manifest_sha256"],
        "dataset_identity": draft["provenance"]["dataset_identity"],
        "trained_at": draft["provenance"]["trained_at"],
        "random_seed": draft["provenance"]["random_seed"],
        "feature_schema_sha256": draft["provenance"]["feature_schema_sha256"],
        "contract_schema_id": MSI_SCHEMA.schema_id,
        "feature_extractor": draft["provenance"]["feature_extractor"],
        "security": draft["provenance"]["security"],
        "test_row_count": draft["provenance"]["test_row_count"],
        "label_sources": draft["provenance"]["label_sources"],
        "dataset_scope": draft["provenance"]["dataset_scope"],
        "training_config": draft["provenance"]["training_config"],
        "evaluation_report": {
            "dataset_identity": draft["provenance"]["dataset_identity"],
            "scope": (
                "Primary corpus restricted to the <=50 MiB production serving "
                "envelope; 79 larger verified samples excluded from fitting and "
                "primary metrics (42 truncated/out-of-envelope, 37 unrepresentable)."
            ),
            "split": split_summary["splits"],
            "validation": metrics["validation"],
            "test": metrics["test"],
            "test_confidence_intervals": metrics["test_confidence_intervals"],
            "baselines_on_test": metrics["baselines_on_test"],
            "threshold_selection": {
                "method": threshold_selection["method"],
                "fpr_cap": threshold_selection["fpr_cap"],
                "fpr_cap_met": threshold_selection["fpr_cap_met"],
                "selected": threshold_selection["selected"],
            },
            "vector_overlap_sensitivity": metrics["vector_overlap_sensitivity"],
            "limitations": draft["provenance"]["defects"],
        },
    }

    registry = ModelRegistry()
    gaps = registry.validate_registration(
        name=NAME,
        version=VERSION,
        feature_names=list(MSI_FEATURE_NAMES),
        provenance=provenance,
    )
    if gaps:
        raise SystemExit(f"registry provenance gaps: {gaps}")

    # Persist the *evaluated* payload, not a re-dumped estimator: the registry
    # loader unwraps {"estimator": ...}, and dumping the same payload again is
    # byte-identical, so the deployed artifact digest equals the evaluated one.
    registry.register(
        model=payload,
        name=NAME,
        version=VERSION,
        model_type="xgboost",
        target_analyzer="msi",
        feature_names=list(MSI_FEATURE_NAMES),
        metrics={
            "mcc": float(metrics["test"]["mcc"]),
            "false_positive_rate": float(metrics["test"]["false_positive_rate"]),
            "recall": float(metrics["test"]["recall"]),
            "roc_auc": float(metrics["test"]["roc_auc"]),
            "average_precision": float(metrics["test"]["average_precision"]),
        },
        provenance=provenance,
        activate=False,
    )
    print(f"Registered {NAME} v{VERSION} (inactive)")

    if sha256_file(DEPLOYED_ARTIFACT) != artifact_sha:
        raise SystemExit("deployed artifact digest differs from the evaluated artifact")

    # ---- augment the registry sidecar with the serving contract ---------
    durable = json.loads(DEPLOYED_SIDECAR.read_text(encoding="utf-8"))
    durable_provenance = durable.get("provenance") or {}
    registry_schema_id = str(durable_provenance.get("schema_id") or "")
    if not registry_schema_id:
        raise SystemExit("registry sidecar records no schema_id")
    if durable_provenance.get("contract_schema_id") != MSI_SCHEMA.schema_id:
        raise SystemExit("registry sidecar lost the MSI contract schema id")
    if durable_provenance.get("artifact_sha256") != artifact_sha:
        raise SystemExit("registry sidecar is not bound to the evaluated artifact")
    durable["is_active"] = False
    durable["report_only"] = True
    durable["status"] = "trained_not_active"
    durable["experimental"] = True
    durable["threshold"] = threshold
    durable["threshold_objective"] = "validation_mcc_with_fpr_cap"
    durable["n_features"] = len(MSI_FEATURE_NAMES)
    durable["supported_extensions"] = [".msi"]
    durable["routing_contract"] = draft["routing_contract"]
    durable["note"] = draft["note"]
    durable["activation"] = {
        "activated_at": None,
        "mode": "report_only",
        "artifact_sha256": artifact_sha,
        "previous_mode": None,
        "reason": "Pending registry activation after evidence checks",
    }
    durable["activation_policy"] = draft["activation_policy"]
    durable["capability"] = draft["capability"]
    durable["feature_schema"] = draft["feature_schema"]
    durable["feature_schema_id"] = draft["feature_schema_id"]
    durable["contract_schema_id"] = draft["contract_schema_id"]
    durable["class_names"] = draft["class_names"]
    durable["label_mapping"] = draft["label_mapping"]
    write_json_atomic(DEPLOYED_SIDECAR, durable)

    # ---- activate through the real registry ------------------------------
    result = registry.activate_exact(
        ModelIdentity(
            name=NAME,
            version=VERSION,
            target_analyzer="msi",
            artifact_sha256=artifact_sha,
            schema_id=registry_schema_id,
            contract_schema_id=MSI_SCHEMA.schema_id,
            feature_count=len(MSI_FEATURE_NAMES),
        )
    )
    print(f"Activation: {result.status} verified={result.verified} changed={result.changed}")

    # ---- record the final report-only state in the sidecar --------------
    final = json.loads(DEPLOYED_SIDECAR.read_text(encoding="utf-8"))
    if not final.get("is_active"):
        raise SystemExit("activation did not persist is_active=true")
    final["status"] = "active_report_only"
    final["activation"] = {
        "activated_at": now(),
        "mode": "report_only",
        "artifact_sha256": artifact_sha,
        "previous_mode": "report_only",
        "reason": (
            "Report-only activation after grouped real-world training; "
            "enforcement remains disabled regardless of measured metrics"
        ),
    }
    write_json_atomic(DEPLOYED_SIDECAR, final)

    active = ModelRegistry().get_active_for_analyzer("msi")
    if active is None or active.name != NAME or active.version != VERSION:
        raise SystemExit(
            f"exactly one active MSI candidate was not verified: "
            f"{None if active is None else (active.name, active.version)}"
        )

    v1_sidecar = MODELS / f"{NAME}_v0.1.0.json"
    v1_artifact = MODELS / f"{NAME}_v0.1.0.joblib"
    v1_meta = json.loads(v1_sidecar.read_text(encoding="utf-8"))
    if v1_meta.get("is_active") is not False:
        raise SystemExit("v0.1.0 was not stood down by the registry")
    if not v1_artifact.exists():
        raise SystemExit("v0.1.0 artifact is missing")

    # Preserve the final deployed sidecar in the experiment evidence folder.
    final_copy = ARTIFACTS / f"{NAME}_v{VERSION}.registered.json"
    final_copy.write_text(json.dumps(final, indent=2, sort_keys=True), encoding="utf-8")

    print("\nFinal state:")
    print(f"  active: {active.name} v{active.version}")
    print(f"  report_only: {final.get('report_only')}")
    print(f"  threshold: {final.get('threshold')}")
    print(f"  artifact_sha256: {artifact_sha}")
    print(f"  v0.1.0 artifact preserved: {v1_artifact.name}")
    print(f"  v0.1.0 is_active: {v1_meta.get('is_active')}")
    print(f"  deployed sidecar: {DEPLOYED_SIDECAR}")
    print(f"  evidence copy: {final_copy}")


if __name__ == "__main__":
    main()
