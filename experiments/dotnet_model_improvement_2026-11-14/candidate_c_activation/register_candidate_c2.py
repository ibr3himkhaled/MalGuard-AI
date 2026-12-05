"""Controlled production registration of candidate_c2_v0.1.0 (dotnet only).

Copies the frozen artifact byte-for-byte (never reserialized), then writes the
sidecar by hand in exactly the format :meth:`ModelRegistry.register` emits.
Nothing else in production is touched.
"""
from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(r"D:\MalGuard")
MODELS = ROOT / "models"
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CC2 = BASE / "candidate_c" / "candidate_c2"
EV = BASE / "candidate_c_activation"
FROZEN_SHA = "6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293"
THRESHOLD = 0.05529586085077469

sys_path = str(ROOT)
import sys  # noqa: E402

sys.path.insert(0, sys_path)

from malguard.ml.dotnet_hybrid_schema import (  # noqa: E402
    FEATURE_NAMES,
    HYBRID_SCHEMA_ID,
    META_SCHEMA_NAME,
    N_META_FEATURES,
)
from malguard.ml.dotnet_metadata_schema import schema_id as metadata_schema_id  # noqa: E402
from malguard.ml.discovery import sidecar_violations  # noqa: E402
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

assert len(FEATURE_NAMES) == 469
assert metadata_schema_id() == "2fa0eee5d754d14f"

record = json.loads((CC2 / "candidate_c2_record.json").read_text(encoding="utf-8"))
external = json.loads(
    (BASE / "candidate_c_external_validation" / "external_detection_evaluation.json")
    .read_text(encoding="utf-8")
)

artifact_src = CC2 / "candidate_c2_v0.1.0.joblib"
artifact_dst = MODELS / "candidate_c2_v0.1.0.joblib"
sidecar_dst = MODELS / "candidate_c2_v0.1.0.json"

# 1. Copy the artifact verbatim. Never reserialize.
assert hashlib.sha256(artifact_src.read_bytes()).hexdigest() == FROZEN_SHA
if artifact_dst.exists():
    assert (
        hashlib.sha256(artifact_dst.read_bytes()).hexdigest() == FROZEN_SHA
    ), "existing production copy differs from the frozen artifact; refusing"
else:
    shutil.copyfile(artifact_src, artifact_dst)
copied_sha = hashlib.sha256(artifact_dst.read_bytes()).hexdigest()
assert copied_sha == FROZEN_SHA, "production copy hash mismatch"
print("artifact copied verbatim:", copied_sha)

feature_schema_sha256 = hashlib.sha256(
    "\n".join(FEATURE_NAMES).encode("utf-8")
).hexdigest()

training_config = {
    "winner_config": record["winner_config"],
    "params": record["params"],
    "selection_grid": record["selection_grid"],
    "architecture": "identical to Candidate B (LGBM; small 2-config grid; early stopping on validation); the only variable vs B is the dataset",
    "seed": record["seed"],
    "calibration": "thresholds (youden-J) and calibration on VALIDATION only; locked test and both external holdouts untouched",
}

evaluation_report = {
    "dataset_identity": {
        "name": "managed_dotnet_malware_external_holdout",
        "description": "newly acquired managed .NET malware holdout, never seen during training or validation; benign side deliberately excluded (no FPR claims)",
        "n_samples": 384,
        "composition": "malware-only external holdout",
    },
    "external_recall": external["overall"]["recall"],
    "recall_ci95": external["overall"].get("ci95"),
    "true_positives": 300,
    "false_negatives": 84,
    "amd64": {
        "n_samples": 57,
        "recall": external.get("amd64", {}).get("recall"),
        "recall_ci95": external.get("amd64", {}).get("ci95"),
        "status": "preliminary evidence (57 samples, wide interval); do not treat as conclusive",
    },
    "extraction_failures_counted_as": "never counted as benign predictions",
    "source": "candidate_c_external_validation/external_detection_evaluation.json",
}

provenance = {
    "artifact_sha256": FROZEN_SHA,
    "n_features": 469,
    "schema_id": feature_schema_sha256[:16],
    "schema_name": "dotnet_metadata_hybrid_v1",
    "split_description": (
        "improved-corpus splits (candidate C, splits/build_splits_c.py); "
        "threshold selected on the validation split only; locked test and both "
        "external holdouts untouched"
    ),
    "worst_evidence_class": "C",
    "defects": [
        "external malware-only evaluation (384 samples, recall 78.1%, CI 73.7-82.2%); "
        "no benign comparison population in that eval, so no FPR/precision claim",
    ],
    "to_reach_a": [
        "collect independently labelled benign managed-.NET traffic and run a "
        "full FPR/precision evaluation against a split whose definition and "
        "digest are recorded in-repo",
    ],
    "metrics": {
        "val_auc": {
            "value": record["val_auc"],
            "evidence_class": "C",
            "scope": "candidate-C validation fold",
            "evidence": "candidate_c2_record.json",
            "note": "recorded at training; threshold from the same fold",
        },
        "external_recall": {
            "value": external["overall"]["recall"],
            "evidence_class": "C",
            "scope": "external managed-malware holdout (384 samples, malware-only)",
            "evidence": "candidate_c_external_validation/external_detection_evaluation.json",
            "note": "recall only; CI 73.7-82.2%; no benign population measured",
        },
    },
    # REQUIRED_PROVENANCE
    "dataset_manifest_digest": "a859a94c7015e11770bf1feb0788b6237c203249feda0c06461371de5257ced7",
    "training_config": training_config,
    "evaluation_report": evaluation_report,
    "trained_at": datetime.fromtimestamp(
        artifact_src.stat().st_mtime, tz=timezone.utc
    ).isoformat(),
    "random_seed": record["seed"],
    "feature_schema_sha256": feature_schema_sha256,
    # Frozen decision policy, applied post-hoc in the serving path because the
    # frozen artifact is a plain LightGBMModel wrapper (library-default 0.5).
    "threshold": THRESHOLD,
    "threshold_objective": "youden_j",
    "threshold_source": record["threshold_source"],
    "threshold_application": "post_hoc_sidecar",
    # Campaign schema identifiers, recorded verbatim from the frozen record.
    "hybrid_schema_id": HYBRID_SCHEMA_ID,
    "metadata_schema_id": metadata_schema_id(),
    "metadata_schema_name": META_SCHEMA_NAME,
    "campaign_schema_id": record["schema_id"],
    "n_metadata_features": N_META_FEATURES,
    "trained_subtypes": ["dotnet"],
    "supported_format": "pe",
    "experimental": True,
    "registered_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "activation": {
        "eligible": True,
        "is_active": False,
        "activated_utc": None,
        "note": "registered inactive; activation is a separate explicit step",
    },
}

metadata = {
    "name": "candidate_c2",
    "version": "0.1.0",
    "model_type": "lightgbm",
    "target_analyzer": "pe",
    "feature_names": list(FEATURE_NAMES),
    "metrics": {"val_auc": record["val_auc"], "external_recall": external["overall"]["recall"]},
    "is_active": False,
    "experimental": True,
    "experimental_candidate": True,
    "created_utc": provenance["registered_utc"],
    "seed": record["seed"],
    "threshold": THRESHOLD,
    "threshold_source": record["threshold_source"],
    "supported_pe_subtypes": ["dotnet"],
    "provenance": provenance,
}

# Validation gates before anything is written.
registry = ModelRegistry(MODELS)
gaps = registry.validate_registration(
    name="candidate_c2",
    version="0.1.0",
    feature_names=list(FEATURE_NAMES),
    provenance=provenance,
)
assert not gaps, f"validate_registration gaps: {gaps}"
violations = sidecar_violations(metadata, artifact=artifact_dst)
assert not violations, f"sidecar_violations: {violations}"
print("validate_registration: PASS")
print("sidecar_violations: PASS")

sidecar_dst.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
print("sidecar written:", sidecar_dst)

# Load back through the registry and prove identity.
rec = registry.load("candidate_c2", "0.1.0")
assert rec is not None, "registry could not load candidate_c2"
assert hashlib.sha256(Path(rec.file_path).read_bytes()).hexdigest() == FROZEN_SHA
assert rec.supported_pe_subtypes == ("dotnet",)
assert len(rec.feature_names) == 469
assert rec.provenance["threshold"] == THRESHOLD
assert rec.provenance["threshold_application"] == "post_hoc_sidecar"
assert rec.provenance["artifact_sha256"] == FROZEN_SHA
assert rec.model is not None
print("registry.load: PASS (subtypes=dotnet, 469 features, provenance bound)")

discovered = registry.refresh() if hasattr(registry, "refresh") else None
inspection = registry.inspect_exact(
    type(registry).inspect_exact.__defaults__,  # placeholder, replaced below
) if False else None

result = {
    "copied_sha256": copied_sha,
    "sidecar_sha256": hashlib.sha256(sidecar_dst.read_bytes()).hexdigest(),
    "validate_registration_gaps": gaps,
    "sidecar_violations": violations,
    "loaded_from_registry": {
        "supported_pe_subtypes": list(rec.supported_pe_subtypes),
        "n_features": len(rec.feature_names),
        "threshold": rec.provenance["threshold"],
        "threshold_application": rec.provenance["threshold_application"],
        "artifact_sha256": rec.provenance["artifact_sha256"],
        "model_type": rec.model_type,
        "schema_id": rec.provenance["schema_id"],
        "hybrid_schema_id": rec.provenance["hybrid_schema_id"],
        "metadata_schema_id": rec.provenance["metadata_schema_id"],
    },
    "written_utc": provenance["registered_utc"],
}
(EV / "registration_result.json").write_text(
    json.dumps(result, indent=2), encoding="utf-8"
)
print("registration_result.json written")
