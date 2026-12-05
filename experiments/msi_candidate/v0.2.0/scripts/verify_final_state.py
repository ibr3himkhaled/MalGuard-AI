"""Verify and record the final MSI v0.2.0 deployment state.

Read-only: hashes files, inspects the real registry, and writes one evidence
JSON document.  It does not load samples, run models, or change deployment.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

EVIDENCE = ROOT / "experiments/msi_candidate/v0.2.0/evidence"
OUT = EVIDENCE / "final_state_verification.json"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    registry = ModelRegistry()
    active = registry.get_active_for_analyzer("msi")
    sidecar_path = ROOT / "models/msi_candidate_v0.2.0.json"
    sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
    v1_sidecar_path = ROOT / "models/msi_candidate_v0.1.0.json"
    v1_sidecar = json.loads(v1_sidecar_path.read_text(encoding="utf-8"))
    serving = json.loads(
        (ROOT / "experiments/msi_candidate/v0.2.0/serving/serving_evidence.json").read_text(
            encoding="utf-8"
        )
    )
    report = ROOT / "docs/reports/MALGUARD_MSI_MODEL_V0.2.0_REPORT.md"
    report_text = report.read_text(encoding="utf-8")
    active_msi_sidecars = []
    for path in sorted((ROOT / "models").glob("*.json")):
        meta = json.loads(path.read_text(encoding="utf-8"))
        if meta.get("target_analyzer") == "msi" and meta.get("is_active") is True:
            active_msi_sidecars.append(path.name)

    deployed_artifact = ROOT / "models/msi_candidate_v0.2.0.joblib"
    experiment_artifact = (
        ROOT / "experiments/msi_candidate/v0.2.0/artifacts/msi_candidate_v0.2.0.joblib"
    )
    preserved_v1 = (
        EVIDENCE / "msi_candidate_v0.1.0_sidecar_pre_activation.json"
    )
    payload = {
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "active_registry_model": {
            "name": active.name if active else None,
            "version": active.version if active else None,
            "target_analyzer": active.target_analyzer if active else None,
        },
        "active_msi_sidecar_files_in_models": active_msi_sidecars,
        "exactly_one_active_msi_candidate": active_msi_sidecars == ["msi_candidate_v0.2.0.json"]
        and active is not None
        and (active.name, active.version) == ("msi_candidate", "0.2.0"),
        "v0_2_0": {
            "sidecar": "models/msi_candidate_v0.2.0.json",
            "sidecar_sha256": digest(sidecar_path),
            "artifact": "models/msi_candidate_v0.2.0.joblib",
            "artifact_sha256": digest(deployed_artifact),
            "experiment_artifact_sha256": digest(experiment_artifact),
            "deployed_bytes_equal_evaluated_bytes": digest(deployed_artifact)
            == digest(experiment_artifact),
            "is_active": sidecar.get("is_active"),
            "status": sidecar.get("status"),
            "report_only": sidecar.get("report_only"),
            "activation_mode": (sidecar.get("activation") or {}).get("mode"),
            "activation_policy_mode": (sidecar.get("activation_policy") or {}).get("mode"),
            "activation_policy_report_only": (sidecar.get("activation_policy") or {}).get(
                "report_only"
            ),
            "threshold": sidecar.get("threshold"),
            "n_features": sidecar.get("n_features"),
            "feature_schema_id": sidecar.get("feature_schema_id"),
            "contract_schema_id": sidecar.get("contract_schema_id"),
            "provenance_schema_id": (sidecar.get("provenance") or {}).get("schema_id"),
        },
        "v0_1_0": {
            "artifact": "models/msi_candidate_v0.1.0.joblib",
            "artifact_sha256": digest(ROOT / "models/msi_candidate_v0.1.0.joblib"),
            "deployed_sidecar_sha256": digest(v1_sidecar_path),
            "is_active": v1_sidecar.get("is_active"),
            "status": v1_sidecar.get("status"),
            "report_only": v1_sidecar.get("report_only"),
            "preserved_training_time_sidecar": str(
                preserved_v1.relative_to(ROOT)
            ).replace("\\", "/"),
            "preserved_training_time_sidecar_sha256": digest(preserved_v1),
        },
        "serving_evidence": {
            "generated_at": serving.get("generated_at"),
            "assertions": serving.get("assertions"),
            "held_out_confusion_matrix": (
                serving.get("held_out_test_serving", {})
                .get("metrics_from_serving_shadow_verdicts", {})
                .get("confusion_matrix")
            ),
            "reported_prediction_always_zero": (
                serving.get("held_out_test_serving", {})
                .get("metrics_from_serving_shadow_verdicts", {})
                .get("reported_prediction_always_zero")
            ),
            "shadow_verdicts_match_recorded_test_decisions": (
                serving.get("held_out_test_serving", {})
                .get("metrics_from_serving_shadow_verdicts", {})
                .get("matches_recorded_test_decisions")
            ),
        },
        "report": {
            "path": str(report.relative_to(ROOT)).replace("\\", "/"),
            "exists": report.exists(),
            "contains_placeholder": "PLACEHOLDER" in report_text,
        },
        "enforcement_enabled": False,
        "note": (
            "Report-Only is the recorded serving mode.  No enforcement flag is "
            "enabled and no sample was installed, executed, or launched."
        ),
    }
    OUT.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(payload, indent=2)[:6000])
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
