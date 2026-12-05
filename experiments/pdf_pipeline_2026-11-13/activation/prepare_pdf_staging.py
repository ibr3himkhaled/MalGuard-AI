"""PDF mission Phase 4: staging package for the dedicated PDF model candidate.

Builds experiments/pdf_pipeline_2026-11-13/activation/staging/ with
pdf_malware_candidate_v0.3.0.joblib (+ sidecar), verified against the training
summary. No production files are touched here.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(r"D:\MalGuard")
TR = REPO / "experiments" / "pdf_pipeline_2026-11-13" / "training"
ACT = REPO / "experiments" / "pdf_pipeline_2026-11-13" / "activation"
STAGING = ACT / "staging"
MODELS = REPO / "models"

NAME = "pdf_malware_candidate"
VERSION = "0.3.0"
CONFIG = "lgb_leaves127_n800"

if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
from malguard.ml.universal_schema import FEATURE_NAMES  # noqa: E402


def sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


summary = json.loads((TR / "training_summary.json").read_text(encoding="utf-8"))
sel = summary["selected"]
assert sel["config"] == CONFIG
src = TR / f"cand_{CONFIG}.joblib"
src_sha = sha_file(src)
assert src_sha == sel["artifact_sha256"]

# before-state integrity of every production artifact (rollback reference)
before = {}
for f in sorted(MODELS.iterdir()):
    if f.is_file():
        before[f.name] = sha_file(f)
(ACT / "production_hashes_before.json").write_text(
    json.dumps({
        "created": datetime.now(timezone.utc).isoformat(),
        "note": "sha256 of every models/ file before the dedicated-PDF activation",
        "hashes": before,
    }, indent=2), encoding="utf-8")
print("[0] production hashes recorded:", len(before), "files")

STAGING.mkdir(parents=True, exist_ok=True)
staged = STAGING / f"{NAME}_v{VERSION}.joblib"
shutil.copy2(src, staged)
assert sha_file(staged) == src_sha

thr = sel["threshold"]
val = sel["validation"]
test = sel["test_all"]
sidecar = {
    "name": NAME,
    "version": VERSION,
    "capability": "dedicated_pdf_malware_detection",
    "model_type": "lightgbm",
    "target_analyzer": "pdf",
    "feature_schema": "universal 1.0.0 (EMBER2024 231-feature thrember contract, "
                      "id d0382dd831d6348a) — the production PDF inference feature set",
    "feature_schema_id": "d0382dd831d6348a",
    "n_features": 231,
    "feature_names": list(FEATURE_NAMES),
    "supported_extensions": [".pdf"],
    "supported_file_types": ["pdf"],
    "threshold": thr,
    "threshold_objective": "validation MCC",
    "is_active": False,
    "experimental": True,
    "status": "production_candidate",
    "activation": {
        "eligible": True,
        "is_active": False,
        "auto_activate": False,
        "reason": "activation performed by the reviewed activation script after focused "
                  "compatibility checks (pdf_pipeline_2026-11-13/activation/)",
    },
    "validation_metrics": {
        "selection": "validation-only (validation MCC, ties by validation F1 then ROC-AUC)",
        "mcc": val["mcc"], "f1": val["f1"], "roc_auc": val["roc_auc"],
        "threshold": thr,
        "validation_population": "EMBER2024 PDF validation weeks 47-52 (6,000 rows) + "
                                 "CIC-Trap4Phish 2025 PDF validation split (2,853 rows)",
    },
    "test_metrics": {
        "single_read": True,
        "mcc": test["mcc"], "f1": test["f1"], "roc_auc": test["roc_auc"],
        "population": "EMBER2024 PDF test weeks 1-6 (6,000 rows) + CIC test split (2,957 rows)",
        "by_source": sel["test_by_source"],
        "external_holdout": sel["external_holdout_all"],
    },
    "baseline_comparison": {
        "production_model": "xgboost v1.0 (universal; scored pe+pdf before separation)",
        "test_mcc": summary["baseline_production_universal"]["test_all_at_recorded_threshold"]["mcc"],
        "candidate_test_mcc": test["mcc"],
    },
    "training_population": {
        "ember2024_pdf": "46,000 unique train rows (weeks 1-46) + 6,000 validation (weeks 47-52); "
                          "labels are VirusTotal-provider-derived",
        "cic_trap4phish_2025_pdf": "12,014 unique train + 2,853 validation rows; labels are "
                                    "directory-derived benchmark labels (CC BY-NC 4.0, non-commercial)",
        "dedup": "SHA-256 deduplicated across all sources; 64,000 EMBER duplicate rows removed; "
                 "2,173 CIC duplicate rows collapsed; zero cross-source hash conflicts",
        "test_population": "EMBER test weeks 1-6 (6,000) + CIC test split (2,957), untouched "
                           "during selection/thresholding; external holdout (weeks 7-12, 6,000) "
                           "eval-only",
        "seed": 20261113,
    },
    "evaluation_limitations": (
        "LIMITATION 1: EMBER2024 labels are VirusTotal-provider-derived and CIC-Trap4Phish "
        "labels are benchmark/directory-derived; neither is AV-confirmed ground truth, so "
        "these metrics are NOT real-world malware-detection performance claims. "
        "LIMITATION 2: CIC-Trap4Phish is distributed under CC BY-NC 4.0 (non-commercial). "
        "LIMITATION 3: the CIC test split is small (2,957) relative to EMBER (6,000)."
    ),
    "preprocessing": "vector built in canonical FEATURE_NAMES order from the production PDF "
                     "feature extraction path "
                     "(malguard.ml.universal_features.extract_universal_features_complete / "
                     "flatten_features); no scaling",
    "serving_scope": {
        "rationale": "The dedicated PDF family scores PDF uploads only. PE keeps the "
                     "universal/win32/win64 models; every other family keeps its existing "
                     "routing. The frozen validation-selected threshold is applied post-hoc "
                     "at serving time (executor._predict_pdf).",
        "file_type": "pdf",
        "extensions": [".pdf"],
    },
    "provenance": {
        "artifact_sha256": src_sha,
        "artifact_filename": staged.name,
        "source_artifact": str(src),
        "source_artifact_sha256": src_sha,
        "schema_id": "d0382dd831d6348a",
        "n_features": 231,
        "random_seed": 20261113,
        "selected_config": CONFIG,
        "selected_params": sel["params"],
        "training_summary": str(TR / "training_summary.json"),
        "dataset_manifest": str(REPO / "experiments" / "pdf_pipeline_2026-11-13" / "dataset" / "split_manifest.csv"),
        "dataset_npz": str(REPO / "experiments" / "pdf_pipeline_2026-11-13" / "dataset" / "pdf_integrated_dataset.npz"),
        "universal_model_not_affected": "xgboost v1.0 (universal) keeps PE coverage; its "
                                        "artifact, sidecar, threshold and activation are "
                                        "untouched by this activation",
    },
}
(STAGING / f"{NAME}_v{VERSION}.json").write_text(json.dumps(sidecar, indent=2), encoding="utf-8")
print("[1] staging package ready:", staged.name, "+ sidecar")
print("PREPARE COMPLETE")
