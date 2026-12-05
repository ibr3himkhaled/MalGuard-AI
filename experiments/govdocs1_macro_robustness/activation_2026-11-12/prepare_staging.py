"""Activation step 1: backups + staging package for legacy_excel_macro_robust_candidate.

- Backs up every production model file + the two code files that will be edited.
- Builds the staging package (artifact copy + sidecar) for stage_exact().
- Verifies the source artifact SHA-256 against the training manifest and
  release-check evidence BEFORE copying.
Writes only under experiments/govdocs1_macro_robustness/activation_2026-11-12/.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(r"D:\MalGuard")
EXP = REPO / "experiments" / "govdocs1_macro_robustness"
R3_MODEL = EXP / "repair_v3_validation_selected_2026-11-12" / "model"
V3AUD = EXP / "audit" / "validation_only_model_selection_2026-11-12"
RELEASE_AUD = EXP / "audit" / "final_excel_release_check_2026-11-12"
ACT = EXP / "activation_2026-11-12"
BACKUP = ACT / "backup"
STAGING = ACT / "staging"

SOURCE = R3_MODEL / "govdocs1_repair_v3_excel_macro_benign_included_candidate.joblib"
NAME = "legacy_excel_macro_robust_candidate"
VERSION = "0.3.0"
MODELS = REPO / "models"

def sha_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
from malguard.ml.document_malware_schema import SCHEMA_ID, FEATURE_NAMES  # noqa: E402

CANON88 = list(FEATURE_NAMES)[:88]

# ---- 1. verify source artifact identity BEFORE copying ----
tm = json.loads((V3AUD / "training_manifest.json").read_text())
chk = json.loads((V3AUD / "model_checksums.json").read_text())
rel = json.loads((RELEASE_AUD / "candidate_verification.json").read_text())
src_sha = sha_file(SOURCE)
declared = tm["variants"][SOURCE.stem]["artifact_sha256"]
assert src_sha == declared == chk["artifacts"][SOURCE.stem]["sha256"] == rel["sha256"], "source artifact identity mismatch"
print(f"source artifact verified: {src_sha}")

# exact threshold from the artifact itself (release check verified it)
import joblib  # noqa: E402
a = joblib.load(SOURCE)
assert a["feature_schema_id"] == SCHEMA_ID and list(a["feature_names"]) == CANON88
THRESHOLD = float(a["threshold"])
print(f"frozen threshold: {THRESHOLD!r}")

# ---- 2. backups ----
BACKUP.mkdir(parents=True, exist_ok=True)
backup_record = {"created": datetime.now(timezone.utc).isoformat(), "purpose": "restorable backup before legacy Excel activation", "files": {}}
for f in sorted(MODELS.iterdir()):
    if f.is_file():
        shutil.copy2(f, BACKUP / f.name)
        backup_record["files"][f.name] = {"sha256_before": sha_file(f), "backup_path": str(BACKUP / f.name)}
for code in (REPO / "malguard" / "execution" / "executor.py",
             REPO / "malguard" / "ml" / "compatibility.py",
             REPO / "malguard" / "common" / "types.py"):
    shutil.copy2(code, BACKUP / code.name)
    backup_record["files"][str(code.relative_to(REPO))] = {"sha256_before": sha_file(code), "backup_path": str(BACKUP / code.name)}
(BACKUP / "backups.json").write_text(json.dumps(backup_record, indent=2))
print(f"backup: {len(backup_record['files'])} files -> {BACKUP}")

# ---- 3. staging package ----
STAGING.mkdir(parents=True, exist_ok=True)
staged_art = STAGING / f"{NAME}_v{VERSION}.joblib"
shutil.copy2(SOURCE, staged_art)
staged_sha = sha_file(staged_art)
assert staged_sha == src_sha, "staged copy differs from verified source"

sidecar = {
    "name": NAME,
    "version": VERSION,
    "capability": "legacy_excel_macro_robust_detection",
    "model_type": "lightgbm",
    "target_analyzer": "legacy_office",
    "feature_schema": "document_malware_21ea8c11811f05a1 — this artifact consumes FEATURE_NAMES[:88] (the 88 measured keys, canonical order); document_type_code is not consumed",
    "feature_schema_id": SCHEMA_ID,
    "n_features": 88,
    "feature_names": CANON88,
    "supported_extensions": [".xls"],
    "supported_file_types": ["legacy_office"],
    "threshold": THRESHOLD,
    "threshold_objective": "validation MCC",
    "is_active": False,
    "experimental": True,
    "status": "production_candidate",
    "activation": {
        "eligible": True,
        "is_active": False,
        "auto_activate": False,
        "reason": ("approved for production activation by the final release check "
                   "(CONDITIONAL PASS, docs/reports/GOVDOCS1_FINAL_EXCEL_RELEASE_CHECK_REPORT.md); "
                   "activation is performed by the reviewed activation script only"),
    },
    "validation_metrics": {
        "selection": "validation-only (validation MCC, ties by validation F1)",
        "mcc": 0.9846,
        "f1": 0.9910,
        "validation_population": "excel validation split (1,336 files)",
    },
    "holdout_evaluation": {
        "population": "4,218 macro-bearing .xls holdout files",
        "flagged": 141,
        "fpr_vs_provisional_labels": 0.0334,
        "label_provenance": ("PROVISIONAL benign-candidate labels (macro-benign follow-up screening); "
                             "NOT independently confirmed benign ground truth. 3.34% must not be "
                             "presented as an unconditional real-world FPR."),
        "flagged_samples_for_analyst_triage": "experiments/govdocs1_macro_robustness/audit/final_excel_release_check_2026-11-12/macro_holdout_evaluation.json",
        "triage_policy": "analyst triage only; results must not trigger automatic threshold changes or retraining",
    },
    "preprocessing": "name-based vector construction in canonical FEATURE_NAMES[:88] order (malguard.ml.document_malware_features.extract_document_malware_features); no scaling; inference remaps columns by canonical name index",
    "provenance": {
        "artifact_sha256": staged_sha,
        "artifact_filename": staged_art.name,
        "source_artifact": str(SOURCE),
        "source_artifact_sha256": src_sha,
        "schema_id": SCHEMA_ID,
        "n_features": 88,
        "random_seed": 20261112,
        "selected_config": "lightgbm_binary",
        "selection_evidence": "experiments/govdocs1_macro_robustness/audit/validation_only_model_selection_2026-11-12/selected_configurations.json",
        "training_manifest": "experiments/govdocs1_macro_robustness/audit/validation_only_model_selection_2026-11-12/training_manifest.json",
        "release_check": "experiments/govdocs1_macro_robustness/audit/final_excel_release_check_2026-11-12/candidate_verification.json",
        "methodology_report": "docs/reports/GOVDOCS1_FINAL_EXCEL_RELEASE_CHECK_REPORT.md",
    },
    "activation_gate": {
        "requires_is_active": True,
        "scope": "legacy_office file type, .xls extension only",
        "word_ai": "remains inactive",
    },
}
(STAGING / f"{NAME}_v{VERSION}.json").write_text(json.dumps(sidecar, indent=2))
print(f"staging package: {staged_art} (+ sidecar), artifact sha {staged_sha[:16]}...")
print("STAGING COMPLETE")
