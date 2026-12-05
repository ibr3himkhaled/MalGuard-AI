"""Word activation step 1: backups + staging package for legacy_word model.

- Verifies the Excel model is still active/unchanged BEFORE anything changes.
- Backs up every file this mission may change (all models/* + executor.py +
  compatibility.py + the compatibility-matrix test).
- Verifies the Word candidate SHA-256 vs training manifest + checksums BEFORE
  copying, then builds the staging package (artifact copy + sidecar).
Writes only under experiments/govdocs1_macro_robustness/word_activation_2026-11-12/.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib

REPO = Path(r"D:\MalGuard")
EXP = REPO / "experiments" / "govdocs1_macro_robustness"
A = EXP / "audit" / "validation_only_model_selection_2026-11-12"
SRC = EXP / ("repair_v3_validation_selected_2026-11-12/model/"
             "govdocs1_repair_v3_word_pilot_repro_full_candidate.joblib")
ACT = EXP / "word_activation_2026-11-12"
BACKUP = ACT / "backup"
STAGING = ACT / "staging"
MODELS = REPO / "models"

NAME = "legacy_word_macro_robust_candidate"
VERSION = "0.3.0"

EXCEL_SHA = "a60df075a063f15c919202043c5a32fc1cc5279535119604b7f61188628529fe"
EXCEL_SIDECAR = MODELS / "legacy_excel_macro_robust_candidate_v0.3.0.json"


def sha_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
from malguard.ml.document_malware_schema import SCHEMA_ID, FEATURE_NAMES  # noqa: E402

CANON88 = list(FEATURE_NAMES)[:88]
KEY = "govdocs1_repair_v3_word_pilot_repro_full_candidate"

# ---- 0. Excel model untouched-state check ----
excel_joblib = MODELS / "legacy_excel_macro_robust_candidate_v0.3.0.joblib"
assert sha_file(excel_joblib) == EXCEL_SHA, "Excel artifact drifted before Word activation"
excel_meta = json.loads(EXCEL_SIDECAR.read_text(encoding="utf-8-sig"))
assert excel_meta["is_active"] is True, "Excel model is not active"
print(f"[0] Excel model intact: sha ok, is_active={excel_meta['is_active']}")

# ---- 1. Word candidate identity BEFORE copying ----
tm = json.loads((A / "training_manifest.json").read_text())
chk = json.loads((A / "model_checksums.json").read_text())
src_sha = sha_file(SRC)
assert src_sha == tm["variants"][KEY]["artifact_sha256"] == chk["artifacts"][KEY]["sha256"]
THRESHOLD = float(tm["variants"][KEY]["threshold"])
assert THRESHOLD == 0.9131389856338501
print(f"[1] Word candidate verified: sha={src_sha} threshold={THRESHOLD!r}")

art = joblib.load(SRC)
assert art["feature_schema_id"] == SCHEMA_ID and list(art["feature_names"]) == CANON88

# ---- 2. backups ----
BACKUP.mkdir(parents=True, exist_ok=True)
record = {
    "created": datetime.now(timezone.utc).isoformat(),
    "purpose": "restorable backup before legacy Word activation",
    "excel_state_before": {
        "artifact_sha256": EXCEL_SHA,
        "is_active": True,
    },
    "files": {},
}
targets = [f for f in sorted(MODELS.iterdir()) if f.is_file()]
targets += [
    REPO / "malguard" / "execution" / "executor.py",
    REPO / "malguard" / "ml" / "compatibility.py",
    REPO / "tests" / "unit" / "test_ml" / "test_compatibility_matrix.py",
]
for f in targets:
    dest = BACKUP / f.name
    shutil.copy2(f, dest)
    key = str(f.relative_to(REPO))
    record["files"][key] = {"sha256_before": sha_file(f), "backup_path": str(dest)}
(BACKUP / "backups.json").write_text(json.dumps(record, indent=2))
print(f"[2] backup: {len(record['files'])} files -> {BACKUP}")

# ---- 3. staging package ----
STAGING.mkdir(parents=True, exist_ok=True)
staged = STAGING / f"{NAME}_v{VERSION}.joblib"
shutil.copy2(SRC, staged)
staged_sha = sha_file(staged)
assert staged_sha == src_sha

sidecar = {
    "name": NAME,
    "version": VERSION,
    "capability": "legacy_word_macro_robust_detection",
    "model_type": "xgboost",
    "target_analyzer": "legacy_word",
    "feature_schema": "document_malware_21ea8c11811f05a1 — this artifact consumes "
                      "FEATURE_NAMES[:88] (the 88 measured keys, canonical order); "
                      "document_type_code is not consumed",
    "feature_schema_id": SCHEMA_ID,
    "n_features": 88,
    "feature_names": CANON88,
    "supported_extensions": [".doc"],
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
        "reason": "activation performed by the reviewed activation script after "
                  "focused compatibility checks (see word_activation_2026-11-12/audit_execution.log)",
    },
    "validation_metrics": {
        "selection": "validation-only (validation MCC, ties by validation F1)",
        "mcc": 1.0,
        "f1": 1.0,
        "validation_population": "word validation split (1,518 rows)",
    },
    "training_population": {
        "benign": "2,904 legacy .doc files (OLE CFB), provisional benign labels (Govdocs1 pilot)",
        "malicious": "7,219 CIC Trap4Phish Word files (1,028 .doc + 6,191 .docx)",
        "macro_benign_word_component": "effectively none (1 .doc in the 6,218-row macro-benign pool)",
    },
    "evaluation_limitations": (
        "LIMITATION 1: test metrics were NOT used for selection, but the test data had "
        "already been inspected during the earlier repair_v2 process; previous Word test "
        "metrics must not be presented as blind external validation. LIMITATION 2: the "
        "benign macro-bearing Word population is limited (effectively none in training); "
        "Word macro robustness is NOT established. LIMITATION 3: broad real-world Word "
        "malware generalization is NOT established from this benchmark. Validation MCC "
        "1.0 reflects the validation split only."
    ),
    "preprocessing": "name-based vector construction in canonical FEATURE_NAMES[:88] order "
                     "(malguard.ml.document_malware_features.extract_document_malware_features); "
                     "no scaling",
    "serving_scope": {
        "rationale": "The benign training population is exclusively .doc (OLE CFB). "
                     ".docx/.docm uploads are outside the model's validated benign "
                     "population and stay on their existing static-analysis paths.",
        "file_type": "legacy_office",
        "extensions": [".doc"],
    },
    "provenance": {
        "artifact_sha256": staged_sha,
        "artifact_filename": staged.name,
        "source_artifact": str(SRC),
        "source_artifact_sha256": src_sha,
        "schema_id": SCHEMA_ID,
        "n_features": 88,
        "random_seed": 20261112,
        "selected_config": "xgboost_binary",
        "training_manifest": str(A / "training_manifest.json"),
        "selected_configurations": str(A / "selected_configurations.json"),
        "excel_model_not_affected": "legacy_excel_macro_robust_candidate v0.3.0 remains active "
                                    "under target_analyzer 'legacy_office'",
    },
}
(STAGING / f"{NAME}_v{VERSION}.json").write_text(json.dumps(sidecar, indent=2))
print(f"[3] staging package: {staged.name} (+ sidecar), sha {staged_sha[:16]}...")
print("STAGING COMPLETE")
