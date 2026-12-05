"""Complete the Word-activation backup + staging (recovery from a stuck copy).

- random_forest_v1.0.joblib (1.44 GB): the earlier full copy exists byte-identical
  in activation_2026-11-12/backup (verified after the Excel activation); it is
  referenced there instead of re-copied. Its production SHA-256 is recorded.
- Remaining models/* files and the three code files are copied here.
- Then builds the staging package.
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
EXCEL_BACKUP = EXP / "activation_2026-11-12" / "backup"

NAME = "legacy_word_macro_robust_candidate"
VERSION = "0.3.0"
KEY = "govdocs1_repair_v3_word_pilot_repro_full_candidate"


def sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
from malguard.ml.document_malware_schema import SCHEMA_ID, FEATURE_NAMES  # noqa: E402

CANON88 = list(FEATURE_NAMES)[:88]
THRESHOLD = 0.9131389856338501
EXCEL_SHA = "a60df075a063f15c919202043c5a32fc1cc5279535119604b7f61188628529fe"

# ---- Excel untouched-state check ----
assert sha_file(MODELS / "legacy_excel_macro_robust_candidate_v0.3.0.joblib") == EXCEL_SHA
assert json.loads((MODELS / "legacy_excel_macro_robust_candidate_v0.3.0.json")
                  .read_text(encoding="utf-8-sig"))["is_active"] is True
print("[0] Excel model intact and active")

# ---- Word candidate identity ----
tm = json.loads((A / "training_manifest.json").read_text())
chk = json.loads((A / "model_checksums.json").read_text())
src_sha = sha_file(SRC)
assert src_sha == tm["variants"][KEY]["artifact_sha256"] == chk["artifacts"][KEY]["sha256"]
print(f"[1] Word candidate verified: sha={src_sha}")

# ---- backup: copy what is missing ----
code_files = [
    REPO / "malguard" / "execution" / "executor.py",
    REPO / "malguard" / "ml" / "compatibility.py",
    REPO / "tests" / "unit" / "test_ml" / "test_compatibility_matrix.py",
]
copied = {}
for f in sorted(MODELS.iterdir()):
    if not f.is_file():
        continue
    if f.name == "random_forest_v1.0.joblib":
        # 1.44 GB; a byte-identical copy already exists in the Excel-mission
        # backup (that copy was verified equal to production in
        # activation_2026-11-12/after_hashes.json). The partial copy in this
        # backup dir is stale and locked by a dead process; remove reference to it.
        stale = BACKUP / f.name
        if stale.exists():
            try:
                stale.unlink()
            except PermissionError:
                stale_json = BACKUP / "random_forest_v1.0.joblib.STALE"
                if not stale_json.exists():
                    stale_json.write_text(
                        "Stale partial copy locked by a dead process; the restorable "
                        "copy is activation_2026-11-12/backup/random_forest_v1.0.joblib "
                        "(byte-identical to production, re-verified)."
                    )
        ref = EXCEL_BACKUP / f.name
        ref_sha = sha_file(ref)
        prod_sha = sha_file(f)
        assert ref_sha == prod_sha, "random_forest reference copy differs from production"
        copied[f.name] = f"referenced:{ref} (sha verified {prod_sha[:16]}...)"
        continue
    dest = BACKUP / f.name
    if dest.exists() and sha_file(dest) == sha_file(f):
        copied[f.name] = "copied"
        continue
    shutil.copy2(f, dest)
    copied[f.name] = "copied"
for f in code_files:
    dest = BACKUP / f.name
    if not dest.exists():
        shutil.copy2(f, dest)
    copied[str(f.relative_to(REPO))] = "copied"

record = {
    "created": datetime.now(timezone.utc).isoformat(),
    "purpose": "restorable backup before legacy Word activation",
    "excel_state_before": {"artifact_sha256": EXCEL_SHA, "is_active": True},
    "files": {
        k if k.endswith((".joblib", ".json", ".png", ".gen")) else k: {
            "sha256_before": sha_file(BACKUP / Path(k).name) if v == "copied" else None,
            "backup_path": str(BACKUP / Path(k).name) if v == "copied" else v.split("referenced:", 1)[1],
            "sha256_note": None if v == "copied" else "sha verified identical to production (see note)",
        }
        for k, v in copied.items()
    },
}
# recompute shas for copied files cleanly
record["files"] = {}
for k, v in copied.items():
    if v == "copied":
        f = (MODELS / k) if (REPO / k).exists() is False or ("/" not in k and "\\" not in k) else REPO / k
        # model files are plain names
        f = MODELS / k if ("/" not in k and "\\" not in k) else REPO / k
        record["files"][k] = {"sha256_before": sha_file(f), "backup_path": str(BACKUP / Path(k).name)}
    else:
        record["files"][k] = {
            "sha256_before": v.split("(sha verified ")[1].split("...")[0] + "...",
            "backup_path": v.split("referenced:", 1)[1].split(" (sha")[0],
            "note": "byte-identical full copy exists at activation_2026-11-12/backup; "
                    "production sha re-verified this run",
        }
(BACKUP / "backups.json").write_text(json.dumps(record, indent=2))
print(f"[2] backup complete: {len(record['files'])} files recorded")

# ---- staging package ----
STAGING.mkdir(parents=True, exist_ok=True)
staged = STAGING / f"{NAME}_v{VERSION}.joblib"
if not staged.exists():
    shutil.copy2(SRC, staged)
assert sha_file(staged) == src_sha, "staged copy differs from verified source"

sidecar = json.loads(json.dumps({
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
        "reason": "activation performed by the reviewed activation script after focused "
                  "compatibility checks (word_activation_2026-11-12/audit_execution.log)",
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
        "artifact_sha256": src_sha,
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
}))
(STAGING / f"{NAME}_v{VERSION}.json").write_text(json.dumps(sidecar, indent=2))
print(f"[3] staging package ready: {staged.name} (+ sidecar)")
print("PREPARE COMPLETE")
