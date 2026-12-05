"""Execute the canonical renames: copy to new name, verify hash, then remove original.

Artifact bytes are never modified. Sidecars are copied with ONLY the 'name'
field updated. A/B: nothing is deleted until every copy's hash is verified.
"""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(r"D:\MalGuard")
ACTDIR = ROOT / "experiments" / "model_naming_standardization"
BACKUP = Path(r"D:\MalGuard-ResearchData\model_naming_backup")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


renames = [
    # (old sidecar, new sidecar, old artifact, new artifact, new_name)
    ("models/candidate_c2_v0.1.0.json", "models/dotnet_candidate_v0.1.0.json",
     "models/candidate_c2_v0.1.0.joblib", "models/dotnet_candidate_v0.1.0.joblib", "dotnet_candidate"),
    ("models/pdf_malware_candidate_v0.3.0.json", "models/pdf_candidate_v0.3.0.json",
     "models/pdf_malware_candidate_v0.3.0.joblib", "models/pdf_candidate_v0.3.0.joblib", "pdf_candidate"),
    ("models/legacy_excel_macro_robust_candidate_v0.3.0.json", "models/excel_candidate_v0.3.0.json",
     "models/legacy_excel_macro_robust_candidate_v0.3.0.joblib", "models/excel_candidate_v0.3.0.joblib", "excel_candidate"),
    ("models/legacy_word_macro_robust_candidate_v0.3.0.json", "models/word_candidate_v0.3.0.json",
     "models/legacy_word_macro_robust_candidate_v0.3.0.joblib", "models/word_candidate_v0.3.0.joblib", "word_candidate"),
    ("models/ember_elf_candidate_v0.2.0.json", "models/elf_candidate_v0.2.0.json",
     "models/ember_elf_candidate_v0.2.0.joblib", "models/elf_candidate_v0.2.0.joblib", "elf_candidate"),
    ("experiments/exp-009-script-model/script_candidate.sidecar.json",
     "experiments/exp-009-script-model/powershell_candidate_v0.1.0.sidecar.json",
     "experiments/exp-009-script-model/exp-009-script-model.joblib",
     "experiments/exp-009-script-model/powershell_candidate_v0.1.0.joblib", "powershell_candidate"),
]

results = []
for old_side, new_side, old_art, new_art, new_name in renames:
    old_side_p, new_side_p = ROOT / old_side, ROOT / new_side
    old_art_p, new_art_p = ROOT / old_art, ROOT / new_art
    assert old_side_p.exists() and old_art_p.exists(), f"missing source: {old_side}"
    assert not new_side_p.exists() and not new_art_p.exists(), f"target exists: {new_side}"

    art_digest = sha(old_art_p)

    # Sidecar: copy with ONLY the name field changed
    meta = json.loads(old_side_p.read_text(encoding="utf-8-sig"))
    old_name = meta["name"]
    assert old_name != new_name, f"unexpected same name {old_name}"
    meta["name"] = new_name
    new_side_p.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")

    # Artifact: byte copy
    shutil.copy2(old_art_p, new_art_p)

    ok_hash = sha(new_art_p) == art_digest
    ok_name = json.loads(new_side_p.read_text(encoding="utf-8-sig"))["name"] == new_name
    results.append({
        "old": old_side, "new": new_side, "new_name": new_name, "old_name": old_name,
        "artifact_sha256": art_digest, "artifact_hash_verified": ok_hash,
        "sidecar_name_updated": ok_name,
    })
    print(("OK " if ok_hash and ok_name else "FAIL"), f"{old_name} -> {new_name}", "| art", art_digest[:16])

# Only after all copies verified, remove originals
all_ok = all(r["artifact_hash_verified"] and r["sidecar_name_updated"] for r in results)
if all_ok:
    for old_side, new_side, old_art, new_art, _ in renames:
        (ROOT / old_side).unlink()
        (ROOT / old_art).unlink()
    print("originals removed after verification")
else:
    print("NOT removing originals: verification failed")

(ACTDIR / "rename_results.json").write_text(json.dumps({"renames": results, "originals_removed": all_ok}, indent=2), encoding="utf-8")
print("rename_results.json written | all_ok:", all_ok)
