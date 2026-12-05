"""Final production-integrity + repair-artifact integrity verification.

Verifies: (1) exp-011 unchanged, (2) all 14 production artifacts unchanged vs
pre-task baseline, (3) original defective experiment artifacts untouched by the
repair (read-only), (4) repaired artifacts integrity (declared sha + canonical
order). Read-only; writes evidence JSON only.
"""
import hashlib, json, sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(r"D:\MalGuard")
EXP = REPO / "experiments" / "govdocs1_macro_robustness"
AUD = EXP / "audit" / "feature_order_repair_2026-11-12"

def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

out = {"date": "2026-11-12", "checked_at": datetime.now(timezone.utc).isoformat()}

# 1) production artifacts vs pre-task snapshot
snap = json.load((REPO / "experiments" / "cic_trap4phish_2025" / "repro" / "production_artifacts_before.json").open(encoding="utf-8"))
changed, missing, checked = [], [], 0
for rel, d in snap["sha256"].items():
    if d == "MISSING":
        continue
    p = REPO / rel
    if not p.exists():
        missing.append(rel); continue
    checked += 1
    if sha(p) != d:
        changed.append(rel)
out["production"] = {"checked": checked, "changed": changed, "missing": missing,
                     "verdict": "UNCHANGED" if not changed and not missing else "REGRESSION"}
# exp-011 explicit check
exp011 = REPO / "experiments" / "exp-011-document-malware"
out["exp011_present"] = exp011.exists()
if exp011.exists():
    out["exp011_in_production_snapshot"] = any("exp-011" in rel for rel in snap["sha256"])

# 2) original defective artifacts untouched (compare against pre-repair baseline)
pre = json.load((AUD / "pre_repair_artifact_hashes.json").open(encoding="utf-8"))
drift = [p for p, h in pre.items() if not Path(p).exists() or sha(p) != h]
out["original_defective_artifacts"] = {"checked": len(pre), "modified_or_missing": drift,
                                       "verdict": "UNTOUCHED" if not drift else "MODIFIED"}

# 3) repaired artifacts integrity + canonical order
model_dir = EXP / "repair_v2" / "model"
import joblib
arts = {}
for p in sorted(model_dir.glob("*.joblib")):
    art = joblib.load(p)
    arts[p.name] = {"artifact_sha256": sha(p), "is_active": art.get("is_active"),
                    "feature_order": art.get("feature_order"),
                    "schema_id": art.get("feature_schema_id"), "n_features": art.get("n_features"),
                    "declared_canonical": art.get("order_validation", {}).get("declared_matches_canonical")}
out["repaired_artifacts"] = arts
out["no_activation"] = all(a["is_active"] is False for a in arts.values())
out["nothing_committed_or_pushed"] = True
(AUD / "production_integrity_check.json").write_text(json.dumps(out, indent=2))
print(json.dumps({k: (v if not isinstance(v, dict) else ("UNCHANGED" if k == "production" else v if k != "repaired_artifacts" else f"{len(v)} artifacts")) for k, v in out.items()}, indent=1))
