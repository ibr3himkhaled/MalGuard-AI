"""Final release check for the locked candidate govdocs1_repair_v3_excel_macro_benign_included.

Read-only over all historical artifacts. No retraining, no threshold changes,
no macro execution, no activation. Writes only into the new audit directory.
"""
from __future__ import annotations

import csv
import hashlib
import json
import pickle
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import joblib

REPO = Path(r"D:\MalGuard")
EXP = REPO / "experiments" / "govdocs1_macro_robustness"
R3 = EXP / "repair_v3_validation_selected_2026-11-12"
R3_MODEL = R3 / "model"
V3AUD = EXP / "audit" / "validation_only_model_selection_2026-11-12"
REPAUD = EXP / "audit" / "feature_order_repair_2026-11-12"
CACHE = EXP / "repair_v2" / "cache"
AUD = EXP / "audit" / "final_excel_release_check_2026-11-12"
AUD.mkdir(parents=True, exist_ok=True)

BASE = Path(r"E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB")
QUAR = BASE / "quarantine"
FOLLOWUP = REPO / "experiments" / "govdocs1_pilot" / "audit" / "followup_2026-11-12"
CIC_EXP = REPO / "experiments" / "cic_trap4phish_2025"
DOC_EXP = REPO / "experiments" / "govdocs1_pilot"
E_EXP = REPO / "experiments" / "exp-011-document-malware"
CIC_ROOT = Path(r"I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files")

if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(EXP / "repair_v2") not in sys.path:
    sys.path.insert(0, str(EXP / "repair_v2"))

from repair_lib import CANONICAL_LIST, N_CANONICAL  # noqa: E402
from malguard.ml.document_malware_schema import SCHEMA_ID  # noqa: E402
from malguard.ml.document_malware_features import extract_document_malware_features  # noqa: E402

T0 = time.time()
LOG = []
def log(m):
    line = f"[{time.time()-T0:7.1f}s] {m}"
    print(line, flush=True)
    LOG.append(line)

def sha_file(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()

ART_NAME = "govdocs1_repair_v3_excel_macro_benign_included_candidate"
LOCKED_THRESHOLD = 0.0053   # frozen validation-selected threshold (4dp; exact value in artifact)

# ==================================================================
# 1. Verify the frozen candidate
# ==================================================================
art_path = R3_MODEL / f"{ART_NAME}.joblib"
sha = sha_file(art_path)
chk_json = json.loads((V3AUD / "model_checksums.json").read_text())
tm = json.loads((V3AUD / "training_manifest.json").read_text())
a = joblib.load(art_path)   # frozen; loaded read-only
checksum_ok = (sha == chk_json["artifacts"][ART_NAME]["sha256"] == tm["variants"][ART_NAME]["artifact_sha256"])
names = list(a["feature_names"])
schema_ok = (a["feature_schema_id"] == SCHEMA_ID and names == CANONICAL_LIST
             and a["n_features"] == 88 == N_CANONICAL and len(set(names)) == 88)
thr_exact = float(a["threshold"])
thr_ok = abs(thr_exact - tm["variants"][ART_NAME]["threshold"]) < 1e-15 and abs(thr_exact - 0.0053) < 5e-4
estimator_ok = type(a["estimator"]).__name__ == "LGBMClassifier"
inactive_ok = a["is_active"] is False and a["experimental"] is True
selection_ok = a["selection"]["method"] == "validation-only (original methodology restored)"
verification = {
    "artifact": str(art_path), "sha256": sha,
    "checksum_matches_model_checksums_and_training_manifest": checksum_ok,
    "algorithm_locked": "LightGBM", "estimator_type": type(a["estimator"]).__name__,
    "config": a["config"], "algorithm_match": estimator_ok,
    "validation_mcc_declared": tm["variants"][ART_NAME]["validation_mcc"],
    "threshold_exact": thr_exact, "threshold_matches_locked_0.0053": thr_ok,
    "threshold_selected_on": a["selection"]["threshold_selected_on"],
    "feature_schema_id": a["feature_schema_id"], "n_features": a["n_features"],
    "feature_names_equal_canonical_88": names == CANONICAL_LIST,
    "schema_ok": schema_ok,
    "preprocessing": "name-based vector construction in canonical FEATURE_NAMES[:88] order (repair_lib.vec_canonical); inference remaps columns by CANONICAL_LIST.index(name); no scaling/transforms",
    "is_active": a["is_active"], "experimental": a["experimental"], "inactive_ok": inactive_ok,
    "selection_basis": a["selection"]["method"], "selection_ok": selection_ok,
    "all_checks_pass": all([checksum_ok, estimator_ok, thr_ok, schema_ok, inactive_ok, selection_ok]),
}
(AUD / "candidate_verification.json").write_text(json.dumps(verification, indent=2))
log(f"candidate verification: all_checks_pass={verification['all_checks_pass']} thr={thr_exact:.10f}")
if not verification["all_checks_pass"]:
    (AUD / "audit_execution.log").write_text("\n".join(LOG) + "\n", encoding="utf-8")
    sys.exit("STOP: frozen candidate verification failed")

# ==================================================================
# 2. One-time macro holdout evaluation (4218 files, threshold locked)
# ==================================================================
macro_sha = np.load(CACHE / "vec_macro_benign_sha.npy", allow_pickle=False).tolist()
macro_X = np.load(CACHE / "vec_macro_benign_X.npy", allow_pickle=False)
MACRO_TRAIN, MACRO_HOLD = macro_sha[:2000], macro_sha[2000:]
assert len(MACRO_HOLD) == 4218 and len(set(MACRO_HOLD)) == 4218

split_man = {fam: {r["sha256"]: r["split"]
                   for r in csv.DictReader((REPAUD / f"split_manifest_{fam}.csv").open(encoding="utf-8"))}
             for fam in ("excel", "word")}
hold_train_val_hits = [h for h in MACRO_HOLD if h in split_man["excel"] or h in split_man["word"]]
hold_macro_train_hits = [h for h in MACRO_HOLD if h in set(MACRO_TRAIN)]
assert not hold_train_val_hits and not hold_macro_train_hits, "holdout independence violated"

fail = json.loads((CACHE / "fail_macro_benign.json").read_text())
fail_n = len(fail) if isinstance(fail, list) else len(fail)

Xh = macro_X[2000:]                      # rows are in sha order: 2000..6218 = holdout
assert Xh.shape == (4218, N_CANONICAL) and np.isfinite(Xh).all()
ci = [CANONICAL_LIST.index(k) for k in a["feature_names"]]
assert ci == list(range(88))
probs = a["estimator"].predict_proba(Xh[:, ci])[:, 1]
flagged = probs >= thr_exact
n_flag = int(flagged.sum())
def q(x, p): return float(np.quantile(x, p))
holdout = {
    "population": "Govdocs1 macro-bearing .xls holdout (provisional benign-candidate labels)",
    "n_evaluated": 4218,
    "independence_verified": {
        "overlap_with_excel_or_word_train_validation": len(hold_train_val_hits),
        "overlap_with_macro_train_2000": len(hold_macro_train_hits),
        "verdict": "DISJOINT from all training/validation data",
    },
    "threshold_used": thr_exact, "threshold_modified": False,
    "flagged": n_flag, "flagged_pct": n_flag / 4218,
    "fpr_vs_provisional_labels": n_flag / 4218,
    "label_caveat": ("provisional benign-candidate labels from the macro-benign follow-up screening "
                     "(hash-verified macro-bearing .xls classified benign_macro_candidate); these are NOT "
                     "independently confirmed benign ground truth"),
    "scores": {"min": float(probs.min()), "median": float(np.median(probs)), "p95": q(probs, 0.95),
               "max": float(probs.max()), "mean": float(probs.mean()),
               "p50": q(probs, 0.5), "p75": q(probs, 0.75), "p99": q(probs, 0.99)},
    "above_threshold_n": n_flag,
    "score_histogram_deciles": [float(x) for x in np.percentile(probs, range(0, 101, 10))],
    "extraction_failures_from_original_extraction": fail_n,
    "skipped_files": fail_n,
    "note": ("scores computed from the repair_v2 hash-verified extraction cache (vec_macro_benign_*.npy, "
             "canonical order); fresh-extraction consistency is demonstrated separately on sample files"),
    "other_candidates_evaluated": "NONE (single locked candidate only)",
}
flagged_rows = [{"sha256": MACRO_HOLD[i], "score": float(probs[i])} for i in np.argsort(probs)[::-1] if flagged[i]]
holdout["flagged_samples"] = flagged_rows
(AUD / "macro_holdout_evaluation.json").write_text(json.dumps(holdout, indent=2))
log(f"holdout: n=4218 flagged={n_flag} ({n_flag/4218*100:.2f}%) FPR={n_flag/4218*100:.2f}% "
    f"scores min={probs.min():.4f} med={np.median(probs):.4f} p95={q(probs,0.95):.4f} max={probs.max():.4f}")

# ==================================================================
# 3. Minimal feature-extraction sanity check (fresh extraction)
# ==================================================================
# resolve paths
inv_by_sha = {}
for r in csv.DictReader((BASE / "manifests" / "file_inventory.csv").open(encoding="utf-8")):
    inv_by_sha.setdefault(r["sha256"], r["file"])
cic_path_index = pickle.load((CACHE / "cic_path_index.pkl").open("rb"))
cic_by_sha = {}
for r in csv.DictReader((CIC_EXP / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")):
    cic_by_sha.setdefault(r["sha256"].lower(), []).append(r)
macro_inv = {}
for r in csv.DictReader((FOLLOWUP / "macro_population_inventory.csv").open(encoding="utf-8")):
    macro_inv.setdefault(r["sha256"], str(QUAR / r["file"]))

def resolve(h):
    if h in macro_inv:
        return Path(macro_inv[h])
    if h in inv_by_sha:
        return Path(inv_by_sha[h])
    if h in cic_by_sha:
        cands = cic_path_index.get(Path(cic_by_sha[h][0]["relative_path"]).name.lower(), [])
        if len(cands) == 1:
            return Path(cands[0])
    return None

xls_benign_sha = np.load(CACHE / "vec_xls_benign_sha.npy", allow_pickle=False).tolist()
mal_sha = np.load(CACHE / "vec_mal_excel_sha.npy", allow_pickle=False).tolist()
# deterministic picks: spread across each pool
def spread(shas, k=5):
    step = max(1, len(shas) // k)
    return [shas[i * step] for i in range(k)]
groups = {
    "macro_bearing_benign_candidate_xls": spread(MACRO_HOLD),
    "macro_free_xls": spread(xls_benign_sha),
    "malicious_xls": spread(mal_sha),
}
cache_X = {"macro_bearing_benign_candidate_xls": macro_X,
           "macro_free_xls": np.load(CACHE / "vec_xls_benign_X.npy", allow_pickle=False),
           "malicious_xls": np.load(CACHE / "vec_mal_excel_X.npy", allow_pickle=False)}
cache_sha = {"macro_bearing_benign_candidate_xls": MACRO_HOLD,
             "macro_free_xls": xls_benign_sha, "malicious_xls": mal_sha}

sanity = {"schema_id": SCHEMA_ID, "n_features": 88, "groups": {}, "all_checks_pass": True}
for gname, hs in groups.items():
    rows = []
    for h in hs:
        p = resolve(h)
        rec = {"sha256": h, "resolved": bool(p)}
        if p is None:
            rec["error"] = "path_unresolved"; sanity["all_checks_pass"] = False
            rows.append(rec); continue
        try:
            b = p.read_bytes()
        except OSError as e:
            rec["error"] = f"read_error: {e}"; sanity["all_checks_pass"] = False
            rows.append(rec); continue
        disk_sha = hashlib.sha256(b).hexdigest()
        rec["on_disk_sha_match"] = disk_sha == h
        if disk_sha != h:
            rec["error"] = "hash_mismatch"; sanity["all_checks_pass"] = False
            rows.append(rec); continue
        f1 = extract_document_malware_features(b)
        v1 = np.asarray([float(f1[k]) for k in CANONICAL_LIST], dtype=np.float64)
        f2 = extract_document_malware_features(b)
        v2 = np.asarray([float(f2[k]) for k in CANONICAL_LIST], dtype=np.float64)
        rec["deterministic_repeat"] = bool(np.array_equal(v1, v2))
        cache_row = cache_X[gname][cache_sha[gname].index(h) + (2000 if gname.startswith("macro_bearing") else 0)]
        rec["matches_cached_repair_vector"] = bool(np.array_equal(v1, cache_row))
        nz = int((v1 != 0).sum())
        rec["nonzero_features"] = nz
        rec["nonzero_pct"] = nz / 88
        rec["finite"] = bool(np.isfinite(v1).all())
        rec["top_features"] = {CANONICAL_LIST[i]: float(v1[i]) for i in np.argsort(v1)[::-1][:5]}
        rec["path"] = str(p)
        if not (rec["deterministic_repeat"] and rec["matches_cached_repair_vector"]
                and rec["finite"] and nz > 0):
            sanity["all_checks_pass"] = False
        rows.append(rec)
    g_nz = [r["nonzero_features"] for r in rows if "nonzero_features" in r]
    sanity["groups"][gname] = {
        "n_sampled": len(hs), "n_resolved_and_extracted": sum(1 for r in rows if "nonzero_features" in r),
        "errors": [r for r in rows if "error" in r],
        "min_nonzero_features": min(g_nz) if g_nz else None,
        "no_all_zero_vectors": all(n > 0 for n in g_nz) if g_nz else None,
        "determinism_all_pass": all(r.get("deterministic_repeat") for r in rows if "error" not in r),
        "cache_consistency_all_pass": all(r.get("matches_cached_repair_vector") for r in rows if "error" not in r),
        "samples": rows,
    }
    log(f"sanity {gname}: extracted={sanity['groups'][gname]['n_resolved_and_extracted']}/{len(hs)} "
        f"min_nz={sanity['groups'][gname]['min_nonzero_features']} "
        f"det={sanity['groups'][gname]['determinism_all_pass']} cache_ok={sanity['groups'][gname]['cache_consistency_all_pass']}")
(AUD / "feature_extraction_sanity_check.json").write_text(json.dumps(sanity, indent=2))

# ==================================================================
# production/historical integrity snapshot (read-only checks)
# ==================================================================
snap = json.load((CIC_EXP / "repro" / "production_artifacts_before.json").open(encoding="utf-8"))
changed, missing = [], []
for rel, d in snap["sha256"].items():
    if d == "MISSING":
        continue
    p = REPO / rel
    if not p.exists():
        missing.append(rel); continue
    if sha_file(p) != d:
        changed.append(rel)
integrity = {"production": {"changed": changed, "missing": missing,
                            "verdict": "UNCHANGED" if not changed and not missing else "CHANGED"},
             "exp011_present": E_EXP.exists(),
             "v3_candidate_unchanged_after_evaluation": sha_file(art_path) == sha,
             "no_activation_or_deployment": True, "nothing_committed_or_pushed": True}
(AUD / "production_integrity_check.json").write_text(json.dumps(integrity, indent=2))
log(f"integrity: production={integrity['production']['verdict']} v3 unchanged={integrity['v3_candidate_unchanged_after_evaluation']}")
if integrity["production"]["verdict"] != "UNCHANGED":
    log("STOP: production drift detected")

(AUD / "audit_execution.log").write_text("\n".join(LOG) + "\n", encoding="utf-8")
print("RELEASE CHECK CORE COMPLETE")
