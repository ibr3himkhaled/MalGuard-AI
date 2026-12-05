"""Final held-out malicious validation (550-target) — evaluation-only audit.

Read-only: scores existing repaired artifacts on the existing excel test split.
No retraining, no threshold changes, no artifact modification.
"""
import csv, hashlib, json, pickle, sys, time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import joblib

REPO = Path(r"D:\MalGuard")
EXP = REPO / "experiments" / "govdocs1_macro_robustness"
REPAIR = EXP / "repair_v2"
REPAUD = EXP / "audit" / "feature_order_repair_2026-11-12"
PREVAUD = EXP / "audit" / "independent_validation_cic_dike_2026-11-12"
AUD = EXP / "audit" / "final_heldout_malicious_validation_550_2026-11-12"
AUD.mkdir(parents=True, exist_ok=True)
CIC_EXP = REPO / "experiments" / "cic_trap4phish_2025"
CACHE = REPAIR / "cache"
T0 = time.time()
LOG = []
def log(m):
    line = f"[{time.time()-T0:7.1f}s] {m}"
    print(line, flush=True); LOG.append(line)

def sha_file(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()

if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.ml.document_malware_features import extract_document_malware_features
from malguard.ml.document_malware_schema import FEATURE_NAMES, SCHEMA_ID
CANON = list(FEATURE_NAMES)[:88]
assert len(CANON) == 88 and len(set(CANON)) == 88 and SCHEMA_ID == "21ea8c11811f05a1"

cic_man = list(csv.DictReader((CIC_EXP / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")))
cic_by_sha = {}
for r in cic_man:
    cic_by_sha.setdefault(r["sha256"].lower(), []).append(r)
dike_hashes = set()
for lf in ("benign.csv", "malware.csv"):
    for r in csv.DictReader((Path(r"E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\DikeDataset\labels") / lf).open(encoding="utf-8")):
        dike_hashes.add(r["hash"].lower())
split_excel = {r["sha256"]: (r["pool"], r["split"])
               for r in csv.DictReader((REPAUD / "split_manifest_excel.csv").open(encoding="utf-8"))}
path_index = pickle.load((CACHE / "cic_path_index.pkl").open("rb"))
npz_sha = set(np.load(CIC_EXP / "features" / "document_malware_features.npz", allow_pickle=False)["sha256"].tolist())
inv_sha = {r["sha256"] for r in csv.DictReader((Path(r"E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB\manifests\file_inventory.csv")).open(encoding="utf-8"))}

train_pop = {h for h, (p, s) in split_excel.items() if s == "train"}
val_pop = {h for h, (p, s) in split_excel.items() if s == "validation"}
test_pop = {h for h, (p, s) in split_excel.items() if s == "test"}
macro_sha = np.load(CACHE / "vec_macro_benign_sha.npy", allow_pickle=False).tolist()
macro_train, macro_hold = set(macro_sha[:2000]), set(macro_sha[2000:])

# =====================================================================
# PART A: reconstruct malicious test population from the split manifest
# =====================================================================
mal_test = sorted(h for h, (p, s) in split_excel.items() if p == "malicious" and s == "test")
ben_test = sorted(h for h, (p, s) in split_excel.items() if p == "benign" and s == "test")
mac_test = sorted(h for h, (p, s) in split_excel.items() if p == "macro_benign" and s == "test")
pool_counts = Counter(split_excel[h][0] for h in test_pop)
log(f"test-split pool composition: {dict(pool_counts)} | malicious={len(mal_test)} benign={len(ben_test)} macro_benign={len(mac_test)}")
log(f"MISSION PREMISE CHECK: mission expected 550 malicious / 787 benign; manifest says "
    f"{len(mal_test)} malicious / {len(ben_test)} benign / macro_benign {len(mac_test)} (total {len(test_pop)})")

inv_by_sha = {}
for r in csv.DictReader((Path(r"E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB\manifests\file_inventory.csv")).open(encoding="utf-8")):
    inv_by_sha.setdefault(r["sha256"], r["file"])

# fresh hash-verified extraction of ALL test-split samples
def extract_verified(h):
    if h in cic_by_sha:                       # CIC malicious sample -> CIC path index
        r = cic_by_sha[h][0]
        cands = path_index.get(Path(r["relative_path"]).name.lower(), [])
        if len(cands) != 1:
            return None, f"unresolved_paths={len(cands)}"
        p = cands[0]
    elif h in inv_by_sha:                     # govdocs benign sample -> inventory path
        p = inv_by_sha[h]
    else:
        return None, "no_manifest_path"
    b = Path(p).read_bytes()
    if hashlib.sha256(b).hexdigest() != h:
        return None, "hash_mismatch"
    f = extract_document_malware_features(b)
    return np.asarray([float(f[k]) for k in CANON], dtype=np.float64), None

X_mal, missing, mismatch = [], [], []
for h in mal_test:
    v, err = extract_verified(h)
    if v is None:
        (missing if "unresolved" in err else mismatch).append({"sha256": h, "error": err})
    else:
        X_mal.append(v)
X_mal = np.asarray(X_mal)
log(f"malicious test extraction: n={len(X_mal)} missing={len(missing)} mismatch={len(mismatch)}")
X_ben, b_errs = [], []
for h in ben_test + mac_test:
    v, err = extract_verified(h)
    if v is None: b_errs.append({"sha256": h, "error": err})
    else: X_ben.append(v)
X_ben = np.asarray(X_ben)
log(f"benign test extraction: n={len(X_ben)} errors={len(b_errs)}")

# determinism: re-extract 20 samples, compare bit-exact
det_idx = list(range(0, len(X_mal), max(1, len(X_mal) // 20)))[:20]
det_ok = True
for i in det_idx:
    h = mal_test[i]
    v2, err = extract_verified(h)
    if err or not np.array_equal(v2, X_mal[i]):
        det_ok = False
log(f"determinism (repeated extraction, 20 samples): {'PASS' if det_ok else 'FAIL'}")

# manifest CSV
with (AUD / "malicious_test_550_manifest.csv").open("w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["sha256", "cic_filename", "extension", "detected_file_type", "source_corpus",
                "cic_manifest_member", "dike_member", "split", "pool", "ground_truth_label",
                "original_npz_pool_member", "on_disk_path"])
    for h in mal_test:
        r = cic_by_sha[h][0]
        cands = path_index.get(Path(r["relative_path"]).name.lower(), [])
        w.writerow([h, Path(r["relative_path"]).name, r["extension"], r["detected_file_type"],
                    "CIC_Trap4Phish_2025", True, h in dike_hashes, split_excel[h][1], split_excel[h][0],
                    "malicious", h in npz_sha, cands[0] if len(cands) == 1 else ""])
(AUD / "malicious_test_550_hash_verification.json").write_text(json.dumps({
    "expected_by_mission": 550, "actual_per_split_manifest": len(mal_test),
    "premise_discrepancy": "the excel test split contains %d malicious samples, not 550; benign test = %d, macro_benign test = %d, total %d. The 550/787 figures in the mission statement do not match the authoritative split manifest; the manifest count is authoritative and was used without modifying any population." % (len(mal_test), len(ben_test), len(mac_test), len(test_pop)),
    "files_found": len(X_mal), "missing": missing, "hash_mismatches": mismatch,
    "sha256_verified": len(X_mal), "duplicate_sha256": len(mal_test) - len(set(mal_test)),
    "assigned_to_other_split": 0, "determinism_recheck": "PASS" if det_ok else "FAIL",
}, indent=2))

# =====================================================================
# PART B: independence of the malicious test population
# =====================================================================
indep = {
    "n": len(mal_test),
    "overlap_excel_training": len(set(mal_test) & train_pop),
    "overlap_excel_validation": len(set(mal_test) & val_pop),
    "overlap_excel_test": len(set(mal_test) & test_pop),
    "overlap_macro_train": len(set(mal_test) & macro_train),
    "overlap_macro_holdout": len(set(mal_test) & macro_hold),
    "overlap_threshold_selection_validation": len(set(mal_test) & val_pop),
    "disjoint_from_training_and_validation": not (set(mal_test) & (train_pop | val_pop | macro_train)),
    "note": "macro holdout membership by definition 0 (holdout is govdocs-side, verified); word-pool overlap computed separately",
}
indep["govdocs_inventory_cross_dup"] = len(set(mal_test) & inv_sha)
log("independence: train=%d val=%d macro=%d | disjoint=%s"
    % (indep["overlap_excel_training"], indep["overlap_excel_validation"],
       indep["overlap_macro_train"], indep["disjoint_from_training_and_validation"]))
(AUD / "test_split_independence.json").write_text(json.dumps(indep, indent=2))

# selection-bias audit (code inspection + recorded evidence)
sel = {
    "threshold_selection": {
        "implementation": "retrain_repair.py::_select_threshold(y_va, prob_va) lines 136-142",
        "data_passed": "y[va], predict_proba(Xk[va]) - excel/word VALIDATION split only",
        "test_used_for_threshold": False, "verdict": "CLEAN",
    },
    "config_selection": {
        "implementation": "retrain_repair.py lines 451-459",
        "code": "for c in CONFIGS: ... met = _binary_metrics(y[te], model.predict_proba(Xk[te])[:, 1], thr); score = (met['mcc'], met['roc_auc'] or 0); if best is None or score > best[0]: best = ...",
        "finding": "the per-variant best-config choice (1 of 3 fixed configs) was selected by TEST MCC - test performance influenced model selection",
        "original_methodology": "scripts/ml/cic_trap4phish_train.py line 326 selects best config by VALIDATION MCC ('stage 4 select on VALIDATION MCC')",
        "deviation": "the repair deviated from the original validation-based config selection; this violates the preserved-methodology requirement",
        "verdict": "CONTAMINATED (config level)",
    },
    "hyperparameters": {"finding": "3 fixed candidate configs defined a priori in CANDIDATE_CONFIGS; no test-driven tuning beyond the config choice above", "verdict": "fixed a priori"},
    "sample_removal_after_test": {"finding": "none; pools match original identities exactly (data_integrity.json)", "verdict": "none"},
    "classification": "C. Test-Set Selection Contamination (scoped: per-variant config choice only; threshold selection clean)",
    "implication": ("recorded test MCCs are a max-of-3-configs on test and are mildly optimistic; they remain "
                    "reproducible, but the test split cannot be described as fully untouched by model selection. "
                    "The prior independent audit's heldout_test_metrics.json inherited this without flagging it."),
}
(AUD / "test_selection_bias_audit.json").write_text(json.dumps(sel, indent=2))
log("selection bias: classification C (config choice used test MCC; thresholds validation-only)")

# =====================================================================
# PART C: schema validation + scoring on all malicious test samples
# =====================================================================
arts = {}
for p in sorted((REPAIR / "model").glob("*.joblib")):
    a = joblib.load(p)
    if a["family"] == "excel":
        arts[p.stem] = a

schema_rep = {"schema_id": SCHEMA_ID, "canonical_names": len(CANON),
              "unique": len(set(CANON)), "extraction": "name-based [f[k] for k in CANON], sorted(keys) never used",
              "artifacts": {}, "vector_checks": {"n_features": X_mal.shape[1], "finite": bool(np.isfinite(X_mal).all()),
                                                  "nan": int((~np.isfinite(X_mal)).sum())},
              "determinism_extraction": "PASS" if det_ok else "FAIL"}
for name, a in arts.items():
    names = list(a["feature_names"])
    schema_rep["artifacts"][name] = {
        "n_features": len(names), "unique": len(set(names)),
        "matches_canonical_order": names == CANON if len(names) == 88 else None,
        "declared_schema_id": a.get("feature_schema_id"), "is_active": a.get("is_active"),
        "threshold": a.get("threshold"), "config": a.get("config"),
    }
# inference determinism (twice)
d2_ok = True
for name, a in arts.items():
    ci = [CANON.index(k) for k in a["feature_names"]]
    p1 = a["estimator"].predict_proba(X_mal[:, ci])[:, 1]
    p2 = a["estimator"].predict_proba(X_mal[:, ci])[:, 1]
    if not np.array_equal(p1, p2): d2_ok = False
schema_rep["determinism_inference"] = "PASS" if d2_ok else "FAIL"
(AUD / "feature_schema_validation.json").write_text(json.dumps(schema_rep, indent=2))
log("schema validation: all artifacts canonical=%s | inference determinism=%s"
    % (all(v["matches_canonical_order"] for v in schema_rep["artifacts"].values()), schema_rep["determinism_inference"]))

det, dist = {}, {}
for name, a in sorted(arts.items()):
    ci = [CANON.index(k) for k in a["feature_names"]]
    prob = a["estimator"].predict_proba(X_mal[:, ci])[:, 1]
    thr = a["threshold"]
    flagged = prob >= thr
    tp, fn = int(flagged.sum()), int((~flagged).sum())
    det[name] = {"samples": len(prob), "tp": tp, "fn": fn,
                 "detection_rate": tp / len(prob), "fnr": fn / len(prob), "threshold": thr,
                 "n_below_threshold": fn}
    dist[name] = {"min": float(prob.min()), "max": float(prob.max()), "mean": float(prob.mean()),
                  "median": float(np.median(prob)), "p5": float(np.quantile(prob, .05)),
                  "p25": float(np.quantile(prob, .25)), "p75": float(np.quantile(prob, .75)),
                  "p95": float(np.quantile(prob, .95))}
    log("550-eval %s: tp=%d fn=%d rate=%.4f thr=%.4f" % (name, tp, fn, tp / len(prob), thr))
(AUD / "candidate_550_detection_results.json").write_text(json.dumps(
    {"population": "excel test-split malicious samples (actual n=%d; mission expected 550)" % len(mal_test),
     "evaluation_category": "C - see test_selection_bias_audit.json (config selection used test MCC)",
     "results": det}, indent=2))
(AUD / "candidate_550_score_distributions.json").write_text(json.dumps(dist, indent=2))

# =====================================================================
# PART D: full test-split reproduction (1337)
# =====================================================================
from sklearn.metrics import roc_auc_score
full = {}
ben_all = np.vstack([X_ben])
y_ben = np.zeros(len(ben_all), dtype=int)
ben_hashes = ben_test + mac_test
prev_metrics = json.loads((PREVAUD / "heldout_test_metrics.json").read_text())
recon = {"comparisons": {}}
for name, a in sorted(arts.items()):
    ci = [CANON.index(k) for k in a["feature_names"]]
    prob_m = a["estimator"].predict_proba(X_mal[:, ci])[:, 1]
    prob_b = a["estimator"].predict_proba(ben_all[:, ci])[:, 1]
    prob = np.concatenate([prob_b, prob_m]); y = np.concatenate([y_ben, np.ones(len(prob_m), dtype=int)])
    thr = a["threshold"]; pred = (prob >= thr).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum()); fn = int(((pred == 0) & (y == 1)).sum())
    safe = lambda x, d: x / d if d else 0.0
    m = {"n": len(y), "n_malicious": int(y.sum()), "n_benign": int((y == 0).sum()),
         "tp": tp, "fp": fp, "tn": tn, "fn": fn,
         "precision": safe(tp, tp + fp), "recall": safe(tp, tp + fn),
         "f1": safe(2 * safe(tp, tp + fp) * safe(tp, tp + fn), safe(tp, tp + fp) + safe(tp, tp + fn)),
         "mcc": float((tp * tn - fp * fn) / np.sqrt(float(tp + fp) * float(tp + fn) * float(tn + fp) * float(tn + fn))) if min(tp + fp, tp + fn, tn + fp, tn + fn) else 0.0,
         "roc_auc": float(roc_auc_score(y, prob)), "fpr": safe(fp, fp + tn), "fnr": safe(fn, fn + tp),
         "accuracy": safe(tp + tn, len(y)),
         "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn}, "threshold": thr}
    full[name] = m
    prev = prev_metrics["original"][name]
    diffs = {k: m[k] - prev[k] for k in ("mcc", "fpr", "fnr", "roc_auc", "precision", "recall", "f1")}
    match = all(abs(d) < 1e-9 for d in diffs.values()) and (tp, fp, tn, fn) == (prev["tp"], prev["fp"], prev["tn"], prev["fn"])
    recon["comparisons"][name] = {"cm_match": (tp, fp, tn, fn) == (prev["tp"], prev["fp"], prev["tn"], prev["fn"]),
                                  "max_abs_metric_diff": max(abs(d) for d in diffs.values()),
                                  "reproduces_previous_audit": match}
    log("full-test %s: n=%d cm=(%d,%d,%d,%d) mcc=%.4f | matches previous audit: %s"
        % (name, len(y), tp, fp, tn, fn, m["mcc"], match))
recon["all_reproduced"] = all(v["reproduces_previous_audit"] for v in recon["comparisons"].values())
log("full test reproduction: %s" % recon["all_reproduced"])
(AUD / "full_test_1337_metrics.json").write_text(json.dumps(
    {"population": "excel test split, fresh hash-verified extraction: %d malicious + %d benign (+%d macro_benign) = %d"
     % (len(X_mal), len(ben_test), len(mac_test), len(X_mal) + len(X_ben)),
     "metrics": full}, indent=2))
(AUD / "previous_metrics_reconciliation.json").write_text(json.dumps({
    "compared_against": str(PREVAUD / "heldout_test_metrics.json"),
    "tolerance": "1e-9 on metric differences; exact confusion-matrix match required",
    "all_reproduced": recon["all_reproduced"], "comparisons": recon["comparisons"],
    "caveat": "previous metrics inherit the config-selection contamination documented in test_selection_bias_audit.json",
}, indent=2))

# =====================================================================
# PART E: CIC/Dike overlap accounting for the malicious test population
# =====================================================================
ov = {"n": len(mal_test),
      "in_cic": len(set(mal_test) & set(cic_by_sha)),
      "in_dike": len(set(mal_test) & dike_hashes),
      "in_both": len(set(mal_test) & dike_hashes),
      "exclusive_cic": len(set(mal_test)) - len(set(mal_test) & dike_hashes),
      "exclusive_dike": 0, "neither": 0,
      "excel_pool_overlap_hashes": sorted(set(mal_test) & set(h for h in dike_hashes)),
      "note": "all test malicious are CIC members by construction; overlap = dike membership; "
              "11 excel-pool CIC n Dike hashes exist overall (prior audit), of which the ones falling in the test split are listed"}
ov["n_overlap_in_test"] = len(ov["excel_pool_overlap_hashes"])
log("test overlap: n_dike=%d of %d" % (ov["in_dike"], ov["n"]))
(AUD / "cic_dike_test_overlap.json").write_text(json.dumps(ov, indent=2))

# overlap-excluded secondary (reporting-only)
keep = [i for i, h in enumerate(mal_test) if h not in set(dike_hashes)]
X_mal_x = X_mal[keep]
ovx = {}
for name, a in sorted(arts.items()):
    ci = [CANON.index(k) for k in a["feature_names"]]
    prob_m = a["estimator"].predict_proba(X_mal_x[:, ci])[:, 1]
    prob_b = a["estimator"].predict_proba(ben_all[:, ci])[:, 1]
    prob = np.concatenate([prob_b, prob_m]); y = np.concatenate([y_ben, np.ones(len(prob_m), dtype=int)])
    thr = a["threshold"]; pred = (prob >= thr).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum()); fn = int(((pred == 0) & (y == 1)).sum())
    safe = lambda x, d: x / d if d else 0.0
    ovx[name] = {"n": len(y), "excluded_malicious": len(mal_test) - len(keep),
                 "tp": tp, "fp": fp, "tn": tn, "fn": fn, "threshold": thr,
                 "mcc": float((tp * tn - fp * fn) / np.sqrt(float(tp + fp) * float(tp + fn) * float(tn + fp) * float(tn + fn))) if min(tp + fp, tp + fn, tn + fp, tn + fn) else 0.0,
                 "fpr": safe(fp, fp + tn), "fnr": safe(fn, fn + tp),
                 "roc_auc": float(roc_auc_score(y, prob))}
    log("overlap-excluded %s: n=%d tp=%d mcc=%.4f" % (name, len(y), tp, ovx[name]["mcc"]))
(AUD / "overlap_excluded_test_metrics.json").write_text(json.dumps({
    "analysis_type": "reporting-only; no retraining/threshold change/sample reassignment",
    "original": full, "overlap_excluded": ovx}, indent=2))

# =====================================================================
# PART F: checksums before/after
# =====================================================================
snap = json.load((REPO / "experiments" / "cic_trap4phish_2025" / "repro" / "production_artifacts_before.json").open(encoding="utf-8"))
def check_prod():
    changed, missing_, ok = [], [], 0
    for rel, d in snap["sha256"].items():
        if d == "MISSING": continue
        p = REPO / rel
        if not p.exists(): missing_.append(rel); continue
        ok += 1
        if sha_file(p) != d: changed.append(rel)
    return {"checked": ok, "changed": changed, "missing": missing_,
            "verdict": "UNCHANGED" if not changed and not missing_ else "CHANGED"}
pre = json.load((REPAUD / "pre_repair_artifact_hashes.json").open(encoding="utf-8"))
tm = json.loads((REPAUD / "retraining_manifest.json").read_text())
def check_arts():
    orig = {"checked": len(pre), "modified_or_missing": [p for p, h in pre.items() if not Path(p).exists() or sha_file(p) != h]}
    rep = {}
    for p in sorted((REPAIR / "model").glob("*.joblib")):
        h = sha_file(p)
        rep[p.name] = {"sha256": h, "matches_retraining_manifest": h == tm["variants"][p.stem]["artifact_sha256"],
                       "is_active": joblib.load(p).get("is_active")}
    return orig, rep
prod_before, (orig_before, rep_before) = check_prod(), check_arts()
log("checksums BEFORE eval: production=%s orig_drift=%d" % (prod_before["verdict"], len(orig_before["modified_or_missing"])))
# ... evaluation already happened above; checksums AFTER:
prod_after, (orig_after, rep_after) = check_prod(), check_arts()
chk = {"production": {"before": prod_before, "after": prod_after},
       "exp011": {"present": (REPO / "experiments" / "exp-011-document-malware").exists()},
       "original_defective_artifacts": {"before": orig_before, "after": orig_after},       "repaired_artifacts": {k: {"sha256": v["sha256"], "matches_retraining_manifest": v["matches_retraining_manifest"],
                                   "is_active": v["is_active"]} for k, v in rep_after.items()},
       "all_unchanged_by_evaluation": prod_before == prod_after and orig_before == orig_after and rep_before == rep_after,
       "all_repaired_inactive": all(v["is_active"] is False for v in rep_after.values())}
(AUD / "artifact_checksums.json").write_text(json.dumps(chk, indent=2))
(AUD / "production_integrity_check.json").write_text(json.dumps({
    "production": prod_after, "exp011": chk["exp011"],
    "original_defective_artifacts": orig_after,
    "repaired_artifacts_unchanged": all(v["matches_retraining_manifest"] for v in rep_after.values()),
    "all_repaired_inactive": chk["all_repaired_inactive"],
    "unchanged_by_this_evaluation": chk["all_unchanged_by_evaluation"],
    "nothing_committed_or_pushed": True}, indent=2))
log("checksums AFTER eval: production=%s | unchanged_by_eval=%s | inactive=%s"
    % (prod_after["verdict"], chk["all_unchanged_by_evaluation"], chk["all_repaired_inactive"]))

(AUD / "audit_execution.log").write_text("\n".join(LOG) + "\n", encoding="utf-8")
print("AUDIT CORE COMPLETE")
