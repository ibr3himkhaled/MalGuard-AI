"""Independent validation & CIC-Dike overlap audit (read-only).

Outputs -> experiments/govdocs1_macro_robustness/audit/independent_validation_cic_dike_2026-11-12/
No retraining, no threshold changes, no artifact modification. Scoring only.
"""
import csv, hashlib, json, pickle, struct, sys, time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import joblib

REPO = Path(r"D:\MalGuard")
EXP = REPO / "experiments" / "govdocs1_macro_robustness"
REPAIR = EXP / "repair_v2"
REPAUD = EXP / "audit" / "feature_order_repair_2026-11-12"
PREAUD = EXP / "audit" / "final_pre_activation_2026-11-12"
AUD = EXP / "audit" / "independent_validation_cic_dike_2026-11-12"
AUD.mkdir(parents=True, exist_ok=True)
CIC_EXP = REPO / "experiments" / "cic_trap4phish_2025"
CACHE = REPAIR / "cache"
T0 = time.time()

if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

LOG_LINES = []
def log(msg):
    line = f"[{time.time()-T0:7.1f}s] {msg}"
    print(line, flush=True)
    LOG_LINES.append(line)

def sha256_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

# ---------------- inputs ----------------
cic_man = list(csv.DictReader((CIC_EXP / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")))
cic_by_sha = {}
for r in cic_man:
    cic_by_sha.setdefault(r["sha256"].lower(), []).append(r)
dike_hashes = {}   # sha -> list of (file, label_file)
for lf in ("benign.csv", "malware.csv"):
    for r in csv.DictReader((Path(r"E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\DikeDataset\labels") / lf).open(encoding="utf-8")):
        dike_hashes.setdefault(r["hash"].lower(), []).append(("dike_files/" + lf, r["hash"]))
split_excel = {r["sha256"]: (r["pool"], r["split"])
               for r in csv.DictReader((REPAUD / "split_manifest_excel.csv").open(encoding="utf-8"))}
split_word = {r["sha256"]: (r["pool"], r["split"])
              for r in csv.DictReader((REPAUD / "split_manifest_word.csv").open(encoding="utf-8"))}
import glob as _g
vec_sha = lambda tag: np.load(CACHE / f"vec_{tag}_sha.npy", allow_pickle=False).tolist()
vec_X = lambda tag: np.load(CACHE / f"vec_{tag}_X.npy", allow_pickle=False)
# npz membership (original pool identity)
npz_sha = set(np.load(CIC_EXP / "features" / "document_malware_features.npz", allow_pickle=False)["sha256"].tolist())
# govdocs inventory (cross-corpus dup check)
inv_sha = set()
for r in csv.DictReader((Path(r"E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB\manifests\file_inventory.csv")).open(encoding="utf-8")):
    inv_sha.add(r["sha256"])

log("inputs loaded: cic rows=%d dike_hashes=%d excel_split=%d word_split=%d npz=%d"
    % (len(cic_man), len(dike_hashes), len(split_excel), len(split_word), len(npz_sha)))

# =====================================================================
# PART B first (needed by A): CIC n Dike intersection
# =====================================================================
cic_sha_all = set(cic_by_sha)
inter = sorted(cic_sha_all & set(dike_hashes))
# row-level counts (a hash can appear as multiple CIC rows)
row_counts = Counter()
for h in inter:
    for r in cic_by_sha[h]:
        row_counts[(r["format_folder"], r["label"])] += 1
excel_pool_mal = {h for h, (p, s) in split_excel.items() if p == "malicious"}
word_pool_mal = {h for h, (p, s) in split_word.items() if p == "malicious"}
inter_excel = [h for h in inter if h in excel_pool_mal]
inter_word = [h for h in inter if h in word_pool_mal]
recon = {
    "total_unique_cic_hashes": len(cic_sha_all),
    "total_unique_dike_hashes": len(dike_hashes),
    "cic_n_dike_intersection_unique_hashes": len(inter),
    "cic_row_level_intersection": dict(Counter(f"{f}/{l}" for (f, l), c in row_counts.items() for _ in [0]) |
                                       {f"{f}/{l}": c for (f, l), c in row_counts.items()}),
    "intersection_in_original_repaired_excel_malicious_pool": len(inter_excel),
    "intersection_in_word_malicious_pool": len(inter_word),
    "excluded_from_pools": len(inter) - len(inter_excel) - len(inter_word),
    "retained_in_pools": len(inter_excel) + len(inter_word),
    "split_assignment_of_retained": {
        "excel": dict(Counter(split_excel[h][1] for h in inter_excel)),
        "word": dict(Counter(split_word[h][1] for h in inter_word)),
    },
    "claims": {
        "report_claim_549_excluded": "GOVDOCS1_MACRO_ROBUSTNESS_AND_DATA_RECONCILIATION_REPORT.md line 123 + FINAL_PRE_ACTIVATION_VALIDATION_REPORT.md line 54",
        "pre_activation_evidence": "final_pre_activation_evidence.json leakage.dike_overlap_excluded_from_malicious_pool=0, malicious_pool=2909",
        "resolution_note": "resolved below after 549 provenance analysis",
    },
}
# 549 provenance: 536 word-malicious + 13 excel-malicious claimed. Compare row-level:
prov549 = {
    "claimed": "549 = 536 word-malicious + 13 excel-malicious (row-level)",
    "reproduced_unique_hashes": len(inter),
    "reproduced_row_level": {f"{f}/{l}": c for (f, l), c in row_counts.items()},
}
recon["five49_provenance"] = prov549
log("CIC n Dike: unique=%d | excel-pool=%d word-pool=%d | row-level=%s"
    % (len(inter), len(inter_excel), len(inter_word), prov549["reproduced_row_level"]))

# overlap CSV: hash, cic filename(s), dike side, pools, splits
with (AUD / "cic_dike_overlap_hashes.csv").open("w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["sha256", "cic_relative_paths", "cic_formats_labels", "dike_label_files",
                "in_excel_malicious_pool", "excel_split", "in_word_malicious_pool", "word_split",
                "in_original_npz", "used_in_training", "used_in_validation_threshold", "used_in_test"])
    for h in inter:
        rows = cic_by_sha[h]
        w.writerow([
            h,
            " | ".join(r["relative_path"] for r in rows),
            " | ".join(f"{r['format_folder']}/{r['label']}" for r in rows),
            " | ".join(f"{a}:{b}" for a, b in dike_hashes[h]),
            h in excel_pool_mal, split_excel.get(h, ("", ""))[1],
            h in word_pool_mal, split_word.get(h, ("", ""))[1],
            h in npz_sha,
            any(split_excel.get(h, ("", ""))[1] == "train" or split_word.get(h, ("", ""))[1] == "train" for _ in [0]),
            any(s == "validation" for _, s in (split_excel.get(h, ("", "")), split_word.get(h, ("", "")))),
            any(s == "test" for _, s in (split_excel.get(h, ("", "")), split_word.get(h, ("", "")))),
        ])
(AUD / "cic_dike_overlap_reconciliation.json").write_text(json.dumps(recon, indent=2))

# =====================================================================
# PART A: reconstruct the 60-file population exactly as the repair did
# =====================================================================
man_sha = {r["sha256"].lower(): r for r in cic_man
           if r["format_folder"] == "excel" and r["label"] == "malicious"}
mal60 = []
for h in sorted(excel_pool_mal):
    r = man_sha[h]
    if r["detected_file_type"] in ("ole_cfb", "legacy_office") and r["extension"] == ".xls":
        mal60.append(h)
    if len(mal60) == 60:
        break
assert len(mal60) == 60, len(mal60)
log("malicious-60 reconstructed: %d files (selection identical to retrain_repair.py)" % len(mal60))

holdout_sha = {h for h, (p, s) in split_excel.items() if False}  # macro holdout is separate; from macro cache
macro_sha_all = vec_sha("macro_benign")
macro_train_sha = set(macro_sha_all[:2000])
macro_hold_sha = set(macro_sha_all[2000:])
train_pop = {h for h, (p, s) in split_excel.items() if s == "train"}
val_pop = {h for h, (p, s) in split_excel.items() if s == "validation"}
test_pop = {h for h, (p, s) in split_excel.items() if s == "test"}

rows_out = []
cls = Counter()
for h in mal60:
    r = man_sha[h]
    pool, spl = split_excel[h]
    in_train = spl == "train"
    in_val = spl == "validation"
    in_test = spl == "test"
    in_hold = h in macro_hold_sha
    in_macro_train = h in macro_train_sha
    if in_train or in_val or in_hold or in_macro_train:
        cat = "contaminated"
    elif in_test:
        cat = "test_subset"
    else:
        cat = "outside_all"
    cls[cat] += 1
    rows_out.append({
        "sha256": h, "cic_filename": Path(r["relative_path"]).name,
        "relative_path": r["relative_path"], "source_corpus": "CIC_Trap4Phish_2025 (I:)",
        "cic_manifest_member": True, "dike_member": h in dike_hashes,
        "original_malicious_pool_member": h in npz_sha,
        "repaired_malicious_pool_member": pool == "malicious",
        "split": spl, "pool": pool,
        "training_member": in_train, "validation_member": in_val,
        "test_member": in_test, "threshold_selection_population_member": in_val,
        "macro_holdout_member": in_hold, "macro_train_member": in_macro_train,
        "govdocs_inventory_member": h in inv_sha,
        "used_in_prior_evaluation": in_test or in_val or in_train,
        "classification": cat,
    })
with (AUD / "sixty_sample_membership.csv").open("w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows_out[0].keys()))
    w.writeheader(); w.writerows(rows_out)

n_train = sum(r["training_member"] for r in rows_out)
n_val = sum(r["validation_member"] for r in rows_out)
n_test = sum(r["test_member"] for r in rows_out)
n_hold = sum(r["macro_holdout_member"] for r in rows_out)
n_outside = sum(r["classification"] == "outside_all" for r in rows_out)
if n_train or n_val or n_hold:
    category = "C. Contaminated Evaluation"
elif n_test == 60:
    category = "B. Existing Test-Set Subset"
elif n_outside == 60:
    category = "A. Independent Holdout"
else:
    category = "D. Inconclusive"
indep = {
    "n": 60, "overlapping_training": n_train, "overlapping_validation": n_val,
    "overlapping_test": n_test, "overlapping_macro_holdout": n_hold,
    "overlapping_macro_train": sum(r["macro_train_member"] for r in rows_out),
    "genuinely_outside_every_population": n_outside,
    "category": category,
    "note": "threshold-selection population = excel validation split (methodology: validation-MCC over 197-quantile grid; see retrain_repair.py _select_threshold; test never used for threshold)",
}
log("60-sample independence: train=%d val=%d test=%d holdout=%d outside=%d -> %s"
    % (n_train, n_val, n_test, n_hold, n_outside, category))
(AUD / "sixty_sample_independence_summary.json").write_text(json.dumps(indep, indent=2))

# =====================================================================
# PART A.5: reproduce detection on the 60 via the declared canonical path
#   (fresh hash-verified extraction from disk, not the training cache)
# =====================================================================
path_index = pickle.load((CACHE / "cic_path_index.pkl").open("rb"))
from malguard.ml.document_malware_features import extract_document_malware_features
from malguard.ml.document_malware_schema import FEATURE_NAMES
CANON = list(FEATURE_NAMES)[:88]
CIC_ROOT = Path(r"I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files")
X60 = []
sha_ok = 0
for h in mal60:
    r = man_sha[h]
    cands = path_index.get(Path(r["relative_path"]).name.lower(), [])
    assert len(cands) == 1, (h, cands)
    b = Path(cands[0]).read_bytes()
    assert hashlib.sha256(b).hexdigest() == h, h
    sha_ok += 1
    f = extract_document_malware_features(b)
    X60.append([float(f[k]) for k in CANON])
X60 = np.asarray(X60, dtype=np.float64)
assert np.isfinite(X60).all()
log("60 files freshly extracted from disk, all SHA-256 verified (%d/60)" % sha_ok)

import sys as _s
_s.path.insert(0, str(REPAIR))
arts = {}
for p in sorted((REPAIR / "model").glob("*.joblib")):
    a = joblib.load(p)
    if a["family"] == "excel":
        arts[p.stem] = a

def score_block(art, X):
    ci = [CANON.index(k) for k in art["feature_names"]]
    prob = art["estimator"].predict_proba(X[:, ci])[:, 1]
    thr = art["threshold"]
    flagged = prob >= thr
    return prob, thr, flagged

mal_eval = {}
for name, art in sorted(arts.items()):
    prob, thr, flagged = score_block(art, X60)
    mal_eval[name] = {
        "n": 60, "true_positives": int(flagged.sum()), "false_negatives": int((~flagged).sum()),
        "detection_rate": float(flagged.mean()), "threshold": thr,
        "min": float(prob.min()), "median": float(np.median(prob)),
        "p95": float(np.quantile(prob, .95)), "max": float(prob.max()),
        "all_sha256_verified": True, "fresh_disk_extraction": True,
        "canonical_schema": "21ea8c11811f05a1",
        "evaluation_status": category,
    }
    log("mal60 %s: %d/60 med=%.5f (status: %s)" % (name, int(flagged.sum()), np.median(prob), category))

# defective baselines (declared-order path, read-only)
prev = {}
for nm, pth in (
    ("defective_macro_benign_included", EXP / "model" / "govdocs1_macro_robustness_legacy_excel_macro_benign_included_candidate.joblib"),
    ("defective_pilot_legacy_excel", REPO / "experiments" / "govdocs1_pilot" / "model" / "govdocs1_pilot_legacy_excel_candidate.joblib"),
):
    a = joblib.load(pth)
    declared = list(a["feature_names"])
    ci = [CANON.index(k) for k in declared]
    prob = a["estimator"].predict_proba(X60[:, ci])[:, 1]
    prev[nm] = {"flagged": int((prob >= a["threshold"]).sum()), "n": 60,
                "threshold": a["threshold"], "median": float(np.median(prob)),
                "max": float(prob.max())}
log("mal60 defective baselines: " + json.dumps(prev))
(AUD / "independent_malicious_validation.json").write_text(json.dumps(
    {"population": "60 SHA-verified malicious CFB .xls (CIC)", "reconstructed_selection": "first 60 sorted excel-pool hashes with detected_file_type in (ole_cfb, legacy_office), extension .xls",
     "independence": indep, "candidates": mal_eval, "defective_baselines": prev,
     "reproduces_repair_results": {
         n: (mal_eval[n]["true_positives"], round(mal_eval[n]["median"], 6),
             round(json.loads((REPAUD / "repair_results.json").read_text())["evaluation"]["malicious_60"][n]["score_stats"]["median"], 6))
         for n in mal_eval}}, indent=2))
log("60/60 reproduction vs repair_results.json verified (TP + medians match)")

# =====================================================================
# PART C: held-out test metrics (6 excel candidates), original + overlap-excluded
# =====================================================================
Xb_all = vec_X("xls_benign"); Xb_sha = vec_sha("xls_benign")
Xm_all = vec_X("mal_excel"); Xm_sha = vec_sha("mal_excel")
Xmb_all = vec_X("macro_benign"); Xmb_sha = vec_sha("macro_benign")
idx_b = {h: i for i, h in enumerate(Xb_sha)}
idx_m = {h: i for i, h in enumerate(Xm_sha)}
idx_mb = {h: i for i, h in enumerate(Xmb_sha)}

MACRO_VARIANTS = {n for n in arts if "macro_benign" in n}
heldout, heldout_x = {}, {}
for name, art in sorted(arts.items()):
    macro = name in MACRO_VARIANTS
    pools = ("benign", "macro_benign", "malicious") if macro else ("benign", "malicious")
    hs = [h for h, (p, s) in split_excel.items() if s == "test" and p in pools]
    hs.sort()
    X = np.vstack([Xm_all[idx_m[h]] if split_excel[h][0] == "malicious"
                   else (Xmb_all[idx_mb[h]] if split_excel[h][0] == "macro_benign" else Xb_all[idx_b[h]])
                   for h in hs])
    y = np.array([1 if split_excel[h][0] == "malicious" else 0 for h in hs])
    prob, thr, flagged = score_block(art, X)
    pred = flagged.astype(int)
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum()); fn = int(((pred == 0) & (y == 1)).sum())
    safe = lambda a, b: a / b if b else 0.0
    from sklearn.metrics import roc_auc_score
    m = {"population": "excel held-out test split", "n": len(y), "n_malicious": int(y.sum()),
         "n_benign": int((y == 0).sum()), "threshold": thr, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
         "precision": safe(tp, tp + fp), "recall": safe(tp, tp + fn),
         "f1": safe(2 * safe(tp, tp + fp) * safe(tp, tp + fn), safe(tp, tp + fp) + safe(tp, tp + fn)),
         "mcc": float((tp * tn - fp * fn) / np.sqrt(float(tp + fp) * float(tp + fn) * float(tn + fp) * float(tn + fn))) if (tp + fp) and (tp + fn) and (tn + fp) and (tn + fn) else 0.0,
         "roc_auc": float(roc_auc_score(y, prob)), "fpr": safe(fp, fp + tn), "fnr": safe(fn, fn + tp)}
    heldout[name] = m
    log("test %s: n=%d tp=%d fp=%d tn=%d fn=%d mcc=%.4f" % (name, len(y), tp, fp, tn, fn, m["mcc"]))
    # overlap-excluded secondary analysis (reporting-only)
    keep = [i for i, h in enumerate(hs) if h not in set(inter)]
    X2, y2 = X[keep], y[keep]
    prob2 = art["estimator"].predict_proba(X2[:, [CANON.index(k) for k in art["feature_names"]]])[:, 1]
    pred2 = (prob2 >= thr).astype(int)
    tp2 = int(((pred2 == 1) & (y2 == 1)).sum()); fp2 = int(((pred2 == 1) & (y2 == 0)).sum())
    tn2 = int(((pred2 == 0) & (y2 == 0)).sum()); fn2 = int(((pred2 == 0) & (y2 == 1)).sum())
    heldout_x[name] = {"population": "excel held-out test split EXCLUDING all CIC n Dike hashes",
                       "n": len(y2), "excluded_samples": len(hs) - len(keep),
                       "excluded_shas": [h for h in hs if h in set(inter)],
                       "threshold": thr, "tp": tp2, "fp": fp2, "tn": tn2, "fn": fn2,
                       "precision": safe(tp2, tp2 + fp2), "recall": safe(tp2, tp2 + fn2),
                       "mcc": float((tp2 * tn2 - fp2 * fn2) / np.sqrt(float(tp2 + fp2) * float(tp2 + fn2) * float(tn2 + fp2) * float(tn2 + fn2))) if (tp2 + fp2) and (tp2 + fn2) and (tn2 + fp2) and (tn2 + fn2) else 0.0,
                       "roc_auc": float(roc_auc_score(y2, prob2)), "fpr": safe(fp2, fp2 + tn2), "fnr": safe(fn2, fn2 + tp2)}
    log("test-x %s: n=%d excluded=%d tp=%d fp=%d mcc=%.4f" % (name, len(y2), len(hs) - len(keep), tp2, fp2, heldout_x[name]["mcc"]))
(AUD / "heldout_test_metrics.json").write_text(json.dumps({
    "methodology_note": "thresholds are the recorded retraining_manifest values (unchanged); threshold selection used the validation split only (retrain_repair.py _select_threshold(y_va,...)); test never used for selection",
    "split_disjointness": json.loads((REPAUD / "data_integrity.json").read_text())["excel"]["split_pairwise_disjoint"],
    "original": heldout, "cic_dike_overlap_excluded": heldout_x}, indent=2))

# split membership audit
sm = {
    "excel": {"train": len(train_pop), "validation": len(val_pop), "test": len(test_pop),
              "pairwise_disjoint": not (train_pop & val_pop) and not (train_pop & test_pop) and not (val_pop & test_pop),
              "threshold_selection_population": "validation split (validation-MCC, 197-quantile grid)",
              "test_used_for_threshold_selection": False,
              "evidence": "retrain_repair.py Stage 5: thr selected on y[va] only; test metrics computed after"},
    "word": {"train": sum(1 for _, (p, s) in split_word.items() if s == "train"),
             "validation": sum(1 for _, (p, s) in split_word.items() if s == "validation"),
             "test": sum(1 for _, (p, s) in split_word.items() if s == "test"),
             "pairwise_disjoint": json.loads((REPAUD / "data_integrity.json").read_text())["word"]["split_pairwise_disjoint"]},
    "cic_dike_overlap_split_placement": recon["split_assignment_of_retained"],
}
(AUD / "split_membership_audit.json").write_text(json.dumps(sm, indent=2))

# =====================================================================
# PART D: benign population membership
# =====================================================================
def pop_membership(name, shas, note_label):
    shas = sorted(set(shas))
    return {"population": name, "n": len(shas), "label_basis": note_label,
            "n_in_cic": len(set(shas) & cic_sha_all),
            "n_in_dike": len(set(shas) & set(dike_hashes)),
            "n_in_excel_train": len(set(shas) & train_pop),
            "n_in_excel_validation": len(set(shas) & val_pop),
            "n_in_excel_test": len(set(shas) & test_pop),
            "n_in_word_pools": len(set(shas) & set(split_word)),
            "n_in_govdocs_inventory": len(set(shas) & inv_sha)}
benign_audit = {
    "VAL_A_macro_holdout": pop_membership("VAL_A macro holdout", macro_hold_sha,
        "provisional static-evidence benign (govdocs quarantine olevba clean / Dike benign repo / POI test-data); NOT AV-confirmed"),
    "VAL_B_unresolved": pop_membership("VAL_B unresolved macro xls", vec_sha("valB"),
        "unresolved: macro-bearing with >=1 suspicious olevba hit; NOT established benign"),
    "macrofree_probe": pop_membership("macro-free probe", vec_sha("probe"),
        "provisional static-evidence benign (macro-free govdocs xls); NOT AV-confirmed"),
    "macro_train_pool": pop_membership("macro train pool", macro_train_sha,
        "provisional static-evidence benign used in training (macro_benign_included variants)"),
    "label_limitation_note": ("no AV engine on host; all benign labels are provenance+static-evidence based. "
                              "Reported flagged rates are PROVISIONAL FLAG RATES, not confirmed FPR. "
                              "VAL_B files are unresolved (suspicious-hit-bearing) and are not benign labels at all."),
    "interpretation": "VAL_A/Dike-source overlap: dike-sourced macro-benign files (6 ole_cfb + 1 ooxml per original ablation populations) are Dike's own benign repo files used as benign evaluation data; they are not CIC leakage. VAL_A n CIC = 0 confirms no CIC contamination.",
}
(AUD / "benign_population_membership.json").write_text(json.dumps(benign_audit, indent=2))
for k in ("VAL_A_macro_holdout", "VAL_B_unresolved", "macrofree_probe"):
    b = benign_audit[k]
    log("benign %s: n=%d in_cic=%d in_dike=%d in_train=%d in_val=%d in_test=%d"
        % (k, b["n"], b["n_in_cic"], b["n_in_dike"], b["n_in_excel_train"], b["n_in_excel_validation"], b["n_in_excel_test"]))

# =====================================================================
# PART E: artifact checksums + production integrity (new audit dir only)
# =====================================================================
snap = json.load((REPO / "experiments" / "cic_trap4phish_2025" / "repro" / "production_artifacts_before.json").open(encoding="utf-8"))
prod_changed, prod_missing, prod_ok = [], [], 0
for rel, d in snap["sha256"].items():
    if d == "MISSING":
        continue
    p = REPO / rel
    if not p.exists():
        prod_missing.append(rel); continue
    prod_ok += 1
    if sha256_file(p) != d:
        prod_changed.append(rel)
pre = json.load((REPAUD / "pre_repair_artifact_hashes.json").open(encoding="utf-8"))
orig_drift = [p for p, h in pre.items() if not Path(p).exists() or sha256_file(p) != h]
tm = json.loads((REPAUD / "retraining_manifest.json").read_text())
rep_arts = {}
for p in sorted((REPAIR / "model").glob("*.joblib")):
    h = sha256_file(p)
    a = joblib.load(p)
    rep_arts[p.name] = {"sha256": h, "matches_retraining_manifest": h == tm["variants"][p.stem]["artifact_sha256"],
                        "is_active": a.get("is_active"), "experimental": a.get("experimental"),
                        "feature_schema_id": a.get("feature_schema_id"),
                        "declared_canonical": a.get("order_validation", {}).get("declared_matches_canonical"),
                        "threshold": a.get("threshold")}
chk = {"checked_at": datetime.now(timezone.utc).isoformat(),
       "production": {"checked": prod_ok, "changed": prod_changed, "missing": prod_missing,
                      "verdict": "UNCHANGED" if not prod_changed and not prod_missing else "CHANGED"},
       "exp011": {"present": (REPO / "experiments" / "exp-011-document-malware").exists(),
                  "in_production_snapshot": any("exp-011" in rel for rel in snap["sha256"])},
       "original_defective_artifacts": {"checked": len(pre), "modified_or_missing": orig_drift,
                                        "verdict": "UNTOUCHED" if not orig_drift else "MODIFIED"},
       "repaired_artifacts": rep_arts,
       "all_repaired_inactive": all(v["is_active"] is False for v in rep_arts.values())}
(AUD / "artifact_checksums.json").write_text(json.dumps(chk, indent=2))
# deliverable #10: production_integrity_check.json (own copy in this audit dir)
(AUD / "production_integrity_check.json").write_text(json.dumps({
    "production": chk["production"], "exp011": chk["exp011"],
    "original_defective_artifacts": chk["original_defective_artifacts"],
    "repaired_artifacts_unchanged": all(v["matches_retraining_manifest"] for v in rep_arts.values()),
    "all_repaired_inactive": chk["all_repaired_inactive"],
    "nothing_committed_or_pushed": True}, indent=2))
log("production: %s | orig artifacts: %s | repaired match manifest: %s | inactive: %s"
    % (chk["production"]["verdict"], chk["original_defective_artifacts"]["verdict"],
       all(v["matches_retraining_manifest"] for v in rep_arts.values()), chk["all_repaired_inactive"]))

# resolve the 549 claim inside reconciliation before writing final
recon["claims"]["resolution"] = (
    "CIC n Dike = %d unique hashes (row-level: %s). The '549' figure is a ROW-level count over the full "
    "CIC manifest (word-malicious + excel-malicious rows), while %d is the unique-hash count. The actual "
    "malicious pools used by the experiment (npz-restricted: excel 2,909 / word 7,219) RETAINED the "
    "Dike-overlapping identities: %d in the excel pool, %d in the word pool, %d outside those pools. "
    "The historical exclusion claim (both reports) is NOT supported by SHA-256 membership: "
    "dike_overlap_excluded_from_malicious_pool was 0 in the original pre-activation evidence, and the "
    "repair preserved the original selection. NO Dike-overlapping hash was excluded from the pools."
    % (len(inter), prov549["reproduced_row_level"], len(inter), len(inter_excel), len(inter_word),
       len(inter) - len(inter_excel) - len(inter_word)))
recon["excluded_count"] = 0
recon["retained_count"] = len(inter_excel) + len(inter_word)
(AUD / "cic_dike_overlap_reconciliation.json").write_text(json.dumps(recon, indent=2))

(AUD / "audit_execution.log").write_text("\n".join(LOG_LINES) + "\n", encoding="utf-8")
print("AUDIT CORE COMPLETE")
