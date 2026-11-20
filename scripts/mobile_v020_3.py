# ruff: noqa: E501, E702, E402  # one-off finalization script
"""Final comparisons + v0.2.0 candidate creation + health checks.

Re-trains Exp C xgboost, evaluates both thresholds, builds pooled 2024+2025
comparisons vs v0.1.0 from stored per-year confusion matrices, and, if improved,
writes the v0.2.0 candidate and runs CSR health checks (incl. real reference APKs).
"""
import hashlib
import json
import pickle
import time

import joblib
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)
from xgboost import XGBClassifier

SEED = 20261104
OUT = "experiments/apk_candidate/v020"

data = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz", allow_pickle=True)
X_all = csr_matrix((data["data"], data["indices"], data["indptr"]), shape=data["shape"]).tocsr()
meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
y = meta["y"].astype(np.int64)
years = np.array([str(v)[:4] for v in meta["year_months"]])


def metrics(y_true, prob, thr):
    pred = (prob >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
    return {"n": int(len(y_true)), "pos": int((y_true == 1).sum()), "neg": int((y_true == 0).sum()),
            "accuracy": float(accuracy_score(y_true, pred)),
            "balanced_accuracy": float(balanced_accuracy_score(y_true, pred)),
            "precision": float(precision_score(y_true, pred, zero_division=0)),
            "recall": float(recall_score(y_true, pred, zero_division=0)),
            "f1": float(f1_score(y_true, pred, zero_division=0)),
            "mcc": float(matthews_corrcoef(y_true, pred)),
            "roc_auc": float(roc_auc_score(y_true, prob)),
            "pr_auc": float(average_precision_score(y_true, prob)),
            "brier": float(brier_score_loss(y_true, prob)),
            "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
            "fpr": float(fp / (fp + tn)) if fp + tn else 0.0,
            "fnr": float(fn / (fn + tp)) if fn + tp else 0.0, "threshold": float(thr)}


spC_tr = np.where((years >= "2018") & (years <= "2022"))[0]
spC_va = np.where(years == "2023")[0]
spC_te = np.where(years >= "2024")[0]
Xtr, ytr = X_all[spC_tr], y[spC_tr]
Xv, yv = X_all[spC_va], y[spC_va]
n_pos = int((ytr == 1).sum())
n_neg = int(ytr.size - n_pos)
spw = n_neg / n_pos

t0 = time.time()
model = XGBClassifier(n_estimators=500, max_depth=8, learning_rate=0.05, scale_pos_weight=spw,
                      random_state=SEED, n_jobs=8, verbosity=0, objective="binary:logistic",
                      subsample=0.8, colsample_bytree=0.8, tree_method="hist")
model.fit(Xtr, ytr)
train_time = time.time() - t0

prob_val = model.predict_proba(Xv)[:, 1]
from sklearn.metrics import roc_curve

fpr, tpr, ths = roc_curve(yv, prob_val)


j = tpr - fpr
youden = float(ths[np.argmax(j)])
best_mcc, best_thr = -1.0, 0.5
for t in ths:
    m = matthews_corrcoef(yv, (prob_val >= t).astype(int))
    if m > best_mcc:
        best_mcc, best_thr = m, float(t)
valid = np.where(fpr <= 0.01)[0]
fpr_th = float(ths[valid[np.argmax(tpr[valid])]]) if valid.size else youden
thr_main = best_thr

prob_te = model.predict_proba(X_all[spC_te])[:, 1]
yte = y[spC_te]
yrs_te = years[spC_te]
final = {"B_thresholds": {"youden": youden, "max_mcc": best_thr, "max_mcc_val": best_mcc,
                          "fpr_1pct": fpr_th},
         "val": metrics(yv, prob_val, thr_main), "train_time_s": train_time,
         "train_n": int(Xtr.shape[0]), "train_pos": n_pos,
         "test": metrics(yte, prob_te, thr_main), "per_year_test": {}}
for yr in sorted(set(yrs_te)):
    mm = yrs_te == yr
    final["per_year_test"][str(yr)] = metrics(yte[mm], prob_te[mm], thr_main)
    final["per_year_test"][str(yr)]["fpr1pct_thr"] = metrics(yte[mm], prob_te[mm], fpr_th)

res = json.load(open(f"{OUT}/experiment_results.json"))
evA = res["A"]["trained_on_artifact_v0.1.0"]


def combine(y1, y2):
    tp, fp, fn, tn = y1["tp"] + y2["tp"], y1["fp"] + y2["fp"], y1["fn"] + y2["fn"], y1["tn"] + y2["tn"]
    return {"n": y1["n"] + y2["n"], "pos": y1["pos"] + y2["pos"], "tp": int(tp), "fp": int(fp),
            "fn": int(fn), "tn": int(tn),
            "fpr": float(fp / (fp + tn)), "fnr": float(fn / (fn + tp)),
            "recall": float(tp / (tp + fn)) if tp + fn else 0.0,
            "precision": float(tp / (tp + fp)) if tp + fp else 0.0,
            "mcc": float(matthews_corrcoef([1] * int(tp + fn) + [0] * int(tn + fp),
                                           [1] * int(tp) + [0] * int(fn) + [1] * int(fp) + [0] * int(tn))),
            }


combined_A = combine(evA["per_year_test"]["2024"], evA["per_year_test"]["2025"])
combined_C = combine(final["per_year_test"]["2024"], final["per_year_test"]["2025"])
combined_C["mcc"] = final["test"]["mcc"]

print("=== TARGET SUBSET (2024+2025, n=%d, pos=%d) ===" % (combined_A["n"], combined_A["pos"]))
print("A (v0.1.0) :", {k: round(combined_A[k], 4) for k in ("mcc", "fpr", "recall", "precision")})
print("C (xgb)    :", {k: round(combined_C[k], 4) for k in ("mcc", "fpr", "recall", "precision")})

out = {"expC_xgb_final_metrics": final,
       "combined_target_subset": {"A_v010": combined_A, "C_xgb": combined_C}}
with open(f"{OUT}/final_comparison.json", "w") as f:
    json.dump(out, f, indent=2, default=str)

promote = combined_C["mcc"] > combined_A["mcc"] and combined_C["fpr"] < combined_A["fpr"]
print("promote v0.2.0:", promote)

if promote:
    mpath = "experiments/apk_candidate/apk_candidate_v0.2.0.joblib"
    spath = "experiments/apk_candidate/apk_candidate_v0.2.0.json"
    with open(mpath, "wb") as f:
        pickle.dump(model, f)
    mh = hashlib.sha256(open(mpath, "rb").read()).hexdigest()
    params = {"n_estimators": 500, "max_depth": 8, "learning_rate": 0.05,
              "scale_pos_weight": float(spw), "subsample": 0.8, "colsample_bytree": 0.8,
              "objective": "binary:logistic", "tree_method": "hist", "seed": SEED}
    vh = hashlib.sha256(open("experiments/apk_lamda_parity/sources/vocabulary_selected.txt", "rb").read()).hexdigest()
    sidecar = {
        "model_name": "apk_candidate", "version": "0.2.0", "model_family": "xgboost",
        "feature_count": 4561, "threshold": float(thr_main),
        "threshold_selection": {"method": "max_mcc_on_validation_2023", "mcc_on_val": best_mcc,
                                "youden_thr": youden, "fpr_1pct_thr": fpr_th},
        "target_analyzer": "apk", "supported_formats": ["apk"],
        "input_format": "csr_sparse",
        "missing_semantics": "absent_binary_feature_is_missing(zeros_are_missing)",
        "is_active": False, "experimental": True, "experimental_candidate": True,
        "feature_schema": {"schema_version": "1.0", "features": "feat_0..feat_4560",
                           "vocabulary": "official LAMDA Baseline vocabulary_selected.txt",
                           "vocabulary_sha256": vh,
                           "mapping": "experiments/apk_lamda_parity/sources/feature_mapping.csv",
                           "variance_threshold": 0.001,
                           "note": "binary bow, official LAMDA SmaliFeatures pipeline"},
        "training_data": {
            "source": "LAMDA Baseline lamda_baseline.npz (static APK vectors)",
            "train_years": "2018-2022", "val_year": "2023", "test_years": "2024-2025",
            "train_n": final["train_n"], "train_pos": final["train_pos"],
            "train_neg": final["train_n"] - n_pos,
            "val_n": final["val"]["n"], "val_pos": final["val"]["pos"],
            "test_n": final["test"]["n"], "test_pos": final["test"]["pos"],
            "provenance": "LAMDA static vectors; temporal split; Experiment C of v0.2.0 task"},
        "params": params,
        "metrics_val": final["val"], "metrics_test": final["test"],
        "per_year_test": final["per_year_test"],
        "comparison_v0.1.0_target_subset_2024_2025": {"v0.1.0": combined_A, "v0.2.0": combined_C},
        "limitations": [
            "2025 positives n=23: recall/MCC on 2025 are statistically unreliable",
            "2024-2025 test set has 817 positives total: CI remains wide",
            "Modern-SDK token drift documented in APK_TEMPORAL_DRIFT_ANALYSIS.md",
            "CSR sparse input mandatory; dense input produces constant predictions",
            "Experimental and NOT active; production routing unchanged",
        ],
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seed": SEED,
    }
    with open(spath, "w") as f:
        json.dump(sidecar, f, indent=2)
    sh = hashlib.sha256(open(spath, "rb").read()).hexdigest()
    print("v0.2.0 model sha256:", mh)
    print("v0.2.0 sidecar sha256:", sh)
    out["v020_created"] = {"model_path": mpath, "model_sha256": mh, "sidecar_path": spath,
                           "sidecar_sha256": sh}
    with open(f"{OUT}/final_comparison.json", "w") as f:
        json.dump(out, f, indent=2, default=str)

    reloaded = joblib.load(mpath)
    print("reload_dim_ok:", reloaded.n_features_in_ == 4561)

    def csr_from(indices):
        idx = np.asarray(sorted(indices), dtype=np.int64)
        return csr_matrix((np.ones(idx.size, dtype=np.float32), idx, np.array([0, idx.size])),
                          shape=(1, 4561))

    for name, idxs in [("empty", []), ("single", [0]), ("top", [2283, 3996, 2670, 2908, 857]),
                       ("range", list(range(0, 400)))]:
        p1 = float(model.predict_proba(csr_from(idxs))[:, 1][0])
        p2 = float(reloaded.predict_proba(csr_from(idxs))[:, 1][0])
        print(f"probe {name}: p_orig={p1:.6f} p_reload={p2:.6f} match={abs(p1 - p2) < 1e-12}")

    from pathlib import Path

    from experiments.apk_lamda_parity.extractors.apktool_lamda_extractor import (
        ApktoolLamdaExtractor,
    )

    adapter = ApktoolLamdaExtractor(
        Path("experiments/apk_lamda_parity/sources/feature_mapping.csv"),
        Path("experiments/apk_lamda_parity/sources/SmallCasePScoutPermApiDict.json"),
        Path("experiments/apk_lamda_parity/sources/vocabulary_selected.txt"))
    APK_DIR = Path("E:/Malguard_External/android/lamda_parity/reference_apks")
    probs = []
    health = {"reference_apks": {}, "threshold": thr_main}
    for apk in sorted(APK_DIR.glob("*.apk")):
        r = adapter.extract(apk)
        if not r.extraction_ok:
            health["reference_apks"][apk.name] = {"error": str(r.error_message)}
            print(f"{apk.name}: EXTRACTION FAIL")
            continue
        vec = np.asarray(r.vector, dtype=np.float32).ravel()
        act = np.where(vec != 0)[0]
        csr = csr_matrix((np.ones(act.size, dtype=np.float32), act, np.array([0, act.size])),
                         shape=(1, 4561))
        p = float(reloaded.predict_proba(csr)[:, 1][0])
        health["reference_apks"][apk.name] = {"nnz": int(act.size), "prob": p,
                                              "pred": "MALICIOUS" if p >= thr_main else "BENIGN"}
        probs.append(p)
        print(f"  {apk.name:<22} nnz={act.size:<5} p_mal={p:.6f} "
              f"{'MALICIOUS' if p >= thr_main else 'BENIGN'}")
    health["n_unique_probs"] = len(set(probs))
    health["all_benign"] = all(p < thr_main for p in probs)
    json.dump(health, open(f"{OUT}/v020_health_checks.json", "w"), indent=2)
    print("n_unique reference probs:", len(set(probs)), "all benign:", health["all_benign"])
