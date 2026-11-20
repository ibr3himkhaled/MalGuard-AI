# ruff: noqa: E501, E702, E402  # one-off training script
"""Experiments B and C training + v0.1.0 ExpA test evaluation.

Outputs experiments/apk_candidate/v020/experiment_results.json (+ per-experiment artifacts kept only as intermediates; only final candidate gets saved).
"""
import json
import os
import time

import lightgbm as lgb
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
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
os.makedirs(OUT, exist_ok=True)

data = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz", allow_pickle=True)
X_all = csr_matrix((data["data"], data["indices"], data["indptr"]), shape=data["shape"]).tocsr()
meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
y = meta["y"].astype(np.int64)
years = np.array([str(v)[:4] for v in meta["year_months"]])
hashes = np.array([str(h).lower() for h in meta["hashes"]])

SPLITS = {
    "A": {"train": np.where(years <= "2020")[0], "val": np.where(years == "2021")[0], "test": np.where(years >= "2022")[0]},
    "B": {"train": np.where(years <= "2021")[0], "val": np.where(years == "2022")[0], "test": np.where(years >= "2023")[0]},
    "C": {"train": np.where((years >= "2018") & (years <= "2022"))[0], "val": np.where(years == "2023")[0], "test": np.where(years >= "2024")[0]},
}

def metrics(y_true, prob, thr):
    pred = (prob >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
    return {
        "n": int(len(y_true)), "pos": int((y_true == 1).sum()), "neg": int((y_true == 0).sum()),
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
        "fnr": float(fn / (fn + tp)) if fn + tp else 0.0,
        "prob_mean": float(prob.mean()), "prob_min": float(prob.min()), "prob_max": float(prob.max()),
        "n_unique_prob": int(len(np.unique(np.round(prob, 8)))),
        "threshold": float(thr),
    }

def select_thresholds(y_val, prob_val):
    from sklearn.metrics import roc_curve
    fpr, tpr, ths = roc_curve(y_val, prob_val)
    j = tpr - fpr
    youden = float(ths[np.argmax(j)])
    # max-MCC threshold on val
    best_mcc, best_thr = -1.0, 0.5
    for t in ths:
        p = (prob_val >= t).astype(int)
        m = matthews_corrcoef(y_val, p)
        if m > best_mcc:
            best_mcc, best_thr = m, float(t)
    # FPR<=0.01 constraint: max recall in range
    valid = np.where(fpr <= 0.01)[0]
    if valid.size:
        fpr_th = float(ths[valid[np.argmax(tpr[valid])]])
        fpr_mcc = float(matthews_corrcoef(y_val, (prob_val >= fpr_th).astype(int)))
    else:
        fpr_th, fpr_mcc = youden, matthews_corrcoef(y_val, (prob_val >= youden).astype(int))
    return {"youden": youden, "max_mcc": best_thr, "max_mcc_on_val": best_mcc,
            "fpr_1pct": fpr_th, "fpr_1pct_mcc_on_val": fpr_mcc}

results = {"meta": {"seed": SEED, "feature_count": X_all.shape[1],
                    "note": "csr sparse; zeros=missing semantics preserved"}}

def get_rows(idx):
    return X_all[idx], y[idx]

# ---------- Experiment A reference: evaluate frozen v0.1.0 ----------
import joblib

m01 = joblib.load("experiments/apk_candidate/apk_candidate_v0.1.0.joblib")
th01 = 0.21490493416786194
resA = {"model": "apk_candidate_v0.1.0 (artifact, not retrained)"},
evA = {"test": {}, "per_year_test": {}, "were_train_test_predictable": True}
sp = SPLITS["A"]
Xt, yt = get_rows(sp["test"])
t0 = time.time(); prob_test = m01.predict_proba(Xt)[:, 1]; print(f"A test eval {time.time()-t0:.1f}s")
evA["test"] = metrics(yt, prob_test, th01)
for yr in sorted(set(years[sp["test"]])):
    mm = years[sp["test"]] == yr
    evA["per_year_test"][yr] = {**metrics(yt[mm], prob_test[mm], th01)}
results["A"] = {"experiment": "A (2013-2020 train / 2021 val / 2022-2025 test)",
                "trained_on_artifact_v0.1.0": evA}
print("A test:", {k: round(v, 4) if isinstance(v, float) else v for k, v in evA["test"].items() if k in ("mcc", "fpr", "recall", "roc_auc", "pr_auc")})
for yr, d in evA["per_year_test"].items():
    print(f"  A {yr}: mcc={d['mcc']:.4f} fpr={d['fpr']:.4f} rec={d['recall']:.4f} n={d['n']} pos={d['pos']}")

def train_and_eval(exp_key, models):
    sp = SPLITS[exp_key]
    Xtr, ytr = get_rows(sp["train"]); Xv, yv = get_rows(sp["val"])
    n_pos = int((ytr == 1).sum()); n_neg = int(ytr.size - n_pos)
    spw = n_neg / n_pos
    exp_res = {}
    for name, builder in models.items():
        t0 = time.time()
        model, prob_val = builder(Xtr, ytr, Xv, yv, spw)
        train_t = time.time() - t0
        ths = select_thresholds(yv, prob_val)
        thr_main = ths["max_mcc"]
        ev = {"train_time_s": train_t, "train_n": int(Xtr.shape[0]), "train_pos": n_pos,
              "val_thresholds": ths,
              "val": metrics(yv, prob_val, thr_main)}
        Xte, yte = get_rows(sp["test"])
        prob_te = model.predict_proba(Xte)[:, 1]
        ev["test"] = metrics(yte, prob_te, thr_main)
        ev["per_year_test"] = {}
        yte_years = years[sp["test"]]
        for yr in sorted(set(yte_years)):
            mm = yte_years == yr
            if (yte[mm] == 1).sum() == 0 or (yte[mm] == 0).sum() == 0:
                continue
            ev["per_year_test"][yr] = metrics(yte[mm], prob_te[mm], thr_main)
        ev["param_note"] = builder.__name__
        exp_res[name] = ev
        print(f"[{exp_key}/{name}] train={train_t:.0f}s  val mcc={ev['val']['mcc']:.4f} "
              f"test mcc={ev['test']['mcc']:.4f} fpr={ev['test']['fpr']:.4f}")
        for yr, d in ev["per_year_test"].items():
            print(f"    {yr}: mcc={d['mcc']:.4f} fpr={d['fpr']:.4f} rec={d['recall']:.4f} n={d['n']} pos={d['pos']}")
        with open(f"{OUT}/experiment_results.json", "w") as f:
            json.dump(results, f, indent=2, default=str)
    return exp_res

def xgb_base(Xtr, ytr, Xv, yv, spw):
    model = XGBClassifier(n_estimators=500, max_depth=8, learning_rate=0.05,
                          scale_pos_weight=spw, random_state=SEED, n_jobs=8, verbosity=0,
                          objective="binary:logistic", subsample=0.8, colsample_bytree=0.8,
                          tree_method="hist")
    model.fit(Xtr, ytr)
    return model, model.predict_proba(Xv)[:, 1]

def lgbm_base(Xtr, ytr, Xv, yv, spw):
    model = lgb.LGBMClassifier(n_estimators=500, max_depth=8, learning_rate=0.05,
                               scale_pos_weight=spw, random_state=SEED, n_jobs=8, verbosity=-1,
                               objective="binary", num_leaves=63, min_child_samples=20,
                               subsample=0.8, colsample_bytree=0.8)
    model.fit(Xtr, ytr, eval_set=[(Xv, yv)], eval_metric="auc",
              callbacks=[lgb.early_stopping(50, verbose=False)])
    return model, model.predict_proba(Xv, num_iteration=model.best_iteration_)[:, 1]

def lr_base(Xtr, ytr, Xv, yv, spw):
    model = LogisticRegression(penalty="l2", C=1.0, class_weight={0: 1.0, 1: spw},
                               max_iter=1000, random_state=SEED, solver="saga", n_jobs=1)
    model.fit(Xtr, ytr)
    return model, model.predict_proba(Xv)[:, 1]

# --- Experiment B ---
print("\n===== Experiment B (train 2013-2021 / val 2022 / test 2023-2025) =====")
results["B"] = {"experiment": "B (2013-2021 train / 2022 val / 2023-2025 test)",
                "models": train_and_eval("B", {"xgboost": xgb_base, "lightgbm": lgbm_base})}

# --- Experiment C ---
print("\n===== Experiment C (train 2018-2022 / val 2023 / test 2024-2025) =====")
results["C"] = {"experiment": "C (2018-2022 train / 2023 val / test 2024-2025)",
                "models": train_and_eval("C", {"xgboost": xgb_base, "lightgbm": lgbm_base})}

with open(f"{OUT}/experiment_results.json", "w") as f:
    json.dump(results, f, indent=2, default=str)
print("\nDONE - results saved to", f"{OUT}/experiment_results.json")
