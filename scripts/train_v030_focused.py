# ruff: noqa: E402
"""Focused v0.3.0 training - key experiments only."""
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
from scipy.sparse import csr_matrix, load_npz
from sklearn.metrics import matthews_corrcoef, confusion_matrix, roc_auc_score

# Load LAMDA data
meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
sp = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz")
X = csr_matrix((sp['data'], sp['indices'], sp['indptr']), shape=tuple(sp['shape']))
y = meta['y']
years = np.array([int(str(y)[:4]) for y in meta['year_months']])

# Vocabulary
vocab = []
with open("experiments/apk_lamda_parity/sources/vocabulary_selected.txt") as f:
    vocab = [line.strip() for line in f]

# Splits
train_010 = years <= 2020
val_010 = years == 2021
test_010 = (years >= 2022) & (years <= 2025)

train_020 = (years >= 2018) & (years <= 2022)
val_020 = years == 2023
test_020 = (years >= 2024) & (years <= 2025)

train_new = (years >= 2015) & (years <= 2021)
val_new = years == 2022
test_new = (years >= 2023) & (years <= 2025)

# Problematic features
prob_feats = {}
for name in ["SuspiciousApiList_Landroid/view/KeyEvent.getDeviceId",
             "URLDomainList_www.googleapis.com",
             "SuspiciousApiList_Landroid/app/Activity.getSystemService",
             "URLDomainList_pagead2.googlesyndication.com",
             "URLDomainList_schemas.android.com"]:
    if name in vocab:
        prob_feats[name] = vocab.index(name)
print(f"Problematic features: {prob_feats}")

# Keep mask (remove problematic)
keep_mask = np.ones(X.shape[1], dtype=bool)
keep_mask[list(prob_feats.values())] = False

# Stable features (benign CV < 0.5)
print("Computing feature stability...")
stable_features = []
for idx in range(X.shape[1]):
    ben_rates = []
    for yr in range(2013, 2026):
        mask = (years == yr) & (y == 0)
        if mask.sum() > 100:
            ben_rates.append(X[mask, idx].mean())
    if len(ben_rates) >= 5:
        cv = np.std(ben_rates) / (np.mean(ben_rates) + 1e-6)
        if cv < 0.5:
            stable_features.append(idx)
stable_mask = np.zeros(X.shape[1], dtype=bool)
stable_mask[stable_features] = True
print(f"Stable features: {stable_mask.sum()}")

OUT = Path("experiments/apk_candidate/v030")
OUT.mkdir(parents=True, exist_ok=True)

def eval_model(bst, X_mat, y_true, thr):
    dmat = xgb.DMatrix(X_mat)
    prob = bst.predict(dmat)
    pred = (prob >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
    return {
        'mcc': matthews_corrcoef(y_true, pred),
        'fpr': fp / (fp + tn) if (fp + tn) > 0 else 0,
        'recall': tp / (tp + fn) if (tp + fn) > 0 else 0,
        'precision': tp / (tp + fp) if (tp + fp) > 0 else 0,
        'auc': roc_auc_score(y_true, prob),
        'prob': prob,
        'pred': pred
    }

def find_best_thr(prob, y_true):
    best_mcc = -1
    best_thr = 0.5
    for thr in np.linspace(0.01, 0.99, 99):
        pred = (prob >= thr).astype(int)
        mcc = matthews_corrcoef(y_true, pred)
        if mcc > best_mcc:
            best_mcc = mcc
            best_thr = thr
    return best_thr, best_mcc

results_all = {}

# Base params
base_params = {
    'objective': 'binary:logistic',
    'learning_rate': 0.05,
    'max_depth': 8,
    'subsample': 0.8,
    'colsample_bytree': 0.8,
    'tree_method': 'hist',
    'random_state': 20261107,
    'verbosity': 0,
}

# Experiment configurations
experiments = [
    # (name, train_mask, val_mask, test_mask, feature_mask, extra_params)
    ("A_010_baseline", train_010, val_010, test_010, None, {}),
    ("A_020_baseline", train_020, val_020, test_020, None, {}),
    ("B_010_stable", train_010, val_010, test_010, stable_mask, {}),
    ("B_020_stable", train_020, val_020, test_020, stable_mask, {}),
    ("C_010_remove_prob", train_010, val_010, test_010, keep_mask, {}),
    ("C_020_remove_prob", train_020, val_020, test_020, keep_mask, {}),
    ("D_010_reg", train_010, val_010, test_010, None, {'reg_lambda': 1.0, 'reg_alpha': 0.5, 'max_depth': 6}),
    ("D_020_reg", train_020, val_020, test_020, None, {'reg_lambda': 1.0, 'reg_alpha': 0.5, 'max_depth': 6}),
]

for name, tr_mask, val_mask, te_mask, feat_mask, extra in experiments:
    print(f"\n=== {name} ===")
    n_pos = y[tr_mask].sum()
    n_neg = tr_mask.sum() - n_pos
    spw = n_neg / n_pos
    
    params = base_params.copy()
    params['scale_pos_weight'] = spw
    params.update(extra)
    
    if feat_mask is not None:
        X_tr = X[tr_mask][:, feat_mask]
        X_val = X[val_mask][:, feat_mask]
        X_te = X[te_mask][:, feat_mask]
    else:
        X_tr = X[tr_mask]
        X_val = X[val_mask]
        X_te = X[te_mask]
    
    dtrain = xgb.DMatrix(X_tr, label=y[tr_mask])
    dval = xgb.DMatrix(X_val, label=y[val_mask])
    dtest = xgb.DMatrix(X_te, label=y[te_mask])
    
    t0 = time.time()
    bst = xgb.train(params, dtrain, num_boost_round=500,
                    evals=[(dtrain, 'train'), (dval, 'val')],
                    early_stopping_rounds=50, verbose_eval=False)
    print(f"  Trained in {time.time()-t0:.1f}s, best_iter={bst.best_iteration}")
    
    # Find best threshold on validation
    prob_val = bst.predict(dval)
    best_thr, best_mcc = find_best_thr(prob_val, y[val_mask])
    print(f"  Best threshold: {best_thr:.4f}, Val MCC: {best_mcc:.4f}")
    
    # Evaluate on test
    res_te = eval_model(bst, X_te, y[te_mask], best_thr)
    print(f"  Test: MCC={res_te['mcc']:.4f}, FPR={res_te['fpr']:.4f}, Recall={res_te['recall']:.4f}, Prec={res_te['precision']:.4f}, AUC={res_te['auc']:.4f}")
    
    # Per-year test
    for yr in range(2022, 2026):
        mask = (years[te_mask] == yr)
        if mask.sum() > 10:
            res_yr = eval_model(bst, X_te[mask], y[te_mask][mask], best_thr)
            print(f"  {yr}: MCC={res_yr['mcc']:.4f}, FPR={res_yr['fpr']:.4f}, n={mask.sum()}, pos={y[te_mask][mask].sum()}")
    
    # Save model
    model_path = OUT / f"{name}.joblib"
    joblib.dump(bst, model_path)
    
    # Save sidecar
    sidecar = {
        'version': '0.3.0-experimental',
        'experiment': name,
        'is_active': False,
        'experimental': True,
        'threshold': float(best_thr),
        'train_years': sorted(set(years[tr_mask])),
        'val_years': sorted(set(years[val_mask])),
        'test_years': sorted(set(years[te_mask])),
        'n_features': int(X_tr.shape[1]),
        'feature_mask': feat_mask.tolist() if feat_mask is not None else None,
        'removed_features': [vocab[i] for i in np.where(~feat_mask)[0]] if feat_mask is not None else [],
        'scale_pos_weight': float(spw),
        'params': params,
        'val_mcc': float(best_mcc),
        'val_threshold': float(best_thr),
        'test_metrics': {k: float(v) if isinstance(v, (np.floating, float)) else v for k, v in res_te.items() if k != 'prob' and k != 'pred'},
        'per_year_test': {yr: {k: float(v) if isinstance(v, (np.floating, float)) else v for k, v in eval_model(bst, X_te[(years[te_mask]==yr)], y[te_mask][(years[te_mask]==yr)], best_thr).items() if k != 'prob' and k != 'pred'} 
                          for yr in range(2022, 2026) if (years[te_mask]==yr).sum() > 10}
    }
    with open(OUT / f"{name}.json", 'w') as f:
        json.dump(sidecar, f, indent=2)
    
    results_all[name] = {'bst': bst, 'thr': best_thr, 'metrics': res_te, 'sidecar': sidecar}

# Now evaluate on F-Droid
print("\n\n=== F-DROID EVALUATION ===")
X_fdroid = load_npz("experiments/apk_candidate/external_validation/features/fdroid_features.npz")
preds_fdroid = pd.read_csv("experiments/apk_candidate/external_validation/results/per_sample_predictions.csv")

for name in results_all:
    bst = results_all[name]['bst']
    thr = results_all[name]['thr']
    sidecar = results_all[name]['sidecar']
    feat_mask = sidecar['feature_mask']
    
    if feat_mask is not None:
        X_fd = X_fdroid[:, feat_mask]
    else:
        X_fd = X_fdroid
    
    dmat = xgb.DMatrix(X_fd)
    prob = bst.predict(dmat)
    pred = (prob >= thr).astype(int)
    fp = pred.sum()
    fpr = fp / len(pred)
    print(f"  {name}: FP={fp}/250 ({fpr:.2%}), mean_prob={prob.mean():.4f}")

# Save summary
with open(OUT / "experiment_summary.json", 'w') as f:
    summary = {}
    for name, r in results_all.items():
        summary[name] = {k: float(v) if isinstance(v, (np.floating, float)) else v for k, v in r['metrics'].items() if k != 'prob' and k != 'pred'}
        summary[name]['threshold'] = float(r['thr'])
        summary[name]['fdroid_fp'] = int((r['bst'].predict(xgb.DMatrix(X_fdroid[:, r['sidecar']['feature_mask']] if r['sidecar']['feature_mask'] else X_fdroid)) >= r['thr']).sum())
    json.dump(summary, f, indent=2)

print("\n=== SUMMARY ===")
for name, r in results_all.items():
    print(f"  {name}: Test MCC={r['metrics']['mcc']:.4f}, FPR={r['metrics']['fpr']:.4f}, F-Droid FP={summary[name]['fdroid_fp']}/250")