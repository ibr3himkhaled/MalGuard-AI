# ruff: noqa: E402
"""Ultra-focused v0.3.0 training - single best candidate."""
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

# Problematic features to remove
prob_feats = {}
for name in ["SuspiciousApiList_Landroid/view/KeyEvent.getDeviceId",
             "URLDomainList_www.googleapis.com",
             "SuspiciousApiList_Landroid/app/Activity.getSystemService",
             "URLDomainList_pagead2.googlesyndication.com",
             "URLDomainList_schemas.android.com"]:
    if name in vocab:
        prob_feats[name] = vocab.index(name)
print(f"Removing {len(prob_feats)} problematic features")

keep_mask = np.ones(X.shape[1], dtype=bool)
keep_mask[list(prob_feats.values())] = False

# Split: Use v0.1.0 split but with problematic features removed
train_mask = years <= 2020
val_mask = years == 2021
test_mask = (years >= 2022) & (years <= 2025)

print(f"Train: {train_mask.sum()}, Val: {val_mask.sum()}, Test: {test_mask.sum()}")

# Base params
params = {
    'objective': 'binary:logistic',
    'learning_rate': 0.05,
    'max_depth': 8,
    'subsample': 0.8,
    'colsample_bytree': 0.8,
    'tree_method': 'hist',
    'random_state': 20261107,
    'verbosity': 0,
}

n_pos = y[train_mask].sum()
n_neg = train_mask.sum() - n_pos
params['scale_pos_weight'] = n_neg / n_pos
print(f"scale_pos_weight: {params['scale_pos_weight']:.3f}")

# Prepare data
X_tr = X[train_mask][:, keep_mask]
X_val = X[val_mask][:, keep_mask]
X_te = X[test_mask][:, keep_mask]
y_tr = y[train_mask]
y_val = y[val_mask]
y_te = y[test_mask]

print(f"Feature dim: {X_tr.shape[1]}")

dtrain = xgb.DMatrix(X_tr, label=y_tr)
dval = xgb.DMatrix(X_val, label=y_val)
dtest = xgb.DMatrix(X_te, label=y_te)

# Train
t0 = time.time()
bst = xgb.train(params, dtrain, num_boost_round=500,
                evals=[(dtrain, 'train'), (dval, 'val')],
                early_stopping_rounds=50, verbose_eval=50)
print(f"Trained in {time.time()-t0:.1f}s, best_iter={bst.best_iteration}")

# Find best threshold on validation
prob_val = bst.predict(dval)
best_mcc = -1
best_thr = 0.5
for thr in np.linspace(0.01, 0.99, 99):
    pred = (prob_val >= thr).astype(int)
    mcc = matthews_corrcoef(y_val, pred)
    if mcc > best_mcc:
        best_mcc = mcc
        best_thr = thr

print(f"Best threshold: {best_thr:.4f}, Val MCC: {best_mcc:.4f}")

# Evaluate on test
prob_te = bst.predict(dtest)
pred_te = (prob_te >= best_thr).astype(int)
tn, fp, fn, tp = confusion_matrix(y_te, pred_te).ravel()
mcc_te = matthews_corrcoef(y_te, pred_te)
fpr_te = fp / (fp + tn) if (fp + tn) > 0 else 0
recall_te = tp / (tp + fn) if (tp + fn) > 0 else 0
prec_te = tp / (tp + fp) if (tp + fp) > 0 else 0
auc_te = roc_auc_score(y_te, prob_te)

print(f"\nTest: MCC={mcc_te:.4f}, FPR={fpr_te:.4f}, Recall={recall_te:.4f}, Prec={prec_te:.4f}, AUC={auc_te:.4f}")

# Per-year test
for yr in range(2022, 2026):
    mask = (years[test_mask] == yr)
    if mask.sum() > 10:
        prob_yr = prob_te[mask]
        y_yr = y_te[mask]
        pred_yr = (prob_yr >= best_thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_yr, pred_yr).ravel()
        mcc = matthews_corrcoef(y_yr, pred_yr)
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        print(f"  {yr}: n={mask.sum()}, pos={y_yr.sum()}, MCC={mcc:.4f}, FPR={fpr:.4f}, Recall={recall:.4f}")

# F-Droid evaluation
print("\n=== F-DROID EVALUATION ===")
X_fd = load_npz("experiments/apk_candidate/external_validation/features/fdroid_features.npz")
X_fd = X_fd[:, keep_mask]
prob_fd = bst.predict(xgb.DMatrix(X_fd))
pred_fd = (prob_fd >= best_thr).astype(int)
fp_fd = pred_fd.sum()
print(f"F-Droid: FP={fp_fd}/250 ({fp_fd/250:.2%}), mean_prob={prob_fd.mean():.4f}")

# Save model and sidecar
OUT = Path("experiments/apk_candidate/v030")
OUT.mkdir(parents=True, exist_ok=True)

model_path = OUT / "apk_candidate_v0.3.0.joblib"
joblib.dump(bst, model_path)

sidecar = {
    'version': '0.3.0',
    'is_active': False,
    'experimental': True,
    'threshold': float(best_thr),
    'train_years': sorted(set(years[train_mask])),
    'val_years': sorted(set(years[val_mask])),
    'test_years': sorted(set(years[test_mask])),
    'n_features': int(X_tr.shape[1]),
    'original_n_features': 4561,
    'removed_features': [vocab[i] for i in np.where(~keep_mask)[0]],
    'scale_pos_weight': float(params['scale_pos_weight']),
    'params': params,
    'val_mcc': float(best_mcc),
    'test_metrics': {
        'mcc': float(mcc_te),
        'fpr': float(fpr_te),
        'recall': float(recall_te),
        'precision': float(prec_te),
        'auc': float(auc_te)
    },
    'per_year_test': {},
    'fdroid_fpr': float(fp_fd / 250),
    'model_sha256': None,  # Will fill after save
    'sidecar_sha256': None,
}

for yr in range(2022, 2026):
    mask = (years[test_mask] == yr)
    if mask.sum() > 10:
        prob_yr = prob_te[mask]
        y_yr = y_te[mask]
        pred_yr = (prob_yr >= best_thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_yr, pred_yr).ravel()
        mcc = matthews_corrcoef(y_yr, pred_yr)
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        sidecar['per_year_test'][str(yr)] = {
            'n': int(mask.sum()),
            'pos': int(y_yr.sum()),
            'mcc': float(mcc),
            'fpr': float(fpr),
            'recall': float(recall)
        }

import hashlib

def convert(obj):
    if isinstance(obj, (np.integer, np.int64, np.int32)):
        return int(obj)
    if isinstance(obj, (np.floating, np.float64, np.float32)):
        return float(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    if isinstance(obj, dict):
        return {k: convert(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [convert(v) for v in obj]
    return obj

sidecar = convert(sidecar)
sidecar['model_sha256'] = hashlib.sha256(model_path.read_bytes()).hexdigest()
with open(OUT / "apk_candidate_v0.3.0.json", 'w') as f:
    json.dump(sidecar, f, indent=2)
sidecar['sidecar_sha256'] = hashlib.sha256((OUT / "apk_candidate_v0.3.0.json").read_bytes()).hexdigest()
with open(OUT / "apk_candidate_v0.3.0.json", 'w') as f:
    json.dump(sidecar, f, indent=2)

print(f"\nSaved v0.3.0 to {OUT}")
print(f"Model SHA256: {sidecar['model_sha256']}")
print(f"Sidecar SHA256: {sidecar['sidecar_sha256']}")