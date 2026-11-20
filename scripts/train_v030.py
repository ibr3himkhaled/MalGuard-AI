# ruff: noqa: E402
"""Train v0.3.0 candidates with temporal robustness fixes."""
import json
import time
from pathlib import Path

import joblib
import numpy as np
import xgboost as xgb
from scipy.sparse import csr_matrix
from sklearn.metrics import matthews_corrcoef, confusion_matrix, roc_auc_score

# Load LAMDA data
meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
sp = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz")
X = csr_matrix((sp['data'], sp['indices'], sp['indptr']), shape=tuple(sp['shape']))
y = meta['y']
years = np.array([int(str(y)[:4]) for y in meta['year_months']])

print(f"Full data: {X.shape}, malware={y.sum()}, benign={len(y)-y.sum()}")

# Split: train 2013-2020, val 2021, test 2022-2025 (same as v0.1.0 reference)
# But we'll also test the v0.2.0 split: train 2018-2022, val 2023
# And our new proposed splits

# Chronological splits
train_mask_010 = years <= 2020
val_mask_010 = years == 2021
test_mask_010 = (years >= 2022) & (years <= 2025)

train_mask_020 = (years >= 2018) & (years <= 2022)
val_mask_020 = years == 2023
test_mask_020 = (years >= 2024) & (years <= 2025)

# New proposed: train 2015-2021, val 2022, test 2023-2025 (more recent but with stability)
train_mask_new = (years >= 2015) & (years <= 2021)
val_mask_new = years == 2022
test_mask_new = (years >= 2023) & (years <= 2025)

# Also: train 2016-2021, val 2022, test 2023-2025
train_mask_new2 = (years >= 2016) & (years <= 2021)
val_mask_new2 = years == 2022
test_mask_new2 = (years >= 2023) & (years <= 2025)

print(f"\nSplit 010 (ref): train={train_mask_010.sum()}, val={val_mask_010.sum()}, test={test_mask_010.sum()}")
print(f"Split 020: train={train_mask_020.sum()}, val={val_mask_020.sum()}, test={test_mask_020.sum()}")
print(f"Split new: train={train_mask_new.sum()}, val={val_mask_new.sum()}, test={test_mask_new.sum()}")
print(f"Split new2: train={train_mask_new2.sum()}, val={val_mask_new2.sum()}, test={test_mask_new2.sum()}")

# Class balance
for name, mask in [("010", train_mask_010), ("020", train_mask_020), ("new", train_mask_new), ("new2", train_mask_new2)]:
    n = mask.sum()
    mal = y[mask].sum()
    print(f"  {name} train: n={n}, mal={mal} ({mal/n:.2%})")

# Feature stability analysis: identify features with stable mal/ben ratio across years
vocab = []
with open("experiments/apk_lamda_parity/sources/vocabulary_selected.txt") as f:
    vocab = [line.strip() for line in f]

print("\n=== Feature stability analysis ===")
# Compute activation rate by year and class
stable_features = []
unstable_features = []

for idx in range(X.shape[1]):
    # Overall activation
    overall_mal = X[y==1, idx].mean()
    overall_ben = X[y==0, idx].mean()
    if overall_mal == 0 and overall_ben == 0:
        continue
    
    # Yearly activation for benign (malware too sparse in later years)
    ben_rates = []
    for yr in range(2013, 2026):
        mask = (years == yr) & (y == 0)
        if mask.sum() > 100:
            ben_rates.append(X[mask, idx].mean())
    
    if len(ben_rates) >= 5:
        cv = np.std(ben_rates) / (np.mean(ben_rates) + 1e-6)
        if cv < 0.5:  # Coefficient of variation < 50%
            stable_features.append(idx)
        else:
            unstable_features.append(idx)

print(f"Stable features (benign CV<0.5): {len(stable_features)}")
print(f"Unstable features: {len(unstable_features)}")

# Check key problematic features
for feat_name in ["SuspiciousApiList_Landroid/view/KeyEvent.getDeviceId", 
                  "URLDomainList_www.googleapis.com",
                  "SuspiciousApiList_Landroid/app/Activity.getSystemService"]:
    idx = vocab.index(feat_name)
    ben_rates = []
    for yr in range(2013, 2026):
        mask = (years == yr) & (y == 0)
        if mask.sum() > 100:
            ben_rates.append(X[mask, idx].mean())
    cv = np.std(ben_rates) / (np.mean(ben_rates) + 1e-6)
    print(f"  {feat_name}: ben_rates={ben_rates}, CV={cv:.2f} -> {'STABLE' if cv < 0.5 else 'UNSTABLE'}")

# Now train experiments
OUT = Path("experiments/apk_candidate/v030")
OUT.mkdir(parents=True, exist_ok=True)

def train_and_eval(name, train_mask, val_mask, test_mask, params, feature_mask=None):
    """Train XGBoost and evaluate."""
    if feature_mask is not None:
        X_tr = X[train_mask][:, feature_mask]
        X_val = X[val_mask][:, feature_mask]
        X_test = X[test_mask][:, feature_mask]
    else:
        X_tr = X[train_mask]
        X_val = X[val_mask]
        X_test = X[test_mask]
    
    y_tr = y[train_mask]
    y_val = y[val_mask]
    y_test = y[test_mask]
    
    dtrain = xgb.DMatrix(X_tr, label=y_tr)
    dval = xgb.DMatrix(X_val, label=y_val)
    dtest = xgb.DMatrix(X_test, label=y_test)
    
    # Train
    evals = [(dtrain, 'train'), (dval, 'val')]
    bst = xgb.train(params, dtrain, num_boost_round=params.get('n_estimators', 500),
                    evals=evals, early_stopping_rounds=50, verbose_eval=False)
    
    # Evaluate
    results = {}
    for split_name, dmat, y_true in [("train", dtrain, y_tr), ("val", dval, y_val), ("test", dtest, y_test)]:
        prob = bst.predict(dmat)
        # Find best threshold on val
        if split_name == "val":
            # Sweep thresholds
            best_mcc = -1
            best_thr = 0.5
            for thr in np.linspace(0.01, 0.99, 99):
                pred = (prob >= thr).astype(int)
                mcc = matthews_corrcoef(y_true, pred)
                if mcc > best_mcc:
                    best_mcc = mcc
                    best_thr = thr
            results['best_threshold'] = best_thr
            results['val_mcc'] = best_mcc
        pred = (prob >= results.get('best_threshold', 0.5)).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
        mcc = matthews_corrcoef(y_true, pred)
        results[f'{split_name}_mcc'] = mcc
        results[f'{split_name}_fpr'] = fp / (fp + tn) if (fp + tn) > 0 else 0
        results[f'{split_name}_recall'] = tp / (tp + fn) if (tp + fn) > 0 else 0
        results[f'{split_name}_precision'] = tp / (tp + fp) if (tp + fp) > 0 else 0
        results[f'{split_name}_auc'] = roc_auc_score(y_true, prob)
    
    # Per-year test metrics
    for yr in range(2022, 2026):
        mask = (years[test_mask] == yr)
        if mask.sum() > 10:
            prob_yr = prob[mask]
            y_yr = y_test[mask]
            pred_yr = (prob_yr >= results.get('best_threshold', 0.5)).astype(int)
            tn, fp, fn, tp = confusion_matrix(y_yr, pred_yr).ravel()
            mcc = matthews_corrcoef(y_yr, pred_yr)
            results[f'test_{yr}_mcc'] = mcc
            results[f'test_{yr}_fpr'] = fp / (fp + tn) if (fp + tn) > 0 else 0
            results[f'test_{yr}_recall'] = tp / (tp + fn) if (tp + fn) > 0 else 0
    
    return bst, results, results.get('best_threshold', 0.5)

# Base parameters (from v0.1.0/v0.2.0)
base_params = {
    'objective': 'binary:logistic',
    'learning_rate': 0.05,
    'max_depth': 8,
    'subsample': 0.8,
    'colsample_bytree': 0.8,
    'scale_pos_weight': 1.0,  # Will compute per split
    'tree_method': 'hist',
    'random_state': 20261107,
    'n_estimators': 500,
    'verbosity': 0,
}

# Experiment A: Regularized XGBoost (same split as v0.1.0)
print("\n=== Experiment A: Regularized XGBoost (010 split) ===")
for reg in [('L2', {'reg_lambda': 1.0}), ('L1', {'reg_alpha': 1.0}), ('L1L2', {'reg_alpha': 0.5, 'reg_lambda': 0.5}), ('Deeper', {'max_depth': 6, 'min_child_weight': 5})]:
    params = base_params.copy()
    params.update(reg[1])
    # Compute scale_pos_weight
    n_pos = y[train_mask_010].sum()
    n_neg = train_mask_010.sum() - n_pos
    params['scale_pos_weight'] = n_neg / n_pos
    print(f"\n  {reg[0]}: scale_pos_weight={params['scale_pos_weight']:.3f}")
    bst, res, thr = train_and_eval(f"A_{reg[0]}", train_mask_010, val_mask_010, test_mask_010, params)
    print(f"    val_mcc={res['val_mcc']:.4f}, val_fpr={res['val_fpr']:.4f}, test_mcc={res['test_mcc']:.4f}, test_fpr={res['test_fpr']:.4f}")
    for yr in range(2022, 2026):
        print(f"    {yr}: mcc={res.get(f'test_{yr}_mcc', 'N/A'):.4f}, fpr={res.get(f'test_{yr}_fpr', 'N/A'):.4f}")

# Experiment B: Feature stability filtering (remove unstable features)
print("\n=== Experiment B: Stable features only ===")
stable_mask = np.zeros(X.shape[1], dtype=bool)
stable_mask[stable_features] = True
print(f"Using {stable_mask.sum()} stable features")

for split_name, train_mask, val_mask, test_mask in [
    ("010", train_mask_010, val_mask_010, test_mask_010),
    ("020", train_mask_020, val_mask_020, test_mask_020),
    ("new", train_mask_new, val_mask_new, test_mask_new),
]:
    params = base_params.copy()
    n_pos = y[train_mask].sum()
    n_neg = train_mask.sum() - n_pos
    params['scale_pos_weight'] = n_neg / n_pos
    print(f"\n  Split {split_name}: scale_pos_weight={params['scale_pos_weight']:.3f}")
    bst, res, thr = train_and_eval(f"B_{split_name}", train_mask, val_mask, test_mask, params, feature_mask=stable_mask)
    print(f"    val_mcc={res['val_mcc']:.4f}, val_fpr={res['val_fpr']:.4f}, test_mcc={res['test_mcc']:.4f}, test_fpr={res['test_fpr']:.4f}")
    for yr in range(2022, 2026):
        print(f"    {yr}: mcc={res.get(f'test_{yr}_mcc', 'N/A'):.4f}, fpr={res.get(f'test_{yr}_fpr', 'N/A'):.4f}")

# Experiment C: Temporal reweighting
print("\n=== Experiment C: Temporal sample weighting ===")
# Weight recent samples more heavily
for split_name, train_mask, val_mask, test_mask in [
    ("010", train_mask_010, val_mask_010, test_mask_010),
    ("new", train_mask_new, val_mask_new, test_mask_new),
]:
    # Weight by year: more recent = higher weight
    train_years = years[train_mask]
    weights = np.ones(len(train_years))
    for i, yr in enumerate(train_years):
        if yr >= 2018:
            weights[i] = 2.0
        elif yr >= 2015:
            weights[i] = 1.5
    print(f"  Split {split_name}: weights mean={weights.mean():.2f}")
    
    params = base_params.copy()
    n_pos = y[train_mask].sum()
    n_neg = train_mask.sum() - n_pos
    params['scale_pos_weight'] = n_neg / n_pos
    
    X_tr = X[train_mask]
    y_tr = y[train_mask]
    dtrain = xgb.DMatrix(X_tr, label=y_tr, weight=weights)
    dval = xgb.DMatrix(X[val_mask], label=y[val_mask])
    dtest = xgb.DMatrix(X[test_mask], label=y[test_mask])
    
    evals = [(dtrain, 'train'), (dval, 'val')]
    bst = xgb.train(params, dtrain, num_boost_round=500, evals=evals, early_stopping_rounds=50, verbose_eval=False)
    
    # Evaluate
    prob = bst.predict(dval)
    best_mcc = -1
    best_thr = 0.5
    for thr in np.linspace(0.01, 0.99, 99):
        pred = (prob >= thr).astype(int)
        mcc = matthews_corrcoef(y[val_mask], pred)
        if mcc > best_mcc:
            best_mcc = mcc
            best_thr = thr
    
    prob_test = bst.predict(dtest)
    pred_test = (prob_test >= best_thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y[test_mask], pred_test).ravel()
    mcc = matthews_corrcoef(y[test_mask], pred_test)
    print(f"    val_mcc={best_mcc:.4f}, test_mcc={mcc:.4f}, test_fpr={fp/(fp+tn):.4f}")
    for yr in range(2022, 2026):
        mask = (years[test_mask] == yr)
        if mask.sum() > 10:
            prob_yr = prob_test[mask]
            y_yr = y[test_mask][mask]
            pred_yr = (prob_yr >= best_thr).astype(int)
            tn, fp, fn, tp = confusion_matrix(y_yr, pred_yr).ravel()
            mcc = matthews_corrcoef(y_yr, pred_yr)
            print(f"    {yr}: mcc={mcc:.4f}, fpr={fp/(fp+tn):.4f}")

# Experiment D: Remove problematic features (f3102, f4415, f3074)
print("\n=== Experiment D: Remove top FP-contributing features ===")
problem_feats = set()
for feat_name in ["SuspiciousApiList_Landroid/view/KeyEvent.getDeviceId",
                  "URLDomainList_www.googleapis.com",
                  "SuspiciousApiList_Landroid/app/Activity.getSystemService",
                  "URLDomainList_pagead2.googlesyndication.com",
                  "URLDomainList_schemas.android.com"]:
    if feat_name in vocab:
        problem_feats.add(vocab.index(feat_name))
print(f"Removing {len(problem_feats)} problematic features: {[vocab[i] for i in problem_feats]}")

keep_mask = np.ones(X.shape[1], dtype=bool)
keep_mask[list(problem_feats)] = False
print(f"Keeping {keep_mask.sum()} features")

for split_name, train_mask, val_mask, test_mask in [
    ("010", train_mask_010, val_mask_010, test_mask_010),
    ("020", train_mask_020, val_mask_020, test_mask_020),
    ("new", train_mask_new, val_mask_new, test_mask_new),
    ("new2", train_mask_new2, val_mask_new2, test_mask_new2),
]:
    params = base_params.copy()
    n_pos = y[train_mask].sum()
    n_neg = train_mask.sum() - n_pos
    params['scale_pos_weight'] = n_neg / n_pos
    print(f"\n  Split {split_name}: scale_pos_weight={params['scale_pos_weight']:.3f}")
    bst, res, thr = train_and_eval(f"D_{split_name}", train_mask, val_mask, test_mask, params, feature_mask=keep_mask)
    print(f"    val_mcc={res['val_mcc']:.4f}, val_fpr={res['val_fpr']:.4f}, test_mcc={res['test_mcc']:.4f}, test_fpr={res['test_fpr']:.4f}")
    for yr in range(2022, 2026):
        print(f"    {yr}: mcc={res.get(f'test_{yr}_mcc', 'N/A'):.4f}, fpr={res.get(f'test_{yr}_fpr', 'N/A'):.4f}")

# Save best candidate
print("\n=== Saving best candidate ===")
# Based on results, we'll select the best configuration
# For now, let's train the D_new2 configuration as v0.3.0 candidate
print("Training final v0.3.0 candidate...")

# We'll need to evaluate on F-Droid too
# But first, let's save the model and sidecar