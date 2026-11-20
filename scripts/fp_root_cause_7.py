# ruff: noqa: E402
"""Counterfactual/ablation experiments on frozen feature matrix."""
import joblib
import numpy as np
import pandas as pd
from scipy.sparse import load_npz, csr_matrix
import xgboost as xgb
from pathlib import Path

OUT = Path("experiments/apk_candidate/external_validation")
X = load_npz(OUT / "features/fdroid_features.npz")
preds = pd.read_csv(OUT / "results/fp_groups.csv")

m1 = joblib.load("experiments/apk_candidate/apk_candidate_v0.1.0.joblib")
m2 = joblib.load("experiments/apk_candidate/apk_candidate_v0.2.0.joblib")
thr1 = 0.21490493416786194
thr2 = 0.22638675570487996

b1 = m1.get_booster()
b2 = m2.get_booster()

# Vocabulary
vocab = []
with open("experiments/apk_lamda_parity/sources/vocabulary_selected.txt") as f:
    vocab = [line.strip() for line in f]

# Key feature indices
key_feats = {
    'f3102': vocab.index("SuspiciousApiList_Landroid/view/KeyEvent.getDeviceId"),
    'f3975': vocab.index("URLDomainList_pagead2.googlesyndication.com"),
    'f4415': vocab.index("URLDomainList_www.googleapis.com"),
    'f4087': vocab.index("URLDomainList_schemas.android.com"),
    'f3082': vocab.index("SuspiciousApiList_Landroid/content/pm/PackageManager.getPackageInfo"),
    'f3086': vocab.index("SuspiciousApiList_Landroid/os/Environment.getExternalStorageDirectory"),
    'f3080': vocab.index("SuspiciousApiList_Landroid/content/Context.getSystemService"),
    'f3074': vocab.index("SuspiciousApiList_Landroid/app/Activity.getSystemService"),
    'f488': vocab.index("ActivityList_com.google.android.gms.common.api.GoogleApiActivity"),
    'f2646': vocab.index("RestrictedApiList_android.support.v4.view.accessibility.AccessibilityNodeProviderCompat.performAction"),
}

# AndroidX features
androidx_feats = [i for i, v in enumerate(vocab) if v.startswith('androidx')]
# com.google features
google_feats = [i for i, v in enumerate(vocab) if v.startswith('com.google')]
# AdMob features
admob_feats = [i for i, v in enumerate(vocab) if 'admob' in v.lower() or 'ad' in v.lower() and 'mob' in v.lower()]
# All modern SDK-ish features
modern_feats = list(set(androidx_feats + google_feats + admob_feats))
print(f"AndroidX: {len(androidx_feats)}, Google: {len(google_feats)}, AdMob: {len(admob_feats)}, Combined: {len(modern_feats)}")

def eval_model(booster, threshold, X_mod, name):
    dtest = xgb.DMatrix(X_mod)
    margin = booster.predict(dtest, output_margin=True)
    prob = 1 / (1 + np.exp(-margin))
    pred = (prob >= threshold).astype(int)
    fp = pred.sum()
    print(f"  {name}: FP={fp}/250 ({fp/250:.2%}), mean_prob={prob.mean():.4f}")
    return fp, pred, prob

# Baseline
print("=== BASELINE ===")
eval_model(b2, thr2, X, "v0.2.0 baseline")
eval_model(b1, thr1, X, "v0.1.0 baseline")

# Experiment 1: Remove individual high-impact features
print("\n=== EXPERIMENT 1: Remove individual features ===")
for fname, fidx in key_feats.items():
    X_mod = X.copy()
    X_mod[:, fidx] = 0
    eval_model(b2, thr2, X_mod, f"v0.2.0 -{fname}")

# Experiment 2: Remove top contributing feature (f3102)
print("\n=== EXPERIMENT 2: Remove f3102 (KeyEvent.getDeviceId) ===")
X_mod = X.copy()
X_mod[:, key_feats['f3102']] = 0
fp, pred, prob = eval_model(b2, thr2, X_mod, "v0.2.0 -f3102")
# Check which FPs remain
fp_mask = pred == 1
print(f"  Remaining FP packages: {preds[fp_mask]['package'].tolist()[:10]}")

# Experiment 3: Suppress AndroidX
print("\n=== EXPERIMENT 3: Suppress AndroidX features ===")
if androidx_feats:
    X_mod = X.copy()
    X_mod[:, androidx_feats] = 0
    eval_model(b2, thr2, X_mod, "v0.2.0 -AndroidX")
    eval_model(b1, thr1, X_mod, "v0.1.0 -AndroidX")
else:
    print("  No AndroidX features found")

# Experiment 4: Suppress com.google
print("\n=== EXPERIMENT 4: Suppress com.google features ===")
if google_feats:
    X_mod = X.copy()
    X_mod[:, google_feats] = 0
    eval_model(b2, thr2, X_mod, "v0.2.0 -Google")
    eval_model(b1, thr1, X_mod, "v0.1.0 -Google")
else:
    print("  No com.google features found")

# Experiment 5: Suppress AdMob
print("\n=== EXPERIMENT 5: Suppress AdMob features ===")
if admob_feats:
    X_mod = X.copy()
    X_mod[:, admob_feats] = 0
    eval_model(b2, thr2, X_mod, "v0.2.0 -AdMob")
    eval_model(b1, thr1, X_mod, "v0.1.0 -AdMob")
else:
    print("  No AdMob features found")

# Experiment 6: Suppress all modern SDK features
print("\n=== EXPERIMENT 6: Suppress all modern SDK features ===")
if modern_feats:
    X_mod = X.copy()
    X_mod[:, modern_feats] = 0
    fp, pred, prob = eval_model(b2, thr2, X_mod, "v0.2.0 -ModernSDK")
    eval_model(b1, thr1, X_mod, "v0.1.0 -ModernSDK")
    fp_mask = pred == 1
    print(f"  Remaining FP packages: {preds[fp_mask]['package'].tolist()[:10]}")

# Experiment 7: Convert sparse zeros to explicit zeros for key features
print("\n=== EXPERIMENT 7: Explicit zeros for f3102 (missing->0) ===")
# This is tricky - we need to make the feature explicitly present with value 0
# In CSR, this means adding explicit zeros
X_mod = X.toarray()
X_mod[:, key_feats['f3102']] = 0  # explicit zero
X_mod_sparse = csr_matrix(X_mod)
fp, pred, prob = eval_model(b2, thr2, X_mod_sparse, "v0.2.0 f3102_explicit0")
eval_model(b1, thr1, X_mod_sparse, "v0.1.0 f3102_explicit0")

# Experiment 8: Explicit zeros for ALL missing features (dense)
print("\n=== EXPERIMENT 8: Full dense matrix (all explicit zeros) ===")
X_dense = X.toarray()
X_dense_sparse = csr_matrix(X_dense)
fp, pred, prob = eval_model(b2, thr2, X_dense_sparse, "v0.2.0 dense")
eval_model(b1, thr1, X_dense_sparse, "v0.1.0 dense")

# Experiment 9: What if we just fix the base_margin?
print("\n=== EXPERIMENT 9: Adjust base_margin to match v0.1.0 ===")
# Can't easily do this with XGBoost API, but we can check what threshold would work
# v0.1.0 base_margin = -2.3945, v0.2.0 base_margin = -0.2224
# Difference = 2.1721 in margin space
# In prob space: v0.1.0 base=0.0836, v0.2.0 base=0.4446
# If we raise v0.2.0 threshold by ~0.36, we might compensate
print("  v0.2.0 base prob: 0.4446, threshold: 0.2264")
print("  v0.1.0 base prob: 0.0836, threshold: 0.2149")
print("  To get same base behavior, v0.2.0 threshold would need to be > 0.4446")
# Check higher thresholds
for t in [0.45, 0.5, 0.55, 0.6, 0.7]:
    dtest = xgb.DMatrix(X)
    margin = b2.predict(dtest, output_margin=True)
    prob = 1 / (1 + np.exp(-margin))
    pred = (prob >= t).astype(int)
    fp = pred.sum()
    print(f"  threshold={t}: FP={fp}/250 ({fp/250:.2%})")