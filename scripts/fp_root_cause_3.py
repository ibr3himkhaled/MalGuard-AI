# ruff: noqa: E402
"""Investigate zero-active-feature FPs and model internals."""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import load_npz

OUT = Path("experiments/apk_candidate/external_validation")
X = load_npz(OUT / "features/fdroid_features.npz")
preds = pd.read_csv(OUT / "results/fp_groups.csv")

# ---- Zero active feature samples ----
zero_active = preds[preds["n_active_features"] == 0]
print(f"Samples with 0 active features: {len(zero_active)}")
print("Their v0.2.0 probs:", zero_active["probability_v020"].values)
print("Their v0.1.0 probs:", zero_active["probability_v010"].values)

# ---- Model internals ----
for ver in ["v0.1.0", "v0.2.0"]:
    m = joblib.load(f"experiments/apk_candidate/apk_candidate_{ver}.joblib")
    print(f"\n=== {ver} ===")
    print(f"  n_estimators: {m.n_estimators}")
    print(f"  max_depth: {m.max_depth}")
    print(f"  learning_rate: {m.learning_rate}")
    print(f"  base_score: {m.base_score}")
    print(f"  objective: {m.objective}")
    print(f"  n_features_in_: {m.n_features_in_}")
    
    # Check booster
    booster = m.get_booster()
    # base_score is a param
    print(f"  Booster params: {booster.attributes()}")

# ---- v0.2.0 zero-feature predictions ----
m2 = joblib.load("experiments/apk_candidate/apk_candidate_v0.2.0.joblib")
zero_idx = zero_active.index.tolist()
X_zero = X[zero_idx]
probs_zero = m2.predict_proba(X_zero)[:, 1]
print(f"\nZero-feature v0.2.0 probs: {probs_zero}")

# ---- Feature importance ----
for ver in ["v0.1.0", "v0.2.0"]:
    m = joblib.load(f"experiments/apk_candidate/apk_candidate_{ver}.joblib")
    booster = m.get_booster()
    importance = booster.get_score(importance_type='gain')
    print(f"\n=== {ver} Top 20 features by gain ===")
    for feat, gain in sorted(importance.items(), key=lambda x: -x[1])[:20]:
        print(f"  {feat:<60} gain={gain:.4f}")

# ---- Check what features v0.2.0 uses that v0.1.0 doesn't ----
m1 = joblib.load("experiments/apk_candidate/apk_candidate_v0.1.0.joblib")
imp1 = set(m1.get_booster().get_score(importance_type='gain').keys())
imp2 = set(m2.get_booster().get_score(importance_type='gain').keys())
print(f"\nFeatures only in v0.2.0: {len(imp2 - imp1)}")
for f in sorted(imp2 - imp1)[:30]:
    print(f"  {f}")
print(f"\nFeatures only in v0.1.0: {len(imp1 - imp2)}")
for f in sorted(imp1 - imp2)[:30]:
    print(f"  {f}")