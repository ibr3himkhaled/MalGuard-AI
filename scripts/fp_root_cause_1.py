# ruff: noqa: E402
"""False-positive root cause analysis for v0.2.0 on frozen F-Droid corpus."""
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import load_npz, csr_matrix

# ---- Load frozen data ----
OUT = Path("experiments/apk_candidate/external_validation")
manifest = json.load(open(OUT / "manifests/final_manifest.json"))
X = load_npz(OUT / "features/fdroid_features.npz")
preds = pd.read_csv(OUT / "results/per_sample_predictions.csv")

# Model artifacts
m1 = joblib.load("experiments/apk_candidate/apk_candidate_v0.1.0.joblib")
m2 = joblib.load("experiments/apk_candidate/apk_candidate_v0.2.0.joblib")
thr1 = json.load(open("experiments/apk_candidate/apk_candidate_v0.1.0.json"))["threshold"]
thr2 = json.load(open("experiments/apk_candidate/apk_candidate_v0.2.0.json"))["threshold"]

print(f"v0.1.0 thr={thr1:.6f}, v0.2.0 thr={thr2:.6f}")
print(f"Total samples: {len(preds)}")

# ---- Four groups ----
fp1 = preds["pred_v010"] == 1
fp2 = preds["pred_v020"] == 1

group_A = preds[fp1 & fp2].copy()  # Both FP
group_B = preds[fp1 & ~fp2].copy()  # Only v0.1.0 FP
group_C = preds[~fp1 & fp2].copy()  # Only v0.2.0 FP
group_D = preds[~fp1 & ~fp2].copy()  # Neither FP

print(f"\nGroup A (both FP): {len(group_A)}")
print(f"Group B (only v0.1.0 FP): {len(group_B)}")
print(f"Group C (only v0.2.0 FP): {len(group_C)}")
print(f"Group D (neither FP): {len(group_D)}")

# ---- Detailed C group (v0.2.0 unique FPs) ----
print("\n=== GROUP C: Only v0.2.0 False Positives (n={}) ===".format(len(group_C)))
for _, r in group_C.iterrows():
    idx = preds.index[preds["sha256"] == r["sha256"]][0]
    active = int(X[idx].nnz)
    print(f"  {r['sha256'][:16]}... | {r['package']:<45} | v0.1={r['probability_v010']:.4f} v0.2={r['probability_v020']:.4f} | active={active}")

# ---- Detailed A group (both FPs) ----
print("\n=== GROUP A: Both Models False Positive (n={}) ===".format(len(group_A)))
for _, r in group_A.iterrows():
    idx = preds.index[preds["sha256"] == r["sha256"]][0]
    active = int(X[idx].nnz)
    print(f"  {r['sha256'][:16]}... | {r['package']:<45} | v0.1={r['probability_v010']:.4f} v0.2={r['probability_v020']:.4f} | active={active}")

# ---- Save group assignments ----
preds["group"] = "D"
preds.loc[fp1 & fp2, "group"] = "A"
preds.loc[fp1 & ~fp2, "group"] = "B"
preds.loc[~fp1 & fp2, "group"] = "C"
preds.to_csv(OUT / "results/fp_groups.csv", index=False)
print(f"\nSaved group assignments to {OUT}/results/fp_groups.csv")

# ---- Top v0.2.0 probabilities among FPs ----
print("\n=== Top v0.2.0 FP probabilities ===")
for _, r in group_C.nlargest(10, "probability_v020").iterrows():
    print(f"  {r['sha256'][:16]} | {r['package']:<40} p={r['probability_v020']:.4f}")
for _, r in group_A.nlargest(10, "probability_v020").iterrows():
    print(f"  {r['sha256'][:16]} | {r['package']:<40} p={r['probability_v020']:.4f}")