# ruff: noqa: E402
"""Per-sample feature contribution analysis (SHAP-like) for v0.2.0 FPs."""
import json
import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
from scipy.sparse import load_npz, csr_matrix
from pathlib import Path

OUT = Path("experiments/apk_candidate/external_validation")
X = load_npz(OUT / "features/fdroid_features.npz")
preds = pd.read_csv(OUT / "results/fp_groups.csv")

m2 = joblib.load("experiments/apk_candidate/apk_candidate_v0.2.0.joblib")
m1 = joblib.load("experiments/apk_candidate/apk_candidate_v0.1.0.joblib")
thr2 = 0.22638675570487996

# Vocabulary
vocab = []
with open("experiments/apk_lamda_parity/sources/vocabulary_selected.txt") as f:
    vocab = [line.strip() for line in f]

# Get feature contributions (pred_contribs) - gives SHAP-like values
# This includes the base_margin as the last column
booster2 = m2.get_booster()
booster1 = m1.get_booster()

# Create DMatrix for all samples
dtest = xgb.DMatrix(X)

# Get contributions for v0.2.0
contribs2 = booster2.predict(dtest, pred_contribs=True)  # shape: (n_samples, n_features + 1)
base_margin2 = contribs2[:, -1]  # last column is base_margin
print(f"v0.2.0 base_margin (from contribs): {base_margin2[0]:.6f}")
print(f"Shape: {contribs2.shape}")

# Get contributions for v0.1.0
contribs1 = booster1.predict(dtest, pred_contribs=True)
base_margin1 = contribs1[:, -1]
print(f"v0.1.0 base_margin (from contribs): {base_margin1[0]:.6f}")

# Verify: sum of contributions = raw margin
margin2 = booster2.predict(dtest, output_margin=True)
margin1 = booster1.predict(dtest, output_margin=True)
print(f"v0.2.0 margin check: sum={contribs2.sum(axis=1)[0]:.6f} vs margin={margin2[0]:.6f}")
print(f"v0.1.0 margin check: sum={contribs1.sum(axis=1)[0]:.6f} vs margin={margin1[0]:.6f}")

# For v0.2.0 FPs (group A + C), show top positive contributions
fp2_mask = preds["pred_v020"] == 1
fp_indices = np.where(fp2_mask)[0]

print(f"\n=== v0.2.0 False Positives: Top Contributing Features ===")
for idx in fp_indices[:10]:  # First 10 FPs
    contrib = contribs2[idx, :-1]  # exclude base_margin
    base = contribs2[idx, -1]
    margin = margin2[idx]
    prob = 1 / (1 + np.exp(-margin))
    
    # Top positive contributions
    top_pos = np.argsort(contrib)[-10:][::-1]
    print(f"\n  Sample {idx} ({preds.iloc[idx]['package'][:40]}): prob={prob:.4f}, base={base:.4f}")
    for f_idx in top_pos:
        if contrib[f_idx] > 0.001:
            print(f"    f{f_idx} ({vocab[f_idx][:50]:<50}): contrib={contrib[f_idx]:.4f}, active={X[idx, f_idx]}")

# Also check: for samples where base_margin alone exceeds threshold
print(f"\n=== Samples where base_margin alone > threshold ===")
base_probs = 1 / (1 + np.exp(-base_margin2))
base_fp = base_probs > thr2
print(f"Base prob > threshold: {base_fp.sum()} samples")
print(f"Base probs: {base_probs[:5]}")

# For v0.1.0 FPs
fp1_mask = preds["pred_v010"] == 1
fp1_indices = np.where(fp1_mask)[0]
print(f"\n=== v0.1.0 False Positives: Top Contributing Features ===")
for idx in fp1_indices:
    contrib = contribs1[idx, :-1]
    base = contribs1[idx, -1]
    margin = margin1[idx]
    prob = 1 / (1 + np.exp(-margin))
    top_pos = np.argsort(contrib)[-10:][::-1]
    print(f"\n  Sample {idx} ({preds.iloc[idx]['package'][:40]}): prob={prob:.4f}, base={base:.4f}")
    for f_idx in top_pos:
        if contrib[f_idx] > 0.001:
            print(f"    f{f_idx} ({vocab[f_idx][:50]:<50}): contrib={contrib[f_idx]:.4f}, active={X[idx, f_idx]}")

# Now: global feature contribution analysis for v0.2.0 FPs vs correct
print("\n=== Global: Mean positive contribution per feature (FP vs Correct) ===")
correct_mask = preds["pred_v020"] == 0
fp_contribs = contribs2[fp2_mask, :-1]
corr_contribs = contribs2[correct_mask, :-1]

mean_fp_pos = np.mean(np.maximum(fp_contribs, 0), axis=0)
mean_corr_pos = np.mean(np.maximum(corr_contribs, 0), axis=0)
mean_fp_neg = np.mean(np.minimum(fp_contribs, 0), axis=0)
mean_corr_neg = np.mean(np.minimum(corr_contribs, 0), axis=0)

# Top features by mean positive contribution in FPs
top_fp = np.argsort(mean_fp_pos)[-20:][::-1]
print("\nTop 20 features by mean positive contribution in FPs:")
for f_idx in top_fp:
    if mean_fp_pos[f_idx] > 0:
        print(f"  f{f_idx} ({vocab[f_idx][:50]:<50}): FP_pos={mean_fp_pos[f_idx]:.4f}, Corr_pos={mean_corr_pos[f_idx]:.4f}, diff={mean_fp_pos[f_idx]-mean_corr_pos[f_idx]:.4f}")

# Top features by mean negative contribution (protective) in correct
top_neg = np.argsort(mean_corr_neg)[:20]
print("\nTop 20 features by mean negative contribution in Correct (protective):")
for f_idx in top_neg:
    if mean_corr_neg[f_idx] < 0:
        print(f"  f{f_idx} ({vocab[f_idx][:50]:<50}): Corr_neg={mean_corr_neg[f_idx]:.4f}, FP_neg={mean_fp_neg[f_idx]:.4f}, diff={mean_corr_neg[f_idx]-mean_fp_neg[f_idx]:.4f}")