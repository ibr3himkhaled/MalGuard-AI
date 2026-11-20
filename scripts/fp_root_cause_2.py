# ruff: noqa: E402
"""Feature-level statistical analysis of v0.2.0 false positives."""
import json
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.sparse import load_npz
from scipy.stats import fisher_exact

def bh_fdr(pvals, alpha=0.05):
    """Benjamini-Hochberg FDR correction."""
    pvals = np.asarray(pvals)
    n = len(pvals)
    if n == 0:
        return np.array([]), np.array([])
    order = np.argsort(pvals)
    sorted_p = pvals[order]
    # BH threshold: p(i) <= (i/n) * alpha
    thresholds = (np.arange(1, n+1) / n) * alpha
    passed = sorted_p <= thresholds
    # Find largest k where p(k) <= threshold
    k = np.where(passed)[0]
    if len(k) == 0:
        rejected = np.zeros(n, dtype=bool)
    else:
        max_k = k[-1]
        rejected = np.zeros(n, dtype=bool)
        rejected[order[:max_k+1]] = True
    # Adjusted p-values
    adj = np.minimum.accumulate(sorted_p[::-1] * n / np.arange(n, 0, -1))[::-1]
    adj = np.minimum(adj, 1.0)
    adj_full = np.empty_like(adj)
    adj_full[order] = adj
    return rejected, adj_full

# ---- Load data ----
OUT = Path("experiments/apk_candidate/external_validation")
X = load_npz(OUT / "features/fdroid_features.npz")
preds = pd.read_csv(OUT / "results/fp_groups.csv")

# Feature vocabulary
vocab = []
with open("experiments/apk_lamda_parity/sources/vocabulary_selected.txt") as f:
    for line in f:
        vocab.append(line.strip())
print(f"Vocabulary size: {len(vocab)}")

# ---- Group assignments ----
fp2_mask = preds["pred_v020"] == 1
correct_mask = preds["pred_v020"] == 0

n_fp = fp2_mask.sum()
n_correct = correct_mask.sum()
print(f"v0.2.0 FPs: {n_fp}, Correct: {n_correct}")

# ---- Feature activation rates ----
X_dense = X.toarray()  # 250 x 4561 - small enough for analysis
fp_activations = X_dense[fp2_mask].sum(axis=0)
correct_activations = X_dense[correct_mask].sum(axis=0)

fp_rate = fp_activations / n_fp
correct_rate = correct_activations / n_correct
diff = fp_rate - correct_rate
enrichment = fp_rate / (correct_rate + 1e-10)

# ---- Statistical tests ----
pvals = []
odds_ratios = []
for j in range(X.shape[1]):
    a = int(fp_activations[j])      # FP with feature
    b = int(correct_activations[j]) # Correct with feature
    c = n_fp - a                    # FP without feature
    d = n_correct - b               # Correct without feature
    if a + b + c + d == 0:
        pvals.append(1.0)
        odds_ratios.append(1.0)
        continue
    try:
        oddsr, p = fisher_exact([[a, b], [c, d]], alternative='greater')
    except Exception:
        oddsr, p = 1.0, 1.0
    odds_ratios.append(oddsr)
    pvals.append(p)

# Multiple testing correction
rejected, pvals_fdr = bh_fdr(pvals)

# ---- Build results DataFrame ----
results = pd.DataFrame({
    'feature': vocab,
    'fp_activation_count': fp_activations.astype(int),
    'correct_activation_count': correct_activations.astype(int),
    'fp_activation_rate': fp_rate,
    'correct_activation_rate': correct_rate,
    'rate_difference': diff,
    'enrichment': enrichment,
    'odds_ratio': odds_ratios,
    'p_value': pvals,
    'p_value_fdr': pvals_fdr,
})

# Filter: features with at least 1 FP activation
results = results[results['fp_activation_count'] > 0].copy()
results = results.sort_values('enrichment', ascending=False)

print(f"\nFeatures activated in at least 1 FP: {len(results)}")
print(f"Features with FDR < 0.05: {(results['p_value_fdr'] < 0.05).sum()}")

# ---- Top enriched features ----
print("\n=== Top 30 features by enrichment (FDR < 0.05) ===")
top = results[results['p_value_fdr'] < 0.05].head(30)
for _, r in top.iterrows():
    print(f"  {r['feature']:<60} fp={r['fp_activation_rate']:.3f} corr={r['correct_activation_rate']:.3f} enrich={r['enrichment']:.1f}x OR={r['odds_ratio']:.1f} FDR={r['p_value_fdr']:.3f}")

# ---- Modern SDK feature analysis ----
print("\n=== Modern SDK feature groups ===")
sdk_patterns = {
    'androidx': [f for f in vocab if f.startswith('androidx')],
    'com_google': [f for f in vocab if f.startswith('com.google')],
    'admob': [f for f in vocab if 'admob' in f.lower()],
    'ads': [f for f in vocab if 'ad' in f.lower() and ('mob' in f.lower() or 'vertis' in f.lower())],
    'play_services': [f for f in vocab if 'play' in f.lower() and 'service' in f.lower()],
    'firebase': [f for f in vocab if 'firebase' in f.lower()],
    'kotlinx': [f for f in vocab if f.startswith('kotlinx')],
    'material': [f for f in vocab if 'material' in f.lower()],
}

for name, feats in sdk_patterns.items():
    if not feats:
        continue
    fp_any = sum(1 for i in np.where(fp2_mask)[0] if any(X_dense[i, vocab.index(f)] for f in feats))
    corr_any = sum(1 for i in np.where(correct_mask)[0] if any(X_dense[i, vocab.index(f)] for f in feats))
    print(f"  {name}: {len(feats)} features | FP any={fp_any}/{n_fp} ({fp_any/n_fp:.1%}) | Corr any={corr_any}/{n_correct} ({corr_any/n_correct:.1%})")

# ---- Save full results ----
results.to_csv(OUT / "results/feature_fp_analysis.csv", index=False)
print(f"\nSaved to {OUT}/results/feature_fp_analysis.csv")