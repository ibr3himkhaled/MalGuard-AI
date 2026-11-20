"""Diag 2: verify training matrix contains count values >= 2 (root cause confirmation)."""
import numpy as np
from scipy.sparse import csr_matrix
import collections

NPZ = "E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz"

data = np.load(NPZ, allow_pickle=True)
X = csr_matrix((data["data"], data["indices"], data["indptr"]), shape=data["shape"])
print(f"shape: {X.shape}, nnz: {X.nnz}")

vals = X.data
print(f"data dtype: {vals.dtype}")
vc = collections.Counter(vals[:2000000].tolist())
print("top 15 values in first 2M nnz entries:")
for v, c in vc.most_common(15):
    print(f"  value={v!r}  count={c}")
mx = vals.max()
print(f"max value in entire matrix: {mx}")
frac_int = np.mean(vals == np.floor(vals))
print(f"fraction integer-valued: {frac_int:.6f}")
frac_ge2 = np.mean(vals >= 2)
print(f"fraction nnz >= 2: {frac_ge2:.6f}")
print(f"fraction nnz == 1: {np.mean(vals == 1):.6f}")

meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
y = meta["y"].astype(np.int64)
yr = np.array([str(v)[:4] for v in meta["year_months"]])
# sample counts of >=2 by year
for yv in ["2013", "2018", "2021", "2024"]:
    mask = yr == yv
    if mask.sum() == 0:
        continue
    sub = X[mask]
    d = sub.data
    print(f"year {yv}: rows={int(mask.sum())}, nnz={sub.nnz}, nnz>=2 frac={np.mean(d >= 2) if sub.nnz else 0:.4f}")
