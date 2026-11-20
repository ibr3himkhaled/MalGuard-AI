"""Diag 4: final root-cause verification.
1. Reproduce sidecar metrics with csr inference on 2021 validation slice.
2. Sparse probe battery: zeros/ones/random/synthetic must now vary.
"""
import json
import numpy as np
import joblib
from scipy.sparse import csr_matrix
from sklearn.metrics import accuracy_score, confusion_matrix, matthews_corrcoef, roc_auc_score

MODEL_PATH = "experiments/apk_candidate/apk_candidate_v0.1.0.joblib"
model = joblib.load(MODEL_PATH)

meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
data = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz", allow_pickle=True)
X = csr_matrix((data["data"], data["indices"], data["indptr"]), shape=data["shape"])
y = meta["y"].astype(np.int64)
ym = np.array([str(v)[:4] for v in meta["year_months"]])

val_idx = np.where(ym == "2021")[0]
Xv, yv = X[val_idx], y[val_idx]
probs = model.predict_proba(Xv)[:, 1]
pred = (probs >= 0.21490493416786194).astype(int)
tn, fp, fn, tp = confusion_matrix(yv, pred).ravel()
sidecar = json.load(open("experiments/apk_candidate/apk_candidate_v0.1.0.json"))
m = sidecar["metrics"]
print("=== Validation slice, csr inference (matches stored val metrics?) ===")
ratios = {
    "tp": m["tp"] / tp, "fp": m["fp"] / fp, "tn": m["tn"] / tn, "fn": m["fn"] / fn,
    "prob_mean": probs.mean(), "acc": accuracy_score(yv, pred), "mcc": matthews_corrcoef(yv, pred),
    "roc_auc": roc_auc_score(yv, probs),
}
for k, v in ratios.items():
    print(f"  {k}: {v:.6f}")

# probes in sparse form
def probe(indices):
    return model.predict_proba(csr_matrix((np.ones(len(indices), dtype=np.float32),
                                           np.array(indices), np.array([0, len(indices)])),
                                          shape=(1, 4561)))[:, 1][0]
print("\n=== Sparse probe battery (should now vary) ===")
print(f"  empty:        {probe(np.array([], dtype=int)):.6f}")
print(f"  [0]:          {probe([0]):.6f}")
print(f"  [4560]:       {probe([4560]):.6f}")
print(f"  top-5 imp feats: {probe([2283, 3996, 2670, 2908, 857]):.6f}")
rng = np.random.default_rng(7)
rand_probs = [probe(sorted(rng.choice(4561, size=rng.integers(30, 300), replace=False).tolist()))
              for _ in range(8)]
print(f"  8 random csr vectors: {[round(p, 6) for p in rand_probs]}")
print(f"  all distinct: {len(np.unique(np.round(rand_probs, 6)))}")
