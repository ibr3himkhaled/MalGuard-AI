"""Careful root-cause diagnostic for apk_candidate_v0.1.0 constant-prediction failure."""
import numpy as np
import joblib
from scipy.sparse import csr_matrix

MODEL_PATH = "experiments/apk_candidate/apk_candidate_v0.1.0.joblib"
NPZ = "E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz"

model = joblib.load(MODEL_PATH)
booster = model.get_booster()
dump = booster.get_dump()

print("=== RAW DUMP OF TREE 0 (repr, first 800 chars) ===")
print(repr(dump[0][:800]))
print(f"tree0 line count: {len(dump[0].strip().splitlines())}")
print(f"tree1 line count: {len(dump[1].strip().splitlines())}")
print(f"tree2 line count: {len(dump[2].strip().splitlines())}")

# Distribution of node counts across all trees
counts = [len(d.strip().splitlines()) for d in dump]
counts = np.array(counts)
print(f"\nnode counts: min={counts.min()}, max={counts.max()}, "
      f"n_single_leaf={(counts==1).sum()}, n_multi={(counts>1).sum()}")

# Config
print("\n=== XGBoost config (learner params) ===")
cfg = booster.save_config()
import json as _json
cfgj = _json.loads(cfg)
learner = cfgj["learner"]
print("objective:", learner["objective"]["name"])
print("num_parallel_tree:", learner.get("gradient_booster", {}).get("gbtree", {}).get("numparalleltree"))
tparam = learner["gradient_booster"]["gbtree"]["param"]
for k in ["max_depth", "min_child_weight", "learning_rate", "colsample_bytree",
          "colsample_bynode", "subsample", "gamma", "lambda", "alpha", "tree_method"]:
    print(f"  {k}: {tparam.get(k)}")

# feature_importances_ sanity: correlation with actual gain
imp_gain = booster.get_score(importance_type="gain")
print(f"\ntrees with >1 node by dump: {(counts>1).sum()}")
print(f"features with nonzero gain importance: {len(imp_gain)}")

# Now predictions: dense vs csr, and on original npz rows
data = np.load(NPZ, allow_pickle=True)
X_all = csr_matrix((data["data"], data["indices"], data["indptr"]), shape=data["shape"])
print(f"\n=== TRAINING MATRIX CHECK ===")
print(f"shape: {X_all.shape}")
print(f"nnz: {X_all.nnz}, data uniqueness: {np.unique(X_all.data)[:5]}, "
      f"nonzero entries > 0: {(X_all.data > 0).sum()}")

# load labels/splits
meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
y = meta["y"].astype(np.int64)
ym = np.array([str(v) for v in meta["year_months"]])
test_mask = np.array([i[:4] >= "2022" for i in ym])
X_test = X_all[test_mask]
y_test = y[test_mask]
print(f"test rows: {X_test.shape[0]}")

# Predict on test rows via csr (same as training pipeline)
probs_csr = model.predict_proba(X_test)[:, 1]
print(f"\ncsr test probs: min={probs_csr.min():.6f}, max={probs_csr.max():.6f}, "
      f"mean={probs_csr.mean():.6f}, n_unique={len(np.unique(np.round(probs_csr, 8)))}")

# Predict on a few dense rows
dense10 = X_test[:10].toarray()
probs_dense = model.predict_proba(dense10)[:, 1]
print(f"dense first 10 probs: {np.round(probs_dense, 6)}")

# compare first 10 csr probabilities with dense probabilities (same rows)
print(f"csr   first 10 probs: {np.round(probs_csr[:10], 6)}")

# zero/one/random probes again on dense float32/float64 for dtype concerns
Xz = np.zeros((3, 4561), dtype=np.float64)
Xo = np.ones((3, 4561), dtype=np.float64)
print(f"\nzeros: {[round(p, 8) for p in model.predict_proba(Xz)[:, 1]]}")
print(f"ones:  {[round(p, 8) for p in model.predict_proba(Xo)[:, 1]]}")

# Individual leaf structure: sum the leaf values of tree0..2
print("\n=== LEAF VALUES OF FIRST 3 TREES ===")
for i in range(3):
    for line in dump[i].strip().splitlines():
        if line.strip().count("leaf") > 0:
            print(f"tree{i}: {line.strip()}")
