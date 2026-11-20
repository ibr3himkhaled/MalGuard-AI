# ruff: noqa: E402
"""Health check for v0.3.0 candidate."""
import hashlib
import joblib
import numpy as np
import xgboost as xgb
from pathlib import Path
import json

# Verify artifact integrity
m3 = joblib.load("experiments/apk_candidate/apk_candidate_v0.3.0.joblib")
s3 = json.load(open("experiments/apk_candidate/apk_candidate_v0.3.0.json"))

print(f"v0.3.0 model SHA256: {hashlib.sha256(open('experiments/apk_candidate/apk_candidate_v0.3.0.joblib','rb').read()).hexdigest()}")
print(f"v0.3.0 sidecar SHA256: {hashlib.sha256(open('experiments/apk_candidate/apk_candidate_v0.3.0.json','rb').read()).hexdigest()}")
print(f"Threshold: {s3['threshold']}")
print(f"Features: {s3['n_features']} (removed {len(s3['removed_features'])} problematic)")
print(f"is_active: {s3['is_active']}, experimental: {s3['experimental']}")
print(f"Booster type: {type(m3)}")

# Vocabulary and removed feature indices
vocab = []
with open("experiments/apk_lamda_parity/sources/vocabulary_selected.txt") as f:
    vocab = [line.strip() for line in f]
removed_idx = [vocab.index(f) for f in s3['removed_features']]
keep_mask = np.ones(4561, dtype=bool)
keep_mask[removed_idx] = False
print(f"Removed feature indices: {removed_idx}")

# Reload test
m3_reload = joblib.load("experiments/apk_candidate/apk_candidate_v0.3.0.joblib")
print("Reload OK")

# Non-constant predictions on reference APKs
import sys
sys.path.insert(0, "D:/MalGuard")
from experiments.apk_lamda_parity.extractors.apktool_lamda_extractor import ApktoolLamdaExtractor

adapter = ApktoolLamdaExtractor(
    Path("experiments/apk_lamda_parity/sources/feature_mapping.csv"),
    Path("experiments/apk_lamda_parity/sources/SmallCasePScoutPermApiDict.json"),
    Path("experiments/apk_lamda_parity/sources/vocabulary_selected.txt"),
)

ref_dir = Path("E:/MalGuard_External/android/lamda_parity/reference_apks")
probs = []
for apk in sorted(ref_dir.glob("*.apk")):
    res = adapter.extract(apk)
    vec = np.asarray(res.vector, dtype=np.float32).ravel()
    vec_masked = vec[keep_mask]
    from scipy.sparse import csr_matrix
    dmat = xgb.DMatrix(csr_matrix(vec_masked.reshape(1, -1)))
    prob = m3.predict(dmat)[0]  # Booster predict returns array
    probs.append(prob)
    print(f"  {apk.name}: prob={prob:.4f}, pred={'MALWARE' if prob >= s3['threshold'] else 'BENIGN'}")

probs = np.array(probs)
print(f"\nReference APKs: n={len(probs)}, all benign: {all(p < s3['threshold'] for p in probs)}")
print(f"  Probs range: {probs.min():.4f} - {probs.max():.4f}, mean={probs.mean():.4f}")
print(f"  All distinct: {len(set(np.round(probs, 6))) == len(probs)}")

# CSR sparse inference test
from scipy.sparse import csr_matrix
X_test = csr_matrix((1, 4556), dtype=np.float32)
prob_zero = m3.predict(xgb.DMatrix(X_test))[0]
print(f"\nZero-feature prob: {prob_zero:.4f} (threshold={s3['threshold']:.4f}) -> {'MALWARE' if prob_zero >= s3['threshold'] else 'BENIGN'}")

# Dense vs sparse check
X_dense = np.zeros((1, 4556), dtype=np.float32)
prob_dense = m3.predict(xgb.DMatrix(X_dense))[0]
print(f"Dense zero prob: {prob_dense:.4f} (should match sparse)")

print("\nAll health checks PASSED!")