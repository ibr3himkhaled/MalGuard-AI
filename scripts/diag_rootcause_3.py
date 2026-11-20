"""Diag 3: verify sparse (csr) inference reproduces real, varying predictions.

Root cause hypothesis: model trained on csr_matrix (zeros = missing). Dense inference
makes every 0 a present value, so every binary vector follows the identical 'yes' path.
Fix: feed csr with only active feature indices, exactly like the training pipeline.
"""
import sys
import hashlib
import numpy as np
import joblib
from scipy.sparse import csr_matrix
from pathlib import Path

sys.path.insert(0, str(Path("D:/MalGuard").resolve()))
sys.path.insert(0, str(Path("D:/MalGuard/experiments/apk_lamda_parity").resolve()))
from extractors.apktool_lamda_extractor import ApktoolLamdaExtractor

MODEL_PATH = "experiments/apk_candidate/apk_candidate_v0.1.0.joblib"
APK_DIR = Path("E:/Malguard_External/android/lamda_parity/reference_apks")
MAPPING_CSV = Path("D:/MalGuard/experiments/apk_lamda_parity/sources/feature_mapping.csv")
PSCOUT_JSON = Path("D:/MalGuard/experiments/apk_lamda_parity/sources/SmallCasePScoutPermApiDict.json")
VOCAB_TXT = Path("D:/MalGuard/experiments/apk_lamda_parity/sources/vocabulary_selected.txt")

model = joblib.load(MODEL_PATH)
adapter = ApktoolLamdaExtractor(MAPPING_CSV, PSCOUT_JSON, VOCAB_TXT)

rows_csr, rows_dense, names, shas = [], [], [], []
for apk_path in sorted(APK_DIR.glob("*.apk")):
    res = adapter.extract(apk_path)
    if not res.extraction_ok:
        print(f"{apk_path.name}: EXTRACTION FAILED: {res.error_message}")
        continue
    vec = np.asarray(res.vector, dtype=np.float32).ravel()
    idx = np.where(vec != 0)[0]
    rows_csr.append(csr_matrix((np.ones(len(idx), dtype=np.float32), idx, np.array([0, len(idx)])),
                               shape=(1, 4561)) if len(idx) else csr_matrix((1, 4561)))
    rows_dense.append(vec.reshape(1, -1))
    names.append(apk_path.name)
    shas.append(hashlib.sha256(apk_path.read_bytes()).hexdigest())

X_csr = csr_matrix(np.vstack([r.toarray() for r in rows_csr])) if len(rows_csr) > 1 else rows_csr[0]
X_dense = np.vstack(rows_dense)

probs_sparse = model.predict_proba(X_csr)[:, 1]
probs_dense = model.predict_proba(X_dense)[:, 1]

print(f"{'APK':<22} {'nnz':>5}  {'prob_sparse':>11}  {'pred':>9}  {'prob_dense':>10}")
print("-" * 72)
for i, name in enumerate(names):
    nnz = int(X_csr[i].nnz)
    pred = "MALICIOUS" if probs_sparse[i] >= 0.21490493416786194 else "BENIGN"
    print(f"{name:<22} {nnz:>5}  {probs_sparse[i]:>11.6f}  {pred:>9}  {probs_dense[i]:>10.6f}")

print(f"\nn_unique sparse probs: {len(np.unique(np.round(probs_sparse, 8)))}")
print(f"n_unique dense probs:  {len(np.unique(np.round(probs_dense, 8)))}")
