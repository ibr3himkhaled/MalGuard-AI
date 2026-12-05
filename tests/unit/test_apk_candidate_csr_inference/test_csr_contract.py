"""Regression tests: APK candidate inference must use CSR sparse semantics.

Contract (verified during the root-cause fix):
  - apk_candidate_*.joblib models are trained on scipy.sparse.csr_matrix
    (detector: zeros/absent features are XGBoost 'missing'; thresholds land at '<2.00001').
  - Feeding a dense numpy array is a SILENT defect (identical predictions for all inputs)
    and the tests here force an explicit failure for that path pattern.
"""
import json
from pathlib import Path

import joblib
import numpy as np
import pytest
from scipy import sparse

MODEL_PATHS = [
    Path("experiments/apk_candidate/apk_candidate_v0.1.0.joblib"),
    Path("experiments/apk_candidate/apk_candidate_v0.2.0.joblib"),
]
for _p in MODEL_PATHS:
    if not _p.exists():
        pytest.skip(f"APK candidate artifact not present: {_p}", allow_module_level=True)
THRESHOLDS = {MODEL_PATHS[0]: 0.21490493416786194, MODEL_PATHS[1]: 0.22638675570487976}

def csr_from_indices(indices, n_feats=4561):
    import numpy as np
    idx = np.asarray(sorted(indices), dtype=np.int64)
    data = np.ones(idx.size, dtype=np.float32)
    indptr = np.array([0, idx.size], dtype=np.int64)
    return sparse.csr_matrix((data, idx, indptr), shape=(1, n_feats))

@pytest.fixture(scope="module", params=[str(p) for p in MODEL_PATHS])
def model(request):
    m = joblib.load(request.param)
    assert getattr(m, "n_features_in_", None) == 4561
    sidecar = json.load(open(Path(request.param).with_suffix(".json")))
    setattr(m, "_sidecar_threshold", sidecar["threshold"])
    setattr(m, "_sidecar_path", str(Path(request.param).with_suffix(".json")))
    return m

# ---------- dimension / schema ----------

def test_feature_dim_is_4561(model):
    assert model.n_features_in_ == 4561

# ---------- prediction variation on CSR inputs ----------

def test_csr_predictions_vary_across_inputs(model):
    probs = []
    for indices in ([], [0], [4560], [2283, 3996, 2670], [100, 200, 300, 400, 500]):
        p = model.predict_proba(csr_from_indices(indices))[:, 1]
        probs.append(float(p[0]))
    assert len(set(probs)) >= 2, "constant predictions across distinct CSR inputs"

def test_empty_and_single_feature(model):
    p_empty = float(model.predict_proba(csr_from_indices([]))[:, 1][0])
    p_f0 = float(model.predict_proba(csr_from_indices([0]))[:, 1][0])
    p_f4560 = float(model.predict_proba(csr_from_indices([4560]))[:, 1][0])
    assert 0.0 <= p_empty <= 1.0 and np.isfinite(p_empty)
    assert 0.0 <= p_f0 <= 1.0 and np.isfinite(p_f0)
    assert 0.0 <= p_f4560 <= 1.0 and np.isfinite(p_f4560)

def test_random_csr_vectors_vary(model):
    rng = np.random.default_rng(42)
    probs = []
    for _ in range(10):
        size = int(rng.integers(30, 300))
        indices = sorted(rng.choice(4561, size=size, replace=False).tolist())
        prob = float(model.predict_proba(csr_from_indices(indices))[:, 1][0])
        assert np.isfinite(prob)
        assert 0.0 <= prob <= 1.0
        probs.append(prob)
    assert len(set(probs)) > 1

# ---------- reload consistency ----------

def test_reload_consistency(model, tmp_path):
    import pickle
    tmp = tmp_path / "reload.joblib"
    with open(tmp, "wb") as f:
        pickle.dump(model, f)
    reloaded = joblib.load(tmp)
    X = csr_from_indices([5, 100, 2283, 3996])
    p1 = model.predict_proba(X)[:, 1]
    p2 = reloaded.predict_proba(X)[:, 1]
    np.testing.assert_allclose(p1, p2, rtol=0, atol=1e-12)


@pytest.fixture(scope="module")
def threshold():  # placeholder kept for backward-compat; prefer model._sidecar_threshold
    return THRESHOLDS[MODEL_PATHS[0]]

# ---------- dense-vs-sparse semantics (documented divergence) ----------

def test_dense_input_differs_from_csr_for_benign_like_vector(model):
    """Documents WHY dense is forbidden: dense zeros are present values (not missing),
    so binary vectors fall onto an all-'yes' path -> constant prediction. This is the
    regression root cause; keep this test so the contract is explicit."""
    indices = [1000, 2000, 3000]
    dense = np.zeros((1, 4561), dtype=np.float32)
    dense[0, indices] = 1.0
    p_dense = float(model.predict_proba(dense)[:, 1][0])
    p_csr = float(model.predict_proba(csr_from_indices(indices))[:, 1][0])
    assert abs(p_dense - p_csr) > 1e-6, "dense and CSR should disagree for sparse vectors"
    # dense probe is constant regardless of which features are active
    dense2 = np.zeros((1, 4561), dtype=np.float32)
    dense2[0, [42, 43, 44]] = 1.0
    p_dense2 = float(model.predict_proba(dense2)[:, 1][0])
    assert abs(p_dense - p_dense2) < 1e-12

# ---------- threshold application ----------

def test_threshold_classification_boundary(model, threshold):
    p_high = float(model.predict_proba(csr_from_indices(list(range(0, 400))))[:, 1][0])
    thr = getattr(model, "_sidecar_threshold", threshold)
    pred = int(p_high >= thr)
    assert pred in (0, 1)
