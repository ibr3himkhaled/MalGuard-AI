"""Regression tests for the Govdocs1 feature-order repair.

Designed to FAIL if any training block, artifact, or builder uses a feature
permutation other than the canonical schema order. Run with pytest or directly:
    python test_feature_order_regression.py
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pytest

REPO = Path(r"D:\MalGuard")
HERE = Path(__file__).parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from repair_lib import (  # noqa: E402
    CANONICAL_LIST, N_CANONICAL, FeatureOrderError, SCHEMA_ID,
    concatenate_aligned, vec_canonical, validate_feature_names, npz_provenance_report,
)
from malguard.ml.document_malware_features import extract_document_malware_features  # noqa: E402

NPZ = REPO / "experiments" / "cic_trap4phish_2025" / "features" / "document_malware_features.npz"
import glob as _glob
_g = _glob.glob(r"E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB\extracted\xls__000030.xls")
SAMPLE_XLS = Path(_g[0]) if _g else None


def test_canonical_schema_is_88_unique_names():
    assert N_CANONICAL == 88
    assert len(set(CANONICAL_LIST)) == 88
    assert CANONICAL_LIST[0] == "size_bytes_log1p"  # canonical order, not alphabetical


def test_canonical_order_is_not_alphabetical():
    """Documents the original defect: sorted(keys) != canonical order."""
    assert sorted(CANONICAL_LIST) != CANONICAL_LIST
    diff = sum(1 for a, b in zip(sorted(CANONICAL_LIST), CANONICAL_LIST) if a != b)
    assert diff > 80  # 85 of 88 positions differed


def test_vector_builder_is_name_based_and_canonical():
    f = extract_document_malware_features(SAMPLE_XLS.read_bytes())
    v = vec_canonical(f)
    assert v.shape == (88,)
    assert np.isfinite(v).all()
    # must equal explicit name-based assembly
    assert np.array_equal(v, np.asarray([float(f[k]) for k in CANONICAL_LIST]))
    # must NOT equal the defective sorted-key assembly
    v_sorted = np.asarray([float(f[k]) for k in sorted(f)])
    assert not np.array_equal(v, v_sorted)


def test_feature_name_validation_rejects_permutations():
    permuted = list(CANONICAL_LIST)
    permuted[0], permuted[1] = permuted[1], permuted[0]
    with pytest.raises(FeatureOrderError):
        validate_feature_names(permuted, exact=True)
    with pytest.raises(FeatureOrderError):
        validate_feature_names(sorted(CANONICAL_LIST), exact=True)


def test_concatenate_aligned_catches_mixed_permutations():
    rng = np.random.default_rng(0)
    Xa = rng.random((4, 88))
    Xb = rng.random((4, 88))
    concatenate_aligned([(Xa, CANONICAL_LIST), (Xb, CANONICAL_LIST)])  # ok
    permuted = list(CANONICAL_LIST)
    permuted[0], permuted[1] = permuted[1], permuted[0]
    with pytest.raises(FeatureOrderError):
        concatenate_aligned([(Xa, CANONICAL_LIST), (Xb, permuted)])


def test_npz_has_no_stored_feature_names_and_sha_provenance_is_broken():
    rep = npz_provenance_report(NPZ)
    assert rep["stores_feature_names"] is False
    assert rep["recorded_feature_names_sha256"] != rep["sha_of_json_canonical88"]


def test_repaired_artifacts_declare_canonical_order():
    model_dir = HERE / "model"
    if not model_dir.exists():
        pytest.skip("repaired artifacts not yet trained")
    import joblib
    arts = sorted(model_dir.glob("*.joblib"))
    assert arts, "no repaired artifacts found"
    for p in arts:
        art = joblib.load(p)
        names = list(art["feature_names"])
        validate_feature_names(names, exact=(len(names) == 88))
        assert art["feature_schema_id"] == SCHEMA_ID
        assert art["feature_order"] == "canonical FEATURE_NAMES[:88]"
        assert art["order_validation"]["declared_matches_canonical"] is True


def test_training_pipeline_uses_alignment_guard():
    """The trainer must refuse mixed permutations — simulate the original defect."""
    from collections import OrderedDict
    f = extract_document_malware_features(SAMPLE_XLS.read_bytes())
    # simulate the original benign-side construction (sorted order)
    v_sorted = np.asarray([[float(f[k]) for k in sorted(f)]])
    # canonical malicious-style block
    v_canon = vec_canonical(f)[np.newaxis, :]
    with pytest.raises(FeatureOrderError):
        concatenate_aligned([(v_sorted, sorted(f)), (v_canon, CANONICAL_LIST)])


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except Exception as e:  # noqa: BLE001
                failures += 1
                print(f"FAIL {name}: {type(e).__name__}: {e}")
    print("FAILED" if failures else "ALL PASS", f"({failures} failures)")
    sys.exit(1 if failures else 0)
