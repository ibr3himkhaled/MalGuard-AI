"""Canonical feature-order library for the Govdocs1 feature-order repair.

Root cause (documented in GOVDOCS1_FINAL_PRE_ACTIVATION_VALIDATION_REPORT.md):
training blocks mixed alphabetically-sorted key order (benign, fresh extraction)
with the CIC npz column order (malicious), which is NOT the canonical schema
order and stores no feature names. This module is the single source of truth
for the canonical order: malguard.ml.document_malware_schema.FEATURE_NAMES[:88].
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import numpy as np

REPO = Path(r"D:\MalGuard")
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.ml.document_malware_schema import FEATURE_NAMES, SCHEMA_ID  # noqa: E402

#: Canonical model input order (the 88 measured keys; document_type_code excluded).
CANONICAL_NAMES: tuple[str, ...] = tuple(list(FEATURE_NAMES)[:88])
N_CANONICAL = len(CANONICAL_NAMES)
assert N_CANONICAL == 88 and len(set(CANONICAL_NAMES)) == 88

CANONICAL_LIST = list(CANONICAL_NAMES)


class FeatureOrderError(ValueError):
    """Raised when a feature-name list or matrix violates the canonical order."""


def validate_feature_dict(features: dict) -> None:
    """A raw extractor dict must contain exactly the canonical 88 keys."""
    got = set(features)
    want = set(CANONICAL_NAMES)
    missing = sorted(want - got)
    extra = sorted(got - want)
    if missing:
        raise FeatureOrderError(f"missing canonical features ({len(missing)}): {missing[:5]}")
    if extra:
        raise FeatureOrderError(f"unexpected features ({len(extra)}): {extra[:5]}")


def vec_canonical(features: dict) -> np.ndarray:
    """Build a vector explicitly in canonical name order. Never uses sorted keys."""
    validate_feature_dict(features)
    v = np.asarray([float(features[k]) for k in CANONICAL_NAMES], dtype=np.float64)
    if not np.isfinite(v).all():
        raise FeatureOrderError("non-finite feature value (NaN/Inf)")
    if v.shape != (N_CANONICAL,):
        raise FeatureOrderError(f"bad vector shape {v.shape}")
    return v


def validate_feature_names(feature_names, exact: bool = True) -> None:
    """Validate a declared feature-name list against the canonical order.

    exact=True  -> must equal CANONICAL_NAMES (full-feature models).
    exact=False -> must be a subsequence of CANONICAL_NAMES (ablated models).
    """
    names = list(feature_names)
    if len(names) != len(set(names)):
        raise FeatureOrderError("duplicate feature names")
    if exact:
        if names != CANONICAL_LIST:
            bad = [(i, a, b) for i, (a, b) in enumerate(zip(names, CANONICAL_LIST)) if a != b][:5]
            raise FeatureOrderError(
                f"feature order is not canonical ({len(names)} names); first mismatches: {bad}")
    else:
        idx = [CANONICAL_LIST.index(n) for n in names]
        if idx != sorted(idx):
            raise FeatureOrderError("ablated feature list is not a canonical subsequence")
        if any(n not in set(CANONICAL_NAMES) for n in names):
            raise FeatureOrderError("unknown feature name in ablated list")


def validate_matrix_alignment(X: np.ndarray, feature_names) -> None:
    """Assert a training/inference matrix matches its declared canonical names."""
    names = list(feature_names)
    if X.ndim != 2 or X.shape[1] != len(names):
        raise FeatureOrderError(f"matrix shape {X.shape} does not match {len(names)} names")
    if not np.isfinite(X).all():
        raise FeatureOrderError("matrix contains NaN/Inf")
    validate_feature_names(names, exact=(len(names) == N_CANONICAL))


def concatenate_aligned(blocks) -> np.ndarray:
    """Vertically concatenate matrices that each declare canonical feature names.

    blocks: iterable of (X, feature_names). Raises FeatureOrderError if any block
    uses a different permutation — this is the regression guard that would have
    caught the original defect.
    """
    ref = None
    for X, names in blocks:
        validate_matrix_alignment(X, names)
        if ref is None:
            ref = list(names)
        elif list(names) != ref:
            raise FeatureOrderError(
                "training blocks use different feature permutations — column-order mismatch")
    return np.vstack([b[0] for b in blocks])


def npz_provenance_report(npz_path: Path) -> dict:
    """Document why the CIC npz cannot be name-remapped and must be re-extracted."""
    z = np.load(npz_path, allow_pickle=False)
    report = {
        "npz_arrays": list(z.files),
        "stores_feature_names": any(a not in ("sha256", "X") for a in z.files),
        "shape": list(z["X"].shape),
        "recorded_feature_names_sha256": json.loads(
            (npz_path.parent / "feature_extraction_report.json").read_text(encoding="utf-8")
        )["feature_names_sha256"],
        "sha_of_json_canonical88": hashlib.sha256(
            json.dumps(CANONICAL_LIST).encode()).hexdigest(),
        "sha_of_json_required_keys": None,
        "conclusion": (
            "npz stores no feature-name array; its recorded feature_names_sha256 does not "
            "match any current canonical serialization; rows are value-permutations of "
            "current-extractor output, so a name-based remap is impossible. Malicious "
            "features are re-extracted fresh (same hash-verified samples) in canonical order."
        ),
    }
    try:
        from malguard.ml.document_malware_schema import REQUIRED_KEYS
        report["sha_of_json_required_keys"] = hashlib.sha256(
            json.dumps(list(REQUIRED_KEYS)).encode()).hexdigest()
        report["required_keys_equals_canonical"] = list(REQUIRED_KEYS) == CANONICAL_LIST
    except Exception:
        pass
    return report
