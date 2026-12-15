"""The training matrix must be built in the feature contract's order.

``scripts/ml/cic_trap4phish_extract.py`` used ``list(REQUIRED_KEYS)`` — a
frozenset — as its column order, and
``scripts/build_blocked_route_datasets.py`` relabelled those columns with the
contract names without checking. Every column was therefore silently permuted,
and ``legacy_office_lightgbm_unified_candidate v1.0.0`` was trained on the wrong
feature at every index. These tests pin the order and make the dataset builder
fail closed instead of relabelling an unnamed matrix.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import numpy as np
import pytest

from malguard.ml.document_malware_features import extract_document_malware_features
from malguard.ml.document_malware_schema import MEASURED_FEATURE_NAMES

REPO_ROOT = Path(__file__).resolve().parents[3]


def _load(name: str, path: Path):
    if not path.exists():
        pytest.skip(f"external script not present: {path}")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


extract = _load(
    "cic_trap4phish_extract_under_test",
    REPO_ROOT / "scripts" / "ml" / "cic_trap4phish_extract.py",
)
builder = _load(
    "build_blocked_route_datasets_under_test",
    REPO_ROOT / "scripts" / "build_blocked_route_datasets.py",
)


def test_extraction_order_is_the_feature_contract():
    assert tuple(extract.FEATURE_ORDER) == tuple(MEASURED_FEATURE_NAMES)


def test_feature_vector_follows_the_contract_order_not_dict_order():
    by_contract_index = {name: float(i) for i, name in enumerate(MEASURED_FEATURE_NAMES)}
    shuffled = dict(reversed(list(by_contract_index.items())))
    row = extract.feature_vector(shuffled)
    expected = [float(i) for i in range(len(MEASURED_FEATURE_NAMES))]
    assert row.tolist() == expected


def test_ooxml_and_ole_vectors_place_magic_flags_at_their_named_indices():
    """Cross-format: the named position must carry that format's measurement."""
    names = list(MEASURED_FEATURE_NAMES)
    ole = bytearray(512)
    ole[:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    ole[30:32] = (9).to_bytes(2, "little")
    zip_bytes = b"PK\x03\x04" + b"\x00" * 512

    ole_row = extract.feature_vector(extract_document_malware_features(bytes(ole)))
    zip_row = extract.feature_vector(extract_document_malware_features(zip_bytes))
    assert ole_row[names.index("has_ole_magic")] == 1.0
    assert ole_row[names.index("has_zip_magic")] == 0.0
    assert zip_row[names.index("has_zip_magic")] == 1.0
    assert zip_row[names.index("has_ole_magic")] == 0.0


def _write_matrix(tmp_path: Path, names: object) -> Path:
    payload = {"sha256": np.array(["a" * 64, "b" * 64]), "X": np.zeros((2, 88))}
    if names is not None:
        payload["feature_names"] = np.asarray(names)
    tmp_path.mkdir(parents=True, exist_ok=True)
    np.savez(tmp_path / "document_malware_features.npz", **payload)
    return tmp_path


def test_builder_accepts_a_matrix_named_in_contract_order(tmp_path):
    hashes, matrix = builder._load_cic_matrix(_write_matrix(tmp_path, MEASURED_FEATURE_NAMES))
    assert hashes == ["a" * 64, "b" * 64]
    assert matrix.shape == (2, 88)


def test_builder_rejects_a_unnamed_matrix(tmp_path):
    with pytest.raises(ValueError, match="no feature_names"):
        builder._load_cic_matrix(_write_matrix(tmp_path / "unnamed", None))


def test_builder_rejects_a_permuted_matrix(tmp_path):
    with pytest.raises(ValueError, match="contract order"):
        builder._load_cic_matrix(
            _write_matrix(tmp_path / "permuted", list(MEASURED_FEATURE_NAMES)[::-1])
        )
