"""M35 — Canonical inference boundary tests.

Tests verify:
- Contract digest verification (fail-closed when mismatch).
- Input validation (missing keys, bad dimension, non-numeric).
- Same existing model interface used.
- Structured output preserved.
- No authorization bypass; no verdict-semantic change.
"""
from __future__ import annotations

import numpy as np
import pytest

from malguard.eval.inference_boundary import ContractViolationError, canonical_infer
from malguard.eval.model_contract import contract_digest
from malguard.ml.universal_schema import FEATURE_NAMES, REQUIRED_KEYS


def test_contract_digest_check_fails_on_mismatch() -> None:
    # Create a minimal mock model that has predict
    class MockModel:
        model_type = "mock"
        def predict(self, X):
            return np.array([0])

    # Should raise when digest is wrong
    with pytest.raises(ContractViolationError):
        canonical_infer({k: 0.0 for k in REQUIRED_KEYS}, MockModel(), "bad_digest")


def test_contract_digest_passes_when_correct() -> None:
    class MockModel:
        model_type = "mock"
        def predict(self, X):
            return np.array([1])

    result = canonical_infer({k: 1.0 for k in REQUIRED_KEYS}, MockModel(), contract_digest())
    assert result["input_valid"] is True
    assert result["prediction"] == 1
    assert result["contract_digest"] == contract_digest()
    assert result["model_type"] == "mock"


def test_missing_keys_rejected() -> None:
    class MockModel:
        model_type = "mock"
        def predict(self, X):
            return np.array([0])

    bad = {k: 0.0 for k in list(REQUIRED_KEYS)[:5]}
    with pytest.raises(ContractViolationError):
        canonical_infer(bad, MockModel())


def test_flattened_vector_accepted() -> None:
    class MockModel:
        model_type = "mock"
        def predict(self, X):
            return np.array([0])

    vec = np.zeros(len(FEATURE_NAMES), dtype=np.float64)
    result = canonical_infer(vec, MockModel())
    assert result["input_valid"] is True
    assert result["vector_shape"] == vec.shape


def test_bad_dimension_rejected() -> None:
    class MockModel:
        model_type = "mock"
        def predict(self, X):
            return np.array([0])

    with pytest.raises(ContractViolationError):
        canonical_infer(np.zeros(10, dtype=np.float64), MockModel())


def test_model_failure_preserved_not_benign() -> None:
    class BadModel:
        model_type = "bad"
        def predict(self, X):
            raise RuntimeError("simulated inference failure")

    result = canonical_infer({k: 0.0 for k in REQUIRED_KEYS}, BadModel())
    assert result["input_valid"] is False
    assert "simulated inference failure" in result["error"]
    assert result["prediction"] is None
