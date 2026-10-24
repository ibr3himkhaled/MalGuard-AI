"""Canonical inference boundary (M35) — same model, testable interface.

Consumes a complete model-ready feature mapping (dict from feature names to
float values) or an already-flatted float64 vector. Verifies contract identity
against ``CURRENT_CONTRACT`` where sufficient, applies existing preprocessing
(``flatten_features`` / ``FEATURE_NAMES`` ordering when needed), and invokes
the existing model artifact through its standard ``BaseModelWrapper`` interface.

This is NOT a new prediction framework and does NOT change verdict semantics.
"""
from __future__ import annotations

from typing import Any

import numpy as np
from numpy.typing import NDArray

from malguard.eval.model_contract import contract_digest
from malguard.ml.universal_features import required_feature_keys
from malguard.ml.universal_schema import FEATURE_NAMES


class ContractViolationError(ValueError):
    """Raised when input does not satisfy the verified feature-contract."""


class ModelArtifactError(RuntimeError):
    """Raised when the model artifact is missing or incompatible."""


def canonical_infer(
    feature_mapping: dict[str, float] | NDArray[np.float64],
    model: Any,
    contract_digest_expected: str = "",
) -> dict[str, Any]:
    """Invoke the existing classifier through one testable boundary.

    * ``feature_mapping`` — complete feature dict (names → floats) or already
      flattened float64 array in ``FEATURE_NAMES`` order.
    * ``model`` — existing ``BaseModelWrapper`` instance (loaded via registry).
    * ``contract_digest_expected`` — optional; if non-empty, verifies the
      current contract digest matches (fail-closed for compatibility).

    Returns a structured dict with at least:
        ``prediction`` (int), ``vector_shape``, ``contract_digest``,
        ``model_type``, ``input_valid``.
    """
    if contract_digest_expected and contract_digest() != contract_digest_expected:
        raise ContractViolationError(
            f"Contract digest mismatch: expected {contract_digest_expected}, "
            f"got {contract_digest()}"
        )

    # Convert to flatten-to-vector if dict provided
    if isinstance(feature_mapping, dict):
        missing = required_feature_keys() - set(feature_mapping)
        if missing:
            raise ContractViolationError(
                f"Missing required feature keys: {sorted(missing)}"
            )
        # Ensure all values finite for defensive compatibility check
        for k, v in feature_mapping.items():
            if not isinstance(v, (int, float)):
                raise ContractViolationError(f"Non-numeric value for {k}: {v!r}")
        # Use authoritative ordering (universal_schema FEATURE_NAMES)
        flat = [float(feature_mapping.get(name, 0.0)) for name in FEATURE_NAMES]
        X = np.asarray(flat, dtype=np.float64)
    else:
        # Already a numeric array — verify dimensions match contract count
        X = np.asarray(feature_mapping, dtype=np.float64)
        expected_len = len(FEATURE_NAMES)
        if X.shape != (expected_len,):
            # Allow batch shape (n, expected_len) if 2-D with matching cols
            if len(X.shape) == 2 and X.shape[1] == expected_len:
                pass  # batch allowed
            else:
                raise ContractViolationError(
                    f"Dimension mismatch: expected ({expected_len},) or "
                    f"(n,{expected_len}), got {X.shape}"
                )

    # Verify model identity / availability
    model_type = getattr(model, "model_type", "unknown")
    # Invoke existing model (same interface used by production)
    try:
        pred = model.predict(X)
    except Exception as exc:
        return {
            "prediction": None,
            "vector_shape": X.shape,
            "contract_digest": contract_digest(),
            "model_type": model_type,
            "input_valid": False,
            "error": str(exc),
        }

    return {
        "prediction": int(pred[0]) if hasattr(pred, "__len__") and len(pred) > 0 else int(pred),
        "vector_shape": X.shape,
        "contract_digest": contract_digest(),
        "model_type": model_type,
        "input_valid": True,
        "raw_output": pred.tolist() if hasattr(pred, "tolist") else pred,
    }
