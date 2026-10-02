"""Backwards-compatible adapter over the verified :mod:`local_explanation` path.

The previous implementation in this module was never called from production
code and was unsafe to trust: it selected ``shap_values[1]`` blindly (wrong for
multiclass output), cast ``expected_value`` to ``float`` unconditionally, fell
back to ``KernelExplainer`` for unsupported models, and reported mean absolute
SHAP values under the key ``feature_importance`` -- conflating a local
attribution with a global model ranking.

It now delegates to :func:`malguard.ml.explainability.local_explanation.explain`
and reports the same fields with an explicit ``unit``/``scope``/``available``
contract. An unavailable explanation returns empty contributions plus a
``reason``; it never returns a plausible-looking substitute.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from numpy.typing import NDArray

from malguard.ml.explainability.local_explanation import (
    LocalExplanation,
    local_explainer,
)


class SHAPExplainer:
    def explain(
        self,
        model: Any,
        X: NDArray[np.float64],
        feature_names: list[str],
    ) -> dict[str, Any]:
        explanation: LocalExplanation = local_explainer.explain(model, X, feature_names)
        payload = explanation.as_dict()
        payload["shap_values"] = (
            explanation.contributions if explanation.available else ()
        )
        payload["error"] = None if explanation.available else explanation.reason
        return payload


shap_explainer = SHAPExplainer()
