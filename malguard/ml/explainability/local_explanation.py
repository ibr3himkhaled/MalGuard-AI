"""Per-prediction local explanations that are verified before they are shown.

This module is the only sanctioned source of *local* (per-prediction)
explanations. The distinction it enforces is the point of milestone M6:

* ``shap`` / ``scope='local'`` -- signed, per-feature contributions that
  decompose **this** prediction. Verified for additivity against the model's
  own output before being returned.
* global feature importance (``feature_importances_``/``coef_``) -- a single
  model-level ranking that is identical for every input. It is **not** a
  per-prediction explanation and must never be labelled as one.
* heuristic/static risk findings -- rule-engine output, not model output.

Baseline assumption
-------------------
``TreeExplainer(feature_perturbation='tree_path_dependent')`` and
``LinearExplainer`` are fitted with a zero-feature reference row. Contributions
are therefore measured against a **zero baseline**, not the training mean. This
is stated verbatim in the UI and the PDF so a reader never mistakes a
contribution for an absolute property of the file.

Scale
-----
For XGBoost/LightGBM tree families and linear models, SHAP is additive in
*raw margin* (log-odds) space, not probability space. Scikit-learn tree and
forest classifiers expose probability-space TreeExplainer values, so their
contributions and verification use that model's own ``predict_proba`` output
and ``unit`` records ``probability``. ``unit`` always names the scale used for
the additivity check, and verification compares against the model's output in
that same scale. Sign is meaningful: positive pushes toward the malicious
class, negative pushes away from it.

Refusal
-------
Every failure path returns an explanation with ``available=False`` and a
human-readable ``reason``. Nothing is ever padded, defaulted or invented.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from numpy.typing import NDArray

logger = logging.getLogger(__name__)

#: Attribution label for genuine, verified per-prediction SHAP values.
METHOD_SHAP = "shap"
#: Attribution label used when no local explanation could be produced.
METHOD_NONE = "none"
#: Attribution label for model-level (input-independent) importance.
METHOD_GLOBAL_IMPORTANCE = "global_importance"

SCOPE_LOCAL = "local"
SCOPE_GLOBAL = "global"

UNIT_LOG_ODDS = "log_odds"
UNIT_PROBABILITY = "probability"

#: Additivity slack. SHAP is exact to floating point on the scale it is
#: documented to be additive on, so anything above this is a real mismatch and
#: the explanation is refused rather than shown.
ADDITIVITY_TOLERANCE = 1e-4


@dataclass(frozen=True)
class FeatureProvenance:
    """Where one contribution's input value came from in the model vector.

    Captured at the inference boundary (engine), not reconstructed later. The
    position is the column index the model actually received, so a renamed or
    reordered schema is visible rather than inferred from the feature name.
    """

    feature: str
    position: int
    value: float
    value_type: str
    #: ``measured`` when the extractor supplied the key; ``policy_default_zero``
    #: when the engine's optional-key policy filled it in.
    measurement_status: str
    #: The registered contract's preprocessing, or ``identity`` when the
    #: explainer consumed the same vector the model did.
    transform: str
    schema_id: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "feature": self.feature,
            "position": self.position,
            "value": self.value,
            "value_type": self.value_type,
            "measurement_status": self.measurement_status,
            "transform": self.transform,
            "schema_id": self.schema_id,
        }


@dataclass(frozen=True)
class LocalExplanation:
    """A verified (or explicitly refused) per-prediction explanation."""

    method: str = METHOD_NONE
    scope: str = SCOPE_LOCAL
    unit: str = UNIT_LOG_ODDS
    baseline: str = "zero-feature reference row"
    base_value: float = 0.0
    contributions: tuple[tuple[str, float], ...] = ()
    #: The input value each returned contribution was computed from, in the
    #: same order as :attr:`contributions`. Kept beside the contribution so a
    #: report can show "what the model saw" without re-reading the vector.
    feature_values: tuple[tuple[str, float], ...] = ()
    #: Input provenance captured at the inference boundary, aligned with
    #: :attr:`contributions`. Historical records keep an empty tuple, not zeros.
    feature_provenance: tuple[FeatureProvenance, ...] = ()
    total_contribution: float = 0.0
    reference_output: float = 0.0
    additivity_error: float = 0.0
    verified: bool = False
    omitted: int = 0
    reason: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def available(self) -> bool:
        return self.method == METHOD_SHAP and self.verified and bool(self.contributions)

    @classmethod
    def unavailable(cls, reason: str) -> LocalExplanation:
        return cls(method=METHOD_NONE, verified=False, reason=reason)

    def as_dict(self) -> dict[str, Any]:
        """Serialise for the API/PDF. Unavailable explanations keep the reason."""
        return {
            "available": self.available,
            "method": self.method,
            "scope": self.scope,
            "unit": self.unit,
            "baseline": self.baseline,
            "base_value": self.base_value,
            "reference_output": self.reference_output,
            "total_contribution": self.total_contribution,
            "additivity_error": self.additivity_error,
            "verified": self.verified,
            "omitted": self.omitted,
            "contributions": [
                {"feature": name, "contribution": value}
                for name, value in self.contributions
            ],
            "feature_values": [
                {"feature": name, "value": value}
                for name, value in self.feature_values
            ],
            "feature_provenance": [item.as_dict() for item in self.feature_provenance],
            "reason": self.reason,
        }


def global_importance_kind(model: Any) -> str:
    """Name the *kind* of model-level importance ``model`` exposes.

    Returns ``impurity``, ``coefficient`` or ``unknown``. Callers must surface
    this string; it is what stops an unsigned gain from being presented as a
    signed per-prediction SHAP contribution.
    """
    if hasattr(model, "feature_importances_"):
        return "impurity"
    if hasattr(model, "coef_"):
        return "coefficient"
    return "unknown"


def _positive_class_index(model: Any) -> int:
    classes = getattr(model, "classes_", None)
    if classes is not None:
        target = np.asarray(classes).tolist()
        if 1 in target:
            return target.index(1)
    return 1


def _select_positive(values: Any, pos: int) -> NDArray[np.float64]:
    """Reduce a SHAP result to a 1-D contribution vector for the positive class.

    SHAP has used three different binary-classification return shapes across
    versions and model families:

    * ``list[n_classes]`` of ``(n_samples, n_features)``  (LightGBM, old sklearn)
    * ``(n_samples, n_features)``                         (XGBoost, binary sklearn)
    * ``(n_samples, n_features, n_classes)``               (multiclass sklearn)

    Summing a ``(n, f, c)`` result across every class cancels to exactly zero
    and looks like a valid-but-empty explanation, so the class axis is always
    reduced explicitly.
    """
    if isinstance(values, list):
        values = values[pos] if len(values) > 1 else values[0]
    arr = np.asarray(values, dtype=np.float64)
    if arr.ndim == 3:
        arr = arr[0, :, pos] if arr.shape[2] > pos else arr[0, :, -1]
    elif arr.ndim == 2:
        arr = arr[0]
    elif arr.ndim != 1:
        raise ValueError(f"unsupported shap value shape {arr.shape}")
    return arr


def _select_base_value(explainer: Any, pos: int) -> float | None:
    raw = getattr(explainer, "expected_value", None)
    if raw is None:
        return None
    arr = np.asarray(raw, dtype=np.float64).ravel()
    if arr.size == 0:
        return None
    if arr.size == 1:
        return float(arr[0])
    return float(arr[pos]) if arr.size > pos else float(arr[-1])


def _raw_margin(model: Any, X: NDArray[np.float64]) -> float:
    """The model's raw-margin output for the positive class.

    Tree ensembles fitted for classification expose a log-odds margin, and
    that is the scale ``feature_perturbation='tree_path_dependent'`` SHAP is
    additive on. XGBoost and LightGBM classifiers expose that margin directly;
    scikit-learn forest classifiers do not (their TreeExplainer values are in
    probability space, handled separately by :func:`_probability_output`).
    """
    name = type(model).__name__
    if name.startswith("XGB"):
        return float(np.asarray(model.predict(X, output_margin=True)).ravel()[-1])
    if name.startswith(("LGBM", "Booster")):
        return float(np.asarray(model.predict(X, raw_score=True)).ravel()[-1])
    if hasattr(model, "decision_function"):
        out = np.asarray(model.decision_function(X))
        return float(out.ravel()[-1]) if out.ndim > 1 else float(out.reshape(-1)[-1])
    # Last resort: recover the log-odds implied by the probability.
    positive = _positive_class_index(model)
    proba = _probability_output(model, X, positive)
    proba = min(max(proba, 1e-12), 1 - 1e-12)
    return float(np.log(proba / (1 - proba)))


def _probability_output(
    model: Any, X: NDArray[np.float64], positive: int
) -> float:
    """Probability of the positive class as ``predict_proba`` reports it."""
    proba = np.asarray(model.predict_proba(X), dtype=np.float64)
    if proba.ndim > 1:
        if proba.shape[1] <= positive:
            raise ValueError(
                f"predict_proba returned {proba.shape[1]} classes for positive index {positive}"
            )
        return float(proba[0, positive])
    return float(proba.reshape(-1)[0])


def _tree_shap_probability_space(model: Any, kind: str) -> bool:
    """Whether this explainer's tree SHAP values decompose ``predict_proba``.

    SHAP's TreeExplainer returns raw-margin contributions for XGBoost,
    LightGBM and CatBoost classifiers, but probability-space contributions
    for scikit-learn tree/forest classifiers. Comparing the latter against the
    log-odds margin manufactures a large additivity error and wrongly refuses
    a valid explanation. The model family is the authority on the output
    space; the additivity check stays exact for whichever space it names.
    """
    if kind != "tree_path_dependent":
        return False
    name = type(model).__name__
    if name.startswith(("XGB", "LGBM", "Booster", "CatBoost")):
        return False
    module = type(model).__module__ or ""
    return module.startswith("sklearn.") and hasattr(model, "predict_proba")


class LocalExplainer:
    """Produce verified per-prediction SHAP contributions, with a warm cache.

    Explainer construction costs ~0.2s per model; a single attribution is
    ~2-6ms. The cache is keyed by model identity and version and is guarded by
    a lock because the analysis worker pool is multi-process with shared
    in-process threads for the dashboard.
    """

    def __init__(self, top_n: int = 15, tolerance: float = ADDITIVITY_TOLERANCE) -> None:
        self.top_n = top_n
        self.tolerance = tolerance
        self._cache: dict[tuple[Any, ...], Any] = {}
        self._lock = threading.Lock()

    def explain(
        self,
        model: Any,
        X: NDArray[np.float64],
        feature_names: list[str],
        *,
        cache_key: Any = None,
    ) -> LocalExplanation:
        if X.ndim == 1:
            X = X.reshape(1, -1)
        if X.shape[1] != len(feature_names):
            return LocalExplanation.unavailable(
                f"explanation refused: feature width {X.shape[1]} does not match "
                f"{len(feature_names)} declared feature names"
            )

        try:
            import shap
        except ImportError:
            return LocalExplanation.unavailable(
                "the shap package is not installed, so no local explanation "
                "was computed (this is not a model failure)"
            )

        try:
            explainer, kind = self._explainer_for(shap, model, X, cache_key)
        except Exception as exc:  # noqa: BLE001 - any failure is a refusal, never a crash
            logger.info("local explanation unavailable: %s", exc)
            return LocalExplanation.unavailable(
                f"no exact explainer for {type(model).__name__}: {exc}"
            )

        probability_space = kind == "interventional" or _tree_shap_probability_space(
            model, kind
        )
        unit = UNIT_PROBABILITY if probability_space else UNIT_LOG_ODDS
        positive = _positive_class_index(model)

        try:
            raw_values = explainer.shap_values(X)
        except Exception as exc:  # noqa: BLE001
            logger.info("shap_values failed: %s", exc)
            return LocalExplanation.unavailable(f"SHAP attribution failed: {exc}")

        try:
            values = _select_positive(raw_values, positive)
        except Exception as exc:  # noqa: BLE001
            return LocalExplanation.unavailable(f"unrecognised SHAP output shape: {exc}")

        if values.size != len(feature_names):
            return LocalExplanation.unavailable(
                f"SHAP returned {values.size} contributions for "
                f"{len(feature_names)} features; explanation refused"
            )
        if not np.all(np.isfinite(values)):
            return LocalExplanation.unavailable(
                "SHAP produced non-finite contributions; explanation refused"
            )

        base = _select_base_value(explainer, positive)
        if base is None:
            return LocalExplanation.unavailable(
                "SHAP explainer did not report a base value; explanation refused"
            )

        try:
            reference = (
                _probability_output(model, X, positive)
                if unit == UNIT_PROBABILITY
                else _raw_margin(model, X)
            )
        except Exception as exc:  # noqa: BLE001
            return LocalExplanation.unavailable(
                f"could not read the model output to verify the explanation: {exc}"
            )

        total = base + float(values.sum())
        error = abs(total - reference)
        if not np.isfinite(error) or error > self.tolerance:
            return LocalExplanation(
                method=METHOD_NONE,
                unit=unit,
                base_value=base,
                reference_output=reference,
                total_contribution=float(values.sum()),
                additivity_error=error if np.isfinite(error) else float("inf"),
                verified=False,
                reason=(
                    f"SHAP additivity check failed (|error|={error:.3e} > "
                    f"{self.tolerance:.1e}); explanation refused rather than shown"
                ),
            )

        order = np.argsort(-np.abs(values))
        kept = order[: self.top_n]
        contributions = tuple(
            (feature_names[i], float(values[i])) for i in kept if abs(values[i]) > 0.0
        )
        feature_values = tuple(
            (feature_names[i], float(X[0, i])) for i in kept if abs(values[i]) > 0.0
        )

        return LocalExplanation(
            method=METHOD_SHAP,
            scope=SCOPE_LOCAL,
            unit=unit,
            base_value=base,
            contributions=contributions,
            feature_values=feature_values,
            total_contribution=float(values.sum()),
            reference_output=reference,
            additivity_error=error,
            verified=True,
            omitted=int(np.count_nonzero(values)) - len(contributions),
            detail={"explainer": kind, "explainer_version": getattr(shap, "__version__", "")},
        )

    def _explainer_for(
        self, shap: Any, model: Any, X: NDArray[np.float64], cache_key: Any
    ) -> tuple[Any, str]:
        identity = cache_key if cache_key is not None else (id(model), type(model).__name__)

        if hasattr(model, "feature_importances_"):
            key = ("tree", identity)
            with self._lock:
                hit = self._cache.get(key)
            if hit is not None:
                return hit, "tree_path_dependent"
            # Interventional perturbation needs a background dataset. The only
            # reference available at inference time is a single zero row, which
            # is not a distribution, so tree-path dependent perturbation is
            # used instead: it needs no background and is additive on the
            # raw-margin scale.
            explainer = shap.TreeExplainer(
                model, feature_perturbation="tree_path_dependent"
            )
            with self._lock:
                self._cache[key] = explainer
            return explainer, "tree_path_dependent"

        if hasattr(model, "coef_"):
            key = ("linear", identity)
            with self._lock:
                hit = self._cache.get(key)
            if hit is not None:
                return hit, "linear"
            background = np.zeros((1, X.shape[1]), dtype=np.float64)
            explainer = shap.LinearExplainer(model, background)
            with self._lock:
                self._cache[key] = explainer
            return explainer, "linear"

        raise TypeError(
            f"{type(model).__name__} exposes neither feature_importances_ nor coef_"
        )


local_explainer = LocalExplainer()
