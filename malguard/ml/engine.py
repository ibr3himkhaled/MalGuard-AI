from __future__ import annotations

import numpy as np
from numpy.typing import NDArray

from malguard.common.types import MLResult
from malguard.core.exceptions import ModelNotFound
from malguard.ml.explainability.local_explanation import (
    SCOPE_GLOBAL,
    global_importance_kind,
    local_explainer,
)
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.ml.schema import (
    FeatureSchemaMismatch,
    check_feature_schema,
    contract_schema_id,
)
from malguard.ml.universal_features import FEATURE_DTYPE
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

#: Contract id used for models that are not bound to a registered schema.
UNREGISTERED_SCHEMA_VERSION = "unregistered"
UNREGISTERED_PREPROCESSING = "caller supplied"
UNREGISTERED_MISSING_VALUE_POLICY = "every expected key is required"


class MLEngine:
    def __init__(self, registry: ModelRegistry | None = None) -> None:
        self.registry = registry or ModelRegistry()

    def check_compatibility(
        self,
        features: dict[str, float | int | str | bool],
        model_name: str | None = None,
        model_version: str = "latest",
        target_analyzer: str | None = None,
    ):
        """Return the schema compatibility report without running inference."""
        model = self._resolve_model(model_name, model_version, target_analyzer)
        schema = self._schema_for(model)
        return check_feature_schema(
            features,
            model.feature_names,
            model_label=f"model {model.name} v{model.version}",
            required_names=schema.required_keys if schema else None,
        )

    def predict(
        self,
        features: dict[str, float | int | str | bool],
        model_name: str | None = None,
        model_version: str = "latest",
        target_analyzer: str | None = None,
    ) -> MLResult:
        model = self._resolve_model(model_name, model_version, target_analyzer)
        schema = self._schema_for(model)
        required = schema.required_keys if schema else None
        compatibility = check_feature_schema(
            features,
            model.feature_names,
            model_label=f"model {model.name} v{model.version}",
            required_names=required,
        )
        if not compatibility.compatible:
            raise FeatureSchemaMismatch(compatibility.describe())

        feature_vector = self._vectorize(
            features, model.feature_names, zero_fill=schema.optional_keys if schema else None
        )
        prediction = model.predict(feature_vector)
        confidence = model.predict_proba(feature_vector)
        importance = model.get_feature_importance()
        native = getattr(model, "model", model)
        explanation = local_explainer.explain(
            native,
            feature_vector,
            model.feature_names,
            cache_key=(model.name, model.version),
        )

        return MLResult(
            prediction=int(prediction[0]),
            confidence=float(confidence[0][1]) if confidence.ndim > 1 else float(confidence[0]),
            model_name=model.name,
            model_version=model.version,
            feature_importance=dict(
                sorted(importance.items(), key=lambda x: x[1], reverse=True)[:20]
            ),
            feature_importance_kind=global_importance_kind(native),
            feature_importance_scope=SCOPE_GLOBAL,
            local_explanation=explanation,
            feature_schema_id=compatibility.schema_id,
            schema_id=schema.schema_id if schema else _unregistered_schema_id(
                model.feature_names
            ),
        )

    def _schema_for(self, model):
        """Bind ``model`` to its registered schema contract, or ``None``.

        A model that declares ``target_analyzer='universal'`` must match the
        canonical contract *exactly, including feature order*; otherwise the
        model was written against a different schema and scoring with it would
        silently permute every feature.
        """
        names = tuple(model.feature_names)
        if getattr(model, "target_analyzer", "") == UNIVERSAL_SCHEMA.label:
            if not UNIVERSAL_SCHEMA.describes(names):
                raise FeatureSchemaMismatch(
                    f"model {model.name} v{model.version} targets "
                    f"'{UNIVERSAL_SCHEMA.label}' but its {len(names)} feature names do not "
                    f"match registered schema {UNIVERSAL_SCHEMA.schema_version} "
                    f"(id {UNIVERSAL_SCHEMA.schema_id}, {len(UNIVERSAL_SCHEMA.feature_names)} "
                    "features in contract order). Reordering or renaming features is a "
                    "schema change; refusing to score."
                )
            return UNIVERSAL_SCHEMA
        if names == UNIVERSAL_SCHEMA.feature_names:
            return UNIVERSAL_SCHEMA
        return None

    def _resolve_model(
        self,
        model_name: str | None,
        model_version: str,
        target_analyzer: str | None,
    ):
        if model_name:
            model = self.registry.load(model_name, model_version)
            if model is None:
                raise ModelNotFound(model_name, model_version)
            return model
        if target_analyzer:
            model = self.registry.get_active_for_analyzer(target_analyzer)
            if model is None:
                raise ModelNotFound(f"active_{target_analyzer}", model_version)
            return model
        raise ModelNotFound("default", model_version)

    def _vectorize(
        self,
        features: dict,
        feature_names: list[str],
        zero_fill: frozenset[str] | None = None,
    ) -> NDArray[np.float64]:
        vec = np.zeros(len(feature_names), dtype=np.float64)
        for i, name in enumerate(feature_names):
            if name not in features:
                if zero_fill is not None and name in zero_fill:
                    continue
                raise FeatureSchemaMismatch(
                    f"feature schema mismatch: {name!r} absent from extracted features"
                )
            vec[i] = float(features[name])
        return vec.reshape(1, -1)


def _unregistered_schema_id(feature_names: list[str]) -> str:
    return contract_schema_id(
        schema_version=UNREGISTERED_SCHEMA_VERSION,
        feature_names=feature_names,
        dtype=FEATURE_DTYPE,
        extractor="unregistered",
        extractor_version="unregistered",
        missing_value_policy=UNREGISTERED_MISSING_VALUE_POLICY,
        preprocessing=UNREGISTERED_PREPROCESSING,
    )
