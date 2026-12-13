from __future__ import annotations

import logging
from dataclasses import replace
from typing import Any

import numpy as np
from numpy.typing import NDArray

from malguard.common.types import MLResult
from malguard.core.exceptions import ModelNotFound
from malguard.ml.explainability.local_explanation import (
    SCOPE_GLOBAL,
    FeatureProvenance,
    global_importance_kind,
    local_explainer,
)
from malguard.ml.model_selection import ModelSelectionManager
from malguard.ml.pe_subtypes import (
    detect_pe_subtype,
    parse_supported_subtypes,
    require_supported_subtype,
)
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.ml.schema import (
    FeatureSchemaMismatch,
    check_feature_schema,
    contract_schema_id,
)
from malguard.ml.universal_features import FEATURE_DTYPE
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
from malguard.ml.verification import load_manifest, record_fallback_event
from malguard.monitoring.metrics import record_model_load_failure

logger = logging.getLogger(__name__)

#: Contract id used for models that are not bound to a registered schema.
UNREGISTERED_SCHEMA_VERSION = "unregistered"
UNREGISTERED_PREPROCESSING = "caller supplied"
UNREGISTERED_MISSING_VALUE_POLICY = "every expected key is required"

#: ``target_analyzer`` value that marks a model as PE-scoped, and therefore
#: subject to the subtype capability gate in :meth:`MLEngine._check_pe_subtype_capability`.
PE_TARGET_ANALYZER = "pe"


def _positive_class_column(estimator: Any) -> int:
    """Which probability column is the malicious (positive) class.

    The estimator's own ``classes_`` metadata decides, so a candidate whose
    labels are ordered ``[1, 0]`` is read correctly instead of having its
    benign column published as a malware score. A declared class set that is
    not the binary ``[0, 1]`` contract is refused; it is not guessed from the
    column position. Estimators with no ``classes_`` (test doubles and old
    wrapper shapes) keep the documented binary column-1 contract.
    """
    classes = getattr(estimator, "classes_", None)
    if classes is None:
        return 1
    labels = np.asarray(classes).tolist()
    if len(labels) != 2 or set(labels) != {0, 1}:
        raise FeatureSchemaMismatch(
            f"the model declares classes {labels}; binary serving requires "
            "[0, 1] with 1 as the malicious class"
        )
    return labels.index(1)


def _registered_schemas() -> tuple[Any, ...]:
    """Every feature contract this build knows how to validate against.

    The PE contract is imported lazily and defensively: it is a newer contract
    than the shipped universal one, and a PE-only deployment that has never
    trained against it must still be able to score with the universal models.
    An import failure here would take the whole engine down, so it degrades to
    "only the universal contract is registered" instead.
    """
    schemas: list[Any] = [UNIVERSAL_SCHEMA]
    try:
        from malguard.ml.pe_schema import PE_SCHEMA as _PE_SCHEMA

        schemas.append(_PE_SCHEMA)
    except Exception:  # pragma: no cover - only on a broken install
        pass
    # The Win64 contract is a *different* feature schema from the Win32 PE
    # contract, so it is registered separately rather than replacing it. Both
    # are matched by exact feature names, and the labels stay distinct.
    try:
        from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA as _EMBER_PE_SCHEMA

        schemas.append(_EMBER_PE_SCHEMA)
    except Exception:  # pragma: no cover - only on a broken install
        pass
    # The managed-.NET hybrid contract (Candidate C2, 469 features) is likewise
    # a distinct feature schema: 373 PE contract names followed by the 96-feature
    # dotnet_metadata_v1 block, in exactly the order the frozen artifact was
    # trained and externally evaluated against. Matched by exact feature names
    # like every other registered contract; a registration failure degrades to
    # "not registered" rather than taking the engine down.
    try:
        from malguard.ml.dotnet_hybrid_schema import DOTNET_HYBRID_SCHEMA as _DOTNET_HYBRID

        schemas.append(_DOTNET_HYBRID)
    except Exception:  # pragma: no cover - only on a broken install
        pass
    # The four dedicated Word/Excel OOXML contracts. Each has its own name
    # namespace and target analyzer; registering them together does not merge
    # them, because binding is by exact ordered feature names.
    try:
        from malguard.ml.ooxml_document_schema import (
            OOXML_DOCUMENT_SCHEMAS as _OOXML_DOCUMENT_SCHEMAS,
        )

        schemas.extend(_OOXML_DOCUMENT_SCHEMAS)
    except Exception:  # pragma: no cover - only on a broken install
        pass
    # The dedicated MSI contract. MSI is a Windows Installer database, not a
    # PE executable; its schema is independent of PE and Office contracts.
    try:
        from malguard.ml.msi_document_schema import MSI_SCHEMAS as _MSI_SCHEMAS

        schemas.extend(_MSI_SCHEMAS)
    except Exception:  # pragma: no cover - only on a broken install
        pass
    # The five dedicated archive-format contracts. Each archive format is a
    # distinct population (ZIP, RAR, 7Z, TAR, GZIP) and gets its own schema
    # bound to its own candidate model; none share a model with another.
    try:
        from malguard.ml.archive_schemas import ARCHIVE_SCHEMAS as _ARCHIVE_SCHEMAS

        schemas.extend(_ARCHIVE_SCHEMAS)
    except Exception:  # pragma: no cover - only on a broken install
        pass
    # The two dedicated PowerPoint contracts: legacy OLE ``.ppt`` (45 features)
    # and OOXML ``.pptx`` (62). Registering them binds each model by its exact
    # ordered names; without this the models are reported as ``unregistered``
    # and diagnostics cannot resolve the vector the model actually scored.
    try:
        from malguard.ml.powerpoint_schema import PPT_SCHEMA, PPTX_SCHEMA

        schemas.extend((PPT_SCHEMA, PPTX_SCHEMA))
    except Exception:  # pragma: no cover - only on a broken install
        pass
    # The 88-feature serving contract of the legacy Word/Excel document models.
    # The 89-name training contract adds ``document_type_code``; inference never
    # supplies it, so binding the models to the measured 88 names is what makes
    # their recorded schema a real contract and their diagnostics honest.
    try:
        from malguard.ml.document_malware_schema import (
            DOCUMENT_MALWARE_MEASURED_SCHEMA as _DOCUMENT_MEASURED,
        )

        schemas.append(_DOCUMENT_MEASURED)
    except Exception:  # pragma: no cover - only on a broken install
        pass
    return tuple(schemas)


def registered_schema_metadata(schema_id: str | None) -> dict[str, Any] | None:
    """The registered contract behind ``schema_id``, or ``None``.

    Used by the explanation explorer to state which extractor produced the
    model input and how the vector was assembled. A model served without a
    registered contract has no recorded metadata; the caller must render that
    as unavailable rather than inventing one.
    """
    if not schema_id:
        return None
    for schema in _registered_schemas():
        if schema.schema_id != schema_id:
            continue
        return {
            "schema_id": schema.schema_id,
            "names_id": schema.names_id,
            "label": schema.label,
            "schema_version": schema.schema_version,
            "feature_count": len(schema.feature_names),
            "dtype": schema.dtype,
            "extractor": schema.extractor,
            "extractor_version": schema.extractor_version,
            "preprocessing": schema.preprocessing,
            "missing_value_policy": schema.missing_value_policy,
        }
    return None


def _explicitly_compatible(model, schema) -> bool:
    """Whether ``schema`` explicitly declares ``model`` as a compatible model.

    Entries are ``"name"`` or ``"name:version"``; a versioned entry binds to
    that exact version, a bare name to any version of that model. Used only by
    :meth:`MLEngine._schema_for` to let a PE-scoped model bind to its own
    distinct registered contract instead of the shared ``pe`` contract.
    """
    model_name = str(getattr(model, "name", "") or "")
    model_version = str(getattr(model, "version", "") or "")
    if not model_name:
        return False
    for entry in schema.compatible_models or ():
        name, _, version = str(entry).partition(":")
        if name != model_name:
            continue
        if not version or version == model_version:
            return True
    return False


def _same_route_verified(route: str, candidate: Any) -> bool:
    """True only when the manifest proves this exact same-route candidate ran."""
    manifest = load_manifest()
    if manifest is None:
        return False
    proof = manifest.record(route, candidate.algorithm)
    if proof is None:
        return False
    candidate_id = f"{route}/{candidate.algorithm}/{candidate.name}@v{candidate.version}"
    return bool(
        proof.candidate_id == candidate_id
        and proof.load_success
        and proof.schema_match
        and proof.inference_success
    )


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
        enforce_pe_subtypes: bool = True,
        allow_fallback: bool = True,
    ) -> MLResult:
        """Score one sample, transparently retrying a verified same-route model.

        A failed automatic winner never silently becomes a different model: the
        returned :class:`MLResult` names the model actually used and carries an
        explicit ``fallback`` record with the original choice and exact reason.
        """
        try:
            return self._predict_once(
                features, model_name, model_version, target_analyzer, enforce_pe_subtypes
            )
        except Exception as exc:  # noqa: BLE001 - any load/execute failure is eligible
            if not allow_fallback or not target_analyzer:
                raise
            reason = f"{type(exc).__name__}: {exc}"
            try:
                selection = ModelSelectionManager().evaluate_candidates(target_analyzer)
            except Exception:  # noqa: BLE001 - never mask the original failure
                raise exc
            original_algorithm = (
                selection.selection.algorithm if selection.selection else "unknown"
            )
            for candidate in selection.eligible_candidates:
                if candidate.name == model_name and candidate.version == model_version:
                    continue
                if not _same_route_verified(target_analyzer, candidate):
                    continue
                try:
                    result = self._predict_once(
                        features,
                        candidate.name,
                        candidate.version,
                        target_analyzer,
                        enforce_pe_subtypes,
                    )
                except Exception:  # noqa: BLE001 - try the next verified candidate
                    continue
                fallback = {
                    "original_algorithm": original_algorithm,
                    "original_candidate": str(model_name or ""),
                    "original_version": str(model_version or ""),
                    "executed_algorithm": candidate.algorithm,
                    "executed_candidate": candidate.name,
                    "executed_version": candidate.version,
                    "route": target_analyzer,
                    "reason": reason,
                    "fallback_applied": True,
                }
                result.fallback = fallback
                record_fallback_event(fallback)
                logger.warning(
                    "ML runtime fallback on route %s: %s -> %s (%s)",
                    target_analyzer,
                    model_name,
                    candidate.name,
                    reason,
                )
                return result
            raise

    def _predict_once(
        self,
        features: dict[str, float | int | str | bool],
        model_name: str | None,
        model_version: str,
        target_analyzer: str | None,
        enforce_pe_subtypes: bool,
    ) -> MLResult:
        """Score one sample with one explicit model, without fallback."""
        try:
            model = self._resolve_model(model_name, model_version, target_analyzer)
        except Exception:  # noqa: BLE001 - model loading failures are recorded
            record_model_load_failure()
            raise
        schema = self._schema_for(model)
        required = schema.required_keys if schema else None
        # Schema validation runs FIRST, so a malformed input reports the schema
        # error it always reported rather than being reclassified as a routing
        # problem. The gate then only ever sees a well-formed vector.
        compatibility = check_feature_schema(
            features,
            model.feature_names,
            model_label=f"model {model.name} v{model.version}",
            required_names=required,
        )
        if not compatibility.compatible:
            raise FeatureSchemaMismatch(compatibility.describe())

        if enforce_pe_subtypes:
            self._check_pe_subtype_capability(model, features)

        feature_vector = self._vectorize(
            features, model.feature_names, zero_fill=schema.optional_keys if schema else None
        )
        native = getattr(model, "model", model)
        positive = _positive_class_column(native)
        prediction = model.predict(feature_vector)
        confidence = model.predict_proba(feature_vector)
        importance = model.get_feature_importance()
        explanation = local_explainer.explain(
            native,
            feature_vector,
            model.feature_names,
            cache_key=(model.name, model.version),
        )
        explanation = self._with_feature_provenance(
            explanation, feature_vector, model.feature_names, features, schema
        )

        result = MLResult(
            prediction=int(prediction[0]),
            confidence=(
                float(confidence[0][positive])
                if confidence.ndim > 1
                else float(confidence[0])
            ),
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
        # Serving policy belongs to the artifact, so attach it here once. The
        # threshold is deliberately not attached: this method does not apply a
        # sidecar threshold to the estimator's prediction, and only the caller
        # that really recomputes the class may claim one was applied.
        policy = getattr(model, "enforcement", None)
        if policy is not None:
            result.experimental = bool(getattr(model, "experimental", False))
            result.enforcement_eligible = bool(policy.enforceable)
            result.enforcement_reason = str(policy.reason)
            result.configured_enforcement_mode = str(policy.configured_mode)
            result.effective_enforcement_mode = str(policy.effective_mode)
        result.calibration_status = str(
            getattr(model, "calibration_status", "not_recorded")
        )
        return result

    @staticmethod
    def _with_feature_provenance(
        explanation: Any,
        feature_vector: NDArray[np.float64],
        feature_names: list[str],
        features: dict,
        schema: Any,
    ) -> Any:
        """Attach the exact model-vector position and status to each explained value.

        Only the retained contributions are recorded, so the stored provenance
        stays bounded; ``model_feature_count`` states the full vector width.
        Nothing is attached to a refused explanation.
        """
        if not getattr(explanation, "feature_values", ()):
            return explanation
        positions = {name: index for index, name in enumerate(feature_names)}
        transform = schema.preprocessing if schema is not None else "identity"
        schema_id = schema.schema_id if schema is not None else ""
        provenance = tuple(
            FeatureProvenance(
                feature=name,
                position=positions.get(name, -1),
                value=value,
                value_type=str(feature_vector.dtype),
                measurement_status=(
                    "measured" if name in features else "policy_default_zero"
                ),
                transform=transform,
                schema_id=schema_id,
            )
            for name, value in explanation.feature_values
        )
        return replace(
            explanation,
            feature_provenance=provenance,
            detail={
                **explanation.detail,
                "model_feature_count": len(feature_names),
                "captured_positions": "explained_contributions",
            },
        )

    def _check_pe_subtype_capability(self, model, features):
        """Refuse to score a PE subtype the model was never measured on.

        Scope is deliberately narrow. It applies only when **both** hold:

        - the model's contract is the PE contract (``schema.label == 'pe'`` or
          ``target_analyzer == 'pe'``), and
        - the model carries a subtype declaration or is a PE model that should
          have carried one.

        The universal contract (v1.0.0, the three shipped production models) has
        no subtypes and no PE analyser binding, so it is untouched -- these
        models are not making claims about PE subtypes and must keep behaving
        exactly as they did. Extending the gate to them would break the active
        production model for no safety gain.

        A model with an **empty** declaration raises rather than passing. An
        undeclared PE model is an unmeasured one; defaulting it to "supports
        everything" is how a .NET-only model ends up answering for Win64.

        Returns the :class:`SubtypeDetection` for callers that want it, or
        ``None`` when the gate does not apply.
        """
        label = getattr(model, "target_analyzer", "") or ""
        if label != PE_TARGET_ANALYZER:
            return None

        declared = getattr(model, "supported_pe_subtypes", ()) or ()
        supported = parse_supported_subtypes(list(declared))
        detection = detect_pe_subtype(features)
        require_supported_subtype(
            supported,
            detection,
            model_label=f"model {model.name} v{model.version}",
        )
        return detection

    def _schema_for(self, model):
        """Bind ``model`` to its registered schema contract, or ``None``.

        Resolution is by **feature names**, not by the model's declared
        ``target_analyzer``. Names are the ground truth: they are what actually
        determines the meaning of column 7. The declared analyzer is used the
        other way round, as an assertion -- a model that *claims* a contract must
        match it exactly, including order, or it was written against something
        else and scoring with it would silently permute every feature.

        Matching names under a different declared analyzer is not an error. A PE
        model registered as ``target_analyzer='pe'`` still gets its contract
        resolved by names, and so would a universal model whose label drifted,
        because the names still describe it unambiguously. Refusing those would
        trade a labelling defect for an outage.
        """
        names = tuple(model.feature_names)
        if not names:
            return None

        schemas = _registered_schemas()
        declared = getattr(model, "target_analyzer", "") or ""

        by_names = next((s for s in schemas if s.describes(names)), None)

        claiming = [s for s in schemas if s.label == declared]
        if claiming:
            contract = claiming[0]
            if not contract.describes(names):
                # A PE-scoped model bound to its own distinct contract (the
                # managed-.NET hybrid) declares ``target_analyzer='pe'``
                # because that is what subtype routing requires, while its
                # feature contract is a separately registered schema rather
                # than the shared ``pe`` contract. Allow that binding only
                # when the matched schema *explicitly* names this model in
                # its ``compatible_models`` declaration; nothing implicit, so
                # a PE model whose names drifted from the ``pe`` contract is
                # still refused exactly as before.
                if by_names is not None and _explicitly_compatible(model, by_names):
                    return by_names
                other = by_names
                detail = (
                    f"; its names do match registered schema "
                    f"{other.schema_version} (id {other.schema_id})"
                    if other is not None and other.schema_id != contract.schema_id
                    else ""
                )
                raise FeatureSchemaMismatch(
                    f"model {model.name} v{model.version} targets "
                    f"'{contract.label}' but its {len(names)} feature names do not "
                    f"match registered schema {contract.schema_version} "
                    f"(id {contract.schema_id}, {len(contract.feature_names)} "
                    f"features in contract order). Reordering or renaming features is "
                    f"a schema change; refusing to score.{detail}"
                )
            return contract

        return by_names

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
