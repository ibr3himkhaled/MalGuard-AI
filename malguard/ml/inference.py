"""The single authoritative path from extracted features to a model verdict.

Analyzers only extract and validate features. This service decides whether a
file type is inside a model's training population, hands the features to the
schema-validated :class:`malguard.ml.engine.MLEngine`, and is the only caller
of ``MLEngine.predict`` in the codebase.

Two populations, two decisions
-----------------------------
For every non-PE file type the rule is unchanged and unchanged in spirit: one
compatibility record per feature contract, and a refusal when the file type was
never in the model's training population.

PE is a different question. ``target_analyzer == "universal"`` is a statement
about a *feature contract*, not a capability claim, and the three shipped
production models say so themselves -- their own ``split_description`` records a
pooled six-format number and per-format reproduction for pdf and apk only. So a
``pe`` upload used to be answered by the active universal model purely because
its ``target_analyzer`` label happened to cover the format, with no evidence
anywhere that PE was measured. That path is retired: no PE subtype routes to the
universal model any more, and the universal compatibility record no longer
declares ``pe``.

Now that a PE model exists, the honest question is per-subtype. This service
asks :func:`malguard.ml.pe_routing.route_pe` which registered model, if any,
carries a capability record that covers the subtype actually detected, and then:

``PREDICT``
    Score with that model. Win32 uploads go to the Win32 model.
``UNSUPPORTED_SUBTYPE``
    Refuse, naming the subtype. This is a recognised subtype that simply has no
    validated model -- a coverage gap, not an unreadable file, and the message
    says which.
``INCONCLUSIVE_SUBTYPE``
    Refuse, saying the subtype could not be determined. A score here would be
    an unmeasured extrapolation presented as a validated prediction.
``NO_PE_CAPABILITY``
    No registered model carries a PE capability record at all. Refuse. The
    historical fallback -- scoring PE with the active universal model, whose
    ``target_analyzer`` label happened to cover the format without any per-format
    measurement -- is retired; the refusal names the coverage gap instead of
    inventing a probability no evidence supports.

Static analysis is unaffected in every one of those cases. A refusal here
removes one input from the risk engine; it does not remove a finding.

One rule that is not in :mod:`malguard.ml.routing` belongs here instead: the
**deployment gate**. Routing selects by measured capability -- a validated
Win32 candidate can be named as the model that *should* answer a Win32 upload.
But whether that candidate may actually be *invoked* for a verdict is a
separate decision, governed by ``is_active``. A candidate that is
experimental and inactive is never scored by this service; the refusal is
:class:`ExperimentalCandidateInactive`. Selection and invocation are split so
the capability inventory can still say what the evidence supports while the
production verdict path can only ever run an explicitly active model.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from pathlib import Path

from malguard.common.types import MLResult
from malguard.core.exceptions import ModelNotFound
from malguard.ml.applicability import OutOfDomainInput, assess_applicability
from malguard.ml.capability import InvalidActivationMetadata, ModelCapability, parse_is_active
from malguard.ml.compatibility import FileFormat, ModelCompatibility, get_compatibility
from malguard.ml.engine import MLEngine
from malguard.ml.model_refresh import maybe_refresh_on_generation_change
from malguard.ml.model_selection import ModelSelectionManager, pe_route_for_subtype
from malguard.ml.pe_routing import (
    RoutingDecision,
    RoutingOutcome,
    route_pe,
)
from malguard.ml.pe_subtypes import SubtypeDetection
from malguard.ml.schema import FeatureSchemaMismatch

logger = logging.getLogger(__name__)

#: Shown by the UI for a PE file whose subtype no model has been validated on.
#: Kept as a module constant because the dashboard asserts on this exact string:
#: a refusal whose wording drifts is a refusal an operator has to re-read.
PE_SUBTYPE_NOT_VALIDATED = "ML classification is not currently validated for this PE subtype."

#: The keys :meth:`ModelRegistry.register` writes. A JSON file in a model
#: directory that lacks all of them is some other record that happens to be
#: stored there, not a model.
_SIDECAR_KEYS = frozenset({"name", "version", "model_type", "target_analyzer", "feature_names"})


class UnsupportedFileType(ValueError):
    """The file type is outside the model's training population."""


class PESubtypeNotValidated(UnsupportedFileType):
    """A recognised PE subtype that no registered model was validated on.

    Subclasses :class:`UnsupportedFileType` so every existing caller that
    already handles "ML declined to score this" handles this too, unchanged.

    The message is one line on purpose. :attr:`RoutingDecision.reasons` holds the
    full audit trail -- every model considered and why each was skipped -- and it
    is what gets logged. Pasting it into a user-facing string produced a
    1,500-character refusal that read as a stack trace, which is the opposite of
    what an honest refusal should look like.
    """

    def __init__(self, decision: RoutingDecision) -> None:
        self.decision = decision
        headline = (
            decision.reasons[0]
            if decision.reasons
            else ("no model in the registry declares a validated capability for this PE subtype")
        )
        super().__init__(
            f"{PE_SUBTYPE_NOT_VALIDATED} Detected PE subtype "
            f"'{decision.subtype.value}': {headline}."
        )


class PESubtypeIndeterminate(UnsupportedFileType):
    """The PE subtype could not be determined, so no model can be shown to cover it."""

    def __init__(self, decision: RoutingDecision) -> None:
        self.decision = decision
        reason_text = ""
        if decision.detection and decision.detection.reason:
            reason_text = f" ({decision.detection.reason})"
        super().__init__(
            f"{PE_SUBTYPE_NOT_VALIDATED} The PE subtype of this file could not be "
            f"determined"
            + reason_text
            + ", so no registered model can be shown to cover it."
        )


class PEArchitectureSelectionUnavailable(UnsupportedFileType):
    """No central selection exists for the PE subtype that was detected.

    The subtype router may name a capable candidate while the central manager
    has nothing persisted or eligible for that architecture. Executing the
    router's pick anyway would report a model the selection system never chose,
    so the ML layer withholds and says which side is missing.
    """

    def __init__(self, subtype: str, route: str) -> None:
        self.subtype = subtype
        self.route = route
        super().__init__(
            "ML classification was withheld: the central selection has no "
            f"verified candidate for the detected PE subtype '{subtype}' "
            f"(route '{route}')."
        )


class PEArchitectureSelectionDisagreement(UnsupportedFileType):
    """Central selection and subtype capability routing named different candidates."""

    def __init__(self, subtype: str, route: str, selected: str, routed: str) -> None:
        self.subtype = subtype
        self.route = route
        self.selected = selected
        self.routed = routed
        super().__init__(
            "ML classification was withheld: the central selection for PE subtype "
            f"'{subtype}' (route '{route}') chose {selected}, but subtype routing "
            f"chose {routed}. Two authorities must not disagree about which model "
            "produced a verdict."
        )


#: The headline of the deployment-gate refusal. A PE subtype can have a
#: validated capability record and still be unusable, because the only model
#: carrying it is experimental and inactive. This is that refusal and it must
#: stay distinguishable from a coverage gap (:class:`PESubtypeNotValidated`)
#: and from an undeterminable input (:class:`PESubtypeIndeterminate`).
EXPERIMENTAL_INACTIVE_HEADLINE = (
    "ML classification was withheld: the only validated model for this PE file "
    "is an experimental candidate that is explicitly inactive"
)


class ExperimentalCandidateInactive(UnsupportedFileType):
    """An inactive experimental candidate is never invoked for a verdict.

    Subclasses :class:`UnsupportedFileType` so the analysis path's existing
    handling applies unchanged: a refusal becomes ``ml_result=None`` with
    ``ml_error`` set, the risk engine falls back to static indicators only, and
    the verdict is ``inconclusive``. This is what "routable but not active"
    is allowed to mean -- selection may name the candidate, invocation may not.
    """

    def __init__(self, model_label: str | None = None) -> None:
        self.model_label = model_label or "an experimental candidate"
        super().__init__(
            f"{EXPERIMENTAL_INACTIVE_HEADLINE} "
            f"({self.model_label}; is_active=false). An experimental candidate "
            "is not invoked for scoring until it has been explicitly activated; "
            "static analysis stands and no probability was produced."
        )


class InferenceService:
    """Turn extracted features into a prediction, or refuse to."""

    def __init__(
        self,
        engine: MLEngine | None = None,
        experimental_engine: MLEngine | None = None,
        selection_manager: ModelSelectionManager | None = None,
    ) -> None:
        self.engine = engine or MLEngine()
        self._experimental_engine = experimental_engine
        if selection_manager is not None:
            self.selection_manager = selection_manager
        else:
            # Selection must read the same registry the engine will load from.
            # A caller that injects an isolated engine (tests, alternative
            # deployments) would otherwise be resolved against the repository's
            # default directory, and the two authorities could name different
            # candidates for the same upload.
            registry = getattr(self.engine, "registry", None)
            extra_dirs = []
            if experimental_engine is not None:
                experimental_registry = getattr(experimental_engine, "registry", None)
                if experimental_registry is not None:
                    extra_dirs.append(experimental_registry.model_dir)
            elif registry is not None:
                try:
                    extra_dirs.append(_experimental_registry(self.engine).model_dir)
                except Exception:  # pragma: no cover - unreadable experiments dir
                    pass
            self.selection_manager = ModelSelectionManager(
                model_dir=getattr(registry, "model_dir", None),
                extra_model_dirs=extra_dirs,
            )
        self._pe_models: list[tuple[str, ModelCapability]] | None = None
        self._last_selection: dict[str, object] = {
            "route": "",
            "selected_model": None,
            "selected_version": None,
            "algorithm": None,
            "selection_tier": None,
            "selection_status": "",
            "comparison_status": None,
            "quality_gate_failures": [],
            "enforcement_mode": "",
            "effective_enforcement_mode": "",
            "enforcement_eligible": False,
            "enforcement_reason": "",
            "enforced": False,
            "selection_policy_version": "",
            "selection_reason": "",
        }

    def check(self, file_type: str, target_analyzer: str = "universal") -> ModelCompatibility:
        """Resolve (and enforce) the compatibility record for ``file_type``."""
        record = get_compatibility(target_analyzer)
        if record is None:
            raise UnsupportedFileType(
                f"no compatibility record for model family {target_analyzer!r}; "
                "refusing to run inference"
            )
        if not record.supports(file_type):
            raise UnsupportedFileType(record.refusal_reason(file_type))
        return record

    # ------------------------------------------------------ recorded selection

    def selection_metadata(self) -> dict[str, object]:
        """What the last prediction actually took from the recorded selection.

        The GUI and the audit record must be able to see whether a verdict used
        the automatically selected candidate or fell back, instead of trusting a
        selection table that inference never consulted.
        """
        return dict(self._last_selection)

    def selection_for(self, subtype: str | None) -> dict[str, object] | None:
        """Selection provenance for a detected PE subtype, independent of order.

        The executor runs up to 64 analyses in parallel against one service, so
        the last prediction's selection cannot be attributed to a given upload.
        This recomputes the answer from the persisted selection for the subtype
        the upload actually has.
        """
        route = pe_route_for_subtype(subtype)
        if not route:
            return None
        resolved = self._resolve_route_selection(route, subtype=subtype)
        return self._selection_record(resolved, route)

    def _resolve_route_selection(
        self, route: str, *, subtype: str | None = None
    ) -> dict | None:
        """Consult the recorded selection; a resolution failure withholds ML use."""
        try:
            if subtype is None:
                return self.selection_manager.resolve_for_inference(route)
            return self.selection_manager.resolve_for_inference(route, subtype=subtype)
        except Exception:  # noqa: BLE001 - selection must fail closed
            logger.warning(
                "model selection resolution failed for %r; no selected model will be enforced",
                route,
                exc_info=True,
            )
            return None

    @staticmethod
    def _may_enforce(resolved: dict | None) -> bool:
        """Only an active, explicitly enforceable selection may serve a verdict.

        Prefers the central effective decision. The fallback keeps records
        written before that decision existed working, but it is stricter: the
        configured mode must be enforceable too.
        """
        if not resolved:
            return False
        mode = str(resolved.get("enforcement_mode") or "report_only")
        effective = resolved.get("effective_enforcement_mode")
        eligible = resolved.get("enforcement_eligible")
        if effective is not None or eligible is not None:
            return bool(
                resolved.get("is_active") is True
                and resolved.get("model_name")
                and resolved.get("model_version")
                and eligible is True
                and str(effective or "report_only")
                not in {"report_only", "shadow", "disabled", "inactive"}
            )
        return bool(
            resolved.get("is_active") is True
            and resolved.get("model_name")
            and resolved.get("model_version")
            and mode not in {"report_only", "shadow", "disabled", "inactive"}
        )

    # -------------------------------------------------------------- PE routing

    def pe_models(self) -> list[tuple[str, ModelCapability]]:
        """Every registered model's own capability record, production and experimental.

        Reads sidecar JSON directly and never unpickles an artifact: the random
        forest in this repository is 1.4 GB, and a routing decision must not cost
        a tree load. Cached per instance because it is consulted once per
        prediction and the registry does not change under a running analysis.

        Experimental models are included deliberately. They are the whole point
        of the exercise -- a validated-but-inactive candidate is exactly the
        model that *should* answer a Win32 upload and must never answer a Win64
        one. They are still never the default: ``is_active`` is not consulted
        here because routing selects on measured capability, and an active
        universal model carries no PE capability record and so is never selected
        for PE by this path.
        """
        if self._pe_models is None:
            self._pe_models = _scan_pe_models(self.engine, self._experimental_engine)
        return self._pe_models

    def refresh(self) -> None:
        """Re-read models after a lifecycle change in this process.

        This clears the routing snapshot *and* both registries' loaded-record
        caches. It does not make a separate worker process observe the change:
        inference runs in the API process (the parse workers never score), but a
        deployment with more than one API process still needs every process
        refreshed or restarted. That limitation is documented rather than hidden
        behind a success message.
        """
        self._pe_models = None
        self.engine.registry.refresh()
        self._invalidate_experimental()

    def _invalidate_experimental(self) -> None:
        """Drop cached experimental records without discarding an injected engine.

        The experimental engine is normally built lazily from the configured
        root, so clearing it is enough. But a caller may have injected a specific
        engine/registry -- that is how a deployment with a distinct experimental
        mount, and the isolated active-prediction evidence, point the service at
        a directory other than the default. Rebuilding unconditionally replaced
        that injected registry with a fresh object and silently discarded it, so
        a lifecycle refresh could stop the service from reading the very
        directory it had been told to use.

        Keeping the injected engine when its root still matches the derived root
        and clearing its loaded-record cache in place preserves both properties:
        a refresh still observes changed sidecars, and the object identity the
        caller supplied survives. A genuinely changed root still rebuilds.
        """
        if self._experimental_engine is None:
            return
        try:
            expected = _experimental_registry(self.engine).model_dir
        except Exception:  # noqa: BLE001 - unreadable/refused root
            # The configured root cannot be derived (for example it resolves
            # outside the deployment root). Rebuild lazily so the failure is
            # reported at the call site rather than masked by a stale registry.
            self._experimental_engine = None
            return
        current = self._experimental_engine.registry.model_dir
        try:
            same_root = Path(current).resolve() == Path(expected).resolve()
        except OSError:  # pragma: no cover - unresolvable path
            same_root = False
        if not same_root:
            self._experimental_engine = None
            return
        self._experimental_engine.registry.refresh()

    def _experimental(self) -> MLEngine:
        if self._experimental_engine is None:
            self._experimental_engine = MLEngine(registry=_experimental_registry(self.engine))
        return self._experimental_engine

    def _is_active_pe_model(self, label: str | None) -> bool:
        """Whether the candidate selected for this PE is explicitly active.

        Deployment facts are carried by the capability records built in
        :func:`_candidate_capability`, which attach ``is_active`` from the
        sidecar and the containing registry. A label with no capability record
        is not active.
        """
        for candidate_label, capability in self.pe_models():
            if candidate_label == label:
                return bool(getattr(capability, "is_active", False))
        return False

    def _selection_record(
        self, resolved: dict | None, route: str
    ) -> dict[str, object]:
        """Selection provenance in one shape, without mutating request state."""
        resolved = resolved or {}
        return {
            "route": route,
            "selected_model": resolved.get("model_name"),
            "selected_version": resolved.get("model_version"),
            "algorithm": resolved.get("algorithm"),
            "selection_tier": resolved.get("selection_tier"),
            "selection_status": resolved.get("selection_status") or "",
            "comparison_status": resolved.get("comparison_status"),
            "quality_gate_failures": list(resolved.get("quality_gate_failures") or []),
            "enforcement_mode": resolved.get("enforcement_mode") or "",
            "effective_enforcement_mode": (
                resolved.get("effective_enforcement_mode") or ""
            ),
            "enforcement_eligible": bool(
                resolved.get("enforcement_eligible") is True
            ),
            "enforcement_reason": resolved.get("enforcement_reason") or "",
            "enforced": False,
            "selection_policy_version": (
                resolved.get("selection_policy_version") or ""
            ),
            "selection_reason": resolved.get("selection_reason") or "",
        }

    def _remember_selection(self, resolved: dict | None, route: str) -> None:
        """Record which candidate the *selection* decision named.

        Kept separate from the executed model: when the two disagree the run is
        withheld, and when execution never happens the selection is still
        reported as its own fact.
        """
        self._last_selection = self._selection_record(resolved, route)

    def predict_pe(
        self,
        features: dict[str, float | int | str | bool],
        *,
        detection: SubtypeDetection | None = None,
        file_size: int | None = None,
    ) -> MLResult:
        """Route a PE upload to an **active** model whose capability covers its subtype.

        Routing selects by measured capability; invocation is gated on
        deployment. The two are separate decisions on purpose: the router can
        still name the validated-but-inactive model as the one that *should*
        answer this subtype, while this service refuses to let it score until it
        has been explicitly activated (:class:`ExperimentalCandidateInactive`).
        """
        # Check for cross-process model refresh before routing
        maybe_refresh_on_generation_change(self)
        decision = route_pe(features, self.pe_models(), detection=detection)
        subtype = decision.subtype.value
        route = pe_route_for_subtype(subtype)
        # The central selection is consulted for every identified subtype, not
        # only when the router already agreed to predict: "selected" and
        # "executed" are independent facts, and a withheld run still has to
        # report which candidate the selection layer named.
        resolved = (
            self._resolve_route_selection(route, subtype=subtype) if route else None
        )
        self._remember_selection(resolved, route or "")
        if decision.outcome is RoutingOutcome.PREDICT:
            routed_name, _, routed_version = (decision.model_label or "").partition(" v")
            if resolved is None:
                self._log_decision(decision)
                raise PEArchitectureSelectionUnavailable(subtype, route or "")
            if (
                resolved.get("model_name") != routed_name
                or str(resolved.get("model_version")) != routed_version
            ):
                self._log_decision(decision)
                raise PEArchitectureSelectionDisagreement(
                    subtype,
                    route or "",
                    f"{resolved.get('model_name')} v{resolved.get('model_version')}",
                    decision.model_label or "nothing",
                )
            if not self._is_active_pe_model(decision.model_label):
                self._log_decision(decision)
                raise ExperimentalCandidateInactive(decision.model_label)
            return self._score_with(decision, features, file_size=file_size)
        if decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE:
            self._log_decision(decision)
            raise PESubtypeNotValidated(decision)
        if decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE:
            self._log_decision(decision)
            raise PESubtypeIndeterminate(decision)
        # NO_PE_CAPABILITY: nothing in the registry carries a PE capability
        # record, so no model -- and never a fallback -- may answer. The
        # historical behaviour of scoring PE with the active universal model is
        # retired: ``target_analyzer="universal"`` is a feature-contract label,
        # not a PE measurement, and PE routing is subtype-gated everywhere.
        # Refuse honestly; the static analyzer's findings stand unchanged.
        self._log_decision(decision)
        raise PESubtypeNotValidated(decision)

    def _log_decision(self, decision: RoutingDecision) -> None:
        """The full audit trail for a refusal, at a level the UI will not show."""
        logger.info(
            "PE routing %s: subtype=%s considered=%s reasons=%s",
            decision.outcome.value,
            decision.subtype.value,
            list(decision.considered),
            list(decision.reasons),
        )

    def _score_with(
        self,
        decision: RoutingDecision,
        features: dict[str, float | int | str | bool],
        *,
        file_size: int | None = None,
    ) -> MLResult:
        label = decision.model_label or ""
        if not self._is_active_pe_model(label):
            # Defence in depth: this is the only place a model is loaded by
            # name for a verdict, so the gate lives here too and cannot be
            # reached around.
            self._log_decision(decision)
            raise ExperimentalCandidateInactive(label)
        name, _, version = label.partition(" v")
        engine = self._engine_holding(name, version)
        if decision.detection and decision.detection.reason:
            logger.info("PE subtype %s: %s", decision.subtype.value, decision.detection.reason)
        for reason in decision.reasons:
            logger.info("PE routing note (%s): %s", decision.subtype.value, reason)
        # Schema validation BEFORE model execution, here at the routing layer
        # as well as inside the engine. A PE subtype can be detected correctly
        # (e.g. managed .NET) while its dedicated feature block was withheld by
        # fail-closed extraction (unparseable CLR metadata, failed raw PE
        # record). In that case the merged vector is the generic PE contract,
        # and handing it to the subtype model would be an unmeasured
        # extrapolation. Refuse here, before any model call, with the routing
        # context attached so the refusal explains *why* the vector is short
        # instead of dumping a bare key list. Static analysis is unaffected.
        compatibility = engine.check_compatibility(
            features, model_name=name, model_version=version
        )
        if not compatibility.compatible:
            logger.info(
                "PE routing selected %s for subtype %s, but the extracted "
                "features do not satisfy its schema; refusing before "
                "inference (subtype-specific feature block withheld by "
                "fail-closed extraction); static analysis stands",
                label,
                decision.subtype.value,
            )
            raise FeatureSchemaMismatch(
                f"PE routing selected {label} for subtype '{decision.subtype.value}', "
                "but the extracted feature vector does not satisfy that model's "
                f"schema contract: {compatibility.describe()}"
            )
        # Applicability preflight, BEFORE any inference. Uses the resolved model
        # identity and its own feature contract, so the gate and the scoring
        # below cannot disagree about which model is answering. A model with no
        # registered rule is not gated by another model's thresholds.
        record = engine.registry.load(name, version)
        feature_names = getattr(record, "feature_names", None) if record else None
        applicability = assess_applicability(
            "pe",
            features,
            model_name=name,
            model_version=version,
            subtype=decision.subtype.value,
            feature_names=feature_names,
            file_size=file_size,
        )
        if not applicability.in_domain:
            self._log_decision(decision)
            logger.info(
                "PE applicability withheld for %s v%s (subtype %s): %s",
                name,
                version,
                decision.subtype.value,
                applicability.reason,
            )
            raise OutOfDomainInput(applicability.reason or "input outside validated domain")
        if not applicability.rule_applied:
            logger.info(
                "no applicability-domain rule is registered for %s v%s "
                "(subtype %s); the domain gate was not applied",
                name,
                version,
                decision.subtype.value,
            )
        result = engine.predict(features, model_name=name, model_version=version)
        return self._apply_sidecar_threshold(engine, name, version, result)

    @staticmethod
    def _apply_sidecar_threshold(
        engine: MLEngine, name: str, version: str, result: MLResult
    ) -> MLResult:
        """Apply a model's frozen sidecar threshold when it declares one.

        Some frozen artifacts were trained without the threshold baked into
        the estimator (a plain LightGBM/XGBoost wrapper scores at the library
        default 0.5). For those models the decision rule lives in the sidecar
        and is applied here, post-hoc, exactly like the legacy-document path
        applies its ``_legacy_threshold``: read from the integrity-verified
        sidecar, never adjusted, never guessed.

        The application is gated on an explicit sidecar marker,
        ``provenance.threshold_application == "post_hoc_sidecar"``, so models
        that self-apply their threshold (Win64's :class:`EmberPEModel`) and
        models registered before this convention existed are untouched.
        Fail-closed: any sidecar/provenance problem leaves the model
        un-applied rather than half-applied — but for a marker model a bad
        threshold value must never silently fall back to the estimator's
        default, so a marker present with an invalid threshold withholds
        scoring by raising.

        Called only from :meth:`_score_with`, i.e. the PE scoring path; other
        consumers are unchanged.
        """
        record = engine.registry.load(name, version)
        if record is None:
            # The engine just scored with this model, so a missing record is a
            # registry inconsistency. Fail closed rather than let an unexplained
            # prediction inherit the default "enforceable" state.
            result.enforcement_eligible = False
            result.enforcement_reason = (
                f"{name} v{version}: registry record unavailable after scoring; "
                "prediction cannot be enforced"
            )
            result.effective_enforcement_mode = "report_only"
            result.report_only = True
            if result.shadow_prediction is None:
                result.shadow_prediction = result.prediction
            return result

        result.calibration_status = record.calibration_status
        result.experimental = record.experimental
        result.enforcement_eligible = record.enforcement.enforceable
        result.enforcement_reason = record.enforcement.reason
        result.configured_enforcement_mode = record.enforcement.configured_mode
        result.effective_enforcement_mode = record.enforcement.effective_mode

        provenance = record.provenance if isinstance(record.provenance, dict) else {}
        marker = provenance.get("threshold_application")
        if marker == "post_hoc_sidecar" and record.threshold is None:
            raise ExperimentalCandidateInactive(
                f"{name} v{version}: post-hoc sidecar threshold is missing; refusing to score"
            )

        # A wrapper that applies its own threshold (for example
        # ``EmberPEModel``) already produced the prediction. Re-applying the
        # sidecar value would silently change the model's own rule.
        native = getattr(record.model, "model", record.model)
        native_threshold = getattr(native, "threshold", None)
        if isinstance(native_threshold, (int, float)) and not isinstance(
            native_threshold, bool
        ):
            result.threshold = float(native_threshold)
            result.threshold_source = "model_native"
            return result

        if record.threshold is None:
            # No declaration: this is a legacy artifact whose estimator default
            # decided. Report that explicitly; never call it a sidecar value.
            result.threshold = None
            result.threshold_source = record.threshold_source
            return result

        confidence = result.confidence
        if confidence is None:
            raise ExperimentalCandidateInactive(
                f"{name} v{version}: model produced no confidence; refusing to apply threshold"
            )
        result.threshold = record.threshold
        result.threshold_source = record.threshold_source
        result.prediction = int(confidence >= record.threshold)
        logger.info(
            "Sidecar threshold applied for %s v%s: P=%.6f vs "
            "threshold=%.6f -> prediction=%d",
            name,
            version,
            confidence,
            record.threshold,
            result.prediction,
        )
        return result

    def _engine_holding(self, name: str, version: str) -> MLEngine:
        """Which registry actually holds ``name vversion``.

        ``load()`` is the check rather than a guess from the version string, so a
        production PE model and an experimental one are told apart by what is on
        disk instead of by how they are numbered. It costs a cache lookup and no
        inference: a miss is a filename test.
        """
        if self.engine.registry.load(name, version) is not None:
            return self.engine
        if self._experimental().registry.load(name, version) is not None:
            return self._experimental()
        raise ModelNotFound(name, version)

    # ------------------------------------------------------------------ predict

    def predict(
        self,
        features: dict[str, float | int | str | bool],
        *,
        file_type: str,
        target_analyzer: str = "universal",
        pe_detection: SubtypeDetection | None = None,
        file_size: int | None = None,
    ) -> MLResult:
        """Score ``features`` for a compatible file type.

        Raises :class:`UnsupportedFileType` when the file type was never part
        of the training population, and :class:`FeatureSchemaMismatch` when
        the feature vector does not satisfy the model's schema contract.
        Neither case ever yields a probability.

        ``target_analyzer='pe'`` selects the subtype-aware path. It is opt-in
        because a caller asking for PE explicitly is asking the subtype question,
        whereas the historical production path resolves ``universal`` and is left
        exactly as it was.
        """
        # Check for cross-process model refresh before predicting
        maybe_refresh_on_generation_change(self)
        if target_analyzer == "pe":
            return self.predict_pe(features, detection=pe_detection, file_size=file_size)
        self.check(file_type, target_analyzer)
        resolved = self._resolve_route_selection(target_analyzer)
        enforced = self._may_enforce(resolved)
        self._remember_selection(resolved, target_analyzer)
        self._last_selection["enforced"] = enforced
        if enforced and resolved is not None:
            return self._apply_record_policy(
                self.engine,
                self.engine.predict(
                    features,
                    model_name=resolved["model_name"],
                    model_version=resolved["model_version"],
                    target_analyzer=target_analyzer,
                ),
            )
        # Report-only, inactive or unrecorded: the engine keeps its existing
        # active-model resolution. No candidate is silently promoted, and the
        # model that actually answered still carries its own enforcement policy.
        return self._apply_record_policy(
            self.engine, self.engine.predict(features, target_analyzer=target_analyzer)
        )

    @staticmethod
    def _apply_record_policy(engine: MLEngine, result: MLResult) -> MLResult:
        """Attach the serving model's own enforcement policy to a result."""
        registry = getattr(engine, "registry", None)
        if registry is None:
            # Test doubles and alternate engines may not expose a registry. The
            # result keeps its defaults; no policy is invented for a model whose
            # sidecar cannot be read here.
            return result
        record = registry.load(result.model_name, result.model_version)
        if record is None:
            result.enforcement_eligible = False
            result.enforcement_reason = (
                f"{result.model_name} v{result.model_version}: registry record "
                "unavailable after scoring; prediction cannot be enforced"
            )
            result.effective_enforcement_mode = "report_only"
            result.report_only = True
            if result.shadow_prediction is None:
                result.shadow_prediction = result.prediction
            return result
        result.experimental = record.experimental
        result.enforcement_eligible = record.enforcement.enforceable
        result.enforcement_reason = record.enforcement.reason
        result.configured_enforcement_mode = record.enforcement.configured_mode
        result.effective_enforcement_mode = record.enforcement.effective_mode
        result.calibration_status = record.calibration_status
        return result

    # ------------------------------------------------------- the one decision

    def route(
        self,
        features: dict[str, float | int | str | bool],
        *,
        file_type: str,
        structural_subtype: str | None = None,
    ):
        """The single routing decision for any file type.

        Every ML request goes through here -- PE, APK, PDF and everything else --
        so there is no caller that reaches a model without having been told what
        that model's capability was. :meth:`predict_pe` and :meth:`predict` are the
        two entry points; both are projections of the decision this method makes,
        not separate decisions that happen to agree.

        ``structural_subtype`` is required for ``ooxml`` requests when more than
        one Word/Excel contract is registered: the container label alone cannot
        select one, and letting the router pick by version would reintroduce a
        shared Office model through the back door. PresentationML continues to
        use its own executor branch and is not routed here.

        Returned as the central :class:`~malguard.ml.routing.RoutingDecision`
        rather than the PE projection, because a non-PE decision has no PE subtype
        and the PE projection would have to invent one to hold it.
        """
        from malguard.ml.routing import route

        candidates = routing_candidates(self.engine, self._experimental_engine)
        return route(
            FileFormat.PE.value if file_type == "pe" else file_type,
            candidates,
            features=features if file_type == "pe" else None,
            structural_subtype=structural_subtype if file_type == "ooxml" else None,
        )

    def capability_of(self, name: str, version: str):
        """The capability record for one named model, or ``None``.

        The single accessor the UI and the report use, so both read the same
        metadata from the same place. Returns ``None`` when the model records no
        sidecar, which callers must render as "unknown" rather than as support.
        """
        if not name:
            return None
        label = f"{name} v{version}" if version else name
        for candidate_label, capability in _scan_pe_models(self.engine, None):
            if candidate_label == label:
                return capability
        return None


def _experimental_registry(engine: MLEngine):
    """A registry rooted at the configured experimental directory.

    Kept separate from the production registry rather than merged into it: the
    inference service reads one directory, and an experimental artifact that
    landed there would become servable by accident. ``create=False`` so a missing
    read-only mount is a precise availability error, not an empty directory
    invented on the container's writable layer.
    """
    from malguard.ml.registry.model_registry import experimental_registry

    return experimental_registry(engine.registry.model_dir)


def _scan_pe_models(
    engine: MLEngine, experimental_engine: MLEngine | None
) -> list[tuple[str, ModelCapability]]:
    """``(label, capability)`` for every model sidecar the registries can see.

    Delegates to :func:`malguard.ml.discovery.discover` so the routing path and an
    audit see the same registry, under the same rules. The previous implementation
    globbed ``*.json`` and checked only the registry's key shape, which had two
    consequences this replaces:

    * ``metrics.json``, ``evaluation.json`` and ``corpus-audit.json`` each became a
      phantom model labelled ``None vNone``, appearing in refusal messages as a
      model "contract-bound to ''".
    * Three early-sprint PE stubs -- ``pe_opt``, ``pe_partial`` and ``pe_unit`` --
      are *well-shaped* sidecars whose artifacts are a few hundred bytes.
      ``pe_opt`` is marked ``is_active: true``. The shape check passed them, so
      they were carried as routing candidates for three sprints. They could never
      win, because they declare no subtypes, but they appeared in the ``considered``
      list of every Win32 refusal as noise. Discovery rejects them by the
      capability rule, with the reason recorded.

    ``verify_digests=False`` here is deliberate. Re-hashing artifacts on every
    prediction would read the 1.44 GB random forest once per upload, and this
    function runs inside the analysis path. Digest verification belongs to the
    audit entry point (:func:`malguard.ml.discovery.discover` with digests on),
    which is where a mismatch is something an operator needs reported rather than
    something that silently disables a model mid-request. Discovery still checks
    that each artifact *exists*, which is cheap and catches the case that would
    otherwise reach a load and raise.
    """
    from malguard.ml.discovery import discover

    dirs: list[Path] = [engine.registry.model_dir]
    kinds: dict[Path, str] = {engine.registry.model_dir: "production"}
    try:
        experimental_dir = _experimental_registry(engine).model_dir
    except Exception:  # pragma: no cover - unreadable experiments dir
        logger.warning(
            "experimental model directory unreadable; PE routing will see production models only",
            exc_info=True,
        )
    else:
        dirs.append(experimental_dir)
        kinds[experimental_dir] = "experimental"
    if experimental_engine is not None:
        extra = experimental_engine.registry.model_dir
        if extra not in kinds:
            dirs.append(extra)
            kinds[extra] = "experimental"

    result = discover(dirs, verify_digests=False, kinds=kinds)
    if result.rejected:
        # Logged at info, not debug: a rejection means a file in a model directory
        # is not a usable model, and an operator changing a model should be able
        # to see why it did not join the registry without asking.
        for path, reason, detail in result.rejected:
            logger.info(
                "model sidecar %s not eligible for routing: %s (%s)",
                path.name,
                reason,
                detail,
            )

    registry_kind = {m.label: kinds.get(m.path.parent, m.directory_kind) for m in result.models}
    is_active: dict[str, bool] = {}
    for model in result.models:
        try:
            # Strict Boolean: "false" is not False, and an invalid declaration
            # must fail closed rather than become truthy via bool("false").
            is_active[model.label] = parse_is_active(model.sidecar)
        except InvalidActivationMetadata:
            logger.warning(
                "model sidecar %s has invalid activation metadata; treating it as inactive",
                model.path.name,
            )
            is_active[model.label] = False
    return [
        (m.label, _candidate_capability(m, registry_kind[m.label], is_active[m.label]))
        for m in result.models
    ]


def _candidate_capability(discovered, registry_kind: str, active: bool) -> ModelCapability:
    """Attach deployment facts a routing decision needs to a capability record.

    ``registry_kind`` and ``is_active`` are *deployment* facts -- where the file
    lives and what an operator decided -- not capability evidence. They are kept as
    separate fields on the capability rather than folded into the evidence axes,
    because "this model was fitted on Win32" and "this model is serving" are
    different claims and a reader must be able to see the second independently.
    """
    from malguard.ml.capability import ModelCapability

    base = ModelCapability.from_sidecar(discovered.sidecar, artifact_state="verified")
    return replace(
        base,
        is_active=active,
        experimental=registry_kind != "production" or not active,
    )


def routing_candidates(engine: MLEngine, experimental_engine: MLEngine | None = None):
    """``ModelCandidate``s for every eligible model, for the central router.

    The one place a :class:`~malguard.ml.routing.ModelCandidate` is built from the
    on-disk registry. Kept here rather than in :mod:`malguard.ml.routing` because
    the router must not know where models live -- it decides from capability, and
    discovery is what establishes capability from files.
    """
    from malguard.ml.routing import ModelCandidate

    candidates = []
    for label, capability in _scan_pe_models(engine, experimental_engine):
        candidates.append(
            ModelCandidate(
                label=label,
                capability=capability,
                registry_kind=("production" if not capability.is_experimental else "experimental"),
                is_active=bool(getattr(capability, "is_active", False)),
            )
        )
    return candidates


def model_capability(model_name: str | None, model_version: str | None):
    """The scoring model's own capability record, or ``None`` if it has none.

    Read at render time from the sidecar rather than snapshotted onto the
    analysis row. A snapshot is a second source of truth: retrain the model and
    the stored copy keeps quoting the coverage the previous artifact had, which is
    the exact failure this sprint is about. The sidecar is the artifact's own
    statement about itself and there is only ever one of it.

    ``None`` is the normal answer for the three shipped production models, and it
    means "records no PE capability", not "supports everything". The UI renders
    that distinction rather than hiding it.
    """
    if not model_name:
        return None
    engine = MLEngine()
    label = f"{model_name} v{model_version}"
    for candidate_label, capability in _scan_pe_models(engine, None):
        if candidate_label == label:
            return capability
    # APK and PowerShell scoring run through dedicated services, not the PE
    # registry. Without this branch an APK analysis looked like a model with no
    # capability at all, even when the verified artifact had just scored it.
    if str(model_name).startswith("apk_candidate"):
        from malguard.ml.dedicated_inference import apk_model_capability

        return apk_model_capability()
    return None
