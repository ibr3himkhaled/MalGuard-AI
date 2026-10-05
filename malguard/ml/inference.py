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
anywhere that PE was measured.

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
    No registered model claims PE at all. Fall through to the historical
    universal path, unchanged. Withholding a score when the repository holds no
    evidence either way would be an invention too, and it would silently
    withdraw the capability the shipped models have always had.

Static analysis is unaffected in every one of those cases. A refusal here
removes one input from the risk engine; it does not remove a finding.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from malguard.common.types import MLResult
from malguard.core.exceptions import ModelNotFound
from malguard.ml.compatibility import ModelCompatibility, get_compatibility
from malguard.ml.engine import MLEngine
from malguard.ml.pe_routing import (
    RoutingDecision,
    RoutingOutcome,
    capabilities_from_sidecars,
    route_pe,
)

logger = logging.getLogger(__name__)

#: Shown by the UI for a PE file whose subtype no model has been validated on.
#: Kept as a module constant because the dashboard asserts on this exact string:
#: a refusal whose wording drifts is a refusal an operator has to re-read.
PE_SUBTYPE_NOT_VALIDATED = "ML classification is not currently validated for this PE subtype."

#: The keys :meth:`ModelRegistry.register` writes. A JSON file in a model
#: directory that lacks all of them is some other record that happens to be
#: stored there, not a model.
_SIDECAR_KEYS = frozenset(
    {"name", "version", "model_type", "target_analyzer", "feature_names"}
)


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
        headline = decision.reasons[0] if decision.reasons else (
            "no model in the registry declares a validated capability for this "
            "PE subtype"
        )
        super().__init__(
            f"{PE_SUBTYPE_NOT_VALIDATED} Detected PE subtype "
            f"'{decision.subtype.value}': {headline}."
        )


class PESubtypeIndeterminate(UnsupportedFileType):
    """The PE subtype could not be determined, so no model can be shown to cover it."""

    def __init__(self, decision: RoutingDecision) -> None:
        self.decision = decision
        super().__init__(
            f"{PE_SUBTYPE_NOT_VALIDATED} The PE subtype of this file could not be "
            f"determined"
            + (f" ({decision.detection.reason})" if decision.detection.reason else "")
            + ", so no registered model can be shown to cover it."
        )


class InferenceService:
    """Turn extracted features into a prediction, or refuse to."""

    def __init__(
        self,
        engine: MLEngine | None = None,
        experimental_engine: MLEngine | None = None,
    ) -> None:
        self.engine = engine or MLEngine()
        self._experimental_engine = experimental_engine
        self._pe_models: list[tuple[str, object]] | None = None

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

    # -------------------------------------------------------------- PE routing

    def pe_models(self) -> list[tuple[str, object]]:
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

    def _experimental(self) -> MLEngine:
        if self._experimental_engine is None:
            self._experimental_engine = MLEngine(registry=_experimental_registry(self.engine))
        return self._experimental_engine

    def predict_pe(self, features: dict[str, float | int | str | bool]) -> MLResult:
        """Route a PE upload to a model whose capability covers its subtype."""
        decision = route_pe(features, self.pe_models())
        if decision.outcome is RoutingOutcome.PREDICT:
            return self._score_with(decision, features)
        if decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE:
            self._log_decision(decision)
            raise PESubtypeNotValidated(decision)
        if decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE:
            self._log_decision(decision)
            raise PESubtypeIndeterminate(decision)
        # NO_PE_CAPABILITY: nothing in the registry claims PE. Historical
        # universal behaviour stands, and the decision is logged because it means
        # every PE upload is being answered by a model that never measured PE.
        logger.warning(
            "no registered model carries a PE capability record; scoring PE with "
            "the active universal model (%s)",
            self.engine.registry.get_active_name("universal"),
        )
        return self.engine.predict(features, target_analyzer="universal")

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
        self, decision: RoutingDecision, features: dict[str, float | int | str | bool]
    ) -> MLResult:
        label = decision.model_label or ""
        name, _, version = label.partition(" v")
        engine = self._engine_holding(name, version)
        if decision.detection.reason:
            logger.info(
                "PE subtype %s: %s", decision.subtype.value, decision.detection.reason
            )
        for reason in decision.reasons:
            logger.info("PE routing note (%s): %s", decision.subtype.value, reason)
        return engine.predict(features, model_name=name, model_version=version)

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
        if target_analyzer == "pe":
            return self.predict_pe(features)
        self.check(file_type, target_analyzer)
        return self.engine.predict(features, target_analyzer=target_analyzer)


def _experimental_registry(engine: MLEngine):
    """A registry rooted at ``experiments/``, next to the production directory.

    Kept separate from the production registry rather than merged into it: the
    inference service reads one directory, and an experimental artifact that
    landed there would become servable by accident.
    """
    from malguard.ml.registry.model_registry import ModelRegistry

    return ModelRegistry(engine.registry.model_dir.parent / "experiments")


def _scan_pe_models(
    engine: MLEngine, experimental_engine: MLEngine | None
) -> list[tuple[str, object]]:
    """``(label, capability)`` for every model sidecar the registries can see.

    A file counts as a sidecar only if it carries the registry's own shape --
    ``name``, ``version``, ``model_type``, ``target_analyzer`` and a
    ``feature_names`` list. A blanket ``*.json`` glob picked up the experiment
    directories' ``metrics.json``, ``evaluation.json`` and ``provenance.json`` and
    turned each of them into a phantom model labelled ``None vNone``, which then
    appeared in every refusal message as a model "contract-bound to ''". Reading
    only real sidecars is the difference between a reason a human can act on and
    noise.
    """
    sidecars: list[dict] = []
    seen: set[Path] = set()
    dirs = [engine.registry.model_dir]
    try:
        dirs.append(_experimental_registry(engine).model_dir)
    except Exception:  # pragma: no cover - unreadable experiments dir
        logger.warning(
            "experimental model directory unreadable; PE routing will see "
            "production models only",
            exc_info=True,
        )
    if experimental_engine is not None:
        dirs.append(experimental_engine.registry.model_dir)
    for directory in dirs:
        if directory in seen:
            continue
        seen.add(directory)
        for meta_path in sorted(directory.glob("*.json")):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                logger.warning(
                    "unreadable model sidecar %s ignored by PE routing",
                    meta_path,
                    exc_info=True,
                )
                continue
            if _SIDECAR_KEYS.issubset(meta) and isinstance(
                meta.get("feature_names"), list
            ):
                sidecars.append(meta)
            else:
                logger.debug("not a model sidecar, skipped by PE routing: %s",
                             meta_path)
    return capabilities_from_sidecars(sidecars)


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
    return None
