from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

import numpy as np
from numpy.typing import NDArray

from malguard.common.constants import (
    EVIDENCE_STATIC_INDICATOR,
    AnalysisStatus,
    RiskLevel,
    Verdict,
)
from malguard.ml.explainability.local_explanation import SCOPE_GLOBAL, LocalExplanation
from malguard.risk.outcome import (
    KNOWN_OUTCOMES,
    LEGACY_VERDICTS,
    determine_system_outcome,
)


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


FeatureVector = dict[str, float | int | str | bool]

#: The same mapping, but typed for the *accumulation* phase.
#:
#: An analyzer starts from a dict of numeric zeros and then does
#: ``features["suspicious_filename_score"] += 1``. Under ``FeatureVector`` that is
#: a type error, because the declared value union includes ``str``: mypy cannot
#: know that this particular key was seeded with an int, so every one of those
#: increments is an error on a ``str``. The runtime has always been correct --
#: the value really is an int -- and the error is the type system's honest
#: reaction to a heterogeneous mapping being treated as arithmetic.
#:
#: Accumulators are annotated with this alias instead, and converted back at the
#: return boundary where the union type is accurate. This is a typing fix only:
#: no key, name, default or computation changes.
FeatureAccumulator = dict[str, Any]

FeatureArray = NDArray[np.float64]


@dataclass
class ValidationResult:
    valid: bool
    file_type: str
    mime_type: str
    extensions: list[str]
    error: str | None = None


@dataclass
class MLResult:
    prediction: int
    confidence: float | None
    model_name: str
    model_version: str
    #: Model-level importance ranking. This is *global*: one ranking per model
    #: that does not vary between inputs, unsigned, and carries no direction.
    #: It is not a per-prediction explanation. ``feature_importance_kind``
    #: names how the model computes it ("impurity", "coefficient" or "unknown")
    #: so it can never be mistaken for a signed SHAP attribution.
    feature_importance: dict[str, float] = field(default_factory=dict)
    feature_importance_kind: str = "unknown"
    feature_importance_scope: str = SCOPE_GLOBAL
    #: Number of active (non-zero) features in the input vector, when the
    #: extractor reports it. None when not applicable.
    active_features: int | None = None
    #: Total feature count of the model's input contract, when known.
    feature_count: int | None = None
    #: Verified per-prediction explanation, or an explicit refusal carrying a
    #: reason. Never fabricated, never silently absent.
    local_explanation: LocalExplanation | None = None
    #: Order-insensitive id of the feature *set* (milestone M2, kept for
    #: continuity with stored records).
    feature_schema_id: str = ""
    #: Order-sensitive, versioned id of the full feature-schema contract the
    #: prediction was made under (milestone M3). Reordering or renaming
    #: features changes this value.
    schema_id: str = ""
    #: Detected script language from content-based identification. Only set for
    #: script file types; None for other formats.
    detected_language: str | None = None
    #: Whether the detected language was eligible for AI inference by the
    #: serving model. False when the language is unsupported, unknown, or
    #: ambiguous and the model was correctly not invoked.
    language_eligible: bool = False
    #: Frozen classification threshold actually applied to ``confidence`` to
    #: derive ``prediction``. ``None`` means the model's own estimator decision
    #: rule produced the prediction (no sidecar threshold was declared).
    threshold: float | None = None
    #: Where ``threshold`` came from: ``sidecar.threshold``,
    #: ``provenance.threshold``, ``model_native`` or ``estimator_default``.
    #: Explicit so a legacy fallback is observable rather than silent.
    threshold_source: str = ""
    #: Whether the artifact records a calibration procedure. ``not_recorded``
    #: means the probability was not calibrated, so it must not be described as
    #: a real-world malware likelihood.
    calibration_status: str = "not_recorded"
    #: Whether this model's prediction may become the system verdict. ``False``
    #: marks an advisory prediction: it is recorded and shown, but the system
    #: verdict must not be a terminal malicious/benign conclusion derived from
    #: it. Kept separate from ``prediction`` so the model's own answer survives.
    enforcement_eligible: bool = True
    #: Why enforcement is or is not eligible, in operator-facing words.
    enforcement_reason: str = ""
    #: The artifact's own configured mode and the mode that actually applies.
    configured_enforcement_mode: str = ""
    effective_enforcement_mode: str = "full_enforcement"
    #: Whether the model is experimental. Separated from enforcement so a
    #: report can state both facts without inferring one from the other.
    experimental: bool = False
    #: Whether an effective enforcement decision was actually attached. A
    #: result that never passed through the governance boundary is never
    #: treated as having been authorized by default.
    governance_applied: bool = False
    #: Shadow (report-only) serving mode. ``True`` when the model was scored
    #: and its verdict was recorded but deliberately NOT enforced: the stored
    #: ``prediction`` is 0 (benign) while :attr:`shadow_prediction` carries the
    #: verdict the model would have made. Gathers real-traffic evidence (FPR,
    #: recall) without acting on a model whose validation is not yet complete.
    report_only: bool = False
    shadow_prediction: int | None = None
    #: Where a reloaded shadow class came from: ``recorded`` when the historical
    #: row stored it, ``reconstructed_from_positive_class_score`` when a verified
    #: post-hoc threshold rule recovered it. ``None`` for a fresh inference or
    #: when the historical class is unavailable.
    shadow_prediction_source: str | None = None
    #: Why a legacy report-only row's historical class cannot be recovered. Set
    #: only when no explicit class was stored and no verified score+threshold
    #: reconstruction is possible; never a stand-in for a benign prediction.
    shadow_prediction_unavailable_reason: str | None = None
    #: Runtime fallback disclosure: the automatically selected artifact failed,
    #: so a different verified candidate on the SAME route produced this result.
    #: Never silently present a fallback prediction as the winner's prediction.
    fallback: dict | None = None

    @property
    def effective_prediction(self) -> int | None:
        """The class the model actually predicted.

        Report-only serving stores ``0`` in :attr:`prediction` as a
        non-enforcing placeholder; the model's own answer is in
        :attr:`shadow_prediction`. When report-only serving recorded no
        would-be class, return ``None`` rather than guessing it from the
        probability.
        """
        if self.report_only:
            return self.shadow_prediction
        return self.prediction

    @property
    def prediction_is_advisory(self) -> bool:
        """Whether the prediction was recorded without enforcement authority."""
        return self.report_only or not self.enforcement_eligible

    @property
    def has_local_explanation(self) -> bool:
        return self.local_explanation is not None and self.local_explanation.available


@dataclass
class RiskFinding:
    factor_name: str
    contribution: float
    description: str
    severity: Severity
    category: str
    #: What kind of claim this factor is making (see ``common.constants``).
    #: Drives whether the UI presents it as an observation, a model opinion, or
    #: a per-prediction attribution.
    evidence: str = EVIDENCE_STATIC_INDICATOR


@dataclass
class RiskResult:
    score: float
    level: str
    breakdown: list[RiskFinding] = field(default_factory=list)
    #: Human-readable statement of how ``score`` was produced, so a reader never
    #: has to guess whether a model opinion was folded into the number.
    score_basis: str = "static analysis indicators only"
    #: The model's confidence, reported for transparency. It is *not* a
    #: severity: it is a probability, not a measure of how dangerous a file is.
    #: It is kept out of ``score`` directly -- a high confidence never raises the
    #: severity of the ``Model prediction (malicious)`` finding, which is always
    #: ``MEDIUM``. It does weight the *reliability* of that single bounded model
    #: term (see ``ML_SIGNAL_MAX_WEIGHT``), so a confident malicious prediction
    #: contributes more of the model's own fixed allowance than a marginal one.
    model_confidence: float | None = None
    model_name: str | None = None
    model_version: str | None = None
    #: Per-finding evidence snapshot captured by the engine at scoring time.
    #: Observability only: keyed by stable finding id, it is persisted in the
    #: observability payload and never feeds back into the score.
    finding_evidence: dict[str, Any] | None = None


@dataclass
class AnalysisResult:
    file_name: str
    file_type: str
    sha256: str
    file_size: int
    #: ``True``/``False`` when a compatible model produced a prediction and
    #: ``None`` when no verdict exists (failure, unsupported type, schema
    #: mismatch, still processing). ``None`` must never be rendered as
    #: "not malicious"; :attr:`verdict` is the authoritative field.
    is_malicious: bool | None
    ml_result: MLResult | None
    risk_result: RiskResult
    explanation: str
    features: FeatureVector
    started_at: datetime
    completed_at: datetime | None = None
    error: str | None = None
    status: str = "completed"
    ml_error: str | None = None
    #: Detected PE subtype, carried separately from :attr:`ml_result` because the
    #: most useful case is the one where no prediction was made: an unsupported
    #: subtype still has to be *named* in the UI, which is the whole difference
    #: between "ML classification is not currently validated for this PE
    #: subtype" and a bare "inconclusive".
    pe_subtype: str | None = None
    #: Serialized M10 structural-validation evidence
    #: (:meth:`malguard.validation.result.StructuralValidationResult.as_dict`),
    #: or ``None`` when the run produced none (old workers, failure paths).
    #: In-memory provenance only: no database schema carries it yet, which is
    #: part of the outstanding refusal-gate activation decision
    #: (``docs/evaluation/REFUSAL_GATE_DECISION_MEMO.md``).
    structural_validation: dict[str, Any] | None = None
    #: Serialized feature-extraction provenance envelope
    #: (:meth:`malguard.validation.extraction.ExtractionRecord.as_dict`), or
    #: ``None``. Same in-memory-only caveat as :attr:`structural_validation`.
    extraction_provenance: dict[str, Any] | None = None
    #: Serialized M11 feature-diagnostics report
    #: (:class:`malguard.evidence.diagnostics.FeatureDiagnosticsReport`), or
    #: ``None``. Observability only: never a model input, never a gate.
    feature_diagnostics: dict[str, Any] | None = None
    #: Serialized M11 decision trace
    #: (:class:`malguard.evidence.trace.DecisionTrace.as_dict`), or ``None``.
    #: The trace observes the analysis and deliberately cannot influence it.
    analysis_trace: dict[str, Any] | None = None
    #: Serialized M11 evidence envelope
    #: (:class:`malguard.evidence.envelope.AnalysisEvidence.as_dict`), or
    #: ``None``. Same in-memory-only caveat as above.
    analysis_evidence: dict[str, Any] | None = None
    #: M13 WS-B cross-stage consistency report
    #: (:class:`malguard.evidence.consistency.ConsistencyReport.as_dict`), or
    #: ``None`` (legacy record / check never ran). Observability only: never
    #: consulted when constructing a verdict, and never persisted to the
    #: database schema.
    consistency_report: dict[str, Any] | None = None
    #: Serialized similarity fingerprints produced during analysis
    #: (:class:`malguard.forensics.similarity.FingerprintResult`), or ``None``
    #: when fingerprinting was not performed (unsupported file type, failure
    #: path, or legacy record). Used for cross-analysis similarity search and
    #: clustering; never a model input or verdict input.
    similarity_fingerprints: list[dict[str, Any]] | None = None
    #: Bounded, static-only deobfuscation observations. Decoded content is inert
    #: text; this field never causes execution and never changes verdict/risk/ML.
    deobfuscation: dict[str, Any] | None = None
    #: Three separated language facts for a script: primary content language,
    #: verified embedded interpreter invocations, and the language of decoded
    #: *usable* text. Absent on records produced before this field existed; the
    #: presentation layer derives a primary language from ML routing metadata
    #: and marks it as derived rather than inventing the others.
    language_metadata: dict[str, Any] | None = None
    #: PE-only Authenticode evidence: signature presence, digest integrity,
    #: verification reason, signer name and certificate metadata. Evidence for
    #: a human reader; never a model, risk or verdict input. ``None`` for
    #: non-PE files, failed runs and records created before this field existed.
    authenticode: dict[str, Any] | None = None
    #: The system verdict exactly as persisted, when this object was reconstructed
    #: from the database. ``None`` for a fresh result, whose verdict is derived
    #: from the prediction plus enforcement eligibility. Keeping the stored value
    #: here means an advisory prediction recorded as ``inconclusive`` stays
    #: inconclusive after a reload, without changing the database schema.
    stored_verdict: str | None = None
    #: Serving governance that belongs to the ML result but has no detection
    #: column: applied threshold and its source, calibration status, enforcement
    #: eligibility/mode/reason. Persisted inside the existing observability JSON
    #: so a reload keeps the advisory/applied distinction without a schema change.
    ml_governance: dict[str, Any] | None = None
    #: The evidence-based outcome (see ``malguard.risk.outcome``). ``None`` on a
    #: fresh result means "derive it"; a value means the producer already decided
    #: it with evidence this object does not carry (for example the Security
    #: Intelligence evidence list). Persisted in its own column so a listing can
    #: show the outcome without loading the observability blob.
    system_outcome: str | None = None
    #: Why that outcome was chosen, in operator-facing words. Persisted in the
    #: observability payload; ``None`` when the outcome is self-evident.
    outcome_reason: str | None = None
    #: ``"static_only"`` when the verdict came from static evidence alone
    #: because this build has no model for the input's language. ``None``
    #: otherwise. The result page marks it so a static-only verdict is never
    #: mistaken for a model verdict.
    verdict_basis: str | None = None
    #: The findings that decided the outcome, by name. Persisted alongside the
    #: reason so a reload does not have to re-run the policy against evidence
    #: that was not loaded.
    outcome_evidence: list[str] | None = None
    #: Per-finding evidence snapshot (see :class:`RiskResult`). Persisted in the
    #: observability JSON so a finding stays explainable after a restart.
    #: ``None`` means the snapshot was never recorded (historical row).
    finding_evidence: dict[str, Any] | None = None
    #: Presentation-only compact coverage summary restored for history rows
    #: without loading the full observability blob. Never persisted here.
    core_analysis_summary: dict[str, Any] | None = None

    @property
    def verdict(self) -> str:
        """The system outcome: malicious / benign / suspicious / low_risk /
        inconclusive / failed.

        This is deliberately not "the ML prediction". A record is ``malicious``
        or ``benign`` from a model only when that model's prediction was
        eligible for enforcement. An advisory prediction is recorded and shown
        but cannot become a terminal conclusion; it cannot raise a low-risk
        static result to ``suspicious`` either. ``low_risk`` is an assessment of
        the static evidence, not a claim that the file is clean, and a high score
        on its own never becomes ``malicious``.

        Historical rows keep the verdict they were stored with. New rows carry
        the outcome their producer recorded, so a reload never re-decides it.
        """
        if self.system_outcome in KNOWN_OUTCOMES:
            return self.system_outcome
        if self.stored_verdict in LEGACY_VERDICTS:
            return self.stored_verdict
        content_gap = None
        content_gap_finding = "Encrypted content not inspected"
        if self.file_type == "pdf":
            # Lazy: the PDF validator pulls the document-feature extractor,
            # and this module is imported while types are still initializing.
            from malguard.validation.pdf import content_coverage_gap

            content_gap = content_coverage_gap(self.structural_validation)
        elif self.file_type == "legacy_office":
            from malguard.validation.legacy_office import (
                content_coverage_gap as legacy_content_coverage_gap,
            )

            content_gap = legacy_content_coverage_gap(
                self.structural_validation, self.deobfuscation
            )
            if content_gap:
                content_gap_finding = "Legacy Office content not fully inspected"
        driver_coverage_gap = None
        if self.file_type == "pe" and self.features:
            # Lazy for the same reason: keep the types module importable
            # before the ML package has finished initializing.
            from malguard.ml.pe_subtypes import kernel_mode_coverage_gap

            driver_coverage_gap = kernel_mode_coverage_gap(self.features)
        return determine_system_outcome(
            status=self.status,
            risk_result=self.risk_result,
            ml_result=self.ml_result,
            content_gap=content_gap,
            content_gap_finding=content_gap_finding,
            driver_coverage_gap=driver_coverage_gap,
        ).outcome

    @property
    def verdict_reason(self) -> str | None:
        """Why the system outcome is what it is, or ``None`` when self-evident."""
        if self.outcome_reason:
            return self.outcome_reason
        if self.stored_verdict is None and self.ml_result is not None:
            if not self.ml_result.enforcement_eligible:
                return (
                    self.ml_result.enforcement_reason
                    or "the model prediction is advisory and was not enforced"
                )
        if self.verdict == Verdict.INCONCLUSIVE.value and self.ml_result is not None:
            return (
                self.ml_result.enforcement_reason
                or "the model prediction is advisory; analyst review is required"
            )
        return None

    @property
    def is_scored(self) -> bool:
        """Whether ``risk_result.score`` is a measurement rather than a default.

        Two cases produce a ``0.0`` that is not a measurement, and this property
        has to exclude both:

        * A **failed** analysis never reached the risk engine, so its ``0.0`` is
          an artefact of the crash.
        * A **completed but inconclusive** analysis whose risk engine declined to
          score it -- the engine returns ``0.0`` with an ``inconclusive`` level
          when it extracted no file properties, so there were no indicators to
          add up. That is the commoner case and the one M10 surfaced: the level
          is the engine's own statement that it had nothing to score.

        Printing or averaging either value would let an absent score read as a
        low one -- the exact confusion the four-state verdict contract exists to
        prevent, and a defect M6 found in the summary PDF.

        This lives here, on the type, so the database, the PDF and the API cannot
        each hold their own copy of the rule and drift apart.
        """
        if self.status == AnalysisStatus.FAILED.value:
            return False
        return self.risk_result.level != RiskLevel.INCONCLUSIVE.value


@dataclass
class DatasetMetadata:
    name: str
    version: str
    target_analyzer: str
    source_url: str | None
    file_count: int
    malware_count: int
    benign_count: int
    feature_names: list[str]
    description: str = ""
    #: M8. Counts that were never measured are ``None``, not ``0``. A hardcoded
    #: zero reads as "measured, and there are none", which is how all eight
    #: adapters previously reported 0 samples for populated datasets.
    #:
    #: M9.1. This is the count of **distinct samples**, not physical rows.
    #: Before M9.1 it carried ``row_count``, so ``ember2024_pdf`` published
    #: 128000 "samples" when the corpus holds 64000 distinct ones. ``num_rows``
    #: and ``duplicate_multiplicity`` are published alongside so the row count
    #: is still available and the difference is visible.
    num_samples: int | None = None
    #: M9.1. Physical rows in the corpus. Equals ``num_samples`` when no record
    #: is repeated.
    num_rows: int | None = None
    #: M9.1. ``num_rows / num_samples``. ``2.0`` for the EMBER2024 corpus.
    duplicate_multiplicity: float | None = None
    #: M9.1. One-line explanation of what the counts mean, or ``None`` when the
    #: scan did not reach far enough to know.
    sample_count_note: str | None = None
    file_count_known: bool = False
    malware_count_known: bool = False
    benign_count_known: bool = False
    #: M8. Current validation state as a
    #: :class:`~malguard.datasets.validation.ValidationState` value.
    validation_state: str = "validation_pending"
    #: M8. Deepest tier actually executed.
    validation_tier: str = "none"
    #: M8. Digest of the feature contract, only when one was really validated.
    schema_id: str | None = None
    total_bytes: int | None = None
    truncated: bool = False

    @property
    def counts_known(self) -> bool:
        return bool(
            self.file_count_known and self.malware_count_known and self.benign_count_known
        )


@dataclass
class DatasetHealthReport:
    status: str
    #: M9.1. **Distinct** samples. It used to be physical rows, which overstated
    #: the EMBER2024 corpus by exactly 2x. See ``total_rows``.
    total_samples: int
    malware_count: int
    benign_count: int
    #: **File-level** duplication: share of hashed files whose contents repeat
    #: another file. It is 0.0 on the EMBER2024 corpus because M8 removed the
    #: duplicate files, even though half of all *rows* are duplicates. For
    #: row-level duplication see ``row_duplicate_percent``.
    duplicate_percent: float
    class_balance: float
    missing_values_pct: float | None
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    #: M9.1. Physical rows, including repeated records.
    total_rows: int = 0
    #: M9.1. Share of *rows* that are a repeat of an earlier row, ``0.0``-``100.0``.
    #: This is the figure that exposes within-file duplication, which
    #: ``duplicate_percent`` cannot see.
    row_duplicate_percent: float = 0.0
    #: M9.1. Malware/benign counts per distinct sample rather than per row.
    distinct_malware_count: int = 0
    distinct_benign_count: int = 0
    #: M8. Which tier produced this report, and the honest state name. ``status``
    #: is the human-facing roll-up; ``validation_state`` is the machine-readable
    #: verdict and is what callers should branch on.
    validation_state: str = "validation_pending"
    validation_tier: str = "none"
    schema_id: str | None = None
    label_column: str | None = None
    #: M8. ``False`` when the counts above came from a bounded or partial scan.
    counts_exhaustive: bool = False
    truncated: bool = False


@dataclass
class BenchmarkResult:
    dataset_name: str
    dataset_version: str
    model_name: str
    model_version: str
    metrics: dict[str, float]
    cv_scores: dict[str, list[float]]
    training_duration: float
    inference_speed: float
    rank: int
    is_best: bool
