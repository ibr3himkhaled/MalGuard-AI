from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, model_validator

#: Hard cap on rule source size (bytes) to prevent unbounded storage.
MAX_RULE_SOURCE_BYTES = 64 * 1024


class RiskFindingSchema(BaseModel):
    factor_name: str
    contribution: float
    description: str
    severity: str
    category: str
    #: Provenance of the claim. "static_indicator" is an observed property of
    #: the file; "model_signal" is a probabilistic model output and is never a
    #: confirmed behaviour (milestone M6).
    evidence: str = "static_indicator"
    #: Stable per-analysis identity for this finding. Deterministic from the
    #: factor name (which the database makes unique per analysis); never an
    #: array index. Existing clients may ignore it.
    finding_id: str = ""


class FindingEvidenceItemSchema(BaseModel):
    evidence_id: str
    kind: str
    label: str
    source: str
    feature: str | None = None
    fields: dict[str, Any]
    limitations: str | None = None


class FindingEvidenceResponse(BaseModel):
    """Evidence for one recorded risk finding, as captured at scoring time."""

    analysis_id: str
    finding_id: str
    factor_name: str
    description: str = ""
    category: str
    severity: str
    evidence_kind: str = "static_indicator"
    contribution: float
    score_before: float | None
    score_after: float | None
    score_basis: str
    #: ``False`` for historical analyses that predate the snapshot. The
    #: contribution is still shown; evidence is not invented.
    recorded: bool
    unavailable_reason: str | None = None
    evidence: list[FindingEvidenceItemSchema] = []
    limitations: list[str] = []
    provenance: dict[str, Any] = {}
    capability: dict[str, Any] | None = None


class LocalExplanationSchema(BaseModel):
    """Per-prediction explanation, with its own refusal state.

    ``available`` is false whenever a verified local explanation could not be
    produced; ``reason`` then states why. An empty contribution list is only
    ever published alongside a reason, never as a silent stand-in.
    """

    available: bool
    method: str
    scope: str
    unit: str
    baseline: str
    base_value: float
    reference_output: float
    total_contribution: float
    additivity_error: float
    verified: bool
    omitted: int
    contributions: list[dict[str, Any]]
    #: The model input value beside each contribution. Older records predate
    #: this field; an empty list means the values were not retained, not zero.
    feature_values: list[dict[str, Any]] = []
    #: Inference-boundary provenance for each retained contribution: model
    #: input position, value type, measurement status and transform contract.
    feature_provenance: list[dict[str, Any]] = []
    reason: str | None = None


class MLResultSchema(BaseModel):
    prediction: int
    confidence: float
    model_name: str
    model_version: str
    feature_importance: dict[str, float]
    #: "impurity", "coefficient" or "unknown". Required so a consumer can never
    #: read an unsigned global ranking as a signed local attribution.
    feature_importance_kind: str = "unknown"
    #: Always "global": the ranking does not vary between inputs.
    feature_importance_scope: str = "global"
    local_explanation: LocalExplanationSchema | None = None


class RiskResultSchema(BaseModel):
    score: float
    level: str
    breakdown: list[RiskFindingSchema]
    score_basis: str = "static analysis indicators only"
    model_confidence: float | None = None


class UploadResponse(BaseModel):
    analysis_id: str
    status: str
    file_name: str
    file_type: str
    file_size: int
    sha256: str
    created_at: str
    message: str


class LanguageMetadata(BaseModel):
    """Primary, embedded and decoded-content language, kept as three facts.

    ``deobfuscation_detected_language`` preserves the legacy storage value and
    names what it actually means. It is never the primary language by
    implication: for a Batch wrapper the deobfuscation engine may select its
    PowerShell decoder without the file being a PowerShell script.
    """

    primary_language: str | None = None
    primary_language_source: str = "not_recorded"
    primary_language_confidence: float | None = None
    primary_language_evidence: str | None = None
    embedded_interpreters: list[str] | None = None
    embedded_interpreters_source: str = "not_recorded"
    decoded_content_language: str | None = None
    decoded_content_language_reason: str = "not_recorded"
    deobfuscation_detected_language: str | None = None
    deobfuscation_detected_language_meaning: str | None = None

    @model_validator(mode="after")
    def _language_facts_are_not_contradictory(self) -> "LanguageMetadata":
        if (
            self.primary_language
            and self.embedded_interpreters
            and self.primary_language in self.embedded_interpreters
        ):
            raise ValueError(
                "the primary language cannot also be an embedded interpreter"
            )
        if self.decoded_content_language and (
            self.decoded_content_language_reason != "usable_decoded_text"
        ):
            raise ValueError(
                "a decoded-content language requires decoded text that is usable"
            )
        return self


class CoreAnalysisSummary(BaseModel):
    """Completeness of required core analysis work only.

    Optional enrichment engines never enter this structure's denominator.
    """

    status: str = "unknown"
    complete: bool = False
    label: str = "Analysis Unknown"
    meaning: str = ""
    basis: str = ""
    static_extraction: str = "unknown"
    model_input: str = "unknown"
    structural_validation: str = "not_checked"
    ml_coverage: str = "unknown"
    ml_status: str | None = None
    ml_reason: str | None = None
    engines_completed: int | None = None
    engines_total: int | None = None
    engines_configured_total: int | None = None
    engine_states: dict[str, str] | None = None
    incomplete_reasons: list[str] = Field(default_factory=list)
    archive_metadata_only: bool = False


class OptionalEnrichmentSummary(BaseModel):
    """Optional enrichment coverage with its own denominator and statuses."""

    status: str = "unknown"
    complete: bool = False
    label: str = "Optional Enrichment Unknown"
    meaning: str = ""
    basis: str = ""
    engine_execution: str = "unknown"
    engine_execution_ratio: float | None = None
    engines_completed: int | None = None
    engines_total: int | None = None
    engines_configured_total: int | None = None
    engines_excluded: dict[str, str] = Field(default_factory=dict)
    engines_excluded_counts: dict[str, int] = Field(default_factory=dict)
    engine_states: dict[str, str] | None = None
    status_counts: dict[str, int] = Field(default_factory=dict)
    dependencies: dict[str, str] = Field(default_factory=dict)
    engine_execution_meaning: str = ""


class CompletionSummary(BaseModel):
    """Explicit completion dimensions, each with its own meaning.

    Workflow completion is not evidence completeness. A run can finish, pass
    structural validation and still have partial extraction, an excluded
    engine and withheld ML; every such state is named rather than collapsed.
    ``core_analysis`` and ``optional_enrichment`` are the authoritative
    separated coverage structures; legacy fields remain for compatibility.
    """

    workflow_status: str
    workflow_status_meaning: str
    structural_validation: str
    structural_validation_meaning: str
    static_extraction: str
    static_extraction_meaning: str
    static_extraction_reason: str | None = None
    #: Feature names the format cannot express. Reported beside the reason so a
    #: reader can tell "we could not measure this" from "this does not exist
    #: here", and never counted as a gap.
    static_extraction_not_applicable: list[str] = Field(default_factory=list)
    ml_status: str | None = None
    ml_status_meaning: str
    ml_coverage: str
    #: Human label for the coverage state; the page prints this, never the token.
    ml_coverage_label: str | None = None
    engine_execution: str
    engine_execution_ratio: float | None = None
    engines_completed: int | None = None
    engines_configured_total: int | None = None
    engines_total: int | None = None
    engines_excluded: dict[str, int] = Field(default_factory=dict)
    engine_states: dict[str, str] | None = None
    engine_execution_meaning: str
    core_analysis: CoreAnalysisSummary | None = None
    optional_enrichment: OptionalEnrichmentSummary | None = None
    overall_evidence_completeness: str
    overall_evidence_completeness_basis: str
    overall_evidence_completeness_meaning: str = ""
    analysis_complete: bool
    analysis_complete_meaning: str

    @model_validator(mode="after")
    def _completion_dimensions_agree(self) -> "CompletionSummary":
        if (
            self.engine_execution == "full"
            and self.engines_configured_total is not None
            and self.engines_completed != self.engines_configured_total
        ):
            raise ValueError(
                "engine execution 'full' requires every applicable configured "
                "engine to have completed"
            )
        if self.overall_evidence_completeness == "complete" and (
            self.static_extraction != "complete"
            or self.structural_validation != "validated"
            or self.engine_execution != "full"
            or self.ml_coverage not in {"executed", "not_applicable_no_model"}
        ):
            raise ValueError(
                "overall evidence completeness 'complete' requires complete "
                "extraction, validated structure, full engine execution and "
                "either an executed model or a language this build has no model "
                "for"
            )
        if (
            self.workflow_status in {"failed", "queued", "processing"}
            and self.overall_evidence_completeness == "complete"
        ):
            raise ValueError(
                "a workflow that did not complete cannot have complete evidence"
            )
        if self.core_analysis is not None:
            if self.core_analysis.complete != (self.core_analysis.status == "complete"):
                raise ValueError(
                    "core analysis 'complete' must agree with its status"
                )
            if self.analysis_complete != self.core_analysis.complete:
                raise ValueError(
                    "legacy analysis_complete must reflect core analysis completeness"
                )
            if self.core_analysis.complete and (
                self.static_extraction != "complete"
                or self.structural_validation != "validated"
                or self.workflow_status in {"failed", "queued", "processing"}
                or self.core_analysis.archive_metadata_only
            ):
                raise ValueError(
                    "complete core analysis requires complete extraction, "
                    "validated structure, a finished workflow and full "
                    "inspection scope"
                )
        if self.optional_enrichment is not None:
            opt = self.optional_enrichment
            if (
                opt.engine_execution == "full"
                and opt.engines_configured_total is not None
                and opt.engines_completed != opt.engines_configured_total
            ):
                raise ValueError(
                    "optional enrichment execution 'full' requires every "
                    "applicable configured optional engine to have completed"
                )
            if opt.complete != (opt.status == "complete"):
                raise ValueError(
                    "optional enrichment 'complete' must agree with its status"
                )
        return self


class AnalysisResponse(BaseModel):
    analysis_id: str
    status: str
    verdict: str = "inconclusive"
    file_name: str
    file_type: str
    file_size: int
    sha256: str
    #: Legacy tri-state flag kept for API compatibility. ``None`` means no
    #: verdict exists (failed, unsupported, or still processing) and must not
    #: be read as "benign". ``verdict`` is authoritative.
    is_malicious: bool | None
    #: ``None`` means *no score was produced*, which is not the same as ``0``.
    #: A queued, failed, or format-unsupported analysis has no risk
    #: measurement at all. Typing this as a plain ``float`` forced those cases
    #: to invent a zero, so a client could not distinguish a measured zero from
    #: an absent one, and the history table printed "0/100" for an analysis
    #: that had never been scored. See ``risk_score_basis`` for how to describe
    #: a score that *was* produced.
    risk_score: float | None
    #: Whether ``risk_score`` is a measurement. ``risk_score`` being ``None``
    #: already says "not measured", so this is partly redundant -- but it is the
    #: same flag the history listing and the detail template branch on, and one
    #: named discriminator is easier to use correctly than two rules inferred
    #: from a nullable float.
    is_scored: bool = True
    #: What static analysis actually produced: ``findings`` (a populated
    #: breakdown), ``completed_empty`` (extraction completed, nothing scored),
    #: ``incomplete``, ``not_performed`` or ``unavailable``. Derived from
    #: extraction provenance, not from the risk score.
    static_analysis_status: str | None = None
    static_analysis_reason: str | None = None
    static_analysis_label: str | None = None
    risk_level: str
    ml_prediction: int | None
    ml_confidence: float | None
    #: The class ``ml_confidence``/``ml_prediction`` refer to. ``ml_confidence``
    #: is always the positive (malicious) class score; this is the thresholded
    #: class the model predicted. Stating both stops a consumer from reading a
    #: 0.088 score as "8.8% benign".
    #:
    #: ``ml_prediction`` is the model's *actual* prediction. Report-only serving
    #: stores a non-enforcing ``0`` in the detection row; that stored value is
    #: exposed separately as ``ml_stored_prediction`` rather than overloading
    #: this field, so ``ml_prediction`` and ``ml_predicted_class`` can never
    #: disagree.
    ml_predicted_class: str | None = None
    #: The enforcement-safe value persisted in the detection row. For report-only
    #: serving this is the ``0`` placeholder, not the model's answer. ``None``
    #: only when no ML result exists.
    ml_stored_prediction: int | None = None
    #: ``advisory`` when the prediction was recorded without enforcement
    #: authority, ``enforced`` when it could set the system verdict. Report-only
    #: models keep their real answer in ``shadow_prediction``; this status makes
    #: that distinction visible beside the class instead of leaving the reader to
    #: infer it from the enforcement fields.
    ml_prediction_status: str | None = None
    #: The structured ML execution state, independent of enforcement. One of
    #: ``predicted``, ``unsupported_language``, ``unknown_language``,
    #: ``ambiguous_language``, ``model_inactive``, ``withheld``,
    #: ``inference_error``, ``unavailable`` or ``not_run``. A compatibility
    #: refusal (for example a Batch script refused by the PowerShell-only
    #: model) is not an inference failure; ``ml_error`` remains the detailed
    #: message. ``None`` means no state was recorded (legacy record).
    ml_inference_status: str | None = None
    ml_confidence_semantics: str | None = None
    #: The decision threshold actually applied to ``ml_confidence``. ``None``
    #: means the estimator's own rule decided; the source field says which.
    ml_threshold: float | None = None
    ml_threshold_source: str | None = None
    #: ``not_recorded`` means the probability is not a calibrated real-world
    #: likelihood, only the model's own positive-class probability.
    ml_calibration_status: str | None = None
    #: Whether the prediction was allowed to become the system verdict, why,
    #: and the configured vs effective enforcement mode. Kept separate from
    #: ``verdict`` so an advisory prediction is never mistaken for a terminal one.
    ml_enforcement_eligible: bool | None = None
    ml_enforcement_reason: str | None = None
    ml_configured_enforcement_mode: str | None = None
    ml_effective_enforcement_mode: str | None = None
    ml_experimental: bool | None = None
    #: Why the system verdict is what it is (for example, an advisory
    #: prediction awaiting analyst review). ``None`` when self-evident.
    verdict_reason: str | None = None
    #: 'static_only' when no model exists for this file's language in this
    #: build, so the verdict was decided from static evidence. ``None`` when a
    #: model decided it. The page marks it; the API must not drop it.
    verdict_basis: str | None = None
    #: Human label for the ML coverage state (for example "No model for this
    #: language in this build"), so a page never prints the raw token.
    ml_coverage_label: str | None = None
    model_name: str | None
    model_version: str | None = None
    #: Non-null only when the automatic winner failed and a different verified
    #: candidate on the same route produced this result. Names both models.
    ml_fallback: dict | None = None
    feature_schema_id: str | None = None
    schema_id: str | None = None
    breakdown: list[RiskFindingSchema]
    #: Global, model-level importance ranking. See ``feature_importance_kind``
    #: in :class:`MLResultSchema`; this is never a per-prediction explanation.
    feature_importance: dict[str, Any]
    feature_importance_kind: str = "unknown"
    feature_importance_scope: str = "global"
    local_explanation: LocalExplanationSchema | None = None
    risk_score_basis: str = "static analysis indicators only"
    explanation: str
    created_at: str
    completed_at: str | None
    error: str | None
    ml_error: str | None = None
    # -- M11 observability (all optional; existing clients see no change). --
    #: Versioned evidence envelope (M11 WS-B) or ``None`` when none was
    #: produced. Every section carries its own ``recorded`` flag, so missing
    #: evidence is explicit rather than success-shaped.
    evidence: dict[str, Any] | None = None
    #: Versioned decision trace (M11 WS-C) or ``None``. Observability only:
    #: the trace never altered the verdict it reports.
    decision_trace: dict[str, Any] | None = None
    #: Bounded feature-quality diagnostics (M11 WS-E, names and counts only)
    #: or ``None``. Diagnostic, never enforcement; not a feature vector.
    feature_diagnostics: dict[str, Any] | None = None
    #: Cross-stage consistency report (M13 WS-B) or ``None`` when the check
    #: never ran. Findings describe recorded contradictions between stage
    #: records; they are observations, never verdict inputs.
    consistency_report: dict[str, Any] | None = None
    #: Static + ML evidence correlation. A report-only cross-check of whether
    #: the two analyzers' existing outputs support each other, disagree, or
    #: cannot be compared. Derived at presentation time; it never changes the
    #: risk score, the verdict or any eligibility flag. ``None`` on results
    #: produced before this field existed.
    evidence_correlation: dict[str, Any] | None = None
    #: Bounded, static-only deobfuscation findings. Decoded content is inert.
    deobfuscation: dict[str, Any] | None = None
    #: Primary language, verified embedded interpreters and decoded-content
    #: language, as three separate facts. ``None`` only when the builder did not
    #: run; a legacy record yields derived values with an explicit source.
    language_metadata: LanguageMetadata | None = None
    #: Workflow, structural, extraction, ML, engine-execution and overall
    #: evidence completeness as named dimensions. Never derive completion from
    #: the workflow status alone.
    completion: CompletionSummary | None = None
    #: The PE subtype this upload was detected as. ``None`` for a non-PE, and
    #: also for a PE whose subtype could not be determined -- those two cases are
    #: deliberately the same value here, and the UI must read ``ml_error`` to tell
    #: them apart rather than inferring a subtype it was not given.
    pe_subtype: str | None = None
    #: Human-readable architecture for :attr:`pe_subtype` (Win32, Win64, .NET or
    #: "Not determined"). Derived from the detected subtype only, never from the
    #: route name, file extension or the model that answered.
    pe_subtype_label: str | None = None
    #: Automatic model selection, recorded independently of execution. A run can
    #: have selected a candidate and still withheld its score; the executed model
    #: stays in :attr:`model_name`.
    ml_selected_model: str | None = None
    ml_selected_version: str | None = None
    ml_selection_route: str | None = None
    #: Plain-language selection state (Quality-approved, Provisional, Insufficient
    #: evaluation evidence, ...). Selection evidence and scoring status are
    #: separate dimensions and must not be collapsed.
    ml_selection_status: str | None = None
    ml_selection_reason: str | None = None
    #: Format-specific static details for formats that expose them. Currently
    #: unused by the supported formats; kept for API compatibility.
    format_details: dict[str, Any] | None = None
    #: Authenticode signature verification result, or ``None`` when the file
    #: is not a PE or when no Authenticode record was produced. Contains
    #: ``signature_integrity`` ("valid" | "invalid" | "unverifiable" |
    #: "not_applicable") and ``signature_reason``, plus certificate metadata
    #: (``num_certs``, ``self_signed``, ...), the certificate signer
    #: (``signer_name``) and the SpcSpOpusInfo description (``program_name``).
    #: Present only for PE files.
    authenticode: dict[str, Any] | None = None


class ModelInfo(BaseModel):
    name: str
    version: str
    file_type: str
    created_at: str
    metrics: dict[str, float] | None


class ModelListResponse(BaseModel):
    models: list[ModelInfo]


class DatasetInfo(BaseModel):
    """Dataset state as measured, not as assumed.

    M8: ``num_samples`` is ``None`` when the count was never measured. The
    previous schema forced an ``int``, which is why every adapter reported a
    confident ``0`` for datasets holding gigabytes. ``file_count`` is the count
    a stat-only probe really can produce, so it is a plain ``int``.

    M9.1: ``num_samples`` is the count of **distinct samples**. It used to carry
    the physical row count, which overstated ``ember2024_pdf`` by exactly 2x
    because every record in that corpus appears twice. ``num_rows`` and
    ``duplicate_multiplicity`` are published alongside so both numbers are
    available and the difference is explicit.
    """

    name: str
    version: str
    file_type: str
    num_samples: int | None = None
    num_features: int
    description: str
    #: M9.1. Physical rows, including repeated records.
    num_rows: int | None = None
    #: M9.1. ``num_rows / num_samples``; ``2.0`` for the EMBER2024 corpus.
    duplicate_multiplicity: float | None = None
    #: M9.1. Why the two counts differ, in one sentence. ``None`` when the scan
    #: did not reach far enough to know.
    sample_count_note: str | None = None
    #: True only when the dataset passed a real validation tier. This is *not*
    #: "files exist": presence alone yields ``available``.
    healthy: bool
    #: Machine-readable verdict: available | missing | validation_pending |
    #: validated | validation_failed | unsupported.
    state: str
    #: Deepest tier actually executed for this response.
    tier_reached: str
    file_count: int = 0
    total_bytes: int | None = None
    num_samples_known: bool = False
    schema_id: str | None = None
    truncated: bool = False
    detected_layouts: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class DatasetListResponse(BaseModel):
    datasets: list[DatasetInfo]


class ReportResponse(BaseModel):
    analysis_id: str
    #: Relative download route. Deliberately *not* the absolute server-side
    #: filesystem path (SEC-16).
    report_url: str
    file_name: str
    generated_at: str


class HistoryItemSchema(BaseModel):
    """One row of analysis history, as a listing needs it.

    A summary, not a full :class:`AnalysisResponse`. A history page renders
    twenty rows; hydrating the risk breakdown, the model metadata and the
    local explanation for each of them is work no listing uses, and it is the
    reason the previous implementation was slow enough to need a limit at all.
    """

    analysis_id: str
    file_name: str
    file_type: str
    file_size: int
    sha256: str
    verdict: str
    is_malicious: bool | None
    status: str
    #: ``None`` means no score was produced. See :attr:`AnalysisResponse.risk_score`
    #: for why this cannot be a plain ``float``.
    risk_score: float | None
    #: Whether ``risk_score`` is a measurement. A client that renders the number
    #: must check this; a score of ``0.0`` and a score of ``None`` are different
    #: facts and only one of them came from the risk engine.
    is_scored: bool
    risk_level: str
    risk_score_basis: str
    #: ``False`` when no compatible model produced a verdict -- an unsupported
    #: format, an inactive model, or a schema mismatch. Distinct from a failure:
    #: the analysis may still have produced a static risk score.
    ml_available: bool
    model_name: str | None = None
    model_version: str | None = None
    ml_error: str | None = None
    started_at: str
    completed_at: str | None = None
    error: str | None = None
    #: Compact separated coverage status; ``None`` on rows without recorded
    #: coverage facts. Never inferred from workflow completion alone.
    analysis_complete: bool | None = None
    core_analysis_status: str | None = None
    core_analysis_label: str | None = None
    optional_enrichment_status: str | None = None
    optional_enrichment_label: str | None = None
    detail_url: str


class HistoryPageSchema(BaseModel):
    """A page of history plus the counts a pager needs to be honest.

    ``total`` counts every row matching the filters *for this caller*, not the
    rows on this page. The distinction is the whole point: a client that
    reports ``len(items)`` as the total tells the user their history is smaller
    than it is, and renders a pager that stops early.
    """

    items: list[HistoryItemSchema]
    #: Rows matching the filters across all pages, ownership-scoped.
    total: int
    page: int
    page_size: int
    page_count: int
    has_next: bool
    has_previous: bool
    #: Inclusive 1-based index of the first/last row on this page. ``0`` when
    #: the page is empty.
    first_item_number: int
    last_item_number: int
    #: Verdict tallies for the same filters with the verdict filter itself
    #: removed, so a client can offer the other verdicts as one-click choices
    #: without a second request.
    verdict_counts: dict[str, int]
    #: Echo of the effective filters, after validation. A client echoes these
    #: rather than the raw request so a rejected value is never re-sent.
    applied_filters: dict[str, str | None]


class CaseStatus(str):
    #: Case lifecycle statuses. ``closed`` can be reopened.
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"


class CaseCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=4000)
    status: str = Field(default="open")


class CaseUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=256)
    description: str | None = Field(default=None, max_length=4000)
    status: str | None = Field(default=None)


class CaseResponse(BaseModel):
    case_id: str
    case_number: str
    title: str
    description: str
    status: str
    owner_username: str | None = None
    created_at: str
    updated_at: str
    closed_at: str | None = None
    linked_analyses: list[str] = Field(default_factory=list)
    analyst_notes: list[str] = Field(default_factory=list)


class CaseListResponse(BaseModel):
    items: list[CaseResponse]
    total: int
    limit: int
    offset: int


class LinkAnalysisRequest(BaseModel):
    analysis_id: str = Field(min_length=1)


class NoteCreateRequest(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


class NoteResponse(BaseModel):
    id: str
    content: str
    created_by: str | None = None
    created_at: str


class TimelineEventResponse(BaseModel):
    event_id: str
    timestamp: str
    event_type: str
    description: str
    actor: str | None = None
    reference_id: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class TimelineResponse(BaseModel):
    case_id: str
    events: list[TimelineEventResponse]


class ExportResponse(BaseModel):
    case_id: str
    case_number: str
    zip_download_url: str
    manifest_entries: int
    custody_chain_valid: bool


class EvidenceItemSchema(BaseModel):
    evidence_id: str
    engine: str
    component: str
    finding_type: str
    indicator_type: str | None = None
    indicator_value: str | None = None
    severity: str
    confidence: str | None = None
    source: str | None = None
    attck_technique_id: str | None = None
    observed_at: str | None = None


class CaseEvidenceResponse(BaseModel):
    case_id: str
    analyses: dict[str, list[EvidenceItemSchema]]
    total_evidence: int


class PivotObservationSchema(BaseModel):
    analysis_id: str
    file_name: str | None = None
    file_type: str | None = None
    sha256: str | None = None
    indicator_type: str
    normalized_value: str
    original_value: str | None = None
    evidence_id: str | None = None
    source_engine: str | None = None
    confidence: str | None = None
    confidence_basis: str | None = None
    provenance: str | None = None
    first_observed: str | None = None
    last_observed: str | None = None


class PivotResponse(BaseModel):
    indicator_type: str
    normalized_value: str
    total: int
    offset: int
    limit: int
    has_more: bool
    observations: list[PivotObservationSchema]


class GraphNodeSchema(BaseModel):
    id: str
    type: str
    label: str
    sha256: str | None = None
    file_type: str | None = None
    normalized_value: str | None = None
    original_value: str | None = None
    status: str | None = None
    attribution_status: str | None = None
    confidence_level: str | None = None
    confidence_score: float | None = None
    method: str | None = None
    method_version: str | None = None


class GraphEdgeSchema(BaseModel):
    source: str
    target: str
    relationship: str
    evidence_id: str | None = None
    first_observed: str | None = None
    attribution_status: str | None = None
    confidence_level: str | None = None
    similarity: float | None = None


class GraphResponse(BaseModel):
    nodes: list[GraphNodeSchema]
    edges: list[GraphEdgeSchema]
    seed: dict[str, Any]
    truncated: bool
    node_count: int
    edge_count: int


class SimilarMatchSchema(BaseModel):
    sample_sha256: str
    analysis_id: str | None = None
    file_type: str | None = None
    file_subtype: str | None = None
    algorithm: str
    similarity: float
    evidence_id: str | None = None
    first_observed: str | None = None
    file_name: str | None = None
    file_size: int | None = None
    sha256: str | None = None


class SimilarMatchesResponse(BaseModel):
    sample_sha256: str
    total: int
    offset: int
    limit: int
    has_more: bool
    matches: list[SimilarMatchSchema]
    algorithm: str


class ClusterMemberSchema(BaseModel):
    sample_sha256: str
    file_type: str | None = None
    file_subtype: str | None = None
    algorithm: str | None = None


class ClusterSchema(BaseModel):
    cluster_id: str
    sample_count: int
    members: list[ClusterMemberSchema]


class SimilarClustersResponse(BaseModel):
    clusters: list[ClusterSchema]


# ------------------------------------------------------------ attribution

class AttributionEvidenceRefSchema(BaseModel):
    evidence_id: str | None = None
    source_type: str
    engine: str | None = None
    detail: str = ""
    weight: float = 0.0
    provenance: dict[str, Any] = Field(default_factory=dict)


class AttributionRecordSchema(BaseModel):
    id: str | None = None
    analysis_id: str
    kind: str
    status: str
    name: str | None = None
    family_id: str | None = None
    campaign_id: str | None = None
    confidence_level: str
    confidence_score: float
    confidence_explanation: str | None = None
    supporting_evidence: list[AttributionEvidenceRefSchema] = Field(default_factory=list)
    conflicting_evidence: list[AttributionEvidenceRefSchema] = Field(default_factory=list)
    source_types: list[str] = Field(default_factory=list)
    related_techniques: list[str] = Field(default_factory=list)
    related_iocs: list[dict[str, Any]] = Field(default_factory=list)
    similar_samples: list[dict[str, Any]] = Field(default_factory=list)
    method: str | None = None
    method_version: str | None = None
    actor_type: str | None = None
    actor: str | None = None
    is_current: bool = True
    supersedes_id: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: str | None = None
    updated_at: str | None = None


class AttributionReviewSchema(BaseModel):
    id: str
    attribution_id: str
    analysis_id: str
    reviewer: str
    decision: str
    corrected_name: str | None = None
    corrected_kind: str | None = None
    notes: str | None = None
    created_at: str | None = None
    machine_snapshot: dict[str, Any] | None = None


class AttributionResponse(BaseModel):
    analysis_id: str
    family: AttributionRecordSchema | None = None
    campaign: AttributionRecordSchema | None = None
    history: list[AttributionRecordSchema] = Field(default_factory=list)
    reviews: list[AttributionReviewSchema] = Field(default_factory=list)


class AttributionReviewCreateRequest(BaseModel):
    decision: str = Field(min_length=1)
    corrected_name: str | None = None
    corrected_kind: str | None = None
    notes: str | None = Field(default=None, max_length=4000)


class AttributionReviewResponse(AttributionReviewSchema):
    pass


class YaraRuleSchema(BaseModel):
    id: str
    name: str
    description: str
    author: str
    category: str
    namespace: str
    version: str
    source: str
    source_sha256: str
    enabled: str
    validation_status: str
    validation_errors: str | None = None
    is_builtin: bool
    created_at: str
    updated_at: str


class YaraRuleCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=4000)
    author: str = Field(default="analyst", max_length=128)
    category: str = Field(default="generic_malware")
    namespace: str = Field(default="MalGuard_Custom", max_length=128)
    version: str = Field(default="1.0", max_length=64)
    source: str = Field(min_length=1, max_length=MAX_RULE_SOURCE_BYTES)


class YaraRuleUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=256)
    description: str | None = Field(default=None, max_length=4000)
    category: str | None = None
    source: str | None = Field(default=None, min_length=1, max_length=MAX_RULE_SOURCE_BYTES)


class YaraRuleVersionSchema(BaseModel):
    id: str
    rule_id: str
    version: str
    source: str
    source_sha256: str
    validation_status: str
    validation_errors: str | None = None
    created_at: str
    updated_at: str


class YaraRuleSetSchema(BaseModel):
    id: str
    version: str
    manifest_digest: str
    rule_count: int
    activated_at: str | None = None
    activated_by: str | None = None
    created_at: str
    updated_at: str


class YaraRuleValidationRequest(BaseModel):
    source: str = Field(min_length=1, max_length=MAX_RULE_SOURCE_BYTES)


class YaraRuleValidationResponse(BaseModel):
    valid: bool
    rule_count: int
    errors: list[str]
    warnings: list[str]


class YaraRuleTestRequest(BaseModel):
    fixture_id: str = Field(min_length=1, max_length=128)


class YaraRuleTestResponse(BaseModel):
    id: str
    rule_version_id: str
    fixture_id: str
    execution_status: str = "not_run"
    evaluation_status: str = "not_evaluated"
    files_scanned: int
    matches: int
    validation_errors: str | None = None
    duration_ms: float
    # Ground-truth metrics stay unknown until fixtures carry trusted labels.
    true_positives: int | None = None
    false_positives: int | None = None
    true_negatives: int | None = None
    false_negatives: int | None = None
    created_at: str


class YaraActivationEventSchema(BaseModel):
    id: str
    rule_id: str | None = None
    rule_version_id: str | None = None
    action: str
    actor: str | None = None
    details: dict[str, Any] | None = None
    created_at: str
    updated_at: str


# ------------------------------------------------------------- watchlist schemas

WATCHLIST_INDICATOR_TYPES_API = (
    "sha256",
    "sha1",
    "md5",
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "yara_rule_id",
)

WATCHLIST_SEVERITIES_API = ("low", "medium", "high", "critical")

ALERT_STATUSES_API = ("new", "acknowledged", "resolved", "dismissed")


class WatchlistEntrySchema(BaseModel):
    id: str
    indicator_type: str
    original_value: str
    normalized_value: str
    description: str
    severity: str
    tags: list[str]
    enabled: bool
    is_builtin: bool
    owner_id: str | None = None
    owner_username: str | None = None
    created_at: str
    updated_at: str


class WatchlistEntryCreateRequest(BaseModel):
    indicator_type: str = Field(min_length=1, max_length=32)
    original_value: str = Field(min_length=1, max_length=2048)
    description: str = Field(default="", max_length=4000)
    severity: str = Field(default="medium", max_length=16)
    tags: list[str] = Field(default_factory=list, max_length=20)


class WatchlistEntryUpdateRequest(BaseModel):
    description: str | None = Field(default=None, max_length=4000)
    severity: str | None = Field(default=None, max_length=16)
    tags: list[str] | None = Field(default=None, max_length=20)
    enabled: bool | None = None


class AlertSchema(BaseModel):
    id: str
    watchlist_entry_id: str
    analysis_id: str
    evidence_id: str | None = None
    matched_indicator_type: str
    matched_indicator_value: str
    matched_indicator_defanged: str | None = None
    severity: str
    status: str
    source_engine: str
    acknowledged_by: str | None = None
    acknowledged_at: str | None = None
    analyst_notes: str | None = None
    match_timestamp: str
    created_at: str
    updated_at: str


class AlertAcknowledgeRequest(BaseModel):
    pass


class NotificationConfigSchema(BaseModel):
    id: str
    config_type: str
    is_enabled: bool
    webhook_url: str | None = None
    smtp_host: str | None = None
    smtp_port: int | None = None
    smtp_username: str | None = None
    from_address: str | None = None
    to_addresses: list[str]
    created_by: str | None = None
    created_at: str
    updated_at: str


class NotificationConfigCreateRequest(BaseModel):
    config_type: str = Field(min_length=1, max_length=32)
    is_enabled: bool = False
    webhook_url: str | None = Field(default=None, max_length=512)
    smtp_host: str | None = Field(default=None, max_length=256)
    smtp_port: int | None = None
    smtp_username: str | None = Field(default=None, max_length=256)
    smtp_password: str | None = Field(default=None, max_length=256)
    from_address: str | None = Field(default=None, max_length=256)
    to_addresses: list[str] = Field(default_factory=list, max_length=50)


class NotificationConfigUpdateRequest(BaseModel):
    is_enabled: bool | None = None
    webhook_url: str | None = Field(default=None, max_length=512)
    smtp_host: str | None = Field(default=None, max_length=256)
    smtp_port: int | None = None
    smtp_username: str | None = Field(default=None, max_length=256)
    smtp_password: str | None = Field(default=None, max_length=256)
    from_address: str | None = Field(default=None, max_length=256)
    to_addresses: list[str] | None = Field(default=None, max_length=50)


class NotificationDeliverySchema(BaseModel):
    id: str
    alert_id: str
    destination_type: str
    destination: str | None = None
    status: str
    http_status_code: int | None = None
    error_message: str | None = None
    attempt_count: int
    delivered_at: str | None = None
    next_retry_at: str | None = None
    created_at: str
    updated_at: str


# ------------------------------------------------------------- analyst feedback schemas

FEEDBACK_ASSESSMENTS_API = (
    "confirmed_correct",
    "false_positive",
    "false_negative",
    "inconclusive",
)

FEEDBACK_CATEGORIES_API = (
    "confirmed_correct",
    "false_positive",
    "false_negative",
    "inconclusive",
)


class AnalystFeedbackSchema(BaseModel):
    id: str
    analysis_id: str
    analyst_user_id: str | None = None
    analyst_username: str
    system_verdict: str
    system_risk_level: str | None = None
    system_risk_score: float | None = None
    system_is_scored: bool
    ml_prediction: int | None = None
    ml_confidence: float | None = None
    model_name: str | None = None
    model_version: str | None = None
    model_route: str | None = None
    file_type: str
    assessment: str
    category: str
    reason: str
    tags: list[str]
    reviewer_confidence: str | None = None
    created_at: str
    updated_at: str


class AnalystFeedbackCreateRequest(BaseModel):
    assessment: str = Field(min_length=1, max_length=32)
    category: str = Field(min_length=1, max_length=32)
    reason: str = Field(default="", max_length=4000)
    tags: list[str] = Field(default_factory=list, max_length=20)
    reviewer_confidence: str | None = Field(default=None, max_length=16)


class AnalystFeedbackUpdateRequest(BaseModel):
    assessment: str | None = Field(default=None, max_length=32)
    category: str | None = Field(default=None, max_length=32)
    reason: str | None = Field(default=None, max_length=4000)
    tags: list[str] | None = Field(default=None, max_length=20)
    reviewer_confidence: str | None = Field(default=None, max_length=16)


class FeedbackAuditSchema(BaseModel):
    id: str
    feedback_id: str
    action: str
    actor: str | None = None
    previous: dict[str, Any] | None = None
    current: dict[str, Any] | None = None
    created_at: str


class FeedbackEvaluationMetric(BaseModel):
    model_name: str | None = None
    model_version: str | None = None
    model_route: str | None = None
    file_type: str | None = None
    total_reviewed: int
    confirmed_correct: int
    false_positive: int
    false_negative: int
    inconclusive: int
    precision: float | None = None
    false_positive_rate: float | None = None
    false_negative_rate: float | None = None
    insufficient_data: bool = False


class AttackDetectorMappingSchema(BaseModel):
    detector_id: str
    detector_name: str
    detector_type: str
    technique_id: str
    technique_name: str | None = None
    tactic: str | None = None
    confidence: str
    provenance: str
    status: str
    validation: str
    limitations: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AttackCoverageTechniqueSchema(BaseModel):
    technique_id: str
    technique_name: str | None = None
    tactic: str | None = None
    coverage_state: str
    observed: bool
    observed_count: int = 0
    analysis_count: int = 0
    detector_count: int = 0
    detectors: list[AttackDetectorMappingSchema] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    confidence_values: list[str] = Field(default_factory=list)
    file_types: list[str] = Field(default_factory=list)


class AttackCoverageMetricsSchema(BaseModel):
    technique_rows: int
    observed_techniques: int
    observed_covered_techniques: int
    observed_gap_techniques: int
    declared_coverage_techniques: int
    coverage_rate_observed: float | None = None
    gap_rate_observed: float | None = None
    state_counts: dict[str, int] = Field(default_factory=dict)
    denominators: dict[str, str] = Field(default_factory=dict)


class AttackGapRecommendationSchema(BaseModel):
    technique_id: str
    technique_name: str | None = None
    tactic: str | None = None
    coverage_state: str
    priority: str
    observed_count: int = 0
    analysis_count: int = 0
    evidence_basis: dict[str, Any] = Field(default_factory=dict)
    recommendation: str
    recommended_detector_types: list[str] = Field(default_factory=list)
    auto_apply: bool = False


class AttackCoverageReportSchema(BaseModel):
    generated_at: str
    dataset_version: str | None = None
    dataset_digest: str | None = None
    filters: dict[str, Any] = Field(default_factory=dict)
    metrics: AttackCoverageMetricsSchema
    techniques: list[AttackCoverageTechniqueSchema] = Field(default_factory=list)
    gaps: list[AttackCoverageTechniqueSchema] = Field(default_factory=list)
    recommendations: list[AttackGapRecommendationSchema] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class AttackCoverageExportSchema(BaseModel):
    report: AttackCoverageReportSchema
    navigator_layer: dict[str, Any]


# ---------------------------------------------------------------------------
# Phase 12: Retro-Hunt / Rescan / Managed Retention
# ---------------------------------------------------------------------------

class RescanJobCreateRequest(BaseModel):
    criteria_type: str = Field(..., min_length=1, max_length=64)
    criteria: dict[str, Any] = Field(default_factory=dict)
    job_type: str = Field(default="manual", max_length=32)


class RescanPreviewResponse(BaseModel):
    eligible_count: int
    unavailable_count: int
    unavailable: list[dict[str, Any]] = Field(default_factory=list)


class RescanJobResponse(BaseModel):
    id: str
    job_type: str
    criteria_type: str
    criteria: dict[str, Any] = Field(default_factory=dict)
    config_snapshot: dict[str, Any] = Field(default_factory=dict)
    status: str
    requested_by: str | None = None
    owner_username: str | None = None
    schedule_id: str | None = None
    total_eligible: int = 0
    total_unavailable: int = 0
    processed_count: int = 0
    succeeded_count: int = 0
    failed_count: int = 0
    skipped_count: int = 0
    error_summary: str | None = None
    started_at: str | None = None
    completed_at: str | None = None
    cancel_requested: bool = False
    created_at: str | None = None
    updated_at: str | None = None


class RescanJobListResponse(BaseModel):
    items: list[RescanJobResponse] = Field(default_factory=list)
    limit: int
    offset: int
    total: int | None = None


class RescanRecordResponse(BaseModel):
    id: str
    job_id: str
    original_analysis_id: str | None = None
    sample_sha256: str
    file_name: str
    file_type: str
    status: str
    original_verdict: str | None = None
    rescan_verdict: str | None = None
    original_risk_score: float | None = None
    rescan_risk_score: float | None = None
    original_risk_level: str | None = None
    rescan_risk_level: str | None = None
    model_name: str | None = None
    model_version: str | None = None
    model_digest: str | None = None
    ruleset_digest: str | None = None
    config_digest: str
    change_classification: str
    comparison_summary: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    started_at: str | None = None
    completed_at: str | None = None
    created_at: str | None = None


class RescanRecordsResponse(BaseModel):
    job_id: str | None = None
    items: list[RescanRecordResponse] = Field(default_factory=list)
    limit: int | None = None
    offset: int | None = None
    total: int | None = None


class RescanScheduleRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    status: str = Field(default="disabled", max_length=16)
    criteria_type: str = Field(default="all_eligible_retained", max_length=64)
    criteria: dict[str, Any] = Field(default_factory=dict)
    interval_minutes: int = Field(default=1440, ge=5, le=10080)
    max_samples_per_run: int = Field(default=100, ge=1, le=10000)


class RescanScheduleResponse(BaseModel):
    id: str
    name: str
    status: str
    criteria_type: str
    criteria: dict[str, Any] = Field(default_factory=dict)
    interval_minutes: int
    max_samples_per_run: int
    next_run_at: str | None = None
    last_run_at: str | None = None
    last_job_id: str | None = None
    owner_username: str | None = None
    enabled_by: str | None = None
    created_at: str | None = None
    updated_at: str | None = None


__all__ = [
    "RiskFindingSchema",
    "LocalExplanationSchema",
    "MLResultSchema",
    "RiskResultSchema",
    "UploadResponse",
    "AnalysisResponse",
    "YaraRuleSchema",
    "YaraRuleCreateRequest",
    "YaraRuleUpdateRequest",
    "YaraRuleVersionSchema",
    "YaraRuleSetSchema",
    "YaraRuleValidationRequest",
    "YaraRuleValidationResponse",
    "YaraRuleTestRequest",
    "YaraRuleTestResponse",
    "YaraActivationEventSchema",
    "WatchlistEntrySchema",
    "WatchlistEntryCreateRequest",
    "WatchlistEntryUpdateRequest",
    "AlertSchema",
    "AlertAcknowledgeRequest",
    "NotificationConfigSchema",
    "NotificationConfigCreateRequest",
    "NotificationConfigUpdateRequest",
    "NotificationDeliverySchema",
    "AnalystFeedbackSchema",
    "AnalystFeedbackCreateRequest",
    "AnalystFeedbackUpdateRequest",
    "FeedbackAuditSchema",
    "FeedbackEvaluationMetric",
    "WATCHLIST_INDICATOR_TYPES_API",
    "WATCHLIST_SEVERITIES_API",
    "ALERT_STATUSES_API",
    "FEEDBACK_ASSESSMENTS_API",
    "FEEDBACK_CATEGORIES_API",
    "AttackDetectorMappingSchema",
    "AttackCoverageTechniqueSchema",
    "AttackCoverageMetricsSchema",
    "AttackGapRecommendationSchema",
    "AttackCoverageReportSchema",
    "AttackCoverageExportSchema",
    "RescanJobCreateRequest",
    "RescanPreviewResponse",
    "RescanJobResponse",
    "RescanJobListResponse",
    "RescanRecordResponse",
    "RescanRecordsResponse",
    "RescanScheduleRequest",
    "RescanScheduleResponse",
]


