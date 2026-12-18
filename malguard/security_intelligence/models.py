"""Unified evidence model for the MalGuard Security Intelligence Layer.

Every finding produced by any analysis engine (static analyzer, AI/ML, YARA,
IOC extractor, threat intelligence, capa, ATT&CK mapping) is represented as a
normalized :class:`Evidence` object with full provenance. Evidence objects are
the single currency of the Security Intelligence Layer: they can be correlated,
deduplicated, scored, and explained without losing their origin.

Design principles:

* **One evidence object per observation.** The same underlying indicator seen
  by YARA, IOC extraction, and MISP produces three evidence objects, each with
  its own ``engine`` and ``source``. Correlation links them without deleting
  any original result.
* **Never invent values.** Missing fields are ``None``, not defaults.
* **Optional fields remain optional.** Only ``evidence_id``, ``analysis_id``,
  ``file_sha256``, ``engine``, ``component``, ``finding_type``, and
  ``severity`` are required.
* **Severity is independent of confidence.** A high-confidence observation can
  still be low-severity (e.g., "observed a common library import").
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class EvidenceCategory(str, Enum):
    """High-level category of evidence."""

    STATIC_ANALYZER = "static_analyzer"
    AI_ML = "ai_ml"
    MODEL_FEATURE_ATTRIBUTION = "model_feature_attribution"
    YARA = "yara"
    IOC = "ioc"
    THREAT_INTELLIGENCE = "threat_intelligence"
    CAPA = "capa"
    MITRE_ATTACK = "mitre_attack"
    FILE_METADATA = "file_metadata"
    STRUCTURAL_ANOMALY = "structural_anomaly"
    FORENSIC_CHAIN_OF_CUSTODY = "forensic_chain_of_custody"


class EvidenceSource(str, Enum):
    """Where the evidence originated."""

    STATIC_ANALYZER = "static_analyzer"
    ML_ENGINE = "ml_engine"
    YARA_ENGINE = "yara_engine"
    IOC_EXTRACTOR = "ioc_extractor"
    MISP = "misp"
    LOCAL_INTELLIGENCE = "local_intelligence"
    CAPA = "capa"
    ATTACK_DATASET = "attack_dataset"
    FILE_SYSTEM = "file_system"


class ConfidenceLevel(str, Enum):
    """Confidence in the evidence interpretation."""

    CONFIRMED = "confirmed"          # observed execution telemetry
    STRONG_STATIC = "strong_static"  # strong static evidence
    MODERATE_STATIC = "moderate_static"  # moderate static evidence
    WEAK_CONTEXTUAL = "weak_contextual"  # weak contextual evidence
    UNVERIFIED = "unverified"        # no confidence basis available


class EngineStatus(str, Enum):
    """Status of an engine run for a specific file."""

    COMPLETED_WITH_FINDINGS = "completed_with_findings"
    COMPLETED_NO_FINDINGS = "completed_no_findings"
    UNSUPPORTED_INPUT = "unsupported_input"
    DISABLED = "disabled"
    NOT_CONFIGURED = "not_configured"
    TIMEOUT = "timeout"
    ERROR = "error"
    #: The engine had no independent input because a required upstream engine
    #: did not complete. Distinct from ``error``: this engine did not fail.
    SKIPPED_DEPENDENCY_FAILED = "skipped_dependency_failed"
    EXTERNAL_SERVICE_UNAVAILABLE = "external_service_unavailable"
    PARTIAL_ANALYSIS = "partial_analysis"
    #: An applicable engine that was never invoked (for example, deobfuscation
    #: on a format whose path does not run it). Distinct from "not configured":
    #: nothing is missing from the configuration, the slot simply did not run.
    NOT_RUN = "not_run"
    #: The engine is not part of this file type's inventory at all.
    NOT_APPLICABLE = "not_applicable"
    #: The engine was applicable and configured, but inspection was skipped
    #: because the input exceeded a documented resource/size limit. Distinct
    #: from a generic ``error`` and never counted as a successful scan.
    SKIPPED_SIZE_LIMIT = "skipped_size_limit"


#: The one engine inventory used by coverage, the API, the trace and the UI.
#: A coverage denominator is the number of these slots that actually ran, so
#: the same engine must not appear under an evidence-producer name as well.
ENGINE_INVENTORY: tuple[str, ...] = (
    "yara",
    "ioc",
    "deobfuscator",
    "capa",
    "attck",
    "misp",
)

#: Required built-in engines whose completion belongs to core analysis.
CORE_ENGINE_INVENTORY: tuple[str, ...] = (
    "ioc",
    "deobfuscator",
)

#: Optional enrichment engines reported in their own coverage denominator.
OPTIONAL_ENGINE_INVENTORY: tuple[str, ...] = (
    "yara",
    "capa",
    "attck",
    "misp",
)

#: Optional engines that cannot independently produce evidence and depend on
#: another engine. ATT&CK maps explicit references from CAPA output only.
ENGINE_DEPENDENCIES: dict[str, str] = {"attck": "capa"}

#: Evidence producers whose ``engine`` string differs from their engine slot.
#: Canonicalising at the boundary keeps provenance intact while counting each
#: engine once.
_ENGINE_ALIASES = {
    "ioc_extractor": "ioc",
    "yara_engine": "yara",
    "mitre_attack": "attck",
    "attack_dataset": "attck",
    "local_intelligence": "misp",
    "threat_intelligence": "misp",
}


def canonical_engine_name(name: str) -> str:
    """Map an evidence producer name to its inventory slot."""
    normalised = str(name).strip().lower()
    return _ENGINE_ALIASES.get(normalised, normalised)


def applicable_engines(file_type: str | None) -> tuple[str, ...]:
    """The engine inventory that actually applies to one file type.

    The inventory is per format, not global: APK has no deobfuscation slot, so
    omitting it keeps the coverage denominator honest. An engine that is
    applicable but never invoked is reported as ``not_run`` by the caller; it
    is never silently removed from the denominator.
    """
    normalised = str(file_type or "").strip().lower()
    if normalised in {"", "unknown", "script"}:
        return ENGINE_INVENTORY
    if normalised in {"ooxml", "legacy_office"}:
        # Office documents are statically deobfuscated for VBA macros.
        return ENGINE_INVENTORY
    # APK and binary/document formats without a static deobfuscation path have
    # no deobfuscation slot: the pipeline never runs it for them, and counting
    # a slot that policy does not invoke would penalise coverage for work that
    # was never applicable. If a deobfuscation result is ever produced, the
    # caller still adds it back.
    return tuple(name for name in ENGINE_INVENTORY if name != "deobfuscator")


@dataclass
class Evidence:
    """One normalized observation from one analysis engine.

    ``evidence_id`` is a UUIDv4 assigned at creation time. ``analysis_id``
    links it to the analysis it came from. ``case_id`` is optional and links
    it to a forensic case when one exists.

    ``raw_evidence_reference`` is an opaque reference to the engine's original
    output (e.g., a JSON path, a rule ID, an attribute UUID) so the finding can
    always be traced back to its source.
    """

    evidence_id: str
    analysis_id: str
    case_id: str | None = None
    file_sha256: str | None = None
    engine: str = ""
    engine_version: str | None = None
    component: str = ""  # e.g., "pe_analyzer", "yara_scanner", "misp_client"
    finding_type: str = ""  # e.g., "suspicious_import", "yara_match", "ioc_domain"
    indicator_type: str | None = None  # e.g., "sha256", "ipv4", "domain", "url"
    indicator_value: str | None = None
    description: str = ""
    severity: str = "informational"
    confidence: ConfidenceLevel = ConfidenceLevel.UNVERIFIED
    confidence_basis: str | None = None
    source: EvidenceSource = EvidenceSource.FILE_SYSTEM
    source_reference: str | None = None
    source_timestamp: str | None = None
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    file_offset: int | None = None
    file_region: str | None = None
    matched_rule: str | None = None
    matched_rule_version: str | None = None
    #: SHA-256 of the matched YARA rule's own source text. The trust registry
    #: binds this digest to the rule id; the provenance tag alone is not trust.
    rule_source_sha256: str | None = None
    feature_name: str | None = None
    feature_value: Any = None
    model_version: str | None = None
    schema_id: str | None = None
    external_reference: str | None = None
    attck_technique_id: str | None = None
    limitations: list[str] = field(default_factory=list)
    raw_evidence_reference: str | None = None
    #: Related evidence IDs that describe the same underlying observation
    #: (correlation link, not deduplication).
    related_evidence_ids: list[str] = field(default_factory=list)
    #: Tags for grouping/filtering (e.g., "ransomware", "network", "persistence").
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "analysis_id": self.analysis_id,
            "case_id": self.case_id,
            "file_sha256": self.file_sha256,
            "engine": self.engine,
            "engine_version": self.engine_version,
            "component": self.component,
            "finding_type": self.finding_type,
            "indicator_type": self.indicator_type,
            "indicator_value": self.indicator_value,
            "description": self.description,
            "severity": self.severity,
            "confidence": (
                self.confidence.value
                if hasattr(self.confidence, "value")
                else self.confidence
            ),
            "confidence_basis": self.confidence_basis,
            "source": self.source.value,
            "source_reference": self.source_reference,
            "source_timestamp": self.source_timestamp,
            "observed_at": self.observed_at,
            "file_offset": self.file_offset,
            "file_region": self.file_region,
            "matched_rule": self.matched_rule,
            "matched_rule_version": self.matched_rule_version,
            "rule_source_sha256": self.rule_source_sha256,
            "feature_name": self.feature_name,
            "feature_value": self.feature_value,
            "model_version": self.model_version,
            "schema_id": self.schema_id,
            "external_reference": self.external_reference,
            "attck_technique_id": self.attck_technique_id,
            "limitations": self.limitations,
            "raw_evidence_reference": self.raw_evidence_reference,
            "related_evidence_ids": self.related_evidence_ids,
            "tags": self.tags,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Evidence":
        return cls(
            evidence_id=data["evidence_id"],
            analysis_id=data["analysis_id"],
            case_id=data.get("case_id"),
            file_sha256=data.get("file_sha256"),
            engine=data.get("engine", ""),
            engine_version=data.get("engine_version"),
            component=data.get("component", ""),
            finding_type=data.get("finding_type", ""),
            indicator_type=data.get("indicator_type"),
            indicator_value=data.get("indicator_value"),
            description=data.get("description", ""),
            severity=data.get("severity", "informational"),
            confidence=ConfidenceLevel(data.get("confidence", "unverified")),
            confidence_basis=data.get("confidence_basis"),
            source=EvidenceSource(data.get("source", "file_system")),
            source_reference=data.get("source_reference"),
            source_timestamp=data.get("source_timestamp"),
            observed_at=data.get("observed_at"),
            file_offset=data.get("file_offset"),
            file_region=data.get("file_region"),
            matched_rule=data.get("matched_rule"),
            matched_rule_version=data.get("matched_rule_version"),
            rule_source_sha256=data.get("rule_source_sha256"),
            feature_name=data.get("feature_name"),
            feature_value=data.get("feature_value"),
            model_version=data.get("model_version"),
            schema_id=data.get("schema_id"),
            external_reference=data.get("external_reference"),
            attck_technique_id=data.get("attck_technique_id"),
            limitations=data.get("limitations", []) or [],
            raw_evidence_reference=data.get("raw_evidence_reference"),
            related_evidence_ids=data.get("related_evidence_ids", []) or [],
            tags=data.get("tags", []) or [],
        )


@dataclass
class EngineResult:
    """The structured result of one engine run on one file.

    Every engine in the Security Intelligence Layer returns an ``EngineResult``
    so the correlation layer can treat all engines uniformly. ``evidence``
    contains the individual findings; ``status`` records whether the engine
    completed, was refused, timed out, or was unavailable.
    """

    engine: str
    component: str
    status: EngineStatus
    evidence: list[Evidence] = field(default_factory=list)
    error: str | None = None
    runtime_ms: float | None = None
    limitations: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "component": self.component,
            "status": self.status.value
            if hasattr(self.status, "value")
            else self.status,
            "evidence": [e.to_dict() for e in self.evidence],
            "error": self.error,
            "runtime_ms": self.runtime_ms,
            "limitations": self.limitations,
            "metadata": self.metadata,
        }


__all__ = [
    "Evidence",
    "EvidenceCategory",
    "EvidenceSource",
    "ConfidenceLevel",
    "EngineStatus",
    "EngineResult",
    "ENGINE_INVENTORY",
    "CORE_ENGINE_INVENTORY",
    "OPTIONAL_ENGINE_INVENTORY",
    "ENGINE_DEPENDENCIES",
    "applicable_engines",
    "canonical_engine_name",
]
