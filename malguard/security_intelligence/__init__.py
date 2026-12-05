"""MalGuard Security Intelligence Layer.

Coherently correlates evidence from static analyzers, AI/ML models, YARA,
IOC extraction, threat intelligence (MISP), Mandiant capa, and MITRE ATT&CK
mapping into explainable risk assessments and forensic-ready evidence records.

Public API:

* :class:`malguard.security_intelligence.models.Evidence` — one normalized
  observation with full provenance.
* :class:`malguard.security_intelligence.models.EngineResult` — one engine's
  structured result on one file.
* :class:`malguard.security_intelligence.evidence.EvidenceStore` — per-analysis
  evidence accumulator with querying and deduplication grouping.
* :class:`malguard.security_intelligence.evidence.EvidenceCollector` — engine-
  agnostic helpers for creating Evidence objects.
* :class:`malguard.security_intelligence.correlation.EvidenceCorrelator` —
  groups related evidence without deleting originals.
* :class:`malguard.security_intelligence.correlation.DoubleCountingGuard` —
  prevents the risk engine from counting the same observation twice.
* :class:`malguard.security_intelligence.confidence.ConfidenceAssessor` —
  assigns confidence levels based on source and corroboration.
* :class:`malguard.security_intelligence.risk_engine.ExtendedRiskEngine` —
  wraps the existing RiskEngine and adds correlated evidence scoring.
* :class:`malguard.security_intelligence.explanations.ModelExplainer` —
  Layer A model explainability (feature attributions).
* :class:`malguard.security_intelligence.explanations.SecurityExplainer` —
  Layer B security evidence explainability.
* :class:`malguard.security_intelligence.provenance.ChainOfCustodyLedger` —
  append-only, tamper-evident forensic event ledger.
"""

from malguard.security_intelligence.confidence import ConfidenceAssessor
from malguard.security_intelligence.correlation import (
    CorrelationGroup,
    CorrelationResult,
    DoubleCountingGuard,
    EvidenceCorrelator,
)
from malguard.security_intelligence.evidence import EvidenceCollector, EvidenceStore
from malguard.security_intelligence.explanations import (
    FeatureAttribution,
    ModelExplainer,
    ModelExplanation,
    SecurityExplainer,
    SecurityExplanation,
    SecurityFindingExplanation,
)
from malguard.security_intelligence.models import (
    ConfidenceLevel,
    EngineResult,
    EngineStatus,
    Evidence,
    EvidenceCategory,
    EvidenceSource,
)
from malguard.security_intelligence.provenance import (
    ChainOfCustodyEvent,
    ChainOfCustodyLedger,
    EvidenceIntegrityRecord,
)
from malguard.security_intelligence.risk_engine import (
    ExtendedRiskAssessment,
    ExtendedRiskEngine,
)

__all__ = [
    "Evidence",
    "EvidenceCategory",
    "EvidenceSource",
    "ConfidenceLevel",
    "EngineStatus",
    "EngineResult",
    "EvidenceStore",
    "EvidenceCollector",
    "EvidenceCorrelator",
    "CorrelationGroup",
    "CorrelationResult",
    "DoubleCountingGuard",
    "ConfidenceAssessor",
    "ExtendedRiskEngine",
    "ExtendedRiskAssessment",
    "ModelExplainer",
    "ModelExplanation",
    "FeatureAttribution",
    "SecurityExplainer",
    "SecurityExplanation",
    "SecurityFindingExplanation",
    "ChainOfCustodyLedger",
    "ChainOfCustodyEvent",
    "EvidenceIntegrityRecord",
]
