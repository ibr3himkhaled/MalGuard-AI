"""Evidence-aware analysis: decision trace, canonical evidence, and feature
diagnostics (M11).

This package observes the analysis pipeline. It adds no enforcement, no
refusal gate, and no behavior change to detection: the models, feature
contracts, thresholds, risk weights and verdict policies are untouched, and
the M10 refusal gate remains a dry-run
(``docs/evaluation/REFUSAL_GATE_DECISION_MEMO.md``).
"""

from malguard.evidence.consistency import (
    CONSISTENCY_VERSION,
    ConsistencyFinding,
    ConsistencyReport,
    check_consistency,
)
from malguard.evidence.diagnostics import (
    DIAGNOSTICS_VERSION,
    FeatureDiagnosticsReport,
    diagnose_features,
)
from malguard.evidence.envelope import EVIDENCE_VERSION, AnalysisEvidence
from malguard.evidence.trace import (
    MAX_TRACE_EVENTS,
    TRACE_VERSION,
    DecisionTrace,
    EventKind,
    TraceEvent,
    TraceStage,
)

__all__ = [
    "CONSISTENCY_VERSION",
    "DIAGNOSTICS_VERSION",
    "EVIDENCE_VERSION",
    "MAX_TRACE_EVENTS",
    "TRACE_VERSION",
    "AnalysisEvidence",
    "ConsistencyFinding",
    "ConsistencyReport",
    "DecisionTrace",
    "EventKind",
    "FeatureDiagnosticsReport",
    "TraceEvent",
    "TraceStage",
    "check_consistency",
    "diagnose_features",
]
