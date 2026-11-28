"""Digital forensics package for MalGuard Security Intelligence Layer.

Turns analysis output into reproducible forensic evidence:

* :class:`malguard.forensics.case_manager.Case` — investigation container.
* :class:`malguard.forensics.case_manager.CaseManager` — create, retrieve,
  update cases; link evidence, IOCs, ATT&CK techniques, MISP events.
* :class:`malguard.forensics.case_manager.ForensicEvidenceStore` — stores
  evidence artifacts with SHA-256 integrity digests; verifies integrity.
* :class:`malguard.forensics.case_manager.InvestigationTimeline` —
  chronological investigation timeline.
* :class:`malguard.security_intelligence.provenance.ChainOfCustodyLedger` —
  append-only, tamper-evident event ledger with hash chain verification.

Original uploaded samples are never modified. Evidence artifacts are stored
separately with integrity verification. Chain-of-custody events are
append-only and tamper-evident.
"""

from malguard.forensics.analyst_feedback import analyst_feedback_store
from malguard.forensics.case_manager import (
    Case,
    CaseManager,
    ForensicEvidenceStore,
    InvestigationTimeline,
    TimelineEvent,
)
from malguard.forensics.case_store import case_store
from malguard.forensics.watchlist_alerts import alert_store, watchlist_store
from malguard.forensics.yara_rules import yara_rule_store
from malguard.security_intelligence.provenance import (
    ChainOfCustodyEvent,
    ChainOfCustodyLedger,
    EvidenceIntegrityRecord,
)

__all__ = [
    "Case",
    "CaseManager",
    "ForensicEvidenceStore",
    "InvestigationTimeline",
    "TimelineEvent",
    "ChainOfCustodyEvent",
    "ChainOfCustodyLedger",
    "EvidenceIntegrityRecord",
    "case_store",
    "watchlist_store",
    "alert_store",
    "analyst_feedback_store",
    "yara_rule_store",
]
