"""Digital forensics case management for MalGuard Security Intelligence Layer.

Turns analysis output into reproducible forensic evidence. An analysis result
can be linked to a case without forcing every simple file scan to become a
manual investigation.

Components:

* Case — investigation container with status, priority, analyst, related
  evidence, IOCs, ATT&CK techniques, notes.
* CaseManager — creates, retrieves, and updates cases.
* EvidenceStore — persists evidence artifacts with integrity digests.
* Timeline — chronological investigation timeline.
* ChainOfCustodyLedger — append-only, tamper-evident event ledger
  (implemented in malguard.security_intelligence.provenance).
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from malguard.security_intelligence.provenance import (
    ChainOfCustodyEvent,
    ChainOfCustodyLedger,
    EvidenceIntegrityRecord,
)


@dataclass
class Case:
    """One investigation case."""

    case_id: str
    title: str
    description: str = ""
    status: str = "open"  # open, closed, archived
    priority: str = "medium"  # low, medium, high, critical
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    updated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    assigned_analyst: str | None = None
    related_analysis_ids: list[str] = field(default_factory=list)
    related_file_hashes: list[str] = field(default_factory=list)
    related_evidence_ids: list[str] = field(default_factory=list)
    related_ioc_ids: list[str] = field(default_factory=list)
    related_attack_technique_ids: list[str] = field(default_factory=list)
    related_misp_event_uuids: list[str] = field(default_factory=list)
    analyst_notes: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "description": self.description,
            "status": self.status,
            "priority": self.priority,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "assigned_analyst": self.assigned_analyst,
            "related_analysis_ids": self.related_analysis_ids,
            "related_file_hashes": self.related_file_hashes,
            "related_evidence_ids": self.related_evidence_ids,
            "related_ioc_ids": self.related_ioc_ids,
            "related_attack_technique_ids": self.related_attack_technique_ids,
            "related_misp_event_uuids": self.related_misp_event_uuids,
            "analyst_notes": self.analyst_notes,
            "tags": self.tags,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Case":
        return cls(
            case_id=data["case_id"],
            title=data["title"],
            description=data.get("description", ""),
            status=data.get("status", "open"),
            priority=data.get("priority", "medium"),
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
            assigned_analyst=data.get("assigned_analyst"),
            related_analysis_ids=data.get("related_analysis_ids", []),
            related_file_hashes=data.get("related_file_hashes", []),
            related_evidence_ids=data.get("related_evidence_ids", []),
            related_ioc_ids=data.get("related_ioc_ids", []),
            related_attack_technique_ids=data.get("related_attack_technique_ids", []),
            related_misp_event_uuids=data.get("related_misp_event_uuids", []),
            analyst_notes=data.get("analyst_notes", []),
            tags=data.get("tags", []),
        )


@dataclass
class TimelineEvent:
    """One chronological event in an investigation timeline."""

    event_id: str
    timestamp: str
    event_type: str  # acquisition, analysis, ti_lookup, yara_match, etc.
    description: str
    actor: str | None = None
    reference_id: str | None = None  # analysis_id, evidence_id, etc.
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "description": self.description,
            "actor": self.actor,
            "reference_id": self.reference_id,
            "details": self.details,
        }


class CaseManager:
    """Manages investigation cases: create, retrieve, update, link evidence."""

    def __init__(self, cases_dir: str | None = None):
        self.cases_dir = Path(cases_dir or "data/cases")
        self.cases_dir.mkdir(parents=True, exist_ok=True)
        self._cases: dict[str, Case] = {}
        self._load_existing()

    def _load_existing(self) -> None:
        """Load existing case files from disk."""
        if not self.cases_dir.exists():
            return
        for case_file in self.cases_dir.glob("*.json"):
            try:
                data = json.loads(case_file.read_text(encoding="utf-8"))
                case = Case.from_dict(data)
                self._cases[case.case_id] = case
            except Exception:
                continue  # skip corrupt case files

    def create_case(
        self,
        title: str,
        description: str = "",
        priority: str = "medium",
        assigned_analyst: str | None = None,
    ) -> Case:
        """Create a new investigation case."""
        import uuid

        case_id = f"case_{uuid.uuid4().hex[:12]}"
        case = Case(
            case_id=case_id,
            title=title,
            description=description,
            priority=priority,
            assigned_analyst=assigned_analyst,
        )
        self._cases[case_id] = case
        self._persist_case(case)
        return case

    def get_case(self, case_id: str) -> Case | None:
        return self._cases.get(case_id)

    def list_cases(self) -> list[Case]:
        return sorted(self._cases.values(), key=lambda c: c.updated_at, reverse=True)

    def update_case(self, case: Case) -> None:
        """Update an existing case."""
        case.updated_at = datetime.now(timezone.utc).isoformat()
        self._cases[case.case_id] = case
        self._persist_case(case)

    def add_analysis_to_case(
        self, case_id: str, analysis_id: str, file_sha256: str | None = None
    ) -> bool:
        """Link an analysis result to a case."""
        case = self._cases.get(case_id)
        if case is None:
            return False
        if analysis_id not in case.related_analysis_ids:
            case.related_analysis_ids.append(analysis_id)
        if file_sha256 and file_sha256 not in case.related_file_hashes:
            case.related_file_hashes.append(file_sha256)
        self.update_case(case)
        return True

    def add_evidence_to_case(
        self, case_id: str, evidence_id: str
    ) -> bool:
        """Link evidence to a case."""
        case = self._cases.get(case_id)
        if case is None:
            return False
        if evidence_id not in case.related_evidence_ids:
            case.related_evidence_ids.append(evidence_id)
        self.update_case(case)
        return True

    def add_ioc_to_case(
        self, case_id: str, ioc_id: str
    ) -> bool:
        """Link an IOC to a case."""
        case = self._cases.get(case_id)
        if case is None:
            return False
        if ioc_id not in case.related_ioc_ids:
            case.related_ioc_ids.append(ioc_id)
        self.update_case(case)
        return True

    def add_attack_technique_to_case(
        self, case_id: str, technique_id: str
    ) -> bool:
        """Link an ATT&CK technique to a case."""
        case = self._cases.get(case_id)
        if case is None:
            return False
        if technique_id not in case.related_attack_technique_ids:
            case.related_attack_technique_ids.append(technique_id)
        self.update_case(case)
        return True

    def add_misp_event_to_case(
        self, case_id: str, event_uuid: str
    ) -> bool:
        """Link a MISP event to a case."""
        case = self._cases.get(case_id)
        if case is None:
            return False
        if event_uuid not in case.related_misp_event_uuids:
            case.related_misp_event_uuids.append(event_uuid)
        self.update_case(case)
        return True

    def add_analyst_note(
        self, case_id: str, note: str
    ) -> bool:
        """Add an analyst note to a case."""
        case = self._cases.get(case_id)
        if case is None:
            return False
        case.analyst_notes.append(note)
        self.update_case(case)
        return True

    def set_status(
        self, case_id: str, status: str
    ) -> bool:
        """Set case status (open, closed, archived)."""
        case = self._cases.get(case_id)
        if case is None:
            return False
        case.status = status
        self.update_case(case)
        return True

    def _persist_case(self, case: Case) -> None:
        """Persist case to disk."""
        case_file = self.cases_dir / f"{case.case_id}.json"
        case_file.write_text(
            json.dumps(case.to_dict(), indent=2), encoding="utf-8"
        )


class ForensicEvidenceStore:
    """Stores forensic evidence artifacts with integrity digests.

    Original uploaded samples are never modified. Analysis artifacts are
    stored separately with SHA-256 integrity verification.
    """

    def __init__(self, store_dir: str | None = None):
        self.store_dir = Path(store_dir or "data/forensics")
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self._records: dict[str, EvidenceIntegrityRecord] = {}
        self._load_existing()

    def _load_existing(self) -> None:
        """Load existing evidence records from disk."""
        if not self.store_dir.exists():
            return
        for rec_file in self.store_dir.glob("*.json"):
            try:
                data = json.loads(rec_file.read_text(encoding="utf-8"))
                record = EvidenceIntegrityRecord.from_dict(data)
                self._records[record.evidence_id] = record
            except Exception:
                continue

    def _persist_record(self, record: EvidenceIntegrityRecord) -> None:
        """Persist an evidence record to disk."""
        rec_file = self.store_dir / f"{record.evidence_id}.json"
        rec_file.write_text(
            json.dumps(record.to_dict(), indent=2), encoding="utf-8"
        )

    def store_evidence(
        self,
        evidence_id: str,
        source_path: str | Path,
        acquisition_method: str = "upload",
    ) -> EvidenceIntegrityRecord:
        """Store one evidence artifact with integrity digest.

        The source file is copied to the evidence store; the original is
        never modified.
        """
        import uuid

        src = Path(source_path)
        file_sha256 = self._compute_sha256(src)
        file_size = src.stat().st_size
        storage_object_id = f"ev_{uuid.uuid4().hex[:16]}"
        storage_path = self.store_dir / f"{storage_object_id}"

        # Copy the file (never modify the original).
        shutil.copy2(src, storage_path)

        record = EvidenceIntegrityRecord(
            evidence_id=evidence_id,
            file_sha256=file_sha256,
            file_size=file_size,
            storage_object_id=storage_object_id,
            storage_path=str(storage_path),
            acquisition_method=acquisition_method,
            integrity_verified=True,
        )
        self._records[evidence_id] = record
        self._persist_record(record)
        return record

    def verify_integrity(
        self, evidence_id: str
    ) -> dict[str, Any]:
        """Verify the integrity of a stored evidence artifact."""
        record = self._records.get(evidence_id)
        if record is None:
            return {
                "evidence_id": evidence_id,
                "verified": False,
                "error": "evidence record not found",
            }

        storage_path = Path(record.storage_path) if record.storage_path else None
        if storage_path is None or not storage_path.exists():
            return {
                "evidence_id": evidence_id,
                "verified": False,
                "error": "evidence artifact not found on disk",
            }

        actual_sha256 = self._compute_sha256(storage_path)
        verified = actual_sha256 == record.file_sha256

        record.integrity_verified = verified
        record.last_verified_at = datetime.now(timezone.utc).isoformat()
        self._persist_record(record)

        return {
            "evidence_id": evidence_id,
            "verified": verified,
            "expected_sha256": record.file_sha256,
            "actual_sha256": actual_sha256,
            "verified_at": record.last_verified_at,
        }

    def get_record(self, evidence_id: str) -> EvidenceIntegrityRecord | None:
        return self._records.get(evidence_id)

    @staticmethod
    def _compute_sha256(path: Path) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()


class InvestigationTimeline:
    """Builds a chronological investigation timeline from case events."""

    def __init__(self, case_id: str):
        self.case_id = case_id
        self._events: list[TimelineEvent] = []

    def add_event(
        self,
        *,
        event_type: str,
        description: str,
        actor: str | None = None,
        reference_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> TimelineEvent:
        import uuid

        event = TimelineEvent(
            event_id=f"tl_{uuid.uuid4().hex[:12]}",
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            description=description,
            actor=actor,
            reference_id=reference_id,
            details=details or {},
        )
        self._events.append(event)
        return event

    def get_events(self) -> list[TimelineEvent]:
        return sorted(self._events, key=lambda e: e.timestamp)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "event_count": len(self._events),
            "events": [e.to_dict() for e in self.get_events()],
        }


__all__ = [
    "Case",
    "CaseManager",
    "TimelineEvent",
    "InvestigationTimeline",
    "ForensicEvidenceStore",
    "ChainOfCustodyLedger",
    "ChainOfCustodyEvent",
    "EvidenceIntegrityRecord",
]
