"""Chain-of-custody and forensic provenance helpers.

The :class:`ChainOfCustodyLedger` maintains an append-only, tamper-evident
event ledger for forensic investigations. Each event references the previous
event's hash, forming a hash chain that makes tampering detectable.

This does not provide absolute immutability (the ledger is stored in the
application's data store); it provides detection of unauthorized changes and
traceability of every action on evidence.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class ChainOfCustodyEvent:
    """One append-only event in the chain-of-custody ledger."""

    event_id: str
    case_id: str
    evidence_id: str | None
    timestamp: str
    actor: str  # system component or analyst identifier
    action: str  # e.g., "file_received", "analysis_completed", "evidence_exported"
    input_reference: str | None = None
    output_reference: str | None = None
    previous_event_hash: str | None = None
    current_event_hash: str | None = None

    def compute_hash(self) -> str:
        """Compute the SHA-256 hash of this event's content."""
        payload = {
            "event_id": self.event_id,
            "case_id": self.case_id,
            "evidence_id": self.evidence_id,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "action": self.action,
            "input_reference": self.input_reference,
            "output_reference": self.output_reference,
            "previous_event_hash": self.previous_event_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "case_id": self.case_id,
            "evidence_id": self.evidence_id,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "action": self.action,
            "input_reference": self.input_reference,
            "output_reference": self.output_reference,
            "previous_event_hash": self.previous_event_hash,
            "current_event_hash": self.current_event_hash,
        }


@dataclass
class ChainOfCustodyLedger:
    """Append-only, tamper-evident event ledger for one case."""

    case_id: str
    events: list[ChainOfCustodyEvent] = field(default_factory=list)

    def add_event(
        self,
        *,
        evidence_id: str | None,
        actor: str,
        action: str,
        input_reference: str | None = None,
        output_reference: str | None = None,
        timestamp: str | None = None,
    ) -> ChainOfCustodyEvent:
        """Append a new event to the ledger and compute its hash.

        ``timestamp`` is for replaying a durable action recorded earlier; when
        omitted the current time is used for a genuinely new action.
        """
        import uuid

        event_id = f"coc_{uuid.uuid4().hex}"
        previous_hash = self.events[-1].current_event_hash if self.events else None
        timestamp = timestamp or datetime.now(timezone.utc).isoformat()

        event = ChainOfCustodyEvent(
            event_id=event_id,
            case_id=self.case_id,
            evidence_id=evidence_id,
            timestamp=timestamp,
            actor=actor,
            action=action,
            input_reference=input_reference,
            output_reference=output_reference,
            previous_event_hash=previous_hash,
        )
        event.current_event_hash = event.compute_hash()
        self.events.append(event)
        return event

    def verify_chain(self) -> dict[str, Any]:
        """Verify the hash chain integrity.

        Returns a report with ``valid``, ``tampered_events``, and
        ``broken_links``. Does not modify the ledger.
        """
        tampered = []
        broken_links = []
        previous_hash = None

        for i, event in enumerate(self.events):
            # Recompute hash and compare.
            expected_hash = event.compute_hash()
            if event.current_event_hash != expected_hash:
                tampered.append(
                    {
                        "event_id": event.event_id,
                        "index": i,
                        "expected": expected_hash,
                        "recorded": event.current_event_hash,
                    }
                )

            # Check chain link.
            if event.previous_event_hash != previous_hash:
                broken_links.append(
                    {
                        "event_id": event.event_id,
                        "index": i,
                        "expected_previous": previous_hash,
                        "recorded_previous": event.previous_event_hash,
                    }
                )

            previous_hash = event.current_event_hash

        return {
            "valid": len(tampered) == 0 and len(broken_links) == 0,
            "event_count": len(self.events),
            "tampered_events": tampered,
            "broken_links": broken_links,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "event_count": len(self.events),
            "events": [e.to_dict() for e in self.events],
        }


@dataclass
class EvidenceIntegrityRecord:
    """Integrity record for one stored evidence artifact."""

    evidence_id: str
    file_sha256: str
    file_size: int
    storage_object_id: str | None = None
    storage_path: str | None = None
    acquired_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    acquisition_method: str | None = None
    integrity_verified: bool = False
    last_verified_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "file_sha256": self.file_sha256,
            "file_size": self.file_size,
            "storage_object_id": self.storage_object_id,
            "storage_path": self.storage_path,
            "acquired_at": self.acquired_at,
            "acquisition_method": self.acquisition_method,
            "integrity_verified": self.integrity_verified,
            "last_verified_at": self.last_verified_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceIntegrityRecord":
        return cls(
            evidence_id=data["evidence_id"],
            file_sha256=data["file_sha256"],
            file_size=data["file_size"],
            storage_object_id=data.get("storage_object_id"),
            storage_path=data.get("storage_path"),
            acquired_at=data.get("acquired_at"),
            acquisition_method=data.get("acquisition_method"),
            integrity_verified=data.get("integrity_verified", False),
            last_verified_at=data.get("last_verified_at"),
        )


__all__ = [
    "ChainOfCustodyEvent",
    "ChainOfCustodyLedger",
    "EvidenceIntegrityRecord",
]
