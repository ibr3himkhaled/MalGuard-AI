"""Evidence storage, collection, and deduplication for the Security Intelligence Layer.

The :class:`EvidenceStore` is an in-memory, per-analysis evidence accumulator.
The :class:`EvidenceCollector` provides engine-agnostic helpers for creating
:class:`Evidence` objects from engine output, so every engine uses the same
field conventions.

Deduplication policy:

* Never delete original engine results.
* ``deduplicate_by`` groups related evidence by a key (e.g., the same domain
  seen by YARA, IOC extraction, and MISP) and records the relationship via
  ``related_evidence_ids`` without removing any observation.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class EvidenceStore:
    """In-memory evidence store for one analysis.

    Evidence objects are appended as engines produce them. The store provides
    querying by engine, component, finding type, indicator, and ATT&CK
    technique, plus deduplication grouping that preserves all originals.
    """

    analysis_id: str
    file_sha256: str | None = None
    case_id: str | None = None
    _evidence: list = field(default_factory=list)
    _by_id: dict = field(default_factory=dict)

    def add(self, evidence) -> None:
        """Add one :class:`Evidence` to the store."""
        self._evidence.append(evidence)
        self._by_id[evidence.evidence_id] = evidence

    def add_many(self, evidence_list) -> None:
        for ev in evidence_list:
            self.add(ev)

    def get(self, evidence_id: str):
        return self._by_id.get(evidence_id)

    def all(self) -> list:
        return list(self._evidence)

    def by_engine(self, engine: str) -> list:
        return [e for e in self._evidence if e.engine == engine]

    def by_component(self, component: str) -> list:
        return [e for e in self._evidence if e.component == component]

    def by_finding_type(self, finding_type: str) -> list:
        return [e for e in self._evidence if e.finding_type == finding_type]

    def by_indicator(self, indicator_type: str, indicator_value: str) -> list:
        return [
            e
            for e in self._evidence
            if e.indicator_type == indicator_type and e.indicator_value == indicator_value
        ]

    def by_attck_technique(self, technique_id: str) -> list:
        return [e for e in self._evidence if e.attck_technique_id == technique_id]

    def by_severity(self, severity: str) -> list:
        return [e for e in self._evidence if e.severity == severity]

    def count(self) -> int:
        return len(self._evidence)

    def to_dict(self) -> dict:
        return {
            "analysis_id": self.analysis_id,
            "file_sha256": self.file_sha256,
            "case_id": self.case_id,
            "evidence_count": self.count(),
            "evidence": [e.to_dict() for e in self._evidence],
        }


@dataclass
class EvidenceCollector:
    """Helps engines create :class:`Evidence` objects with consistent fields."""

    analysis_id: str
    file_sha256: str | None = None
    case_id: str | None = None

    def _next_id(self) -> str:
        return f"ev_{uuid.uuid4().hex}"

    def static_finding(
        self,
        *,
        engine: str,
        component: str,
        finding_type: str,
        description: str,
        severity: str = "informational",
        confidence=None,
        confidence_basis: str | None = None,
        source=None,
        source_reference: str | None = None,
        file_offset: int | None = None,
        file_region: str | None = None,
        indicator_type: str | None = None,
        indicator_value: str | None = None,
        matched_rule: str | None = None,
        matched_rule_version: str | None = None,
        attck_technique_id: str | None = None,
        feature_name: str | None = None,
        feature_value=None,
        model_version: str | None = None,
        schema_id: str | None = None,
        external_reference: str | None = None,
        limitations=None,
        tags=None,
        raw_evidence_reference: str | None = None,
        rule_source_sha256: str | None = None,
    ):
        from malguard.security_intelligence.models import (
            ConfidenceLevel,
            Evidence,
            EvidenceSource,
        )

        return Evidence(
            evidence_id=self._next_id(),
            analysis_id=self.analysis_id,
            case_id=self.case_id,
            file_sha256=self.file_sha256,
            engine=engine,
            component=component,
            finding_type=finding_type,
            description=description,
            severity=severity,
            confidence=confidence or ConfidenceLevel.UNVERIFIED,
            confidence_basis=confidence_basis,
            source=source or EvidenceSource.FILE_SYSTEM,
            source_reference=source_reference,
            file_offset=file_offset,
            file_region=file_region,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            matched_rule=matched_rule,
            matched_rule_version=matched_rule_version,
            attck_technique_id=attck_technique_id,
            feature_name=feature_name,
            feature_value=feature_value,
            model_version=model_version,
            schema_id=schema_id,
            external_reference=external_reference,
            limitations=limitations or [],
            tags=tags or [],
            raw_evidence_reference=raw_evidence_reference,
            rule_source_sha256=rule_source_sha256,
        )

    def ml_finding(
        self,
        *,
        engine: str,
        component: str,
        finding_type: str,
        description: str,
        severity: str = "informational",
        confidence=None,
        model_version: str | None = None,
        schema_id: str | None = None,
        feature_name: str | None = None,
        feature_value=None,
        source_reference: str | None = None,
        limitations=None,
        tags=None,
        raw_evidence_reference: str | None = None,
    ):

        return self.static_finding(
            engine=engine,
            component=component,
            finding_type=finding_type,
            description=description,
            severity=severity,
            confidence=confidence,
            confidence_basis="model prediction under current schema",
            source=None,
            source_reference=source_reference,
            feature_name=feature_name,
            feature_value=feature_value,
            model_version=model_version,
            schema_id=schema_id,
            limitations=limitations or [],
            tags=tags or ["model_opinion"],
            raw_evidence_reference=raw_evidence_reference,
        )

    def yara_finding(
        self,
        *,
        engine: str,
        component: str,
        finding_type: str = "yara_match",
        description: str = "",
        severity: str = "medium",
        matched_rule: str | None = None,
        matched_rule_version: str | None = None,
        file_offset: int | None = None,
        confidence=None,
        source_reference: str | None = None,
        limitations=None,
        tags=None,
        raw_evidence_reference: str | None = None,
        rule_source_sha256: str | None = None,
    ):
        from malguard.security_intelligence.models import EvidenceSource

        return self.static_finding(
            engine=engine,
            component=component,
            finding_type=finding_type,
            description=description,
            severity=severity,
            confidence=confidence,
            confidence_basis="YARA rule match on file bytes",
            source=EvidenceSource.YARA_ENGINE,
            source_reference=source_reference,
            file_offset=file_offset,
            matched_rule=matched_rule,
            matched_rule_version=matched_rule_version,
            limitations=limitations or [],
            tags=tags or ["yara"],
            raw_evidence_reference=raw_evidence_reference,
            rule_source_sha256=rule_source_sha256,
        )

    def ioc_finding(
        self,
        *,
        engine: str,
        component: str,
        indicator_type: str,
        indicator_value: str,
        finding_type: str = "ioc_extracted",
        description: str = "",
        severity: str = "informational",
        confidence=None,
        source_reference: str | None = None,
        file_offset: int | None = None,
        limitations=None,
        tags=None,
        raw_evidence_reference: str | None = None,
    ):
        from malguard.security_intelligence.models import EvidenceSource

        return self.static_finding(
            engine=engine,
            component=component,
            finding_type=finding_type,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            description=description,
            severity=severity,
            confidence=confidence,
            confidence_basis="IOC extracted from file content",
            source=EvidenceSource.IOC_EXTRACTOR,
            source_reference=source_reference,
            file_offset=file_offset,
            limitations=limitations or [],
            tags=tags or ["ioc"],
            raw_evidence_reference=raw_evidence_reference,
        )

    def ti_finding(
        self,
        *,
        engine: str,
        component: str,
        finding_type: str = "ti_match",
        description: str = "",
        severity: str = "medium",
        indicator_type: str | None = None,
        indicator_value: str | None = None,
        external_reference: str | None = None,
        source_reference: str | None = None,
        source_timestamp: str | None = None,
        confidence=None,
        limitations=None,
        tags=None,
        raw_evidence_reference: str | None = None,
    ):
        from malguard.security_intelligence.models import EvidenceSource

        return self.static_finding(
            engine=engine,
            component=component,
            finding_type=finding_type,
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            description=description,
            severity=severity,
            confidence=confidence,
            confidence_basis="external threat intelligence match",
            source=EvidenceSource.MISP,
            source_reference=source_reference,
            source_timestamp=source_timestamp,
            external_reference=external_reference,
            limitations=limitations or [],
            tags=tags or ["threat_intelligence"],
            raw_evidence_reference=raw_evidence_reference,
        )

    def capa_finding(
        self,
        *,
        engine: str,
        component: str,
        finding_type: str = "capa_capability",
        description: str = "",
        severity: str = "informational",
        matched_rule: str | None = None,
        matched_rule_version: str | None = None,
        attck_technique_id: str | None = None,
        confidence=None,
        source_reference: str | None = None,
        limitations=None,
        tags=None,
        raw_evidence_reference: str | None = None,
    ):
        from malguard.security_intelligence.models import EvidenceSource

        return self.static_finding(
            engine=engine,
            component=component,
            finding_type=finding_type,
            description=description,
            severity=severity,
            confidence=confidence,
            confidence_basis="capa capability rule match",
            source=EvidenceSource.CAPA,
            source_reference=source_reference,
            matched_rule=matched_rule,
            matched_rule_version=matched_rule_version,
            attck_technique_id=attck_technique_id,
            limitations=limitations or [],
            tags=tags or ["capa"],
            raw_evidence_reference=raw_evidence_reference,
        )

    def attck_finding(
        self,
        *,
        engine: str,
        component: str,
        finding_type: str = "attck_technique_mapping",
        description: str = "",
        severity: str = "informational",
        attck_technique_id: str | None = None,
        confidence=None,
        confidence_basis: str | None = None,
        source_reference: str | None = None,
        limitations=None,
        tags=None,
        raw_evidence_reference: str | None = None,
    ):
        from malguard.security_intelligence.models import EvidenceSource

        return self.static_finding(
            engine=engine,
            component=component,
            finding_type=finding_type,
            description=description,
            severity=severity,
            confidence=confidence,
            confidence_basis=confidence_basis or "ATT&CK technique mapping from static evidence",
            source=EvidenceSource.ATTACK_DATASET,
            source_reference=source_reference,
            attck_technique_id=attck_technique_id,
            limitations=limitations or [],
            tags=tags or ["attck"],
            raw_evidence_reference=raw_evidence_reference,
        )

    def link_related(self, store: EvidenceStore, primary_id: str, related_ids: list[str]) -> None:
        """Record that ``primary_id`` is related to each ID in ``related_ids``.

        Both directions are updated so the relationship is symmetric. No
        evidence is deleted or merged.
        """
        primary = store.get(primary_id)
        if primary is None:
            return
        primary.related_evidence_ids = sorted(
            set(primary.related_evidence_ids) | set(related_ids)
        )
        for rid in related_ids:
            related = store.get(rid)
            if related is not None:
                related.related_evidence_ids = sorted(
                    set(related.related_evidence_ids) | {primary_id}
                )

    def deduplicate_by(
        self,
        store: EvidenceStore,
        key_func,
    ) -> dict[str, list[str]]:
        """Group evidence by a key function without deleting originals.

        Returns a mapping of ``group_key -> [evidence_id, ...]``. Each group
        contains evidence IDs that describe the same underlying observation.
        The relationship is recorded symmetrically via
        :meth:`link_related` so the UI can show corroboration without losing
        any provenance.

        ``key_func`` receives an :class:`Evidence` and returns a hashable key.
        Example: ``lambda e: (e.indicator_type, e.indicator_value)`` groups all
        observations of the same indicator regardless of engine.
        """
        groups: dict = defaultdict(list)
        for ev in store.all():
            groups[key_func(ev)].append(ev.evidence_id)

        for group_key, ids in groups.items():
            if len(ids) > 1:
                for i in range(len(ids)):
                    others = [jid for jid in groups[group_key] if jid != ids[i]]
                    self.link_related(store, ids[i], others)

        return {k: v for k, v in groups.items() if len(v) > 1}


__all__ = ["EvidenceStore", "EvidenceCollector"]
