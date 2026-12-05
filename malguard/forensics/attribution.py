"""Deterministic, evidence-backed malware family and campaign attribution.

Phase 11: conservative heuristic attribution over durable SI evidence. No ML
model, no external lookups, no invented names. Every claim carries evidence refs
and provenance. Conflicting/weak evidence yields Candidate/Unknown/Inconclusive.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from malguard.common.utils.logger import get_logger
from malguard.db.models.attribution import (
    AnalysisAttribution,
    AttributionReview,
    Campaign,
    MalwareFamily,
)
from malguard.db.session import session_scope

logger = get_logger("forensics.attribution")

METHOD = "deterministic_heuristic_v1"
METHOD_VERSION = "1.0"
# Confidence is explainable ordering, not calibrated probability.
CONFIDENCE_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}
STATUS_ATTRIBUTED = "Attributed"
STATUS_CANDIDATE = "Candidate"
STATUS_UNKNOWN = "Unknown"
STATUS_INCONCLUSIVE = "Inconclusive"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _norm_name(value: str | None) -> str:
    return re.sub(r"\s+", " ", (value or "").strip().lower())


def _clamp_score(score: float) -> float:
    return max(0.0, min(1.0, round(score, 4)))


@dataclass
class EvidenceRef:
    evidence_id: str | None
    source_type: str
    engine: str | None = None
    detail: str = ""
    weight: float = 0.0
    provenance: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source_type": self.source_type,
            "engine": self.engine,
            "detail": self.detail,
            "weight": round(self.weight, 4),
            "provenance": self.provenance,
        }


@dataclass
class AttributionCandidate:
    name: str
    kind: str  # family|campaign
    status: str
    confidence_level: str
    confidence_score: float
    confidence_explanation: str
    supporting: list[EvidenceRef] = field(default_factory=list)
    conflicting: list[EvidenceRef] = field(default_factory=list)
    related_techniques: list[str] = field(default_factory=list)
    related_iocs: list[dict[str, Any]] = field(default_factory=list)
    similar_samples: list[dict[str, Any]] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def source_types(self) -> list[str]:
        return sorted({e.source_type for e in self.supporting + self.conflicting})


def _confidence_from_score(score: float, conflict: bool, support_count: int) -> tuple[str, str]:
    """Documented explainable confidence mapping.

    Not statistically calibrated. High requires strong multi-source support and no
    material conflict. Any material conflict caps at medium and may become
    inconclusive.
    """
    if support_count == 0:
        return "none", "No supporting evidence."
    if conflict and score < 0.45:
        return "low", "Conflicting evidence reduces confidence; insufficient net support."
    if conflict:
        return "medium", "Conflicting evidence present; confidence capped below high."
    if score >= 0.75 and support_count >= 3:
        return "high", "Multiple independent supporting sources with no material conflict."
    if score >= 0.45 and support_count >= 2:
        return "medium", "At least two supporting sources or strong single-source verified metadata."
    return "low", "Limited supporting evidence; treat as candidate only."


class AttributionEngine:
    """Compute deterministic attribution from persisted analysis evidence."""

    def build_for_analysis(self, analysis: Any, *, si_payload: dict | None = None,
                           similar_matches: list[dict] | None = None) -> dict[str, Any]:
        si = si_payload or (getattr(analysis, "analysis_evidence", None) or {}).get("security_intelligence") or {}
        evidence = ((si.get("evidence") or {}).get("evidence") or []) if isinstance(si, dict) else []
        attck = si.get("attck") or {} if isinstance(si, dict) else {}
        techniques = [str(t.get("technique_id") or t.get("external_id") or "") for t in (attck.get("techniques") or []) if isinstance(t, dict)]
        techniques = [t for t in techniques if t]
        iocs = self._extract_iocs(evidence)
        similar = similar_matches or []

        family = self._family_candidate(evidence=evidence, techniques=techniques, iocs=iocs, similar=similar)
        campaign = self._campaign_candidate(evidence=evidence, techniques=techniques, iocs=iocs, similar=similar, family=family)
        return {
            "analysis_id": getattr(analysis, "analysis_id", None),
            "method": METHOD,
            "method_version": METHOD_VERSION,
            "generated_at": _now().isoformat(),
            "family": self._candidate_dict(family),
            "campaign": self._candidate_dict(campaign),
            "limitations": [
                "Deterministic heuristic attribution; not statistically calibrated.",
                "Family/campaign names are never invented from arbitrary strings.",
                "Single weak indicators, generic ATT&CK, similarity alone, or YARA rule name alone do not establish family attribution.",
            ],
        }

    def _candidate_dict(self, c: AttributionCandidate | None) -> dict[str, Any] | None:
        if c is None:
            return None
        return {
            "name": c.name,
            "kind": c.kind,
            "status": c.status,
            "confidence_level": c.confidence_level,
            "confidence_score": c.confidence_score,
            "confidence_explanation": c.confidence_explanation,
            "supporting_evidence": [e.as_dict() for e in c.supporting],
            "conflicting_evidence": [e.as_dict() for e in c.conflicting],
            "source_types": c.source_types,
            "related_techniques": c.related_techniques,
            "related_iocs": c.related_iocs,
            "similar_samples": c.similar_samples,
            "method": METHOD,
            "method_version": METHOD_VERSION,
            "details": c.details,
        }

    def _extract_iocs(self, evidence: list[dict]) -> list[dict[str, Any]]:
        out = []
        for e in evidence:
            if not isinstance(e, dict):
                continue
            itype = e.get("indicator_type")
            ival = e.get("indicator_value") or e.get("normalized_value")
            if itype and ival:
                out.append({
                    "indicator_type": str(itype),
                    "indicator_value": str(ival),
                    "evidence_id": e.get("evidence_id"),
                    "engine": e.get("engine"),
                })
        # dedupe
        seen = set()
        deduped = []
        for i in out:
            k = (i["indicator_type"], i["indicator_value"])
            if k in seen:
                continue
            seen.add(k)
            deduped.append(i)
        return deduped

    def _family_candidate(self, *, evidence: list[dict], techniques: list[str], iocs: list[dict], similar: list[dict]) -> AttributionCandidate | None:
        # Collect family claims from verified metadata sources only.
        claims: dict[str, list[EvidenceRef]] = defaultdict(list)
        generic_techniques = {"T1059", "T1105", "T1027", "T1082", "T1057"}  # common/generic; not family proof

        for e in evidence:
            if not isinstance(e, dict):
                continue
            meta = e.get("metadata") or {}
            if not isinstance(meta, dict):
                meta = {}
            # YARA metadata malware_family is a supporting signal only when present in rule metadata.
            family = meta.get("malware_family") or meta.get("family")
            if isinstance(family, str) and _norm_name(family):
                # Ignore rule-name-as-family unless explicit metadata field says family.
                if meta.get("malware_family") or meta.get("family_source") == "verified_metadata":
                    claims[_norm_name(family)].append(EvidenceRef(
                        evidence_id=e.get("evidence_id"),
                        source_type="yara_metadata",
                        engine=e.get("engine"),
                        detail=f"YARA metadata malware_family={family}",
                        weight=0.45,
                        provenance={"field": "metadata.malware_family", "rule_id": meta.get("rule_id")},
                    ))
            # capa/ATT&CK references may include family in metadata only if explicitly marked.
            fam2 = meta.get("attributed_family")
            if isinstance(fam2, str) and _norm_name(fam2) and meta.get("attribution_verified"):
                claims[_norm_name(fam2)].append(EvidenceRef(
                    evidence_id=e.get("evidence_id"),
                    source_type="verified_metadata",
                    engine=e.get("engine"),
                    detail=f"Verified metadata attributed_family={fam2}",
                    weight=0.7,
                    provenance={"field": "metadata.attributed_family"},
                ))

        # Similarity/capa/ATT&CK/IOC alone are not enough. They can only support an existing claim.
        support_boosters: list[EvidenceRef] = []
        if similar:
            strong_similar = [s for s in similar if float(s.get("similarity", 0)) >= 0.85]
            for s in strong_similar[:3]:
                support_boosters.append(EvidenceRef(
                    evidence_id=s.get("evidence_id"),
                    source_type="similarity",
                    engine="similarity",
                    detail=f"Similar sample {str(s.get('sample_sha256',''))[:16]} similarity={s.get('similarity')}",
                    weight=0.15,
                    provenance={"sample_sha256": s.get("sample_sha256"), "similarity": s.get("similarity")},
                ))
        specific_techniques = [t for t in techniques if t not in generic_techniques]
        if specific_techniques:
            support_boosters.append(EvidenceRef(
                evidence_id=None,
                source_type="attck",
                engine="attck_mapper",
                detail=f"ATT&CK techniques observed: {', '.join(specific_techniques[:8])}",
                weight=min(0.2, 0.05 * len(specific_techniques)),
                provenance={"techniques": specific_techniques[:20]},
            ))
        # Shared infra/IOC alone never establishes family.
        if iocs:
            support_boosters.append(EvidenceRef(
                evidence_id=iocs[0].get("evidence_id"),
                source_type="ioc",
                engine=iocs[0].get("engine"),
                detail=f"IOCs observed ({len(iocs)} unique); IOC alone is not family proof",
                weight=0.0,
                provenance={"ioc_count": len(iocs)},
            ))

        if not claims:
            # No verified family metadata - unknown/candidate only in very narrow case; default unknown.
            status = STATUS_UNKNOWN
            explanation = "No verified family metadata found. Similarity/IOC/ATT&CK alone are insufficient for family attribution."
            return AttributionCandidate(
                name="Unknown",
                kind="family",
                status=status,
                confidence_level="none",
                confidence_score=0.0,
                confidence_explanation=explanation,
                supporting=[],
                conflicting=[],
                related_techniques=techniques[:20],
                related_iocs=iocs[:20],
                similar_samples=similar[:10],
                details={"reason": "no_verified_family_metadata"},
            )

        # Choose best claim by weighted support; conflicting claims reduce confidence.
        scored = []
        for name, refs in claims.items():
            score = sum(r.weight for r in refs)
            scored.append((name, refs, score))
        scored.sort(key=lambda x: x[2], reverse=True)
        top_name, top_refs, top_score = scored[0]
        conflicts = []
        for name, refs, score in scored[1:]:
            if score >= 0.35 and name != top_name:
                for r in refs:
                    conflicts.append(EvidenceRef(
                        evidence_id=r.evidence_id, source_type=r.source_type, engine=r.engine,
                        detail=f"Conflicting family claim: {name}", weight=r.weight, provenance=r.provenance,
                    ))

        supporting = list(top_refs)
        # boosters only count when there's a real family claim
        for b in support_boosters:
            if b.weight > 0:
                supporting.append(b)
        raw_score = _clamp_score(sum(r.weight for r in supporting) - sum(r.weight for r in conflicts) * 0.5)
        conflict = bool(conflicts)
        conf_level, conf_text = _confidence_from_score(raw_score, conflict, len([s for s in supporting if s.weight > 0]))
        if conflict and raw_score < 0.45:
            status = STATUS_INCONCLUSIVE
        elif conf_level in ("high", "medium"):
            status = STATUS_ATTRIBUTED if conf_level == "high" and not conflict else STATUS_CANDIDATE
        else:
            status = STATUS_CANDIDATE

        # Never emit family as attributed from weak single source.
        strong_sources = {s.source_type for s in supporting if s.weight >= 0.4}
        if len(strong_sources) < 1:
            status = STATUS_UNKNOWN
            conf_level, conf_text = "none", "No strong verified source."
        if status == STATUS_ATTRIBUTED and len({s.source_type for s in supporting if s.weight > 0}) < 2:
            status = STATUS_CANDIDATE
            if conf_level == "high":
                conf_level = "medium"
                conf_text = "Single-source family claim; capped at candidate/medium."

        display_name = top_name
        # preserve original casing from first ref detail when possible
        m = re.search(r"malware_family=(.+)$", top_refs[0].detail) or re.search(r"attributed_family=(.+)$", top_refs[0].detail)
        if m:
            display_name = m.group(1).strip()

        return AttributionCandidate(
            name=display_name,
            kind="family",
            status=status,
            confidence_level=conf_level,
            confidence_score=raw_score,
            confidence_explanation=conf_text + " " + "Score is explainable ordering, not calibrated probability.",
            supporting=supporting,
            conflicting=conflicts,
            related_techniques=techniques[:20],
            related_iocs=iocs[:20],
            similar_samples=similar[:10],
            details={"claim_count": len(claims), "top_claim": top_name},
        )

    def _campaign_candidate(self, *, evidence: list[dict], techniques: list[str], iocs: list[dict], similar: list[dict], family: AttributionCandidate | None) -> AttributionCandidate | None:
        # Campaign requires meaningful multi-signal evidence. No auto name from single IOC.
        signals = []
        infra_iocs = [i for i in iocs if i.get("indicator_type") in {"domain", "url", "ipv4", "ipv6"}]
        if len(infra_iocs) >= 2:
            signals.append(EvidenceRef(None, "ioc", detail=f"{len(infra_iocs)} infrastructure IOCs observed", weight=0.25, provenance={"count": len(infra_iocs)}))
        strong_similar = [s for s in similar if float(s.get("similarity", 0)) >= 0.85]
        if len(strong_similar) >= 2:
            signals.append(EvidenceRef(None, "similarity", detail=f"{len(strong_similar)} highly similar samples", weight=0.25, provenance={"count": len(strong_similar)}))
        if len(techniques) >= 3:
            signals.append(EvidenceRef(None, "attck", detail=f"{len(techniques)} ATT&CK techniques", weight=0.2, provenance={"count": len(techniques)}))
        if family and family.status in {STATUS_ATTRIBUTED, STATUS_CANDIDATE} and family.confidence_level in {"medium", "high"}:
            signals.append(EvidenceRef(None, "family_context", detail=f"Family context: {family.name} ({family.status})", weight=0.15, provenance={"family": family.name, "status": family.status}))

        distinct_types = {s.source_type for s in signals if s.weight > 0}
        if len(distinct_types) < 2:
            return AttributionCandidate(
                name="Unknown",
                kind="campaign",
                status=STATUS_UNKNOWN,
                confidence_level="none",
                confidence_score=0.0,
                confidence_explanation="Insufficient multi-signal evidence for campaign correlation.",
                supporting=[],
                conflicting=[],
                related_techniques=techniques[:20],
                related_iocs=iocs[:20],
                similar_samples=similar[:10],
                details={"reason": "insufficient_multi_signal_evidence"},
            )

        raw_score = _clamp_score(sum(s.weight for s in signals))
        conf_level, conf_text = _confidence_from_score(raw_score, False, len(signals))
        status = STATUS_CANDIDATE if raw_score >= 0.35 else STATUS_UNKNOWN
        if status == STATUS_CANDIDATE and conf_level == "high":
            conf_level = "medium"  # campaign candidates are not auto-confirmed
        name = "Campaign Candidate 001" if status == STATUS_CANDIDATE else "Unknown"
        return AttributionCandidate(
            name=name,
            kind="campaign",
            status=status,
            confidence_level=conf_level if status != STATUS_UNKNOWN else "none",
            confidence_score=raw_score if status != STATUS_UNKNOWN else 0.0,
            confidence_explanation=conf_text + " Campaigns require multi-signal evidence; name is neutral unless externally verified.",
            supporting=signals,
            conflicting=[],
            related_techniques=techniques[:20],
            related_iocs=iocs[:20],
            similar_samples=similar[:10],
            details={"signal_types": sorted(distinct_types)},
        )


class AttributionStore:
    """Persist and query attribution results. Ownership is enforced by caller using analysis_store."""

    def __init__(self) -> None:
        self.engine = AttributionEngine()

    def get_current(self, analysis_id: str) -> dict[str, Any]:
        with session_scope() as db:
            rows = db.execute(
                select(AnalysisAttribution).where(
                    AnalysisAttribution.analysis_id == analysis_id,
                    AnalysisAttribution.is_current.is_(True),
                ).order_by(AnalysisAttribution.created_at.desc())
            ).scalars().all()
            by_kind: dict[str, AnalysisAttribution] = {}
            for r in rows:
                # Prefer analyst-reviewed current record over system current.
                existing = by_kind.get(r.kind)
                if existing is None or (existing.actor_type == "system" and r.actor_type == "analyst"):
                    by_kind[r.kind] = r
            return {
                "analysis_id": analysis_id,
                "family": self._row_dict(by_kind.get("family")) if by_kind.get("family") else None,
                "campaign": self._row_dict(by_kind.get("campaign")) if by_kind.get("campaign") else None,
                "history": [self._row_dict(r) for r in self._history_rows(db, analysis_id)],
            }

    def _history_rows(self, db: Session, analysis_id: str, limit: int = 50) -> list[AnalysisAttribution]:
        return db.execute(
            select(AnalysisAttribution).where(AnalysisAttribution.analysis_id == analysis_id)
            .order_by(AnalysisAttribution.created_at.desc()).limit(limit)
        ).scalars().all()

    def record_system(self, analysis: Any, *, analysis_id: str | None = None, si_payload: dict | None = None, similar_matches: list[dict] | None = None) -> dict[str, Any]:
        result = self.engine.build_for_analysis(analysis, si_payload=si_payload, similar_matches=similar_matches)
        # The API hands in an ``AnalysisResult``, which carries no id of its own.
        analysis_id = analysis_id or getattr(analysis, "analysis_id", None)
        if not analysis_id:
            raise ValueError("analysis_id is required to record attribution")
        with session_scope() as db:
            for kind in ("family", "campaign"):
                candidate = result.get(kind)
                if not candidate:
                    continue
                self._upsert_current(db, analysis_id, kind, candidate)
            db.flush()
        return self.get_current(analysis_id)

    def _upsert_current(self, db: Session, analysis_id: str, kind: str, candidate: dict[str, Any]) -> AnalysisAttribution:
        # Mark prior current system attributions for kind as not current (preserve history).
        prior = db.execute(
            select(AnalysisAttribution).where(
                AnalysisAttribution.analysis_id == analysis_id,
                AnalysisAttribution.kind == kind,
                AnalysisAttribution.is_current.is_(True),
                AnalysisAttribution.actor_type == "system",
            )
        ).scalars().all()
        for p in prior:
            # idempotency: if same semantic payload, keep it.
            if self._same_candidate(p, candidate):
                return p
            p.is_current = False

        family_id = self._resolve_family(db, candidate) if kind == "family" else None
        campaign_id = self._resolve_campaign(db, candidate) if kind == "campaign" else None
        row = AnalysisAttribution(
            analysis_id=analysis_id,
            kind=kind,
            status=candidate.get("status", STATUS_UNKNOWN),
            family_id=family_id,
            campaign_id=campaign_id,
            candidate_label=candidate.get("name"),
            confidence_level=candidate.get("confidence_level", "none"),
            confidence_score=float(candidate.get("confidence_score", 0.0) or 0.0),
            confidence_explanation=candidate.get("confidence_explanation"),
            supporting_evidence=candidate.get("supporting_evidence") or [],
            conflicting_evidence=candidate.get("conflicting_evidence") or [],
            source_types=candidate.get("source_types") or [],
            related_techniques=candidate.get("related_techniques") or [],
            related_iocs=candidate.get("related_iocs") or [],
            similar_samples=candidate.get("similar_samples") or [],
            method=candidate.get("method", METHOD),
            method_version=candidate.get("method_version", METHOD_VERSION),
            actor_type="system",
            actor="system",
            is_current=True,
            details=candidate.get("details") or {},
        )
        db.add(row)
        db.flush()
        return row

    def _same_candidate(self, row: AnalysisAttribution, candidate: dict[str, Any]) -> bool:
        return (
            row.status == candidate.get("status")
            and row.candidate_label == candidate.get("name")
            and round(float(row.confidence_score or 0.0), 4) == round(float(candidate.get("confidence_score") or 0.0), 4)
            and (row.supporting_evidence or []) == (candidate.get("supporting_evidence") or [])
            and (row.conflicting_evidence or []) == (candidate.get("conflicting_evidence") or [])
        )

    def _resolve_family(self, db: Session, candidate: dict[str, Any]):
        name = str(candidate.get("name") or "").strip()
        status = candidate.get("status")
        if not name or name.lower() == "Unknown" or status not in {STATUS_ATTRIBUTED, STATUS_CANDIDATE}:
            return None
        norm = _norm_name(name)
        row = db.execute(select(MalwareFamily).where(MalwareFamily.name_normalized == norm)).scalar_one_or_none()
        if row:
            return row.id
        # Only create family record when candidate came from verified metadata signal in supporting evidence.
        verified = any((e.get("source_type") == "verified_metadata") for e in (candidate.get("supporting_evidence") or []))
        if not verified:
            return None
        row = MalwareFamily(
            name=name, name_normalized=norm, verified=True, source="verified_metadata",
            provenance={"created_from": "system_attribution", "method": METHOD},
        )
        db.add(row)
        db.flush()
        return row.id

    def _resolve_campaign(self, db: Session, candidate: dict[str, Any]):
        name = str(candidate.get("name") or "").strip()
        status = candidate.get("status")
        if not name or name.lower() == "Unknown" or status != STATUS_CANDIDATE:
            return None
        norm = _norm_name(name)
        key = f"candidate:{norm}"
        row = db.execute(select(Campaign).where(Campaign.campaign_key == key)).scalar_one_or_none()
        if row:
            return row.id
        row = Campaign(
            campaign_key=key, name=name, name_normalized=norm, status="Candidate", verified=False,
            source="system", summary={"created_from": "system_attribution", "method": METHOD},
        )
        db.add(row)
        db.flush()
        return row.id

    def _row_dict(self, row: AnalysisAttribution) -> dict[str, Any]:
        return {
            "id": str(row.id),
            "analysis_id": row.analysis_id,
            "kind": row.kind,
            "status": row.status,
            "name": row.candidate_label,
            "family_id": str(row.family_id) if row.family_id else None,
            "campaign_id": str(row.campaign_id) if row.campaign_id else None,
            "confidence_level": row.confidence_level,
            "confidence_score": row.confidence_score,
            "confidence_explanation": row.confidence_explanation,
            "supporting_evidence": row.supporting_evidence or [],
            "conflicting_evidence": row.conflicting_evidence or [],
            "source_types": row.source_types or [],
            "related_techniques": row.related_techniques or [],
            "related_iocs": row.related_iocs or [],
            "similar_samples": row.similar_samples or [],
            "method": row.method,
            "method_version": row.method_version,
            "actor_type": row.actor_type,
            "actor": row.actor,
            "is_current": row.is_current,
            "supersedes_id": str(row.supersedes_id) if row.supersedes_id else None,
            "details": row.details or {},
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        }

    def add_review(self, analysis_id: str, attribution_id: str, *, reviewer: str, decision: str,
                   corrected_name: str | None = None, corrected_kind: str | None = None,
                   notes: str | None = None) -> dict[str, Any] | None:
        with session_scope() as db:
            row = db.execute(
                select(AnalysisAttribution).where(AnalysisAttribution.id == attribution_id)
            ).scalar_one_or_none()
            if row is None or row.analysis_id != analysis_id:
                return None
            snapshot = self._row_dict(row)
            review = AttributionReview(
                attribution_id=row.id,
                analysis_id=analysis_id,
                reviewer=reviewer,
                decision=decision,
                corrected_name=corrected_name,
                corrected_kind=corrected_kind,
                notes=notes,
                machine_snapshot=snapshot,
            )
            db.add(review)
            # Preserve original system attribution. For correction, create a new analyst attribution record.
            if decision == "correct" and corrected_name and corrected_kind in {"family", "campaign"}:
                self._apply_correction(db, row, reviewer=reviewer, corrected_name=corrected_name, corrected_kind=corrected_kind, notes=notes)
            db.flush()
            return {
                "id": str(review.id),
                "attribution_id": str(row.id),
                "analysis_id": analysis_id,
                "reviewer": reviewer,
                "decision": decision,
                "corrected_name": corrected_name,
                "corrected_kind": corrected_kind,
                "notes": notes,
                "created_at": review.created_at.isoformat() if review.created_at else None,
                "machine_snapshot": snapshot,
            }

    def _apply_correction(self, db: Session, row: AnalysisAttribution, *, reviewer: str, corrected_name: str, corrected_kind: str, notes: str | None) -> None:
        norm = _norm_name(corrected_name)
        family_id = row.family_id
        campaign_id = row.campaign_id
        if corrected_kind == "family":
            fam = db.execute(select(MalwareFamily).where(MalwareFamily.name_normalized == norm)).scalar_one_or_none()
            if fam is None:
                fam = MalwareFamily(name=corrected_name.strip(), name_normalized=norm, verified=True, source="analyst_review",
                                    provenance={"reviewed_from": str(row.id), "reviewer": reviewer})
                db.add(fam)
                db.flush()
            else:
                fam.verified = True
                fam.source = "analyst_review"
            family_id = fam.id
            campaign_id = None
        elif corrected_kind == "campaign":
            key = f"verified:{norm}"
            camp = db.execute(select(Campaign).where(Campaign.campaign_key == key)).scalar_one_or_none()
            if camp is None:
                camp = Campaign(campaign_key=key, name=corrected_name.strip(), name_normalized=norm, status="verified",
                                verified=True, source="analyst_review", summary={"reviewed_from": str(row.id), "reviewer": reviewer})
                db.add(camp)
                db.flush()
            else:
                camp.verified = True
                camp.status = "verified"
                camp.source = "analyst_review"
            campaign_id = camp.id
            family_id = None

        # Mark existing current system+analyst for kind as not current; keep rows.
        prior = db.execute(select(AnalysisAttribution).where(
            AnalysisAttribution.analysis_id == row.analysis_id,
            AnalysisAttribution.kind == corrected_kind,
            AnalysisAttribution.is_current.is_(True),
        )).scalars().all()
        for p in prior:
            p.is_current = False

        corrected = AnalysisAttribution(
            analysis_id=row.analysis_id,
            kind=corrected_kind,
            status=STATUS_ATTRIBUTED,
            family_id=family_id,
            campaign_id=campaign_id,
            candidate_label=corrected_name.strip(),
            confidence_level="high",
            confidence_score=1.0,
            confidence_explanation="Analyst-reviewed correction. Original machine attribution preserved in history.",
            supporting_evidence=[{"source_type": "analyst_review", "detail": notes or "Analyst correction", "provenance": {"reviewer": reviewer}}],
            conflicting_evidence=[],
            source_types=["analyst_review"],
            related_techniques=row.related_techniques or [],
            related_iocs=row.related_iocs or [],
            similar_samples=row.similar_samples or [],
            method="analyst_review_v1",
            method_version="1.0",
            actor_type="analyst",
            actor=reviewer,
            is_current=True,
            supersedes_id=row.id,
            details={"corrected_from": str(row.id)},
        )
        db.add(corrected)

    def list_reviews(self, analysis_id: str) -> list[dict[str, Any]]:
        with session_scope() as db:
            rows = db.execute(
                select(AttributionReview).where(AttributionReview.analysis_id == analysis_id)
                .order_by(AttributionReview.created_at.desc())
            ).scalars().all()
            return [{
                "id": str(r.id),
                "attribution_id": str(r.attribution_id),
                "analysis_id": r.analysis_id,
                "reviewer": r.reviewer,
                "decision": r.decision,
                "corrected_name": r.corrected_name,
                "corrected_kind": r.corrected_kind,
                "notes": r.notes,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "machine_snapshot": r.machine_snapshot,
            } for r in rows]


attribution_store = AttributionStore()
