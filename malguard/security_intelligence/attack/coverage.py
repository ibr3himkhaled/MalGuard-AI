"""ATT&CK detection coverage and gap analysis.

Reuses the pinned ATT&CK dataset, existing SI evidence, capa, and YARA
detector metadata. This module does not invent technique associations:
every detector-to-technique mapping carries provenance and confidence,
and observed techniques come only from stored evidence/ATT&CK mappings.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from malguard.security_intelligence.attack.attack import (
    ATTACKDataset,
    ATTACKMapper,
    MappingConfidence,
    generate_navigator_layer,
)


class CoverageState(str, Enum):
    ACTIVE = "active"
    PARTIAL = "partial"
    INACTIVE = "inactive"
    UNVERIFIED = "unverified"
    NO_DECLARED_COVERAGE = "no_declared_coverage"


class DetectorStatus(str, Enum):
    ACTIVE = "active"
    PARTIAL = "partial"
    INACTIVE = "inactive"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class DetectorTechniqueMapping:
    detector_id: str
    detector_name: str
    detector_type: str  # yara_rule | capa_capability | attck_mapping_rule
    technique_id: str
    technique_name: str | None
    tactic: str | None
    confidence: str
    provenance: str
    status: DetectorStatus
    validation: str
    limitations: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


# Explicit, maintainable mappings for MalGuard custom YARA rules.
# Provenance is the rule definition in malguard/security_intelligence/yara/rules.py.
# Confidence is conservative because these are static heuristic rules.
YARA_RULE_TECHNIQUE_MAPPINGS: tuple[DetectorTechniqueMapping, ...] = (
    DetectorTechniqueMapping(
        detector_id="MALGUARD_RANSOMWARE_001",
        detector_name="MalGuard Ransomware Note And Extension Marker",
        detector_type="yara_rule",
        technique_id="T1486",
        technique_name="Data Encrypted for Impact",
        tactic="impact",
        confidence=MappingConfidence.MODERATE_STATIC.value,
        provenance="malguard.security_intelligence.yara.rules:MALGUARD_CUSTOM_RULES[MALGUARD_RANSOMWARE_001]",
        status=DetectorStatus.ACTIVE,
        validation="static_heuristic_rule; no execution telemetry",
        limitations=[
            "YARA heuristic indicates ransom-note/extension markers, not confirmed encryption behavior",
            "Static analysis only; execution not observed",
        ],
        metadata={"rule_category": "ransomware"},
    ),
    DetectorTechniqueMapping(
        detector_id="MALGUARD_TROJAN_001",
        detector_name="MalGuard Download Cradle Pattern",
        detector_type="yara_rule",
        technique_id="T1105",
        technique_name="Ingress Tool Transfer",
        tactic="command-and-control",
        confidence=MappingConfidence.MODERATE_STATIC.value,
        provenance="malguard.security_intelligence.yara.rules:MALGUARD_CUSTOM_RULES[MALGUARD_TROJAN_001]",
        status=DetectorStatus.ACTIVE,
        validation="static_heuristic_rule; no execution telemetry",
        limitations=[
            "Download API plus URL may appear in legitimate installers/updaters",
            "Static analysis only; execution not observed",
        ],
        metadata={"rule_category": "trojan"},
    ),
    DetectorTechniqueMapping(
        detector_id="MALGUARD_SCRIPT_001",
        detector_name="MalGuard Script Eval And Decode Pattern",
        detector_type="yara_rule",
        technique_id="T1027",
        technique_name="Obfuscated Files or Information",
        tactic="defense-evasion",
        confidence=MappingConfidence.MODERATE_STATIC.value,
        provenance="malguard.security_intelligence.yara.rules:MALGUARD_CUSTOM_RULES[MALGUARD_SCRIPT_001]",
        status=DetectorStatus.ACTIVE,
        validation="static_heuristic_rule; no execution telemetry",
        limitations=[
            "Eval/decode primitives can appear in legitimate scripts",
            "Static analysis only; execution not observed",
        ],
        metadata={"rule_category": "malicious_script"},
    ),
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dataset_technique(dataset: ATTACKDataset | None, technique_id: str) -> dict[str, Any] | None:
    if dataset is None:
        return None
    technique = dataset.techniques.get(technique_id)
    if technique is None:
        return None
    return {
        "technique_id": technique.technique_id,
        "name": technique.name,
        "tactic": technique.tactic,
        "domain": technique.domain,
        "deprecated": technique.deprecated,
        "revoked": technique.revoked,
        "platforms": list(technique.platforms),
    }


def build_detector_mappings(
    *,
    dataset: ATTACKDataset | None,
    yara_rules: list[dict[str, Any]] | None = None,
    capa_matches: list[dict[str, Any]] | None = None,
    capa_available: bool | None = None,
) -> list[DetectorTechniqueMapping]:
    """Build explicit detector-to-technique mappings from known detector sources.

    YARA mappings are explicit registry entries. CAPA mappings are derived only
    from ATT&CK references present in capa capability metadata/rule output;
    no technique IDs are inferred.
    """
    mappings: list[DetectorTechniqueMapping] = []
    seen: set[tuple[str, str, str]] = set()

    # YARA: explicit registry, filtered to rules that exist when rule metadata provided.
    known_yara_ids = None
    if yara_rules is not None:
        known_yara_ids = {
            str(r.get("rule_id") or r.get("id") or r.get("name") or "")
            for r in yara_rules
        }
    for mapping in YARA_RULE_TECHNIQUE_MAPPINGS:
        if known_yara_ids is not None and mapping.detector_id not in known_yara_ids:
            # Keep mapping visible but mark inactive if rule not present in current ruleset.
            candidate = DetectorTechniqueMapping(
                **{**asdict(mapping), "status": DetectorStatus.INACTIVE}
            )
        else:
            candidate = mapping
        tech = _dataset_technique(dataset, candidate.technique_id)
        resolved = DetectorTechniqueMapping(
            **{
                **asdict(candidate),
                "technique_name": (tech or {}).get("name") or candidate.technique_name,
                "tactic": (tech or {}).get("tactic") or candidate.tactic,
            }
        )
        key = (resolved.detector_type, resolved.detector_id, resolved.technique_id)
        if key in seen:
            continue
        seen.add(key)
        mappings.append(resolved)

    # CAPA: only explicit ATT&CK references from capa matches/rules.
    if capa_matches:
        for match in capa_matches:
            rule_name = str(match.get("rule_name") or match.get("name") or "unknown_capa_rule")
            namespace = match.get("namespace")
            attck_refs = match.get("attck_references") or match.get("attack") or []
            if isinstance(attck_refs, dict):
                attck_refs = [attck_refs.get("id")] if attck_refs.get("id") else []
            for ref in attck_refs:
                technique_id = str(ref.get("id") if isinstance(ref, dict) else ref).strip()
                if not technique_id:
                    continue
                tech = _dataset_technique(dataset, technique_id)
                status = DetectorStatus.ACTIVE if capa_available is not False else DetectorStatus.INACTIVE
                mapping = DetectorTechniqueMapping(
                    detector_id=f"capa:{rule_name}",
                    detector_name=rule_name,
                    detector_type="capa_capability",
                    technique_id=technique_id,
                    technique_name=(tech or {}).get("name"),
                    tactic=(tech or {}).get("tactic"),
                    confidence=MappingConfidence.STRONG_STATIC.value,
                    provenance="mandiant.capa.ruleset:capability.attck_reference",
                    status=status,
                    validation="capability_rule_reference; static analysis only",
                    limitations=[
                        "capa capability indicates software behavior, which may be legitimate",
                        "Coverage reflects rule presence/reference, not confirmed runtime detection",
                    ],
                    metadata={"namespace": namespace},
                )
                key = (mapping.detector_type, mapping.detector_id, mapping.technique_id)
                if key in seen:
                    continue
                seen.add(key)
                mappings.append(mapping)

    return mappings


def _mapping_dict(m: DetectorTechniqueMapping) -> dict[str, Any]:
    return m.to_dict()


def _state_for_technique(
    *, observed: bool, mappings: list[DetectorTechniqueMapping]
) -> CoverageState:
    if not mappings:
        return CoverageState.NO_DECLARED_COVERAGE if observed else CoverageState.NO_DECLARED_COVERAGE
    statuses = {m.status for m in mappings}
    if DetectorStatus.ACTIVE in statuses:
        # Active detector exists; if observed we still call it active coverage.
        return CoverageState.ACTIVE
    if DetectorStatus.PARTIAL in statuses:
        return CoverageState.PARTIAL
    if DetectorStatus.INACTIVE in statuses:
        return CoverageState.INACTIVE
    if DetectorStatus.UNVERIFIED in statuses:
        return CoverageState.UNVERIFIED
    return CoverageState.NO_DECLARED_COVERAGE


def collect_observed_techniques(
    analyses: list[dict[str, Any]],
    *,
    dataset: ATTACKDataset | None = None,
    max_analyses: int = 500,
    max_evidence_per_analysis: int = 500,
) -> dict[str, Any]:
    """Collect observed ATT&CK techniques from stored SI payloads.

    Observed means present in persisted attack_mappings or evidence
    attck_technique_id. No technique is invented.
    """
    observed: dict[str, dict[str, Any]] = {}
    scanned = 0
    for item in analyses[:max_analyses]:
        si = item.get("security_intelligence") if isinstance(item, dict) else None
        if not isinstance(si, dict):
            continue
        scanned += 1
        analysis_id = item.get("analysis_id")
        file_type = item.get("file_type")
        verdict = item.get("verdict")
        created_at = item.get("created_at")
        for mapping in si.get("attack_mappings") or []:
            tid = str(mapping.get("technique_id") or "").strip()
            if not tid:
                continue
            rec = observed.setdefault(
                tid,
                {
                    "technique_id": tid,
                    "technique_name": mapping.get("technique_name"),
                    "tactic": mapping.get("tactic"),
                    "observed_count": 0,
                    "analysis_ids": set(),
                    "evidence_ids": set(),
                    "sources": set(),
                    "confidence_values": set(),
                    "file_types": set(),
                },
            )
            rec["observed_count"] += 1
            if analysis_id:
                rec["analysis_ids"].add(str(analysis_id))
            for eid in mapping.get("evidence_ids") or []:
                rec["evidence_ids"].add(str(eid))
            if mapping.get("confidence"):
                rec["confidence_values"].add(str(mapping["confidence"]))
            rec["sources"].add("attack_mapping")
            if file_type:
                rec["file_types"].add(str(file_type))
            if rec.get("technique_name") is None:
                rec["technique_name"] = mapping.get("technique_name")
            if rec.get("tactic") is None:
                rec["tactic"] = mapping.get("tactic")
        evidence = ((si.get("evidence") or {}).get("evidence") or [])[:max_evidence_per_analysis]
        for ev in evidence:
            tid = str(ev.get("attck_technique_id") or "").strip()
            if not tid:
                continue
            rec = observed.setdefault(
                tid,
                {
                    "technique_id": tid,
                    "technique_name": None,
                    "tactic": None,
                    "observed_count": 0,
                    "analysis_ids": set(),
                    "evidence_ids": set(),
                    "sources": set(),
                    "confidence_values": set(),
                    "file_types": set(),
                },
            )
            rec["observed_count"] += 1
            if analysis_id:
                rec["analysis_ids"].add(str(analysis_id))
            if ev.get("evidence_id"):
                rec["evidence_ids"].add(str(ev["evidence_id"]))
            if ev.get("confidence"):
                rec["confidence_values"].add(str(ev["confidence"]))
            rec["sources"].add(str(ev.get("engine") or "evidence"))
            if file_type:
                rec["file_types"].add(str(file_type))

    out = []
    for tid, rec in observed.items():
        tech = _dataset_technique(dataset, tid)
        out.append(
            {
                "technique_id": tid,
                "technique_name": (tech or {}).get("name") or rec.get("technique_name"),
                "tactic": (tech or {}).get("tactic") or rec.get("tactic"),
                "observed_count": rec["observed_count"],
                "analysis_count": len(rec["analysis_ids"]),
                "evidence_count": len(rec["evidence_ids"]),
                "sources": sorted(rec["sources"]),
                "confidence_values": sorted(rec["confidence_values"]),
                "file_types": sorted(rec["file_types"]),
            }
        )
    out.sort(key=lambda x: (-x["observed_count"], x["technique_id"]))
    return {"scanned_analyses": scanned, "techniques": out}


def build_coverage_report(
    *,
    dataset: ATTACKDataset | None,
    detector_mappings: list[DetectorTechniqueMapping],
    observed: dict[str, Any],
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare observed techniques vs declared detector coverage."""
    filters = filters or {}
    observed_by_id = {t["technique_id"]: t for t in observed.get("techniques", [])}
    mappings_by_technique: dict[str, list[DetectorTechniqueMapping]] = {}
    for m in detector_mappings:
        mappings_by_technique.setdefault(m.technique_id, []).append(m)

    all_technique_ids = sorted(set(observed_by_id) | set(mappings_by_technique))
    # Bounded: only include techniques in dataset scope or observed/mapped.
    if dataset is not None and not filters.get("include_full_dataset"):
        pass  # already bounded to observed+mapped
    elif dataset is not None and filters.get("include_full_dataset"):
        for tid in dataset.techniques.keys():
            all_technique_ids.append(tid)
        all_technique_ids = sorted(set(all_technique_ids))

    technique_rows = []
    for tid in all_technique_ids:
        obs = observed_by_id.get(tid)
        maps = mappings_by_technique.get(tid, [])
        is_observed = obs is not None
        state = _state_for_technique(observed=is_observed, mappings=maps)
        tech = _dataset_technique(dataset, tid)
        row = {
            "technique_id": tid,
            "technique_name": (tech or {}).get("name") or (obs or {}).get("technique_name") or (maps[0].technique_name if maps else None),
            "tactic": (tech or {}).get("tactic") or (obs or {}).get("tactic") or (maps[0].tactic if maps else None),
            "coverage_state": state.value,
            "observed": is_observed,
            "observed_count": (obs or {}).get("observed_count", 0),
            "analysis_count": (obs or {}).get("analysis_count", 0),
            "detector_count": len(maps),
            "detectors": [_mapping_dict(m) for m in maps],
            "sources": (obs or {}).get("sources", []),
            "confidence_values": (obs or {}).get("confidence_values", []),
            "file_types": (obs or {}).get("file_types", []),
        }
        technique_rows.append(row)

    # Apply filters
    tactic_filter = filters.get("tactic")
    state_filter = filters.get("coverage_state")
    observed_only = filters.get("observed_only")
    file_type_filter = filters.get("file_type")
    if tactic_filter:
        technique_rows = [r for r in technique_rows if (r.get("tactic") or "").lower() == str(tactic_filter).lower()]
    if state_filter:
        allowed = {s.strip().lower() for s in str(state_filter).split(",") if s.strip()}
        technique_rows = [r for r in technique_rows if r["coverage_state"] in allowed]
    if file_type_filter:
        ft = str(file_type_filter).lower()
        technique_rows = [r for r in technique_rows if (not r.get("observed")) or ft in {str(x).lower() for x in (r.get("file_types") or [])}]
    if observed_only:
        technique_rows = [r for r in technique_rows if r["observed"]]

    total = len(technique_rows)
    observed_total = sum(1 for r in technique_rows if r["observed"])
    covered_observed = sum(1 for r in technique_rows if r["observed"] and r["coverage_state"] in {CoverageState.ACTIVE.value, CoverageState.PARTIAL.value})
    gap_observed = sum(1 for r in technique_rows if r["observed"] and r["coverage_state"] in {CoverageState.INACTIVE.value, CoverageState.UNVERIFIED.value, CoverageState.NO_DECLARED_COVERAGE.value})
    declared_total = sum(1 for r in technique_rows if r["detector_count"] > 0)
    state_counts: dict[str, int] = {}
    for r in technique_rows:
        state_counts[r["coverage_state"]] = state_counts.get(r["coverage_state"], 0) + 1

    metrics = {
        "technique_rows": total,
        "observed_techniques": observed_total,
        "observed_covered_techniques": covered_observed,
        "observed_gap_techniques": gap_observed,
        "declared_coverage_techniques": declared_total,
        "coverage_rate_observed": round(covered_observed / observed_total, 4) if observed_total else None,
        "gap_rate_observed": round(gap_observed / observed_total, 4) if observed_total else None,
        "state_counts": state_counts,
        "denominators": {
            "coverage_rate_observed": "observed_covered_techniques / observed_techniques; null when no observed techniques",
            "gap_rate_observed": "observed_gap_techniques / observed_techniques; null when no observed techniques",
            "declared_coverage_techniques": "techniques with >=1 detector mapping in scope",
        },
    }

    gaps = [r for r in technique_rows if r["observed"] and r["coverage_state"] in {CoverageState.INACTIVE.value, CoverageState.UNVERIFIED.value, CoverageState.NO_DECLARED_COVERAGE.value}]
    gaps.sort(key=lambda r: (-r["observed_count"], r["coverage_state"], r["technique_id"]))

    recommendations = []
    for gap in gaps[:100]:
        rec = _recommendation_for_gap(gap)
        recommendations.append(rec)

    return {
        "generated_at": _now_iso(),
        "dataset_version": getattr(dataset, "version", None),
        "dataset_digest": getattr(dataset, "digest", None),
        "filters": filters,
        "metrics": metrics,
        "techniques": technique_rows,
        "gaps": gaps,
        "recommendations": recommendations,
        "limitations": [
            "Coverage reflects declared detector mappings and stored observed evidence; it is not proof of runtime detection.",
            "Observed techniques are derived only from persisted SI attack_mappings/evidence; missing evidence is not treated as absence of attacker behavior.",
            "No YARA rules were generated, activated, or deployed by this report.",
        ],
    }


def _recommendation_for_gap(gap: dict[str, Any]) -> dict[str, Any]:
    state = gap["coverage_state"]
    tid = gap["technique_id"]
    name = gap.get("technique_name") or tid
    observed_count = gap.get("observed_count", 0)
    if state == CoverageState.NO_DECLARED_COVERAGE.value:
        action = "Declare and validate a detector mapping for this observed technique before claiming coverage."
        priority = "high" if observed_count >= 3 else "medium"
    elif state == CoverageState.INACTIVE.value:
        action = "Review inactive detector(s) mapped to this technique; restore or replace with validated coverage."
        priority = "high"
    elif state == CoverageState.UNVERIFIED.value:
        action = "Validate mapped detector(s) against representative samples/fixtures before treating coverage as active."
        priority = "medium"
    else:
        action = "Review detector coverage."
        priority = "low"
    return {
        "technique_id": tid,
        "technique_name": name,
        "tactic": gap.get("tactic"),
        "coverage_state": state,
        "priority": priority,
        "observed_count": observed_count,
        "analysis_count": gap.get("analysis_count", 0),
        "evidence_basis": {
            "sources": gap.get("sources", []),
            "sample_evidence_ids": list(gap.get("detectors", []))[:0],  # no invented evidence
            "observed_file_types": gap.get("file_types", []),
        },
        "recommendation": action,
        "recommended_detector_types": ["yara_rule", "capa_capability"],
        "auto_apply": False,
    }


def build_coverage_navigator_layer(report: dict[str, Any], *, layer_name: str = "MalGuard ATT&CK Coverage") -> dict[str, Any]:
    """Build ATT&CK Navigator layer from coverage report. Reuses Navigator format."""
    techniques = []
    color_by_state = {
        CoverageState.ACTIVE.value: "#4bbe44",
        CoverageState.PARTIAL.value: "#f0c14b",
        CoverageState.INACTIVE.value: "#ff6666",
        CoverageState.UNVERIFIED.value: "#999999",
        CoverageState.NO_DECLARED_COVERAGE.value: "#6b7280",
    }
    score_by_state = {
        CoverageState.ACTIVE.value: 100,
        CoverageState.PARTIAL.value: 60,
        CoverageState.INACTIVE.value: 20,
        CoverageState.UNVERIFIED.value: 40,
        CoverageState.NO_DECLARED_COVERAGE.value: 0,
    }
    for row in report.get("techniques", []):
        state = row.get("coverage_state", CoverageState.NO_DECLARED_COVERAGE.value)
        techniques.append(
            {
                "techniqueID": row["technique_id"],
                "tactic": row.get("tactic"),
                "score": score_by_state.get(state, 0),
                "color": color_by_state.get(state, "#6b7280"),
                "comment": f"state={state}; observed={row.get('observed_count', 0)}; detectors={row.get('detector_count', 0)}",
                "enabled": True,
                "metadata": [
                    {"name": "Coverage State", "value": state},
                    {"name": "Observed Count", "value": str(row.get("observed_count", 0))},
                    {"name": "Detector Count", "value": str(row.get("detector_count", 0))},
                ],
            }
        )
    return {
        "name": layer_name,
        "versions": {
            "layer": "4.5",
            "navigator": "4.5",
            "attack": report.get("dataset_version") or "unknown",
        },
        "domain": "enterprise-attack",
        "description": "MalGuard ATT&CK detection coverage and gaps",
        "sorting": 0,
        "viewMode": 0,
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#6b7280", "#4bbe44"], "minVal": 0, "maxVal": 100},
        "legendItems": [
            {"label": "Active", "color": color_by_state[CoverageState.ACTIVE.value]},
            {"label": "Partial", "color": color_by_state[CoverageState.PARTIAL.value]},
            {"label": "Inactive", "color": color_by_state[CoverageState.INACTIVE.value]},
            {"label": "Unverified", "color": color_by_state[CoverageState.UNVERIFIED.value]},
            {"label": "No declared coverage", "color": color_by_state[CoverageState.NO_DECLARED_COVERAGE.value]},
        ],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
    }

