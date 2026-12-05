"""YARA heuristic matches are indicators, not independent malware signatures.

These tests pin the provenance separation required by the detection-policy
correction: a MalGuard-authored heuristic rule can raise suspicion and remain
visible as YARA intelligence, but only a trusted signature (or confirmed
telemetry) may turn it into a terminal malicious outcome.
"""

from __future__ import annotations

from malguard.common.types import MLResult, RiskResult
from malguard.risk.outcome import MALICIOUS, SUSPICIOUS, determine_system_outcome
from malguard.security_intelligence.confidence import ConfidenceAssessor
from malguard.security_intelligence.evidence import EvidenceCollector, EvidenceStore
from malguard.security_intelligence.models import (
    ConfidenceLevel,
    Evidence,
    EvidenceSource,
)


def _risk(level: str = "high", score: float = 80.0) -> RiskResult:
    return RiskResult(score=score, level=level, breakdown=[], score_basis="static")


def _yara(
    *,
    evidence_id: str = "ev-yara",
    provenance: str = "internal_heuristic",
    family: str | None = "trojan",
    confidence: ConfidenceLevel = ConfidenceLevel.MODERATE_STATIC,
    severity: str = "high",
    matched_rule: str | None = "MALGUARD_TROJAN_001",
    finding_type: str = "yara_match",
    rule_source_sha256: str | None = None,
) -> Evidence:
    tags = ["yara", f"yara_provenance:{provenance}"]
    if provenance == "internal_heuristic":
        tags.append("yara_heuristic")
    if family:
        tags.append(f"yara_family:{family}")
    return Evidence(
        evidence_id=evidence_id,
        analysis_id="analysis",
        engine="yara",
        component="yara_scanner",
        finding_type=finding_type,
        description=f"YARA rule {matched_rule} matched",
        severity=severity,
        confidence=confidence,
        source=EvidenceSource.YARA_ENGINE,
        matched_rule=matched_rule,
        rule_source_sha256=rule_source_sha256,
        tags=tags,
    )


def _outcome(evidence: list[Evidence]):
    # An advisory model keeps the outcome policy past the "no model" branch so
    # the static risk level is what decides suspicion.
    advisory = MLResult(
        prediction=0,
        confidence=0.1,
        model_name="candidate",
        model_version="0.1.0",
        enforcement_eligible=False,
        report_only=True,
    )
    return determine_system_outcome(
        status="completed",
        risk_result=_risk(),
        ml_result=advisory,
        evidence=evidence,
    )


def test_internal_heuristic_match_is_moderate_not_strong_static() -> None:
    assessment = ConfidenceAssessor().assess(_yara())

    assert assessment.confidence is ConfidenceLevel.MODERATE_STATIC
    assert assessment.factors["yara_provenance"] == "internal_heuristic"


def test_internal_heuristic_match_does_not_confirm_malware() -> None:
    outcome = _outcome([_yara(severity="critical")])

    assert outcome.outcome == SUSPICIOUS
    assert outcome.outcome != MALICIOUS
    assert "MALGUARD_TROJAN_001" not in outcome.reason


def test_trusted_signature_match_remains_authoritative(yara_trust_registry) -> None:
    outcome = _outcome(
        [
            _yara(
                provenance="vendor_signature",
                family="emotet",
                confidence=ConfidenceLevel.STRONG_STATIC,
                severity="critical",
                matched_rule="VENDOR_EMOTET_LOADER",
                rule_source_sha256=yara_trust_registry,
            )
        ]
    )

    assert outcome.outcome == MALICIOUS
    assert "authoritative" in outcome.reason.lower()


def test_forged_provenance_tag_without_registry_binding_is_not_trusted(
    yara_trust_registry,
) -> None:
    """The label alone never trusts a rule; identity + source digest must match."""
    assessment = ConfidenceAssessor().assess(
        _yara(
            provenance="vendor_signature",
            family="emotet",
            confidence=ConfidenceLevel.STRONG_STATIC,
            severity="critical",
            matched_rule="VENDOR_EMOTET_LOADER",
            rule_source_sha256="0" * 64,
        )
    )
    outcome = _outcome(
        [
            _yara(
                provenance="vendor_signature",
                family="emotet",
                confidence=ConfidenceLevel.STRONG_STATIC,
                severity="critical",
                matched_rule="VENDOR_EMOTET_LOADER",
                rule_source_sha256="0" * 64,
            )
        ]
    )

    assert assessment.confidence is ConfidenceLevel.MODERATE_STATIC
    assert assessment.factors["yara_trusted"] is False
    assert outcome.outcome != MALICIOUS


def test_heuristic_cannot_be_promoted_to_authoritative_by_relabelling_confidence() -> None:
    """Defence in depth: wrong confidence alone cannot bypass provenance."""
    outcome = _outcome(
        [
            _yara(
                confidence=ConfidenceLevel.STRONG_STATIC,
                severity="critical",
                matched_rule="MALGUARD_RANSOMWARE_001",
                family="ransomware",
            )
        ]
    )

    assert outcome.outcome != MALICIOUS


def test_same_family_heuristic_rules_do_not_add_up_to_malicious() -> None:
    outcome = _outcome(
        [
            _yara(
                evidence_id="ev-trojan-1",
                family="trojan",
                confidence=ConfidenceLevel.STRONG_STATIC,
                severity="critical",
                matched_rule="MALGUARD_TROJAN_001",
            ),
            _yara(
                evidence_id="ev-trojan-2",
                family="trojan",
                confidence=ConfidenceLevel.STRONG_STATIC,
                severity="critical",
                matched_rule="MALGUARD_TROJAN_002",
            ),
        ]
    )

    assert outcome.outcome != MALICIOUS


def test_yara_match_without_a_named_rule_is_never_authoritative() -> None:
    outcome = _outcome(
        [
            _yara(
                provenance="vendor_signature",
                family=None,
                confidence=ConfidenceLevel.STRONG_STATIC,
                severity="critical",
                matched_rule=None,
                finding_type="yara_match",
            )
        ]
    )

    assert outcome.outcome != MALICIOUS


def test_related_evidence_does_not_raise_a_heuristic_to_strong_static() -> None:
    primary = _yara()
    store = EvidenceStore(analysis_id="analysis")
    store.add(primary)

    collector = EvidenceCollector(analysis_id="analysis")
    others = [
        collector.static_finding(
            engine=engine,
            component=engine,
            finding_type="corroborating",
            description=f"{engine} saw the same indicator",
            severity="high",
        )
        for engine in ("misp", "capa")
    ]
    store.add_many(others)
    collector.link_related(
        store, primary.evidence_id, [e.evidence_id for e in others]
    )

    assessment = ConfidenceAssessor().assess(primary, store)

    assert assessment.confidence is ConfidenceLevel.MODERATE_STATIC
    assert "corroborating_engines" not in assessment.factors
    assert assessment.factors["corroboration_count"] == 2
