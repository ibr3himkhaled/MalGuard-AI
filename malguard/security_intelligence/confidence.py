"""Confidence scoring for evidence interpretation.

Confidence is separate from severity. A high-confidence observation can still
be low-severity (e.g., "observed a common library import"), and a low-confidence
observation can be high-severity (e.g., "possible ransomware pattern detected
with weak static evidence").

The :class:`ConfidenceAssessor` assigns a :class:`ConfidenceLevel` based on
the evidence source, the strength of the match, and the rule's declared
provenance. Correlated observations are not counted as independent
corroboration. It never fabricates confidence: unscorable evidence defaults to
:attr:`ConfidenceLevel.UNVERIFIED`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from malguard.security_intelligence.models import ConfidenceLevel, Evidence
from malguard.security_intelligence.yara.rules import (
    family_from_tags,
    provenance_from_tags,
)
from malguard.security_intelligence.yara.trust import get_trust_registry


@dataclass
class ConfidenceAssessment:
    """The result of assessing confidence for one evidence item."""

    evidence_id: str
    confidence: ConfidenceLevel
    basis: str
    factors: dict[str, Any] = None

    def __post_init__(self):
        if self.factors is None:
            self.factors = {}


class ConfidenceAssessor:
    """Assigns confidence levels to evidence based on source and context."""

    #: Sources that provide externally verified intelligence.
    EXTERNAL_VERIFIED_SOURCES = frozenset(
        {
            "misp",
            "threat_intelligence",
            "threat_intel",
        }
    )

    #: Sources that produce direct measurements from file content.
    DIRECT_MEASUREMENT_SOURCES = frozenset(
        {
            "yara_engine",
            "static_analyzer",
            "ml_engine",
            "capa",
        }
    )

    def assess(self, evidence: Evidence, store=None) -> ConfidenceAssessment:
        """Assess confidence for one evidence item.

        ``store`` is optional and only supplies the related-evidence count;
        related observations never raise confidence because they are the same
        observation, not independent confirmation.
        """
        factors: dict[str, Any] = {
            "source": evidence.source.value,
            "matched_rule": evidence.matched_rule is not None,
            "indicator_value": evidence.indicator_value is not None,
            "file_offset": evidence.file_offset is not None,
        }
        basis_parts = []

        # External threat intelligence with a source reference is strong.
        if evidence.source in self.EXTERNAL_VERIFIED_SOURCES:
            if evidence.source_reference:
                confidence = ConfidenceLevel.STRONG_STATIC
                basis_parts.append(
                    "externally verified intelligence with source reference"
                )
            else:
                confidence = ConfidenceLevel.MODERATE_STATIC
                basis_parts.append("externally verified intelligence without source reference")
            factors["externally_verified"] = True

        # A YARA match is strong only when the matched rule is bound to an
        # operator-approved registry entry by identity *and* source digest.
        # Provenance labels are self-asserted display metadata, never trust.
        elif evidence.source == "yara_engine" and evidence.matched_rule:
            trusted = get_trust_registry().trusted_provenance(
                evidence.matched_rule, evidence.rule_source_sha256
            )
            provenance = trusted or provenance_from_tags(evidence.tags)
            factors["yara_named_rule"] = True
            factors["yara_provenance"] = provenance
            factors["yara_trusted"] = trusted is not None
            factors["yara_rule_source_sha256"] = evidence.rule_source_sha256
            if trusted is not None:
                confidence = ConfidenceLevel.STRONG_STATIC
                basis_parts.append(
                    f"trusted YARA signature ({evidence.matched_rule}, {trusted}) "
                    "matched file bytes"
                )
            else:
                confidence = ConfidenceLevel.MODERATE_STATIC
                basis_parts.append(
                    f"YARA heuristic match ({evidence.matched_rule}); "
                    "corroborating indicator, not a vendor signature"
                )

        # capa capability match is moderate static evidence.
        elif evidence.source == "capa" and evidence.matched_rule:
            confidence = ConfidenceLevel.MODERATE_STATIC
            basis_parts.append(f"capa capability match ({evidence.matched_rule})")
            factors["capa_rule_match"] = True

        # ATT&CK technique inherited from an explicit engine reference.
        elif evidence.source == "attack_dataset" and evidence.attck_technique_id:
            confidence = ConfidenceLevel.STRONG_STATIC
            basis_parts.append(
                f"ATT&CK {evidence.attck_technique_id} inherited from an "
                "explicit engine reference"
            )
            factors["attack_reference"] = True

        # ML model prediction: confidence from the model's own score.
        elif evidence.source == "ml_engine":
            if evidence.confidence in (
                ConfidenceLevel.STRONG_STATIC,
                ConfidenceLevel.MODERATE_STATIC,
            ):
                confidence = evidence.confidence
            else:
                confidence = ConfidenceLevel.MODERATE_STATIC
            basis_parts.append("ML model prediction under current schema")
            factors["ml_prediction"] = True

        # Direct file measurement with offset is moderate.
        elif evidence.source in self.DIRECT_MEASUREMENT_SOURCES:
            if evidence.file_offset is not None:
                confidence = ConfidenceLevel.MODERATE_STATIC
                basis_parts.append("direct measurement at file offset")
            else:
                confidence = ConfidenceLevel.WEAK_CONTEXTUAL
                basis_parts.append("direct measurement without file offset")
            factors["direct_measurement"] = True

        # IOC extraction without external validation is weak contextual.
        elif evidence.source == "ioc_extractor":
            confidence = ConfidenceLevel.WEAK_CONTEXTUAL
            basis_parts.append("IOC extracted from file content, not externally validated")
            factors["ioc_extracted"] = True

        # Default: unverified.
        else:
            confidence = ConfidenceLevel.UNVERIFIED
            basis_parts.append("no confidence basis available")
            factors["no_basis"] = True

        # Related evidence describes the same underlying observation (same
        # indicator or same rule), so it is corroboration of that observation,
        # never an independent second confirmation. Counting it as independent
        # would let one heuristic match, copied across engines, become strong
        # static evidence. Confidence therefore stays a property of the single
        # item; the relationship is reported for the UI, not used to promote.
        factors["corroboration_count"] = len(
            [rid for rid in (evidence.related_evidence_ids or []) if store and store.get(rid)]
        )
        families = {
            family_from_tags(evidence.tags)
        } - {None}
        if families:
            factors["yara_family"] = sorted(families)[0]
        basis = "; ".join(basis_parts)

        return ConfidenceAssessment(
            evidence_id=evidence.evidence_id,
            confidence=confidence,
            basis=basis,
            factors=factors,
        )

    def assess_many(
        self, evidence_list: list[Evidence], store=None
    ) -> dict[str, ConfidenceAssessment]:
        return {ev.evidence_id: self.assess(ev, store) for ev in evidence_list}


__all__ = ["ConfidenceAssessment", "ConfidenceAssessor"]
