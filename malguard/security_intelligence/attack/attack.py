"""MITRE ATT&CK technique mapping for MalGuard Security Intelligence Layer.

Maps observed technical evidence to MITRE ATT&CK techniques using the official
MITRE ATT&CK STIX 2.1 dataset. Mappings are evidence-based: a technique is
only mapped when explicit evidence supports it — never from keyword matching
alone or ML score alone.

Supports Enterprise ATT&CK and Mobile ATT&CK domains. The dataset version is
pinned and recorded for auditability.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ATTACKDomain(str, Enum):
    """MITRE ATT&CK domains."""

    ENTERPRISE = "enterprise-attack"
    MOBILE = "mobile-attack"


class MappingConfidence(str, Enum):
    """Confidence in an ATT&CK technique mapping."""

    CONFIRMED = "confirmed"          # observed execution telemetry
    STRONG_STATIC = "strong_static"  # strong static evidence
    MODERATE_STATIC = "moderate_static"  # moderate static evidence
    WEAK_CONTEXTUAL = "weak_contextual"  # weak contextual evidence


@dataclass
class ATTACKTechnique:
    """One MITRE ATT&CK technique from the pinned dataset."""

    technique_id: str
    name: str
    domain: str
    tactic: str | None = None
    description: str | None = None
    platforms: list[str] = field(default_factory=list)
    deprecated: bool = False
    revoked: bool = False
    version: str | None = None
    source_commit: str | None = None


@dataclass
class ATTACKMapping:
    """One evidence-based mapping to an ATT&CK technique."""

    technique_id: str
    technique_name: str
    tactic: str | None
    domain: str
    confidence: MappingConfidence
    evidence_ids: list[str] = field(default_factory=list)
    mapping_rationale: str = ""
    mapping_rule_version: str = "1.0"
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "domain": self.domain,
            "confidence": self.confidence.value,
            "evidence_ids": self.evidence_ids,
            "mapping_rationale": self.mapping_rationale,
            "mapping_rule_version": self.mapping_rule_version,
            "limitations": self.limitations,
        }


@dataclass
class ATTACKDataset:
    """Pinned MITRE ATT&CK dataset."""

    domain: ATTACKDomain
    version: str
    import_timestamp: str = field(
        default_factory=lambda: __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ).isoformat()
    )
    source_commit: str | None = None
    source_url: str | None = None
    digest: str | None = None
    techniques: dict[str, ATTACKTechnique] = field(default_factory=dict)
    tactics: dict[str, str] = field(default_factory=dict)


class ATTACKDatasetLoader:
    """Loads MITRE ATT&CK dataset from STIX 2.1 files."""

    def __init__(self, domain: ATTACKDomain = ATTACKDomain.ENTERPRISE):
        self.domain = domain

    def load_from_stix(
        self,
        stix_bundle: dict[str, Any],
        version: str | None = None,
        source_commit: str | None = None,
        source_url: str | None = None,
    ) -> ATTACKDataset:
        """Load techniques from a STIX 2.1 ATT&CK bundle.

        Expects attack-pattern objects with external_references pointing to
        MITRE ATT&CK technique IDs (T####).
        """

        techniques: dict[str, ATTACKTechnique] = {}
        tactics: dict[str, str] = {}

        for obj in stix_bundle.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue

            # Extract technique ID from external_references.
            technique_id = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    technique_id = ref.get("external_id")
                    break

            if not technique_id:
                continue

            # Kill-chain phases map to tactics.
            kill_chain = obj.get("kill_chain_phases", [])
            tactic = kill_chain[0].get("phase_name") if kill_chain else None

            # Platforms.
            platforms = obj.get("x_mitre_platforms", [])

            # Check deprecated/revoked.
            deprecated = obj.get("x_mitre_deprecated", False)
            revoked = obj.get("revoked", False)

            techniques[technique_id] = ATTACKTechnique(
                technique_id=technique_id,
                name=obj.get("name", "unknown"),
                domain=self.domain.value,
                tactic=tactic,
                description=obj.get("description"),
                platforms=platforms,
                deprecated=deprecated,
                revoked=revoked,
                version=obj.get("spec_version"),
                source_commit=source_commit,
            )

            if tactic:
                tactics[tactic] = tactic

        return ATTACKDataset(
            domain=self.domain,
            version=version or "unknown",
            source_commit=source_commit,
            source_url=source_url,
            techniques=techniques,
            tactics=tactics,
        )


class ATTACKMapper:
    """Maps evidence to MITRE ATT&CK techniques.

    Mappings are evidence-based: each mapping references specific evidence
    IDs and includes a rationale. Confidence levels reflect the strength of
    the static evidence — never confirmed execution unless telemetry exists.
    """

    def __init__(self, dataset: ATTACKDataset):
        self.dataset = dataset
        self.domain = dataset.domain
        self._mappings: list[ATTACKMapping] = []

    def map_evidence(
        self,
        evidence_id: str,
        evidence_description: str,
        technique_hints: list[str],
        confidence: MappingConfidence = MappingConfidence.WEAK_CONTEXTUAL,
        rationale: str | None = None,
        limitations: list[str] | None = None,
    ) -> list[ATTACKMapping]:
        """Map one evidence item to candidate ATT&CK techniques.

        ``technique_hints`` are candidate technique IDs derived from the
        evidence. Each hint is validated against the pinned dataset before
        creating a mapping.

        Does not create mappings for techniques not in the dataset, and does
        not create mappings based on keyword matching alone.
        """
        mappings: list[ATTACKMapping] = []

        for hint in technique_hints:
            technique = self.dataset.techniques.get(hint)
            if technique is None:
                continue  # technique not in pinned dataset
            if technique.revoked:
                continue  # revoked techniques are not mapped

            limitations_list = list(limitations or [])
            if technique.deprecated:
                limitations_list.append(
                    "deprecated technique in ATT&CK dataset; mapping retained for historical reference only"
                )

            mappings.append(
                ATTACKMapping(
                    technique_id=technique.technique_id,
                    technique_name=technique.name,
                    tactic=technique.tactic,
                    domain=technique.domain,
                    confidence=confidence,
                    evidence_ids=[evidence_id],
                    mapping_rationale=rationale or f"Evidence {evidence_description} suggests {technique.name}",
                    limitations=limitations or [
                        "static analysis only; execution not observed"
                    ],
                )
            )

        self._mappings.extend(mappings)
        return mappings

    def map_yara_match(
        self,
        evidence_id: str,
        rule_name: str,
        rule_category: str | None,
        technique_hints: list[str],
    ) -> list[ATTACKMapping]:
        """Map a YARA rule match to ATT&CK techniques.

        Rule category provides context but does not determine the technique.
        """
        rationale = f"YARA rule '{rule_name}' matched"
        if rule_category:
            rationale += f" (category: {rule_category})"
        limitations = [
            "YARA match indicates pattern similarity, not confirmed behavior",
            "static analysis only; execution not observed",
        ]
        return self.map_evidence(
            evidence_id=evidence_id,
            evidence_description=rule_name,
            technique_hints=technique_hints,
            confidence=MappingConfidence.MODERATE_STATIC,
            rationale=rationale,
            limitations=limitations,
        )

    def map_capa_capability(
        self,
        evidence_id: str,
        capa_rule: str,
        capa_namespace: str | None,
        mbc_references: list[str] | None,
        attck_references: list[str] | None,
        technique_hints: list[str],
    ) -> list[ATTACKMapping]:
        """Map a capa capability to ATT&CK techniques.

        capa's own ATT&CK references (if any) are the primary source of
        technique hints; MBC references provide additional context.
        """
        rationale = f"capa capability '{capa_rule}' matched"
        if capa_namespace:
            rationale += f" (namespace: {capa_namespace})"
        if mbc_references:
            rationale += f" (MBC: {', '.join(mbc_references)})"

        hints = list(technique_hints)
        if attck_references:
            hints.extend(attck_references)

        limitations = [
            "capa capability indicates software behavior, which may be legitimate",
            "static analysis only; execution not observed",
        ]
        return self.map_evidence(
            evidence_id=evidence_id,
            evidence_description=capa_rule,
            technique_hints=hints,
            confidence=MappingConfidence.STRONG_STATIC,
            rationale=rationale,
            limitations=limitations,
        )

    def get_mappings(self) -> list[ATTACKMapping]:
        return list(self._mappings)

    def get_mapping_for_technique(self, technique_id: str) -> ATTACKMapping | None:
        for m in self._mappings:
            if m.technique_id == technique_id:
                return m
        return None

    def get_techniques_by_tactic(self, tactic: str) -> list[ATTACKMapping]:
        return [m for m in self._mappings if m.tactic == tactic]


def generate_navigator_layer(
    mapper: ATTACKMapper,
    analysis_id: str,
    layer_name: str = "MalGuard ATT&CK Mapping",
) -> dict[str, Any]:
    """Generate a valid ATT&CK Navigator Layer JSON.

    The layer includes detected techniques with confidence, evidence IDs,
    and analysis references. The user can download this and open it in
    ATT&CK Navigator.
    """
    mappings = mapper.get_mappings()

    techniques = []
    for m in mappings:
        techniques.append(
            {
                "techniqueID": m.technique_id,
                "tactic": m.tactic,
                "score": 1,
                "color": "#ff6666",
                "comment": f"{m.mapping_rationale} (confidence: {m.confidence.value})",
                "enabled": True,
                "metadata": [
                    {
                        "name": "Confidence",
                        "value": m.confidence.value,
                    },
                    {
                        "name": "Evidence IDs",
                        "value": ", ".join(m.evidence_ids),
                    },
                ],
            }
        )

    layer = {
        "name": layer_name,
        "versions": {
            "layer": "4.5",
            "navigator": "4.5",
            "attack": mapper.dataset.version,
        },
        "domain": mapper.domain.value,
        "description": f"ATT&CK technique mapping for analysis {analysis_id}",
        "sorting": 0,
        "viewMode": 0,
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ff6666", "#4bbe44"],
            "minVal": 0,
            "maxVal": 100,
        },
        "legendItems": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
    }

    return layer


__all__ = [
    "ATTACKDomain",
    "MappingConfidence",
    "ATTACKTechnique",
    "ATTACKMapping",
    "ATTACKDataset",
    "ATTACKDatasetLoader",
    "ATTACKMapper",
    "generate_navigator_layer",
]
