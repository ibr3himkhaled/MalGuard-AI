"""MITRE ATT&CK technique mapping package for MalGuard Security Intelligence Layer.

Maps observed technical evidence to MITRE ATT&CK techniques using the official
MITRE ATT&CK STIX 2.1 dataset. Mappings are evidence-based: a technique is
only mapped when explicit evidence supports it — never from keyword matching
alone or ML score alone.

Provides:

* :class:`malguard.security_intelligence.attack.attack.ATTACKDataset` — pinned
  ATT&CK dataset with version and digest.
* :class:`malguard.security_intelligence.attack.attack.ATTACKDatasetLoader` —
  loads techniques from STIX 2.1 ATT&CK bundles.
* :class:`malguard.security_intelligence.attack.attack.ATTACKMapper` —
  evidence-based technique mapping with confidence levels.
* :func:`malguard.security_intelligence.attack.attack.generate_navigator_layer` —
  generates ATT&CK Navigator Layer JSON.
"""

from malguard.security_intelligence.attack.attack import (
    ATTACKDataset,
    ATTACKDatasetLoader,
    ATTACKDomain,
    ATTACKMapper,
    ATTACKMapping,
    ATTACKTechnique,
    MappingConfidence,
    generate_navigator_layer,
)
from malguard.security_intelligence.attack.coverage import (
    CoverageState,
    DetectorStatus,
    DetectorTechniqueMapping,
    YARA_RULE_TECHNIQUE_MAPPINGS,
    build_coverage_navigator_layer,
    build_coverage_report,
    build_detector_mappings,
    collect_observed_techniques,
)

__all__ = [
    "ATTACKDomain",
    "MappingConfidence",
    "ATTACKTechnique",
    "ATTACKMapping",
    "ATTACKDataset",
    "ATTACKDatasetLoader",
    "ATTACKMapper",
    "generate_navigator_layer",
    "CoverageState",
    "DetectorStatus",
    "DetectorTechniqueMapping",
    "YARA_RULE_TECHNIQUE_MAPPINGS",
    "build_detector_mappings",
    "collect_observed_techniques",
    "build_coverage_report",
    "build_coverage_navigator_layer",
]
