"""STIX 2.1 import/export package for MalGuard Security Intelligence Layer.

STIX is a structured format for representing and exchanging threat
information. It is NOT a detection engine — MalGuard never creates a Malware
object simply because an ML model assigned a high score.

Provides:

* :class:`malguard.security_intelligence.stix.stix.STIXBuilder` — builds
  STIX 2.1 Bundles from analysis results.
* :class:`malguard.security_intelligence.stix.stix.STIXValidator` — validates
  incoming STIX Bundles and sanitizes exports.
* Factory functions: :func:`make_file_sco`, :func:`make_indicator`,
  :func:`make_observed_data`, :func:`make_malware`, :func:`make_report`,
  :func:`make_note`, :func:`make_relationship`, :func:`make_ipv4_sco`,
  :func:`make_ipv6_sco`, :func:`make_domain_sco`, :func:`make_url_sco`,
  :func:`make_identity`.
* :data:`malguard.security_intelligence.stix.stix.TLP_MARKINGS` — TLP marking
  definition IDs.
"""

from malguard.security_intelligence.stix.stix import (
    STIX_VERSION,
    TLP_MARKINGS,
    STIXBuilder,
    STIXImportResult,
    STIXValidator,
    make_domain_sco,
    make_file_sco,
    make_identity,
    make_indicator,
    make_ipv4_sco,
    make_ipv6_sco,
    make_malware,
    make_note,
    make_observed_data,
    make_relationship,
    make_report,
    make_url_sco,
)

__all__ = [
    "STIX_VERSION",
    "TLP_MARKINGS",
    "STIXBuilder",
    "STIXValidator",
    "STIXImportResult",
    "make_identity",
    "make_file_sco",
    "make_ipv4_sco",
    "make_ipv6_sco",
    "make_domain_sco",
    "make_url_sco",
    "make_relationship",
    "make_indicator",
    "make_observed_data",
    "make_malware",
    "make_report",
    "make_note",
]
