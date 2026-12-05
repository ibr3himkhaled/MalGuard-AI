"""IOC (Indicator of Compromise) extraction package for MalGuard.

Provides:

* :class:`malguard.security_intelligence.ioc.models.IndicatorType` — supported
  IOC types.
* :class:`malguard.security_intelligence.ioc.models.IOC` — one normalized
  indicator with provenance.
* :class:`malguard.security_intelligence.ioc.models.ValidationStatus` — IOC
  validation status.
* :class:`malguard.security_intelligence.ioc.normalizer.IOCNormalizer` —
  domain/IP/URL/hash normalization + defanging.
* :class:`malguard.security_intelligence.ioc.validator.IOCValidator` — type
  validation.
* :class:`malguard.security_intelligence.ioc.extractor.IOCExtractor` —
  bounded IOC extraction from file bytes and analyzer results.
* :func:`malguard.security_intelligence.ioc.normalizer.deduplicate_iocs` —
  deduplicate by (type, normalized value).
"""

from malguard.security_intelligence.ioc.extractor import ExtractionSource, IOCExtractor
from malguard.security_intelligence.ioc.models import IOC, IndicatorType, ValidationStatus
from malguard.security_intelligence.ioc.normalizer import IOCNormalizer, deduplicate_iocs
from malguard.security_intelligence.ioc.validator import IOCValidator

__all__ = [
    "IndicatorType",
    "IOC",
    "ValidationStatus",
    "IOCNormalizer",
    "IOCValidator",
    "IOCExtractor",
    "ExtractionSource",
    "deduplicate_iocs",
]
