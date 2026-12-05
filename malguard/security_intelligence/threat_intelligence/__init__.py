"""MISP threat intelligence package for MalGuard Security Intelligence Layer.

Provides optional, read-only MISP integration:

* :class:`malguard.security_intelligence.threat_intelligence.misp.MISPConfig` —
  configuration from environment variables.
* :class:`malguard.security_intelligence.threat_intelligence.misp.MISPClient` —
  PyMISP/HTTP MISP client adapter (read-only).
* :class:`malguard.security_intelligence.threat_intelligence.misp.MISPService` —
  high-level service with TTL caching and warning-list checks.
* :class:`malguard.security_intelligence.threat_intelligence.misp.MISPResult` —
  structured lookup result with provenance.
* :class:`malguard.security_intelligence.threat_intelligence.misp.CircuitBreaker` —
  failure-based circuit breaker.

All operations are read-only. MalGuard never uploads files or publishes
events to MISP. Offline-first: lookups succeed from cache even when MISP
is unreachable, and MISP unavailability is never interpreted as a clean
result.
"""

from malguard.security_intelligence.threat_intelligence.misp import (
    CircuitBreaker,
    MISPAttribute,
    MISPConfig,
    MISPResult,
    MISPService,
    MISPStatus,
)

__all__ = [
    "MISPStatus",
    "MISPConfig",
    "MISPAttribute",
    "MISPResult",
    "CircuitBreaker",
    "MISPService",
]
