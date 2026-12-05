"""Mandiant capa integration package for MalGuard Security Intelligence Layer.

capa identifies capabilities present in supported executable files. It is an
independent analysis engine — not a replacement for the existing PE, ELF, or
.NET analyzers.

Provides:

* :class:`malguard.security_intelligence.capa.runner.CapaRunner` — runs capa
  in isolated mode on PE and ELF files only.
* :class:`malguard.security_intelligence.capa.runner.CapaResult` — structured
  capa result with matches.
* :class:`malguard.security_intelligence.capa.runner.CapaMatch` — one
  capability match with MBC/ATT&CK references.

capa runs only in static-analysis mode. Unsupported file formats return
``unsupported_input`` without attempting execution. Capability matches are
not automatically treated as malicious.
"""

from malguard.security_intelligence.capa.runner import (
    CapaMatch,
    CapaResult,
    CapaRunner,
    CapaStatus,
)

__all__ = [
    "CapaStatus",
    "CapaMatch",
    "CapaResult",
    "CapaRunner",
]
