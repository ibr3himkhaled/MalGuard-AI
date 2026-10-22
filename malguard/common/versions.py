"""Contract-version gates for serialized evidence (M14 WS-F).

Every evidence contract in this project declares its own version in the
serialized payload (``envelope_version``, ``evidence_version``,
``trace_version``, ``diagnostics_version``, ``consistency_version``). Until
M14 a reader accepted *any* version string and, worse, some readers
overwrote it with the current one -- so a record produced by a contract
this build does not know could be read as if it had been produced by this
build. That is the "silently reinterpret invalid evidence as trustworthy
evidence" failure mode the milestone forbids.

The rule implemented here is deliberately narrow:

* a payload that declares **no** version is accepted -- that is a legacy
  record from before the field existed, and refusing it would break
  legitimate history;
* a payload that declares the **expected** version is accepted;
* a payload that declares **any other** version is refused by the reader,
  so the record degrades to "not readable" instead of being read with the
  wrong contract's semantics.

Refusing is safe by construction: every reader of these contracts already
treats ``None`` as "not recorded" and reports it as such (the consistency
checker emits ``trace_unreadable`` / ``evidence_unreadable`` warnings), so
an unsupported version degrades the observability surface and never the
analysis outcome.
"""

from __future__ import annotations

from typing import Any

__all__ = ["version_supported"]


def version_supported(data: Any, key: str, expected: str) -> bool:
    """Whether ``data`` may be read under the ``expected`` contract version.

    ``True`` for a payload that declares no version at all (a legacy
    record) and for one that declares exactly ``expected``; ``False`` for
    any other declared version, and for a payload that is not a mapping.
    """
    if not isinstance(data, dict):
        return False
    declared = data.get(key)
    if declared is None:
        return True
    return str(declared) == expected
