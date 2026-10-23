"""Execution-identity contract (M15 WS-A).

One small, read-only vocabulary for the identity of an execution attempt, so
every consumer that touches an execution identifier answers the same questions
the same way instead of inventing its own coercion rules.

**Identity model of this architecture (M15 WS-A decisions, verified against
the code):**

* The durable analysis identifier (``Analysis.external_id``) is minted once at
  API ingress (``malguard.api.routes.analyze._accept_upload``) before the job
  row, the task or the executor exists.
* The store's transition table makes terminal states immutable and refuses a
  second row for the same id, and startup recovery closes unfinished rows as
  ``failed``/``interrupted`` rather than resuming them. One id therefore spans
  exactly **one** execution attempt; a retry is a *new* upload and a new id.
  The durable analysis identity and the per-attempt execution identity are
  the same string by architecture, not by policy.
* Evidence carries that identity where its contract can bind it: the decision
  trace and the evidence envelope embed ``analysis_id`` verbatim. The M10
  structural and extraction records predate identity binding and never embed
  it -- their attribution rests on the transport that delivered them (the
  verified worker frame echo, M15 WS-B), not on a field inside them.

**Four observations about a record's identity, and the exact states:**

* ``valid``    -- a well-formed identifier string.
* ``missing``  -- the record carries no identity. For records whose contract
  includes one this means "lost or never written", and the caller decides
  between a legacy-compatible reading and a violation.
* ``invalid``  -- something is there but it is not an identifier: wrong type,
  empty, oversized or containing control characters. It must never be
  silently normalized into a different identity.
* ``legacy_identity_unavailable`` -- a record whose *producer contract
  predates identity binding* (M10 structural/extraction): no embedded
  identity can exist for it, and absence is not evidence of tampering.

**Bounds.** Identifiers are strings of at most ``MAX_EXECUTION_ID_LENGTH``
characters, mirroring the durable column (``String(64)``). A longer value can
only come from corruption or an injection attempt; it is rejected here rather
than truncated in one place and accepted in another. Validation is O(n) in the
identifier length only -- it never copies, parses or scans the records it is
asked about.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: Upper bound for an execution identifier, mirroring the durable
#: ``analyses.external_id`` column (``String(64)``). Not a new independent
#: limit: it is the limit the persistence layer already enforces.
MAX_EXECUTION_ID_LENGTH = 64

#: A record produced under the current identity contract must carry exactly
#: this shape, whether or not it also carries a value:
#: a string, non-empty, no longer than :data:`MAX_EXECUTION_ID_LENGTH`, with
#: no control characters. Anything else is ``invalid``, not "best effort".
VALID = "valid"
MISSING = "missing"
INVALID = "invalid"
#: For producer contracts that predate identity binding (M10 structural and
#: extraction records): no embedded identity can exist, and that absence is
#: the documented, compatible state -- not tampering evidence.
LEGACY_UNAVAILABLE = "legacy_identity_unavailable"


@dataclass(frozen=True)
class IdentityAssessment:
    """What one identity value looks like to this contract."""

    state: str  # VALID | MISSING | INVALID | LEGACY_UNAVAILABLE
    #: Bounded, non-sensitive description: type and length shapes only.
    #: An identifier's *value* is deliberately never echoed back, so a
    #: diagnostic detail cannot leak one identity into another record's logs.
    detail: str


def execution_identity_state(value: Any) -> IdentityAssessment:
    """Classify one value that claims to be an execution identifier.

    Never raises, never mutates, never normalizes: the assessment states what
    the value is, and every caller (checker, de-serializer, store helper)
    reacts to the *state* instead of guessing what the value might have meant.
    """
    if value is None:
        return IdentityAssessment(
            MISSING,
            "no execution identity recorded",
        )
    if not isinstance(value, str):
        return IdentityAssessment(
            INVALID,
            f"identity type is {type(value).__name__}, expected a string",
        )
    if not value or not value.strip():
        return IdentityAssessment(
            INVALID,
            "identity is an empty string",
        )
    if len(value) > MAX_EXECUTION_ID_LENGTH:
        return IdentityAssessment(
            INVALID,
            f"identity length {len(value)} exceeds the "
            f"{MAX_EXECUTION_ID_LENGTH}-character bound",
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return IdentityAssessment(
            INVALID,
            "identity contains control characters",
        )
    return IdentityAssessment(VALID, f"string of length {len(value)}")


def is_valid_execution_identity(value: Any) -> bool:
    """``True`` exactly when ``execution_identity_state`` says ``valid``."""
    return execution_identity_state(value).state == VALID
