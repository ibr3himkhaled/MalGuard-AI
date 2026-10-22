"""Shared structural-validation contract (M10).

Five states, deliberately not five words for the same thing:

* ``NOT_CHECKED``   -- the validator never ran (no format validator exists for
  the detected type, or validation was skipped). Must carry zero checks.
* ``VALIDATED``     -- every check the validator defines ran and passed. The
  only state downstream stages may treat as structurally verified.
* ``INVALID``       -- at least one check failed with recorded evidence.
  Says nothing about maliciousness.
* ``INDETERMINATE`` -- validation started but could not complete honestly
  (parser exception, unreadable region). Never silently reused as either
  valid or invalid.
* ``UNSUPPORTED``   -- the parser or feature a validator requires is not
  available. Parser unavailability is never reported as invalid input.

The contract is enforced, not convention: :meth:`StructuralValidationResult.
__post_init__` refuses to construct states that violate the meanings above,
so a signature-only detection can never be represented as a validated
structure and an incomplete check run can never claim VALIDATED.

This type carries *structural* evidence only. It deliberately holds no
feature values, no verdict, and no risk interpretation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

#: Version of this contract itself. Bump when the meaning of a status or an
#: invariant changes, so anything that crossed a process boundary can tell.
CONTRACT_VERSION = "1.0.0"

#: Bounded length for any single evidence/reason string. Structured evidence
#: is meant to be inspectable, not a dump of raw file bytes.
MAX_EVIDENCE_LENGTH = 400


class StructuralStatus(str, Enum):
    """Structural validation states. See module docstring for exact meanings."""

    NOT_CHECKED = "not_checked"
    VALIDATED = "validated"
    INVALID = "invalid"
    INDETERMINATE = "indeterminate"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class CheckOutcome:
    """One named check and its outcome.

    ``evidence`` describes *why* in bounded prose (never raw file contents).
    A failed check must explain itself; a passed check may also carry a
    supporting note (e.g. "encrypted document, password required").
    """

    name: str
    passed: bool
    evidence: str = ""

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise ValueError("check name must be a non-empty string")
        evidence = self.evidence
        if self.passed is False and not evidence.strip():
            raise ValueError(
                f"failed check {self.name!r} must record why it failed"
            )
        if len(evidence) > MAX_EVIDENCE_LENGTH:
            raise ValueError(
                f"evidence for check {self.name!r} exceeds the "
                f"{MAX_EVIDENCE_LENGTH}-character bound"
            )

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "evidence": self.evidence}


@dataclass
class StructuralValidationResult:
    """Outcome of running one format's structural validator.

    Invariants (enforced in :meth:`__post_init__`):

    1. ``INVALID`` requires at least one failed check with evidence, so
       invalidity is always a *demonstrated* claim, never a vibes-based one.
    2. ``VALIDATED`` requires the check run to have completed and at least one
       passing check; a ``VALIDATED`` result may not carry a failed check
       (validators must encode soft observations as evidence on a passing
       check instead).
    3. Validation derived from **signature-only detection**
       (:attr:`signature_only_detection`) can never be ``VALIDATED``.
    4. An incomplete run can never be ``VALIDATED``.
    5. ``INDETERMINATE`` and ``UNSUPPORTED`` state *why* in :attr:`reason`.
    6. ``NOT_CHECKED`` carries no checks -- absence of validation is not
       evidence about the file.
    """

    file_type: str
    status: StructuralStatus
    validator: str
    parser_available: bool = True
    #: True only when format confidence came from a magic-signature match
    #: without any structural confirmation being part of this result.
    signature_only_detection: bool = False
    #: Why the run could not complete, is unavailable, or was skipped.
    reason: str | None = None
    #: False when the validator stopped early (unexpected condition) and is
    #: honestly reporting a partial run rather than a complete one.
    complete: bool = True
    checks: tuple[CheckOutcome, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if isinstance(self.status, str):
            object.__setattr__(self, "status", StructuralStatus(self.status))
        if not self.file_type or not self.file_type.strip():
            raise ValueError("file_type must be a non-empty string")
        if not self.validator or not self.validator.strip():
            raise ValueError("validator identity must be recorded")

        failed = [c for c in self.checks if not c.passed]
        passed = [c for c in self.checks if c.passed]

        if self.status is StructuralStatus.NOT_CHECKED and self.checks:
            raise ValueError(
                "NOT_CHECKED must not carry checks; running a validator makes "
                "it checked"
            )
        if self.status is StructuralStatus.VALIDATED:
            if failed:
                raise ValueError(
                    "VALIDATED may not carry failed checks: "
                    + ", ".join(c.name for c in failed)
                )
            if not self.complete:
                raise ValueError("an incomplete validation cannot claim VALIDATED")
            if self.signature_only_detection:
                raise ValueError(
                    "signature-only detection cannot be reported as VALIDATED"
                )
            if not passed:
                raise ValueError(
                    "VALIDATED must record at least one passing check as evidence"
                )
        if self.status is StructuralStatus.INVALID and not failed:
            raise ValueError(
                "INVALID requires at least one failed check with evidence; use "
                "INDETERMINATE when no check could demonstrate failure"
            )
        if self.status in (StructuralStatus.INDETERMINATE, StructuralStatus.UNSUPPORTED):
            if not self.reason or not self.reason.strip():
                raise ValueError(
                    f"{self.status.value} results must state the reason"
                )
            if self.status is StructuralStatus.UNSUPPORTED and self.parser_available:
                raise ValueError(
                    "UNSUPPORTED requires parser_available=False; a result with "
                    "a working parser that ran is not unsupported"
                )
        if self.reason and len(self.reason) > MAX_EVIDENCE_LENGTH:
            raise ValueError(
                f"reason exceeds the {MAX_EVIDENCE_LENGTH}-character bound"
            )

    # -- derived properties ------------------------------------------------

    @property
    def downstream_eligible(self) -> bool:
        """Whether downstream stages may treat the file as structurally verified.

        Only ``VALIDATED`` qualifies. This is *informational* for now: the
        production pipeline does not branch on it (the refusal-gate activation
        decision remains intentionally outstanding -- see
        ``malguard.validation.gate_policy`` for the dry-run evaluation).
        """
        return self.status is StructuralStatus.VALIDATED

    @property
    def passed_checks(self) -> tuple[str, ...]:
        return tuple(c.name for c in self.checks if c.passed)

    @property
    def failed_checks(self) -> tuple[str, ...]:
        return tuple(c.name for c in self.checks if not c.passed)

    @property
    def is_complete(self) -> bool:
        """Whether every check the validator defines actually ran."""
        return self.complete

    # -- serialization helpers --------------------------------------------

    def as_dict(self) -> dict[str, Any]:
        """Persistable form: structural evidence only, never feature values
        or file bytes. Safe to cross the worker->pool frame boundary and to
        store alongside an analysis record.
        """
        return {
            "contract_version": CONTRACT_VERSION,
            "file_type": self.file_type,
            "status": self.status.value,
            "validator": self.validator,
            "parser_available": self.parser_available,
            "signature_only_detection": self.signature_only_detection,
            "reason": self.reason,
            "complete": self.complete,
            "downstream_eligible": self.downstream_eligible,
            "checks": [c.as_dict() for c in self.checks],
        }

    @classmethod
    def from_dict(cls, data: Any) -> StructuralValidationResult | None:
        """Rebuild a result from :meth:`as_dict` output.

        Returns ``None`` for absent/malformed input (distinction preserved,
        never fabricated into a synthetic NOT_CHECKED).
        """
        if not isinstance(data, dict):
            return None
        try:
            checks = tuple(
                CheckOutcome(
                    name=str(c["name"]),
                    passed=bool(c["passed"]),
                    evidence=str(c.get("evidence", "")),
                )
                for c in data.get("checks", [])
                if isinstance(c, dict) and "name" in c and "passed" in c
            )
            return cls(
                file_type=str(data["file_type"]),
                status=StructuralStatus(str(data["status"])),
                validator=str(data.get("validator", "unknown")),
                parser_available=bool(data.get("parser_available", True)),
                signature_only_detection=bool(
                    data.get("signature_only_detection", False)
                ),
                reason=data.get("reason"),
                complete=bool(data.get("complete", True)),
                checks=checks,
            )
        except (KeyError, TypeError, ValueError):
            return None


def not_checked(file_type: str, validator: str, reason: str) -> StructuralValidationResult:
    """Explicit NOT_CHECKED result, e.g. when no validator covers the format."""
    return StructuralValidationResult(
        file_type=file_type,
        status=StructuralStatus.NOT_CHECKED,
        validator=validator,
        complete=False,
        reason=reason,
    )
