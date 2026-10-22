"""Dry-run structural gate policy (M10 WS-F).

A **pure, deterministic** evaluation of what a structural-refusal gate at the
pre-inference boundary *would* decide, given validation evidence and the
feature-schema acceptance report. It exists to make the M9.2
fabricated-vector boundary reason about two independent things -- structural
evidence and vector shape -- without touching production behavior.

This is deliberately NOT wired into the production pipeline. The refusal-gate
activation decision is explicitly outstanding
(``docs/evaluation/REFUSAL_GATE_DECISION_MEMO.md``): no production refusal
policy may change without the authorized-evidence prerequisites recorded
there. Nothing in :mod:`malguard.execution` imports or consumes this module.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from malguard.validation.result import StructuralStatus

#: Dry-run outcomes. ``allow`` is what the gate would hand through;
#: ``would_refuse`` names the reason it would refuse; ``not_evaluable`` means
#: the gate has no evidence to reason about and, critically, does NOT assume
#: refusal OR validity.
ACTION_ALLOW = "allow"
ACTION_WOULD_REFUSE = "would_refuse"
ACTION_NOT_EVALUABLE = "not_evaluable"

#: File types whose fabricated-vector risk motivated the M9.2 memo. KEPT FOR
#: DOCUMENTATION ONLY -- no production code branches on this; the dry run
#: still reports not_evaluable rather than refusing unvalidated types.
FABRICATED_VECTOR_RISK_TYPES = ("pdf", "apk")


@dataclass(frozen=True)
class GateDecision:
    """One deterministic dry-run evaluation outcome."""

    action: str
    reason: str
    file_type: str
    validation_status: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "reason": self.reason,
            "file_type": self.file_type,
            "validation_status": self.validation_status,
            "dry_run": True,
        }


def evaluate_structural_gate(
    validation: Any | None,
    *,
    schema_accepted: bool,
    file_type: str,
) -> GateDecision:
    """Evaluate the hypothetical gate. Deterministic; never side-effecting.

    ``validation`` is a
    :class:`~malguard.validation.result.StructuralValidationResult` or
    ``None``. ``schema_accepted`` is the feature-schema acceptance outcome for
    the produced vector (``True`` in the M9.2 fabricated case).
    """
    if validation is None:
        return GateDecision(
            action=ACTION_NOT_EVALUABLE,
            reason="no structural validation evidence exists for this run",
            file_type=file_type,
            validation_status=None,
        )
    status = (
        validation.status
        if isinstance(validation.status, StructuralStatus)
        else StructuralStatus(validation.status)
    )
    ref = f"{validation.file_type}:{status.value}"
    if status is StructuralStatus.VALIDATED:
        if schema_accepted:
            return GateDecision(
                action=ACTION_ALLOW,
                reason=f"{ref} and the feature schema accepted the vector",
                file_type=file_type,
                validation_status=status.value,
            )
        return GateDecision(
            action=ACTION_WOULD_REFUSE,
            reason=f"{ref} but the feature schema did not accept the vector",
            file_type=file_type,
            validation_status=status.value,
        )
    if status is StructuralStatus.INVALID:
        failed = ", ".join(validation.failed_checks[:6]) if validation.failed_checks else ""
        return GateDecision(
            action=ACTION_WOULD_REFUSE,
            reason=f"{ref}: failed checks {failed}".rstrip(": "),
            file_type=file_type,
            validation_status=status.value,
        )
    if status is StructuralStatus.INDETERMINATE:
        return GateDecision(
            action=ACTION_WOULD_REFUSE,
            reason=f"{ref}: {validation.reason or 'validation could not complete'}",
            file_type=file_type,
            validation_status=status.value,
        )
    if status is StructuralStatus.UNSUPPORTED:
        return GateDecision(
            action=ACTION_NOT_EVALUABLE,
            reason=f"{ref}: the required parser is unavailable",
            file_type=file_type,
            validation_status=status.value,
        )
    # NOT_CHECKED: no validation was performed. Nothing here may invent
    # either a refusal or a pass.
    return GateDecision(
        action=ACTION_NOT_EVALUABLE,
        reason=f"{ref}: no structural validator ran for this type",
        file_type=file_type,
        validation_status=status.value,
    )
