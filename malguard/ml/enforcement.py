"""The one effective enforcement decision for a model artifact.

A sidecar can *configure* enforcement, but configuration is not approval. An
experimental or provisional artifact may declare ``full_enforcement`` and
``is_active: true``; neither fact licenses a terminal verdict. Enforcement is
therefore a derived decision with an explicit reason, kept apart from the
configured mode so the API and the report can show both:

* ``configured_mode`` -- what the sidecar asked for;
* ``effective_mode`` -- what this deployment may actually enforce;
* ``enforceable`` -- whether a prediction may become the system verdict;
* ``reason`` -- why the answer is what it is.

Fail-closed rules, in order:

* an unknown/contradictory mode is report-only;
* ``report_only: true`` always wins;
* an inactive model is report-only;
* an experimental or provisional artifact is report-only unless it carries
  explicit enforcement approval;
* ``is_active: true``, ``report_only: null`` and ``activation.eligible`` are
  **not** approval and are never read as such.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Mapping

if TYPE_CHECKING:  # pragma: no cover - typing only
    from malguard.common.types import MLResult

__all__ = [
    "AMBIGUOUS_REGISTRY_IDENTITY",
    "EnforcementDecision",
    "EnforcementPolicyError",
    "apply_decision",
    "decide_enforcement",
    "explicit_approval",
    "reconcile_registry_identity",
]

FULL = "full_enforcement"
REPORT_ONLY = "report_only"
#: Reason prefix used when one name/version is declared twice with contradictory
#: governance. Kept stable so the API, report and tests can match on it.
AMBIGUOUS_REGISTRY_IDENTITY = "registry_identity_ambiguous"
_KNOWN_MODES = frozenset({FULL, REPORT_ONLY, "shadow", "disabled", "inactive"})
_REPORT_ONLY_MODES = frozenset({"shadow", "disabled", "inactive"})


class EnforcementPolicyError(ValueError):
    """A sidecar's enforcement policy contradicts itself."""


@dataclass(frozen=True)
class EnforcementDecision:
    configured_mode: str
    effective_mode: str
    enforceable: bool
    reason: str
    experimental: bool = False
    evidence_class: str = ""
    approved: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "configured_enforcement_mode": self.configured_mode,
            "effective_enforcement_mode": self.effective_mode,
            "enforcement_eligible": self.enforceable,
            "enforcement_reason": self.reason,
            "experimental": self.experimental,
        }


def _experimental(meta: Mapping[str, Any]) -> bool:
    value = meta.get("experimental")
    candidate = meta.get("experimental_candidate")
    if value is not None and candidate is not None and bool(value) != bool(candidate):
        raise EnforcementPolicyError(
            f"conflicting experimental metadata: experimental={value!r}, "
            f"experimental_candidate={candidate!r}"
        )
    return bool(value if value is not None else candidate)


def explicit_approval(meta: Mapping[str, Any]) -> bool:
    """Whether the artifact carries an explicit enforcement approval.

    Only a dedicated boolean counts. Activation eligibility, an active flag or
    an absent ``report_only`` are deployment facts, not approval.
    """
    if meta.get("enforcement_approved") is True:
        return True
    activation = meta.get("activation")
    if isinstance(activation, Mapping) and activation.get("approved_for_enforcement") is True:
        return True
    policy = meta.get("activation_policy")
    if isinstance(policy, Mapping) and policy.get("approved_for_enforcement") is True:
        return True
    return False


def _configured_mode(meta: Mapping[str, Any]) -> str:
    policy = meta.get("activation_policy")
    if isinstance(policy, Mapping) and policy.get("mode"):
        mode = str(policy["mode"])
        return mode if mode in _KNOWN_MODES else mode
    if meta.get("report_only") is True:
        return REPORT_ONLY
    return FULL


def apply_decision(result: MLResult, decision: EnforcementDecision) -> MLResult:
    """Copy one effective decision onto an inference result.

    The prediction and probability are never touched: only the governance
    facts change. Marking ``governance_applied`` lets callers skip a second,
    metadata-less decision for a result that already carries one.
    """
    result.configured_enforcement_mode = decision.configured_mode
    result.effective_enforcement_mode = decision.effective_mode
    result.enforcement_eligible = decision.enforceable
    result.enforcement_reason = decision.reason
    result.experimental = decision.experimental
    result.governance_applied = True
    # Report-only serving must not leave ``report_only`` false beside an
    # advisory status. The model's answer is preserved as the shadow class so
    # the stored prediction can stay a non-enforcing placeholder.
    if (
        not decision.enforceable
        or decision.effective_mode == REPORT_ONLY
        or decision.effective_mode in _REPORT_ONLY_MODES
    ):
        result.report_only = True
        if result.shadow_prediction is None:
            result.shadow_prediction = result.prediction
    return result


def _governance_signature(decision: EnforcementDecision) -> tuple[Any, ...]:
    """The governance facts two records for one identity must agree on."""
    return (
        decision.configured_mode,
        decision.effective_mode,
        decision.enforceable,
        decision.experimental,
        decision.approved,
        decision.evidence_class,
    )


def reconcile_registry_identity(
    name: str,
    version: str,
    decisions: Sequence[EnforcementDecision],
) -> EnforcementDecision | None:
    """One decision for an identity that may exist in both registries.

    ``None`` means the records carry equivalent governance metadata, so the
    caller's deterministic production-first resolution still stands. Any
    disagreement about maturity, configured/effective mode, approval or
    enforcement eligibility makes the identity ambiguous, and the answer comes
    from :func:`decide_enforcement` so the fail-closed policy stays in one place.
    """
    if len({_governance_signature(decision) for decision in decisions}) <= 1:
        return None
    label = f"{name} v{version}".strip()
    return decide_enforcement(
        {
            "report_only": True,
            "experimental": any(decision.experimental for decision in decisions),
        },
        is_active=False,
        identity_ambiguous=label,
    )


def decide_enforcement(
    meta: Mapping[str, Any],
    *,
    evidence_class: str | None = None,
    is_active: bool | None = None,
    comparison_status: str | None = None,
    identity_ambiguous: str | None = None,
) -> EnforcementDecision:
    """The one effective enforcement decision for a model sidecar.

    The maturity gate applies to every format. A globally experimental marker
    on a dedicated pipeline is still a maturity statement: that pipeline's
    predictions are advisory until an explicit approval is recorded.

    ``identity_ambiguous`` names a model whose production and experimental
    records disagree about governance. Such an identity is report-only whatever
    either record individually claims, because there is no single artifact whose
    approval could be enforced.
    """
    experimental = _experimental(meta)
    approved = explicit_approval(meta)
    reported_only = meta.get("report_only") is True
    active = bool(meta.get("is_active")) if is_active is None else bool(is_active)

    prov = meta.get("provenance")
    prov = prov if isinstance(prov, Mapping) else {}
    evidence = (
        evidence_class
        or prov.get("worst_evidence_class")
        or meta.get("evidence_class")
        or ""
    )
    evidence = str(evidence).lower()

    configured = _configured_mode(meta)
    configured_lower = configured.lower()

    def report(reason: str, mode: str = REPORT_ONLY) -> EnforcementDecision:
        return EnforcementDecision(
            configured_mode=configured,
            effective_mode=mode,
            enforceable=mode == FULL,
            reason=reason,
            experimental=experimental,
            evidence_class=evidence,
            approved=approved,
        )

    if configured_lower not in _KNOWN_MODES:
        return report(
            f"unknown configured enforcement mode {configured!r}; failing closed"
        )

    if identity_ambiguous:
        return report(
            f"{AMBIGUOUS_REGISTRY_IDENTITY}: {identity_ambiguous} is declared with "
            "conflicting governance metadata in the production and experimental "
            "registries; the identity is ambiguous and predictions are advisory"
        )

    if reported_only:
        if configured_lower == FULL:
            return report(
                "contradictory policy: report_only=true with "
                "activation_policy.mode=full_enforcement; report_only wins"
            )
        return report("model is declared report_only")

    if configured_lower in _REPORT_ONLY_MODES:
        return report(f"configured enforcement mode is {configured!r}")

    if not active:
        return report("model is not active; inactive models are report-only")

    metadata_present = (
        "experimental" in meta
        or "experimental_candidate" in meta
        or "evidence_class" in meta
        or bool(prov.get("worst_evidence_class"))
        or approved
    )
    if not metadata_present:
        return report(
            "model carries no governance metadata and no explicit approval; "
            "failing closed"
        )

    if approved:
        reason = "explicit enforcement approval recorded"
        if comparison_status and comparison_status != "comparable":
            reason += (
                f"; route comparison is {comparison_status!r}, so the approval is "
                "for deployment rather than for a proven performance win"
            )
        return report(reason, mode=FULL)

    if experimental:
        return report(
            "model is experimental and carries no explicit enforcement approval; "
            "predictions are advisory, not a system verdict"
        )

    if evidence in {"provisional", "insufficient_evidence", "c", "d", "unprovenanced"}:
        return report(
            f"model evidence is {evidence or 'unrecorded'} and carries no explicit "
            "enforcement approval; predictions are advisory"
        )

    if configured_lower != FULL:
        return report(f"configured enforcement mode is {configured!r}")

    reason = "active, non-experimental model with recorded enforcement configuration"
    if comparison_status and comparison_status != "comparable":
        reason += f"; route comparison is {comparison_status!r}"
    return report(reason, mode=FULL)
