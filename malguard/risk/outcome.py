"""The system detection outcome, decided from evidence rather than ML policy.

Enforcement answers a different question from detection. ``decide_enforcement``
and ``apply_decision`` say whether a model's prediction may *act* on the file;
they do not decide what the analysis concluded. Before this module the two were
fused: ``AnalysisResult.verdict`` returned ``inconclusive`` whenever the model
was not enforcement-eligible, so a report-only candidate turned a measured
static assessment into "no verdict".

The outcome here is a function of the recorded evidence only:

* a terminal model answer is used when that model is eligible for enforcement;
* authoritative evidence (a named signature match, confirmed telemetry) can
  confirm malicious without any model at all;
* otherwise the static risk level decides between low risk and "review", and a
  high score on its own never becomes a malicious confirmation.

An advisory prediction is shown on the result but never decides the outcome in
either direction: it cannot raise low risk to suspicious, cannot reduce a
suspicious assessment, and cannot confirm malicious or benign.

The level thresholds are the risk engine's, not new ones. Nothing here changes
the risk score, a model threshold, or an enforcement decision.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

#: Outcomes a user can be shown. ``malicious`` and ``benign`` are terminal
#: conclusions; ``suspicious`` and ``low_risk`` are explicit non-terminal
#: assessments; ``inconclusive`` and ``failed`` mean no outcome exists.
MALICIOUS = "malicious"
BENIGN = "benign"
SUSPICIOUS = "suspicious"
LOW_RISK = "low_risk"
INCONCLUSIVE = "inconclusive"
FAILED = "failed"

#: The four values the pre-existing ``analyses.verdict`` CHECK constraint
#: accepts. New outcomes are stored in ``analyses.system_outcome``; the legacy
#: column keeps one of these so old readers and the constraint stay valid.
LEGACY_VERDICTS = frozenset({MALICIOUS, BENIGN, INCONCLUSIVE, FAILED})

KNOWN_OUTCOMES = frozenset(
    {MALICIOUS, BENIGN, SUSPICIOUS, LOW_RISK, INCONCLUSIVE, FAILED}
)

_SUSPICIOUS_LEVELS = frozenset({"medium", "high", "critical"})
_SEVERE = frozenset({"high", "critical"})
_AUTHORITATIVE_CONFIDENCE = frozenset({"confirmed", "strong_static"})


@dataclass(frozen=True)
class SystemOutcome:
    """One outcome plus the evidence that decided it."""

    outcome: str
    reason: str
    findings: tuple[str, ...] = ()
    #: ``"static_only"`` when the outcome was decided from static evidence
    #: because this build has no model for the input's language. ``None`` for
    #: every outcome a model or the ordinary rules decided. The result page
    #: shows it, so a static-only verdict cannot be mistaken for a model verdict.
    basis: str | None = None


def stored_verdict_for(outcome: str) -> str:
    """Map an outcome onto the values the legacy verdict column allows.

    ``suspicious`` and ``low_risk`` are conclusions, but neither asserts that
    the file is malicious or clean. The legacy column has no value for that
    state, so it stores ``inconclusive`` and the exact outcome travels in
    ``system_outcome``.
    """
    if outcome in LEGACY_VERDICTS:
        return outcome
    return INCONCLUSIVE


def _field(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def _enum_value(value: Any) -> Any:
    return getattr(value, "value", value)


def _is_yara_finding(source: Any, finding_type: Any) -> bool:
    return source == "yara_engine" or finding_type == "yara_match"


def _authoritative_finding(item: Any) -> str | None:
    """Name the evidence that may confirm malware, or ``None``.

    A generic indicator (entropy, a bare import, an unsigned file) never
    qualifies. Either the confidence is ``confirmed``, or a trusted named
    signature matched the file's bytes with strong static confidence.
    MalGuard's own YARA heuristics are explicitly not vendor signatures and
    can never confirm malware on their own. Model output is never
    authoritative, even when it is copied into the evidence list: an advisory
    prediction must not become a malware confirmation through a derived
    finding.
    """
    engine = str(_field(item, "engine") or "")
    source = _enum_value(_field(item, "source"))
    finding_type = _field(item, "finding_type")
    tags = _field(item, "tags") or ()
    if engine == "ml_engine" or source == "ml_engine" or "model_opinion" in tags:
        return None

    confidence = _enum_value(_field(item, "confidence"))
    severity = _field(item, "severity")
    if confidence not in _AUTHORITATIVE_CONFIDENCE or severity not in _SEVERE:
        return None

    if _is_yara_finding(source, finding_type):
        # Imported lazily: this module is itself imported while
        # ``malguard.common.types`` is still initializing, and reaching into
        # the security-intelligence package at module import time would pull
        # ``risk_engine`` back through the partially built types module.
        from malguard.security_intelligence.yara.trust import get_trust_registry

        # Trust is a registry decision over the rule identity and its source
        # digest. The provenance tag is self-asserted display metadata and is
        # deliberately not consulted.
        if (
            get_trust_registry().trusted_provenance(
                _field(item, "matched_rule"),
                _field(item, "rule_source_sha256"),
            )
            is None
        ):
            return None
        if not _field(item, "matched_rule"):
            return None
    elif confidence == "strong_static" and not _field(item, "matched_rule"):
        # A severe static observation without a named signature is still an
        # indicator, not a confirmation.
        return None
    return str(
        _field(item, "description")
        or _field(item, "matched_rule")
        or _field(item, "finding_type")
        or "authoritative evidence"
    )


def _enforced(ml_result: Any) -> bool:
    return bool(
        ml_result is not None
        and ml_result.enforcement_eligible
        and not getattr(ml_result, "report_only", False)
    )


def _coverage_limited_outcome(
    *,
    gap: str,
    finding: str,
    reason: str,
    findings: tuple[str, ...],
    level: str,
    score_text: str,
    ml_result: Any,
) -> SystemOutcome:
    """Apply the coverage-gap policy shared by PDF content and PE population gaps.

    A gap never creates a malicious finding, but it can preserve one: an
    enforced malicious prediction and a suspicious static assessment survive.
    Everything else fails closed to inconclusive.
    """
    coverage_findings = (*findings, finding)
    if _enforced(ml_result) and ml_result.prediction == 1:
        return SystemOutcome(
            MALICIOUS,
            f"The enforced model predicted the malicious class; {gap}.",
            coverage_findings,
        )
    if level in _SUSPICIOUS_LEVELS:
        return SystemOutcome(
            SUSPICIOUS,
            f"{level.capitalize()} risk from static indicators (score {score_text}); "
            f"{gap}. Review is required.",
            coverage_findings,
        )
    return SystemOutcome(INCONCLUSIVE, reason, coverage_findings)


def determine_system_outcome(
    *,
    status: str,
    risk_result: Any,
    ml_result: Any,
    evidence: Iterable[Any] | None = None,
    content_gap: str | None = None,
    content_gap_finding: str = "Encrypted content not inspected",
    driver_coverage_gap: str | None = None,
    static_only_basis: str | None = None,
) -> SystemOutcome:
    """Decide the system outcome from recorded evidence.

    ``evidence`` is optional; it is the Security Intelligence evidence list.
    A caller that has none still gets a correct outcome from risk and ML.

    ``content_gap`` names content the analysis could not inspect (today: a
    PDF that declares encryption, whose strings and stream bodies are
    ciphertext). ``driver_coverage_gap`` names an input population the model
    was not validated on (a kernel-mode/native-subsystem PE). Either gap means
    a low static score is not evidence of cleanliness, so it can never yield
    ``low_risk`` or ``benign``; an existing suspicious assessment and a
    confirmed/enforced malicious result are preserved rather than downgraded.
    """
    if status == "failed":
        return SystemOutcome(FAILED, "The analysis failed; no detection outcome exists.")

    if status != "completed":
        return SystemOutcome(
            INCONCLUSIVE,
            "The analysis has not completed; no outcome is available yet.",
        )

    findings = tuple(
        getattr(f, "factor_name", str(f))
        for f in (getattr(risk_result, "breakdown", None) or ())
    )
    level = getattr(risk_result, "level", None) or INCONCLUSIVE
    score = getattr(risk_result, "score", None)
    score_text = f"{score:.1f}" if isinstance(score, (int, float)) else "unknown"

    for item in evidence or ():
        confirmed = _authoritative_finding(item)
        if confirmed:
            return SystemOutcome(
                MALICIOUS,
                f"Authoritative evidence confirms malware: {confirmed}.",
                findings,
            )

    if content_gap:
        return _coverage_limited_outcome(
            gap=content_gap,
            finding=content_gap_finding,
            reason=(
                f"The analysis could not inspect all content: {content_gap}. "
                "Static evidence alone cannot support a clean outcome; analyst "
                "review is required."
            ),
            findings=findings,
            level=level,
            score_text=score_text,
            ml_result=ml_result,
        )

    if driver_coverage_gap:
        return _coverage_limited_outcome(
            gap=driver_coverage_gap,
            finding="Kernel-mode/native image coverage not validated",
            reason=(
                "The analysis could not validate this input population: "
                f"{driver_coverage_gap}. Static evidence alone cannot support a "
                "clean outcome; analyst review is required."
            ),
            findings=findings,
            level=level,
            score_text=score_text,
            ml_result=ml_result,
        )

    if ml_result is None:
        if static_only_basis:
            # A format this build has no model for can still be decided from the
            # static evidence that was actually collected, provided the verdict
            # says so. The basis travels with the outcome and is shown on the
            # result page. Suspicious evidence is never downgraded by this path,
            # and an unscored file stays inconclusive: the path decides from
            # evidence, it does not manufacture a clean answer.
            if level == INCONCLUSIVE or score is None:
                return SystemOutcome(
                    INCONCLUSIVE,
                    "Risk was not scored, so there is no evidence-based outcome "
                    f"({static_only_basis}).",
                    findings,
                    basis="static_only",
                )
            if level in _SUSPICIOUS_LEVELS:
                return SystemOutcome(
                    SUSPICIOUS,
                    f"{level.capitalize()} risk from static indicators "
                    f"(score {score_text}); {static_only_basis}. Analyst review "
                    "is required.",
                    findings,
                    basis="static_only",
                )
            if level == "low":
                return SystemOutcome(
                    LOW_RISK,
                    f"Low risk from static indicators only (score {score_text}); "
                    f"{static_only_basis}. This is an assessment of the static "
                    "evidence, not a clean bill of health.",
                    findings,
                    basis="static_only",
                )
            return SystemOutcome(
                INCONCLUSIVE,
                "The recorded risk level is not one that supports an outcome "
                f"({static_only_basis}).",
                findings,
                basis="static_only",
            )
        # No detection model ran. Static risk alone is not a detection outcome;
        # preserve the existing "inconclusive, not clean" contract.
        return SystemOutcome(
            INCONCLUSIVE,
            "No detection model produced an outcome for this file.",
            findings,
        )

    if _enforced(ml_result):
        if ml_result.prediction == 1:
            return SystemOutcome(
                MALICIOUS,
                "The enforced model predicted the malicious class.",
                findings,
            )
        if level in _SUSPICIOUS_LEVELS:
            return SystemOutcome(
                SUSPICIOUS,
                f"The enforced model predicted benign, but static indicators are "
                f"{level} risk (score {score_text}); review is required.",
                findings,
            )
        # Benign requires trusted evidence, not merely a low score: only an
        # approved enforcement decision may terminate in a clean answer. A low
        # risk score on its own stays ``low_risk``, and no advisory prediction
        # can reach this branch.
        return SystemOutcome(
            BENIGN,
            "The enforced model predicted the benign class and static risk is low.",
            findings,
        )

    if level == INCONCLUSIVE or score is None:
        return SystemOutcome(
            INCONCLUSIVE,
            "Risk was not scored, so there is no evidence-based outcome.",
            findings,
        )

    if level in _SUSPICIOUS_LEVELS:
        return SystemOutcome(
            SUSPICIOUS,
            f"{level.capitalize()} risk from static indicators (score {score_text}); "
            "analyst review is required.",
            findings,
        )

    if level == "low":
        return SystemOutcome(
            LOW_RISK,
            f"Low risk: the static score of {score_text} is below the medium-risk "
            "threshold. This is not a clean verdict.",
            findings,
        )

    return SystemOutcome(
        INCONCLUSIVE,
        "The recorded risk level is not one that supports an outcome.",
        findings,
    )
