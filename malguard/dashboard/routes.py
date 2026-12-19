from __future__ import annotations

from typing import NamedTuple

from fastapi import Request

from malguard.api.routes.health import SERVICE_VERSION
from malguard.common.constants import ALL_EXTENSIONS, FileType
from malguard.common.display import format_score_percent
from malguard.dashboard.observability import (
    render_safe_consistency,
    render_safe_diagnostics,
    render_safe_evidence,
    render_safe_trace,
)
from malguard.dashboard.presentation import (
    PLANNED_DOCUMENT_EXTENSIONS,  # noqa: F401 - compatibility re-export
    PLANNED_UPLOADS,  # noqa: F401 - compatibility re-export
    build_capabilities,
)
from malguard.history.query import (
    HistoryQuery,
)
from malguard.ml.capability_view import (
    capability_view,
)
from malguard.ml.model_selection import PRODUCTION_ROUTES
from malguard.ml.pe_subtypes import subtype_label
from malguard.security.authorization import (
    is_admin,
)



def _render_safe_response(response):
    """Return a copy of the response whose observability payloads are shaped
    for the template (M14 WS-L).

    The stored payloads are optional and versioned, so they can arrive in a
    shape the template does not expect -- an older record, a truncated
    serialization, something that is not a mapping at all. The template
    reads them by attribute path, and an absent key there raises
    ``UndefinedError``: the detail page answered 500 and the operator saw
    nothing at all, on the page whose whole job is to show what was
    recorded.

    Shaping invents nothing: an unrecorded section stays unrecorded, a
    missing list stays empty, and a payload that is not renderable becomes
    ``None`` so its panel is skipped rather than rendered empty. The API
    response itself is untouched -- it passes the producer's payloads
    through verbatim.
    """
    return response.model_copy(
        update={
            "evidence": render_safe_evidence(response.evidence),
            "decision_trace": render_safe_trace(response.decision_trace),
            "feature_diagnostics": render_safe_diagnostics(
                response.feature_diagnostics
            ),
            "consistency_report": render_safe_consistency(
                response.consistency_report
            ),
        }
    )

def footer_stats() -> dict:
    """Runtime facts for the site footer -- never hard-code these values.

    A pooled six-format accuracy figure at evidence class C is recorded during
    training, never reproduced, and measured on 1,212,000 rows that are not on
    this machine. Rendering it as a bare "96.22% test accuracy" gave it the
    authority of a verified number in the most visible position on every page.
    The footer therefore reports route-level facts and never one global model
    or its accuracy.
    """
    capabilities = build_capabilities()
    return {
        "route_count": len(PRODUCTION_ROUTES),
        "format_count": len(capabilities["formats"]),
        "extension_count": len(ALL_EXTENSIONS),
        "algorithm_family_count": len(capabilities["algorithms"]),
        "app_version": SERVICE_VERSION,
    }


class SignupState(NamedTuple):
    """Whether first-run signup can succeed, and what to say when it cannot.

    Two things can close it, and they need different words: "an account
    exists" is a falsehood when the truth is that an operator switched the
    feature off. The page is asked which, rather than being handed a bool and
    left to guess.
    """

    open: bool
    title: str
    explanation: str


def signup_state() -> SignupState:
    """Read the guards POST /api/v1/auth/setup applies, before it applies them.

    Both come from the endpoint's own checks, so the page and the API cannot
    drift apart: the form is shown only when posting it would succeed.
    Rendering a form whose sole possible outcome is a 409 wastes the visitor's
    time and teaches them that the UI lies.
    """
    from config.settings import settings
    from malguard.security.user_store import user_store

    if not settings.enable_first_run_setup:
        return SignupState(
            open=False,
            title="Sign-up is disabled",
            explanation=(
                "First-run setup has been switched off for this deployment, so "
                "no account can be created here. Sign in with an account that "
                "already exists."
            ),
        )
    if user_store.count() > 0:
        return SignupState(
            open=False,
            title="Setup is already complete",
            explanation=(
                "An administrator account exists, so first-run setup has "
                "closed. It does not reopen, and this page will not create "
                "another account."
            ),
        )
    return SignupState(open=True, title="", explanation="")


def _pe_subtype_label(subtype: str | None) -> str:
    """How the UI names a PE subtype, or why it cannot name one."""
    return subtype_label(subtype)


def _explanation_state(response) -> dict:
    """What can honestly be said about this result's explanation.

    Three states, kept distinct because collapsing them is how a model with no
    importances ends up published with an empty "Top features" table:

    ``"local"``
        A per-prediction explanation exists. Shown with its contributions and its
        stated reason.
    ``"global"``
        Only model-level importances exist. Shown, and labelled as model-level --
        these say which features the model leans on overall, not which ones moved
        *this* prediction.
    ``"unavailable"``
        Nothing was obtainable. Stated as unavailable. Not rendered as an empty
        table, because "this model has no influential features" is a claim about
        the model and the truth is that the question could not be answered.

    The kind of global importance matters too: an unsigned impurity gain is not a
    signed per-prediction contribution, and presenting it as one is the specific
    misrepresentation this state keeps apart.
    """
    local = response.local_explanation
    if isinstance(local, dict):
        local_available = bool(local.get("available", False))
        local_reason = str(local.get("reason") or "")
        local_kind = local_reason
    else:
        local_available = bool(getattr(local, "available", False))
        local_reason = str(getattr(local, "reason", "") or "")
        local_kind = local_reason

    if local is not None and local_available:
        return {
            "state": "local",
            "available": True,
            "reason": "per-prediction explanation available",
            "kind": local_kind,
        }
    if response.feature_importance:
        kind = response.feature_importance_kind or "unknown"
        return {
            "state": "global",
            "available": True,
            "reason": (
                f"model-level importance ({kind}) only; these are not per-prediction "
                "contributions"
            ),
            "kind": kind,
        }
    if response.model_name:
        reason = (
            f"no feature importance or per-prediction explanation is available "
            f"for {response.model_name} v{response.model_version}; none is "
            "shown rather than a fabricated one"
        )
        if local is not None and getattr(local, "reason", ""):
            reason = f"{local.reason}; no per-prediction explanation is shown"
        return {
            "state": "unavailable",
            "available": False,
            "reason": reason,
            "kind": response.feature_importance_kind or "unknown",
        }
    return {
        "state": "unavailable",
        "available": False,
        "reason": "no ML result was produced for this analysis, so there is no model to explain",
        "kind": "unknown",
    }


def _capability_label(capability) -> str:
    """The capability indicator shown next to an ML result.

    A thin delegate to :func:`malguard.ml.capability_view.capability_view`, which is
    the single renderer shared with the PDF report. It used to live here, which is how
    the two surfaces came to disagree about the same model: this one learned to say
    "no PE capability record" and the report kept calling a model "universal".

    Written out long rather than abbreviated, because the whole failure this guards
    against is a label that reads as broader coverage than the model has. Nothing here
    says "universal" -- in this repository that is a feature-contract label, not a
    statement about what was measured.
    """
    return capability_view(capability).headline


def _to_dict(aid: str, r) -> dict:
    confidence = None
    confidence_display = "—"
    if r.ml_result and r.ml_result.confidence is not None:
        # Keep enough precision that a real but tiny score does not become
        # 0.0%. The display string applies the same significant-digit rule as
        # the PDF and the SPA.
        confidence = round(r.ml_result.confidence * 100, 6)
        confidence_display = format_score_percent(r.ml_result.confidence)
    return {
        "id": aid,
        "file_name": r.file_name,
        "file_type": r.file_type,
        "risk_level": r.risk_result.level,
        # ``None`` rather than 0.0 when the analysis was never scored. The
        # template renders this as "Not scored"; a 0 here would print "0/100"
        # and read as a measurement.
        "risk_score": r.risk_result.score if r.is_scored else None,
        "is_scored": r.is_scored,
        "risk_score_basis": r.risk_result.score_basis,
        "verdict": r.verdict,
        "is_malicious": r.is_malicious,
        "analysis_complete": (
            r.core_analysis_summary or {}
        ).get("analysis_complete"),
        "core_analysis_status": (
            r.core_analysis_summary or {}
        ).get("core_analysis_status"),
        "core_analysis_label": (
            r.core_analysis_summary or {}
        ).get("core_analysis_label"),
        "optional_enrichment_status": (
            r.core_analysis_summary or {}
        ).get("optional_enrichment_status"),
        "optional_enrichment_label": (
            r.core_analysis_summary or {}
        ).get("optional_enrichment_label"),
        "confidence": confidence,
        "confidence_display": confidence_display,
        "model_name": r.ml_result.model_name if r.ml_result else None,
        # An analysis with no ML result is not a failed one: unsupported file
        # formats and inactive models both land here, and the UI must say which
        # instead of implying a verdict came from a model.
        "ml_supported": r.ml_result is not None,
        "ml_error": r.ml_error,
        "pe_subtype": r.pe_subtype,
        "sha256": r.sha256,
        # The store returns an aware ``datetime``, but this dict is also built
        # from values that have round-tripped through JSON, where a timestamp
        # arrives as text. Both shapes are rendered rather than assuming one,
        # because a crash here takes down the whole dashboard.
        "created_at": (
            r.started_at.strftime("%Y-%m-%d %H:%M")
            if hasattr(r.started_at, "strftime")
            else str(r.started_at)[:16]
        ),
    }


def _visible_history(request: Request, *, page_size: int = 100) -> HistoryQuery:
    """A history query scoped to the signed-in principal.

    Every dashboard read goes through here so that the stat tiles, the recent
    list and the history table are all computed over the *same* rows. Building
    the query from the principal in one place is what keeps a later change from
    scoping the table but not the totals -- the shape of bug where the numbers
    say 12 and the list shows 3.
    """
    principal = getattr(getattr(request, "state", None), "principal", None)
    return HistoryQuery(
        owner_user_id=principal.user_id if principal else None,
        include_all=is_admin(principal),
        page=1,
        page_size=page_size,
    )


#: File types offered as a server-side filter. Derived from the same enum the
#: analyzer uses, so the list cannot drift from what the product recognises.
HISTORY_FILE_TYPES: tuple[tuple[str, str], ...] = tuple(
    (ft.value, ft.value.upper()) for ft in FileType if ft is not FileType.UNKNOWN
)
