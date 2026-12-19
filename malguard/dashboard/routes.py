from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import NamedTuple

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from malguard.api.analysis_store import analysis_store
from malguard.api.presentation import (
    SCRIPT_LANGUAGE_REFUSAL_STATUSES,
    build_analysis_response,
)
from malguard.api.routes.health import SERVICE_VERSION
from malguard.common.constants import ALL_EXTENSIONS, FileType
from malguard.common.display import format_score_percent, outcome_label
from malguard.common.redaction import redact_paths
from malguard.dashboard.observability import (
    render_safe_consistency,
    render_safe_diagnostics,
    render_safe_evidence,
    render_safe_trace,
)
from malguard.dashboard.presentation import (
    PLANNED_DOCUMENT_EXTENSIONS,  # noqa: F401 - compatibility re-export
    PLANNED_UPLOADS,  # noqa: F401 - compatibility re-export
    UPLOAD_TYPE_GROUPS,
    build_capabilities,
)
from malguard.db.models.analysis import Analysis
from malguard.db.models.detection_result import DetectionResult
from malguard.db.models.risk_assessment import RiskAssessment
from malguard.db.session import session_scope
from malguard.forensics.analyst_feedback import analyst_feedback_store
from malguard.forensics.case_store import case_store
from malguard.forensics.watchlist_alerts import alert_store, watchlist_store
from malguard.forensics.yara_rules import yara_rule_store
from malguard.history.query import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    HistoryPage,
    HistoryQuery,
    InvalidHistoryQuery,
    build_query,
)
from malguard.ml import metric_display
from malguard.ml.capability_view import (
    NOT_VALIDATED_FOR_FORMAT_SUBTYPE,
    capability_view,
    unsupported_ml_message,
)
from malguard.ml.compatibility import MODEL_COMPATIBILITY
from malguard.ml.inference import model_capability
from malguard.ml.model_selection import PRODUCTION_ROUTES
from malguard.ml.pe_subtypes import subtype_label
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.security.authorization import (
    AuthorizationError,
    authorize_analysis,
    is_admin,
)
from malguard.security.headers import csp_nonce

router = APIRouter(tags=["dashboard"])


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

templates_dir = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(templates_dir))
# Inline <script>/<style> blocks in these templates are authorised by the CSP
# nonce the SecurityHeadersMiddleware puts in the request state, rather than by
# a blanket 'unsafe-inline'.
templates.env.globals["csp_nonce"] = csp_nonce
# One human spelling for an outcome on every template surface.
templates.env.filters["outcome_label"] = outcome_label
# Non-zero model scores stay visible even below 0.1%.
templates.env.filters["score_percent"] = format_score_percent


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


templates.env.globals["app_version"] = SERVICE_VERSION
templates.env.globals["footer_stats"] = footer_stats
#: Exposed to every template so pages can render the signed-in user and the
#: "Sign out" control without each route having to pass it through.
templates.env.globals["current_user"] = lambda request: getattr(
    getattr(request, "state", None), "principal", None
)
templates.env.globals["csrf_token"] = lambda request: getattr(
    getattr(request, "state", None), "csrf_token", ""
)


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Sign-in form.

    Reachable without a session (see the policy table). An already
    authenticated visitor is sent straight to the dashboard so the form never
    becomes a way to re-authenticate mid-session.
    """
    from malguard.api.routes.auth import safe_next_redirect

    principal = getattr(request.state, "principal", None)
    if principal is not None:
        return RedirectResponse(url=safe_next_redirect(request.query_params.get("next")))
    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "login.html",
        {
            "next": safe_next_redirect(request.query_params.get("next")),
            # Drives whether the login page advertises "Sign up". The link is
            # only offered while it would actually work.
            "setup_open": signup_state().open,
        },
    )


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


@router.get("/signup", response_class=HTMLResponse)
async def signup_page(request: Request):
    """First-run account creation form.

    This is the only path to an account that needs no shell, and it exists
    solely because there is no account yet. It is public for the same reason
    ``/login`` is: a stranger with no credentials is exactly who it is for. It
    reports ``setup_open`` rather than discovering the closed state at submit
    time, and its own copy says what to do instead when that is false.
    """
    from malguard.api.routes.auth import safe_next_redirect

    principal = getattr(request.state, "principal", None)
    if principal is not None:
        return RedirectResponse(url=safe_next_redirect(request.query_params.get("next")))
    state = signup_state()
    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "signup.html",
        {
            "next": safe_next_redirect(request.query_params.get("next")),
            "setup_open": state.open,
            "closed_title": state.title,
            "closed_explanation": state.explanation,
        },
    )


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


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard_index(request: Request):
    query = _visible_history(request)
    # ``history_counts`` is an aggregate, so the tiles describe the whole
    # visible history at constant cost regardless of how large it grows.
    counts = analysis_store.history_counts(query)
    stats = {
        "total": sum(counts.values()),
        "malicious": counts.get("malicious", 0),
        "suspicious": counts.get("suspicious", 0),
        "low_risk": counts.get("low_risk", 0),
        "benign": counts.get("benign", 0),
        "inconclusive": counts.get("inconclusive", 0),
        "failed": counts.get("failed", 0),
    }

    recent_page = analysis_store.history_page(replace(query, page_size=10))
    recent = [_to_dict(aid, r) for aid, r in recent_page.items]

    confidences = [
        r.ml_result.confidence
        for _, r in recent_page.items
        if r.ml_result and r.ml_result.confidence is not None
    ]
    # Labelled from the recent page only. The previous version averaged over
    # every result ever stored, which made the figure move as history grew and
    # could not be reproduced; the template names the sample size.
    avg_confidence = (
        sum(confidences) / len(confidences) if confidences else None
    )
    avg_confidence_display = (
        format_score_percent(avg_confidence)
        if avg_confidence is not None
        else None
    )

    risk_data = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for _, r in recent_page.items:
        level = r.risk_result.level
        if level in risk_data:
            risk_data[level] += 1

    # A 10-day chart is drawn from a bounded window rather than from all of
    # history. Loading every record to count ten days of them is the same
    # unbounded read M10 removes from the history page. The cap is a page size
    # rather than a silent "all": if a day ever holds more analyses than the
    # cap, the chart covers the newest of them instead of the whole table.
    today = datetime.now().date()
    days = [today - timedelta(days=i) for i in range(9, -1, -1)]
    window = analysis_store.history_page(
        replace(
            query,
            page_size=MAX_PAGE_SIZE,
            date_from=days[0].isoformat(),
            date_to=today.isoformat(),
        )
    )
    # The keys are the ``date`` objects themselves, not their ISO strings, so
    # the label loop can format a real date instead of re-parsing text.
    per_day: dict[object, dict[str, int]] = {day: {"total": 0, "malicious": 0} for day in days}
    for _, r in window.items:
        started = r.started_at
        day = started.date() if hasattr(started, "date") else None
        if day in per_day:
            per_day[day]["total"] += 1
            if r.verdict == "malicious":
                per_day[day]["malicious"] += 1

    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "index.html",
        {
            "stats": stats,
            "avg_confidence": avg_confidence,
            "avg_confidence_display": avg_confidence_display,
            "confidence_sample": len(confidences),
            "recent": recent,
            "recent_scope": "your 10 most recent analyses"
            if not is_admin(getattr(getattr(request, "state", None), "principal", None))
            else "the 10 most recent analyses across all users",
            "detection_data": {
                "labels": [day.strftime("%b %d") for day in days],
                "total": [per_day[day]["total"] for day in days],
                "malware": [per_day[day]["malicious"] for day in days],
            },
            "threat_data": risk_data,
            "risk_scope_note": "Risk levels across the 10 most recent analyses",
        },
    )


@router.get("/dashboard/upload", response_class=HTMLResponse)
async def upload_page(request: Request):
    from config.settings import settings

    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "upload.html",
        {
            "max_upload_mb": settings.max_upload_size_mb,
            "supported_types": UPLOAD_TYPE_GROUPS,
            "capabilities": build_capabilities(),
        },
    )


#: File types offered as a server-side filter. Derived from the same enum the
#: analyzer uses, so the list cannot drift from what the product recognises.
HISTORY_FILE_TYPES: tuple[tuple[str, str], ...] = tuple(
    (ft.value, ft.value.upper()) for ft in FileType if ft is not FileType.UNKNOWN
)


def _history_context(
    request: Request, *, page_size: int = DEFAULT_PAGE_SIZE
) -> tuple[list[dict], HistoryPage, HistoryQuery]:
    """Run one scoped, validated, paginated history query for a page render.

    ``/dashboard/history`` and ``/dashboard/reports`` are the same view, so they
    share this. Both surfaces used to call :meth:`analysis_store.list` and
    render every row; the filters were a client-side loop over the full result
    set, which meant the browser downloaded the entire history to display twenty
    of it.

    An invalid parameter is *not* a 400 for a page render -- a bookmark with a
    stale ``page=999`` should still show history. The bad value falls back to
    the default and the query is built again, so the form the user sees always
    reflects the query that actually ran.
    """
    principal = getattr(getattr(request, "state", None), "principal", None)
    params = request.query_params
    known = frozenset(value for value, _ in HISTORY_FILE_TYPES)
    # Ownership is decided here and is not derived from the query string.
    owner_user_id = principal.user_id if principal else None
    include_all = is_admin(principal)
    try:
        query = build_query(
            params.get("page"),
            params.get("page_size") or page_size,
            known_file_types=known,
            owner_user_id=owner_user_id,
            include_all=include_all,
            verdict=params.get("verdict"),
            file_type=params.get("file_type"),
            date_from=params.get("date_from"),
            date_to=params.get("date_to"),
            search=params.get("search"),
        )
    except InvalidHistoryQuery:
        # A stale or hand-edited bookmark should still show history, not a 500.
        # The retry drops every filter rather than re-validating them: passing
        # the same raw values again would raise the identical error. Scoping
        # still applies, so the fallback cannot widen what this user may see --
        # only which rows within their own history are on the page.
        query = build_query(
            known_file_types=known,
            owner_user_id=owner_user_id,
            include_all=include_all,
        )

    page = analysis_store.history_page(query)
    # A bookmark past the last page lands on the last page rather than an empty
    # table, which is what "no results" would misleadingly suggest. The test is
    # on the *page number*, not on ``page.items``: a past-the-end request
    # returns no rows by definition, so guarding the correction on having rows
    # would skip the correction exactly when it is needed.
    if query.page > page.page_count and page.total:
        query = replace(query, page=page.page_count)
        page = analysis_store.history_page(query)
    return [_to_dict(aid, r) for aid, r in page.items], page, query


@router.get("/dashboard/reports", response_class=HTMLResponse)
async def reports_page(request: Request):
    analyses, page, query = await run_in_threadpool(_history_context, request)
    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "reports.html",
        {
            "analyses": analyses,
            "page": page,
            "query": query,
            "file_type_options": HISTORY_FILE_TYPES,
        },
    )


@router.get("/dashboard/history", response_class=HTMLResponse)
async def history_page(request: Request):
    analyses, page, query = await run_in_threadpool(_history_context, request)
    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "reports.html",
        {
            "analyses": analyses,
            "page": page,
            "query": query,
            "file_type_options": HISTORY_FILE_TYPES,
        },
    )


@router.get("/dashboard/about", response_class=HTMLResponse)
async def about_page(request: Request):
    import platform

    from malguard.api.routes.health import SERVICE_VERSION
    from malguard.common.constants import ALL_EXTENSIONS, FileType

    registry = ModelRegistry()
    active_model = next(
        (
            record
            for record in sorted(
                registry.list_models(),
                key=lambda r: (r.get("name") or "", r.get("version") or ""),
            )
            if record.get("is_active")
        ),
        None,
    )

    # Headline tiles resolve through metric_display, preferring a reproduced
    # per-format figure over the pooled one. The pooled six-format values are
    # evidence class C and are withheld; the template explains why.
    prov_metrics = ((active_model or {}).get("provenance") or {}).get("metrics") or {}
    accuracy = metric_display.generic_accuracy(prov_metrics)
    auc = metric_display.resolve(prov_metrics, "test_auc_roc")

    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "about.html",
        {
            "runtime": {
                "python_version": platform.python_version(),
                "app_version": SERVICE_VERSION,
            },
            "active_model": active_model,
            "accuracy": accuracy,
            "auc": auc,
            "feature_count": len(active_model.get("feature_names", [])) if active_model else None,
            "format_count": sum(1 for f in FileType if f is not FileType.UNKNOWN),
            "extension_count": len(ALL_EXTENSIONS),
            "capabilities": build_capabilities(),
        },
    )


def _render_models_page(request: Request):
    """Build and render the models page in a worker thread.

    Both halves are expensive: the registry scan reads every sidecar, and the
    template render compiles on first use. On the event loop they were measured
    blocking it for 104 ms while a concurrent request waited (C6, traced on CI),
    so the whole page is built off the loop, the way the history page already is.
    """
    registry = ModelRegistry()
    all_models = registry.list_models()
    all_models.sort(key=lambda m: (m.get("name", ""), m.get("version", "")))

    caps = build_capabilities()

    return templates.TemplateResponse(
        request,
        "models.html",
        {
            "models": all_models,
            "compatibility": {
                target: record
                for target, record in MODEL_COMPATIBILITY.items()
            },
            "route_matrix": caps["routes"],
            "family_stats": caps["algorithms"],
            "capabilities": caps,
        },
    )


@router.get("/dashboard/models", response_class=HTMLResponse)
async def models_page(request: Request):
    return await run_in_threadpool(_render_models_page, request)


@router.get("/dashboard/analysis/{analysis_id}", response_class=HTMLResponse)
async def analysis_detail(request: Request, analysis_id: str):
    principal = getattr(getattr(request, "state", None), "principal", None)
    result = analysis_store.get(analysis_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Analysis not found")

    # A detail page reached by guessing an id must obey the same ownership rule
    # as the listing that links to it. 404 rather than 403: a 403 would confirm
    # the id belongs to somebody, which is itself a disclosure.
    try:
        authorize_analysis(
            principal,
            analysis_id,
            owner_id=analysis_store.owner_identity_of(analysis_id),
        )
    except AuthorizationError as exc:
        raise HTTPException(status_code=404, detail="Analysis not found") from exc

    response = build_analysis_response(analysis_id, result)

    top_features = (
        dict(
            sorted(
                response.feature_importance.items(),
                key=lambda x: x[1],
                reverse=True,
            )[:15]
        )
        if response.feature_importance
        else {}
    )

    # Explanations are shown when they exist and declared unavailable when they do
    # not. Rendering an empty table would read as "this model has no influential
    # features", which is a claim about the model; the truth is that no importance
    # was obtainable for it. §7's whole point.
    explanation_state = _explanation_state(response)

    # Read from the scoring model's own sidecar, at render time. Never asserted
    # here and never snapshotted onto the row: a stored copy would keep quoting
    # the previous artifact's coverage after a retrain.
    capability = model_capability(response.model_name, response.model_version)
    view = capability_view(capability)

    # Cases the analyst may link this analysis to (ownership-scoped).
    principal = getattr(getattr(request, "state", None), "principal", None)
    available_cases = case_store.list_cases(
        owner=principal,
        include_all=bool(principal and is_admin(principal)),
        limit=100,
        offset=0,
    )

    # An ML result that never happened must not borrow a model's numbers. When ML
    # abstained there is no scoring model, so there is no capability to show and no
    # capability *label* either -- the honest statement is the refusal sentence plus
    # the detected format/subtype that caused it.
    ml_declined = not result.ml_result
    declined_message = (
        # A language refusal is about the model's coverage, not about an
        # unvalidated file format; saying "format" here contradicts the trace.
        "The selected model is validated for PowerShell only. No model was "
        "run for this script language."
        if response.ml_inference_status in SCRIPT_LANGUAGE_REFUSAL_STATUSES
        else unsupported_ml_message(
            file_type=result.file_type, subtype=result.pe_subtype
        )
    ) if ml_declined else ""

    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "analysis_detail.html",
        {
            "result": _render_safe_response(response),
            "security_intelligence": redact_paths(
                (result.analysis_evidence or {}).get("security_intelligence")
                if isinstance(result.analysis_evidence, dict)
                else None
            ),
            "deobfuscation": redact_paths(
                getattr(result, "deobfuscation", None)
                or (
                    (result.analysis_evidence or {}).get("deobfuscation")
                    if isinstance(result.analysis_evidence, dict)
                    else None
                )
            ),
            "top_features": top_features,
            "local": response.local_explanation,
            "explanation_state": explanation_state,
            "ml_capability": capability,
            "capability_label": _capability_label(capability),
            "capability": view.as_context(),
            "pe_subtype_label": _pe_subtype_label(response.pe_subtype),
            "ml_declined": ml_declined,
            "ml_declined_message": declined_message,
            "not_validated_message": NOT_VALIDATED_FOR_FORMAT_SUBTYPE,
            "available_cases": available_cases,
            "analyst_feedback": [
                {
                    "id": str(f.id),
                    "assessment": f.assessment,
                    "category": f.category,
                    "reason": f.reason,
                    "tags": list(f.tags or []),
                    "reviewer_confidence": f.reviewer_confidence,
                    "analyst_username": f.analyst_username,
                    "created_at": f.created_at.isoformat() if f.created_at else "",
                    "system_verdict": f.system_verdict,
                    "system_risk_level": f.system_risk_level,
                    "ml_prediction": f.ml_prediction,
                    "ml_confidence": f.ml_confidence,
                    "model_name": f.model_name,
                    "model_version": f.model_version,
                }
                for f in analyst_feedback_store.get_feedback_for_analysis(
                    analysis_id, analyst=principal
                )
            ],
        },
    )


# ------------------------------------------------- Analyst feedback (dashboard)

@router.post("/dashboard/analysis/{analysis_id}/feedback", response_class=HTMLResponse)
async def submit_feedback_page(request: Request, analysis_id: str):
    """Submit analyst feedback from the analysis detail page."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    try:
        authorize_analysis(
            principal,
            analysis_id,
            owner_id=analysis_store.owner_identity_of(analysis_id),
        )
    except AuthorizationError as exc:
        raise HTTPException(status_code=404, detail="Analysis not found") from exc

    form = await request.form()
    assessment = (form.get("assessment") or "").strip()
    category = (form.get("category") or "").strip()
    reason = (form.get("reason") or "").strip()
    tags_str = (form.get("tags") or "").strip()
    tags = [t.strip() for t in tags_str.split(",") if t.strip()] if tags_str else []
    reviewer_confidence = (form.get("reviewer_confidence") or "").strip() or None

    if assessment not in ("confirmed_correct", "false_positive", "false_negative", "inconclusive"):
        raise HTTPException(status_code=400, detail="Invalid assessment")
    if category not in ("confirmed_correct", "false_positive", "false_negative", "inconclusive"):
        raise HTTPException(status_code=400, detail="Invalid category")

    # Snapshot the analysis context at review time.
    with session_scope() as db:
        analysis = (
            db.execute(select(Analysis).where(Analysis.external_id == analysis_id))
            .scalars()
            .first()
        )
        if analysis is None:
            raise HTTPException(status_code=404, detail="Analysis not found")
        detection = (
            db.execute(
                select(DetectionResult).where(DetectionResult.analysis_id == analysis.id)
            )
            .scalars()
            .first()
        )
        risk = (
            db.execute(
                select(RiskAssessment).where(RiskAssessment.analysis_id == analysis.id)
            )
            .scalars()
            .first()
        )

    try:
        feedback = analyst_feedback_store.create_feedback(
            analysis_id=analysis_id,
            analyst=principal,
            system_verdict=analysis.verdict,
            system_risk_level=risk.level if risk else None,
            system_risk_score=risk.score if risk else None,
            system_is_scored=bool(risk and risk.scored),
            ml_prediction=detection.prediction if detection else None,
            ml_confidence=detection.confidence if detection else None,
            model_name=detection.model_name if detection else None,
            model_version=detection.model_version if detection else None,
            model_route=None,
            file_type=analysis.file_type,
            assessment=assessment,
            category=category,
            reason=reason,
            tags=tags,
            reviewer_confidence=reviewer_confidence,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if feedback is None:
        raise HTTPException(
            status_code=409,
            detail="Feedback already exists for this analysis by this analyst",
        )

    return RedirectResponse(
        url=f"/dashboard/analysis/{analysis_id}", status_code=303
    )


@router.post("/dashboard/analysis/{analysis_id}/cases", response_class=HTMLResponse)
async def link_analysis_to_case_page(request: Request, analysis_id: str):
    """Server-side: link an analysis to a selected case, then return to detail."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    form = await request.form()
    case_id = (form.get("case_id") or "").strip()
    if not case_id:
        raise HTTPException(status_code=400, detail="case_id required")
    try:
        authorize_analysis(
            principal,
            analysis_id,
            owner_id=analysis_store.owner_identity_of(analysis_id),
        )
    except AuthorizationError as exc:
        raise HTTPException(status_code=404, detail="Analysis not found") from exc
    ok = case_store.link_analysis(case_id, analysis_id, owner=principal)
    if not ok:
        raise HTTPException(status_code=404, detail="Case not found")
    return RedirectResponse(url=f"/dashboard/analysis/{analysis_id}", status_code=303)


# ------------------------------------------------- investigation workspace

def _cases_visible(request: Request, *, status: str | None = None):
    principal = getattr(getattr(request, "state", None), "principal", None)
    return case_store.list_cases(
        owner=principal,
        include_all=bool(principal and is_admin(principal)),
        status=status,
        limit=200,
        offset=0,
    )


@router.get("/dashboard/cases/new", response_class=HTMLResponse)
async def new_case_page(request: Request):
    """Create investigation case form."""
    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "cases_new.html",
        {},
    )


@router.post("/dashboard/cases", response_class=HTMLResponse)
async def create_case_page(request: Request):
    """Server-side case creation, then redirect to the case detail."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")
    form = await request.form()
    title = (form.get("title") or "").strip()
    description = (form.get("description") or "").strip()
    status = (form.get("status") or "open").strip()
    try:
        case = case_store.create_case(
            title=title,
            description=description,
            status=status,
            owner=principal,
        )
    except ValueError as exc:
        return await run_in_threadpool(
            templates.TemplateResponse,
            request,
            "cases_new.html",
            {"error": str(exc), "title": title, "description": description, "status": status},
            status_code=400,
        )
    return RedirectResponse(url=f"/dashboard/cases/{case.case_id}", status_code=303)


@router.get("/dashboard/cases", response_class=HTMLResponse)
async def cases_page(request: Request):
    """Investigation cases listing."""
    cases = _cases_visible(request)
    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "cases.html",
        {
            "cases": cases,
        },
    )


@router.get("/dashboard/cases/{case_id}", response_class=HTMLResponse)
async def case_detail_page(request: Request, case_id: str):
    """Single investigation case: details, linked analyses, evidence, timeline."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    case = case_store.get_case(case_id, owner=principal)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    # Evidence for each linked analysis, ownership-scoped.
    owner_user_id = principal.user_id if principal else None
    include_all = bool(principal and is_admin(principal))
    analyses_evidence = {}
    for analysis_id in case.related_analysis_ids:
        page = analysis_store.list_evidence(
            analysis_id,
            owner_user_id=owner_user_id,
            include_all=include_all,
            limit=200,
            offset=0,
        )
        analyses_evidence[analysis_id] = list((page or {}).get("items") or [])

    timeline = case_store.timeline(case_id, owner=principal)
    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "case_detail.html",
        {
            "case": case,
            "analyses_evidence": analyses_evidence,
            "timeline": timeline,
        },
    )


# ------------------------------------------------- YARA workbench

@router.get("/dashboard/yara", response_class=HTMLResponse)
async def yara_workbench_page(request: Request):
    """YARA detection engineering workbench."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")

    rules = yara_rule_store.list_rules(
        owner=principal,
        limit=100,
        offset=0,
    )
    ruleset = yara_rule_store.get_ruleset()

    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "yara.html",
        {
            "rules": rules,
            "ruleset": ruleset,
        },
    )


# ------------------------------------------------- Watchlist page

@router.get("/dashboard/watchlist", response_class=HTMLResponse)
async def watchlist_page(request: Request):
    """Watchlist management page."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")

    entries = watchlist_store.list_entries(
        owner=principal,
        limit=100,
        offset=0,
    )

    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "watchlist.html",
        {
            "entries": entries,
        },
    )


# ------------------------------------------------- Alerts page

@router.get("/dashboard/alerts", response_class=HTMLResponse)
async def alerts_page(request: Request):
    """Alerts management page."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")

    alerts = alert_store.list_alerts(
        owner=principal,
        limit=100,
        offset=0,
    )

    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "alerts.html",
        {
            "alerts": alerts,
        },
    )


# ------------------------------------------------- Model quality evaluation page

@router.get("/dashboard/feedback/evaluation", response_class=HTMLResponse)
async def feedback_evaluation_page(request: Request):
    """Model quality evaluation dashboard from analyst feedback."""
    principal = getattr(getattr(request, "state", None), "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="authentication required")

    metrics = analyst_feedback_store.list_feedback(
        analyst=principal,
        limit=10000,  # bounded read for aggregation
    )

    # Compute aggregate metrics grouped by model/file_type.
    groups: dict[tuple, list] = {}
    for f in metrics:
        key = (f.model_name, f.model_version, f.model_route, f.file_type)
        groups.setdefault(key, []).append(f)

    evaluation_rows = []
    total_reviewed = 0
    total_confirmed = 0
    total_fp = 0
    total_fn = 0
    total_inc = 0

    for key, items in groups.items():
        mn, mv, mr, ft = key
        total = len(items)
        confirmed = sum(1 for f in items if f.assessment == "confirmed_correct")
        fp = sum(1 for f in items if f.assessment == "false_positive")
        fn = sum(1 for f in items if f.assessment == "false_negative")
        inc = sum(1 for f in items if f.assessment == "inconclusive")

        total_reviewed += total
        total_confirmed += confirmed
        total_fp += fp
        total_fn += fn
        total_inc += inc

        definitive = confirmed + fp + fn
        insufficient = definitive < 10

        precision = None
        fpr = None
        fnr = None
        if not insufficient and (confirmed + fp) > 0:
            precision = round(confirmed / (confirmed + fp), 4)
        if not insufficient and (fp + confirmed) > 0:
            fpr = round(fp / (fp + confirmed), 4)
        if not insufficient and (fn + confirmed) > 0:
            fnr = round(fn / (fn + confirmed), 4)

        evaluation_rows.append({
            "model_name": mn or "not recorded",
            "model_version": mv or "not recorded",
            "model_route": mr or "not recorded",
            "file_type": ft,
            "total_reviewed": total,
            "confirmed_correct": confirmed,
            "false_positive": fp,
            "false_negative": fn,
            "inconclusive": inc,
            "precision": precision,
            "false_positive_rate": fpr,
            "false_negative_rate": fnr,
            "insufficient_data": insufficient,
        })

    evaluation_rows.sort(key=lambda r: r["total_reviewed"], reverse=True)

    return await run_in_threadpool(
        templates.TemplateResponse,
        request,
        "feedback_evaluation.html",
        {
            "evaluation_rows": evaluation_rows,
            "total_reviewed": total_reviewed,
            "total_confirmed": total_confirmed,
            "total_false_positive": total_fp,
            "total_false_negative": total_fn,
            "total_inconclusive": total_inc,
        },
    )
