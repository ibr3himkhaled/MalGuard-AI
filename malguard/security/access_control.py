"""Centralized request policy: who may call what.

Every HTTP request is matched against :data:`POLICY` before it reaches a
route handler. The table is the single place that decides whether an endpoint
is public, needs any authenticated principal, or needs the ``admin`` role --
so a new route cannot be "accidentally public": anything not matched
explicitly under ``/api/`` or ``/dashboard/`` is denied.

Two rules drive the table:

* the frontend nav is presentation, not a control -- protection lives here, so
  a direct API call is checked exactly like a page load;
* the default for anything under a protected prefix is *deny*.

Rate-limit bucket selection lives here too, so a new endpoint cannot forget to
declare one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from config.settings import settings

Access = Literal["public", "authenticated", "admin"]
Scope = Literal["read", "write", "admin"]
RateBucket = Literal["default", "login", "upload", "analysis", "report", "admin", "none"]

#: Prefixes that are never public, whatever the table says.
PROTECTED_PREFIXES = ("/api/", "/dashboard")

#: Paths that are public by design and are served by the ASGI stack or the
#: browser rather than by a FastAPI route, so the route-inventory test cannot
#: discover them.
AUXILIARY_PATHS: tuple[str, ...] = (
    "/static",
    "/favicon.ico",
    # SPA deep links exist only when the production bundle is present; policy
    # still declares them so a built deployment is never deny-by-default 404.
    # The analyses page replaced the separate history and reports views and is
    # React-only, so it carries the same deep-link declaration as the rest.
    "/dashboard/analyses",
    "/dashboard/threat-intel",
    "/dashboard/attack-coverage",
    "/dashboard/attribution",
    # The per-finding evidence view is an SPA deep link too: it must survive a
    # direct refresh before the client router has run.
    "/dashboard/analysis/{analysis_id}/findings/{finding_id}",
    # Same for the model-explanation view; without this entry a direct refresh
    # of a built deployment is denied before authentication.
    "/dashboard/analysis/{analysis_id}/model-explanation",
)


@dataclass(frozen=True)
class Principal:
    """The authenticated identity behind a request."""

    user_id: str
    username: str
    role: str
    #: ``session`` (cookie) or ``bearer`` (API token).
    auth_method: str = "session"
    session_id: str | None = None
    token_id: str | None = None
    scopes: tuple[str, ...] = field(default_factory=tuple)
    ip: str | None = None

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_bearer(self) -> bool:
        return self.auth_method == "bearer"

    def public_view(self) -> dict:
        return {
            "id": self.user_id,
            "username": self.username,
            "role": self.role,
            "auth_method": self.auth_method,
        }


@dataclass(frozen=True)
class Rule:
    method: str
    path: str
    access: Access
    bucket: RateBucket = "default"
    #: Force CSRF validation on an otherwise-anonymous endpoint. Needed for
    #: login/setup, which establish credentials and therefore have no session
    #: to bind a token to, but are still perfectly CSRF-able (login CSRF forces
    #: a victim into an attacker's account).
    csrf_required: bool = False
    note: str = ""
    _pattern: re.Pattern[str] | None = field(default=None, compare=False, repr=False)

    def matches(self, method: str, path: str) -> bool:
        if self.method != "*" and self.method != method:
            return False
        if self._pattern is not None:
            return self._pattern.fullmatch(path) is not None
        return path == self.path


def _path_pattern(path: str) -> re.Pattern[str]:
    """Compile a policy path, treating ``{param}`` as a single path segment."""
    pattern = ""
    for index, segment in enumerate(path.split("/")):
        if index:
            pattern += "/"
        if segment.startswith("{") and segment.endswith("}"):
            pattern += "[^/]+"
        else:
            pattern += re.escape(segment)
    return re.compile(f"^{pattern}/?$")


def _rule(
    method: str,
    path: str,
    access: Access,
    bucket: RateBucket = "default",
    note: str = "",
    *,
    csrf_required: bool = False,
):
    return Rule(method, path, access, bucket, csrf_required, note, _path_pattern(path))


# ---------------------------------------------------------------------- table
# Ordered most-specific first; the first match wins. Keep this table the single
# source of truth for endpoint protection (see docs/security/AUTHORIZATION.md).

POLICY: tuple[Rule, ...] = (
    # -- public: authentication endpoints -------------------------------
    _rule("GET", "/login", "public", "none", "login form"),
    # Root-level rather than under /dashboard: the public set under a protected
    # prefix is an explicit allowlist (see test_no_protected_prefix_endpoint_
    # is_public), and this page must render for someone with no session at all.
    # Rendering it costs nothing, so it shares /login's "none" bucket -- the
    # credential-checking half lives on POST /api/v1/auth/setup, which does
    # declare the "login" bucket.
    _rule("GET", "/signup", "public", "none", "first-run signup form"),
    _rule("GET", "/api/v1/auth/csrf", "public", "default", "CSRF bootstrap"),
    # React console bootstrap: capabilities, signup state and versions only.
    _rule("GET", "/api/v1/ui/bootstrap", "public", "none", "console bootstrap"),
    _rule("POST", "/api/v1/auth/login", "public", "login", "password login", csrf_required=True),
    _rule("POST", "/api/v1/auth/setup", "public", "login", "first-run setup", csrf_required=True),
    # -- public: liveness only (no version, paths, counts or model names) --
    _rule("GET", "/api/v1/health/live", "public", "none", "minimal liveness"),
    # Desktop host lifecycle. The route 404s unless MALGUARD_DESKTOP_TOKEN is
    # set, and the token header is compared in constant time. Loopback bind
    # plus the token is the boundary; a browser cannot set the header
    # cross-origin without passing the CSRF-free preflight, which CORS denies.
    _rule(
        "POST",
        "/__desktop/shutdown",
        "public",
        "none",
        "desktop host graceful shutdown",
    ),
    # -- browser assets and the root redirect ---------------------------
    _rule("GET", "/static", "public", "none", "static assets"),
    _rule("GET", "/favicon.ico", "public", "none", "favicon"),
    _rule("GET", "/", "public", "none", "redirect to dashboard"),
    # -- authenticated: API documentation (absent when enable_openapi is off)
    _rule("GET", "/docs", "authenticated", "default", "OpenAPI UI"),
    _rule("GET", "/docs/oauth2-redirect", "authenticated", "default", "OAuth2 redirect"),
    _rule("GET", "/redoc", "authenticated", "default", "ReDoc UI"),
    _rule("GET", "/openapi.json", "authenticated", "default", "OpenAPI schema"),
    # -- authenticated: health with operational detail -------------------
    _rule("GET", "/api/v1/health", "authenticated", "default", "detailed health"),
    _rule("GET", "/api/v1/auth/me", "authenticated", "default", "current principal"),
    _rule("GET", "/api/v1/ui/dashboard", "authenticated", "default", "console dashboard"),
    _rule(
        "GET",
        "/api/v1/ui/analysis/{analysis_id}",
        "authenticated",
        "default",
        "console analysis workspace",
    ),
    _rule("GET", "/api/v1/auth/sessions", "authenticated", "default", "own sessions"),
    _rule("POST", "/api/v1/auth/logout", "authenticated", "default", "end session"),
    _rule("POST", "/api/v1/auth/password", "authenticated", "login", "change password"),
    # -- authenticated: API tokens (admin mints, admin revokes) ---------
    _rule("GET", "/api/v1/auth/tokens", "authenticated", "default", "list own tokens"),
    _rule("POST", "/api/v1/auth/tokens", "admin", "admin", "mint token"),
    _rule("DELETE", "/api/v1/auth/tokens/{token_id}", "admin", "admin", "revoke token"),
    # -- authenticated: analysis workflow -------------------------------
    _rule("POST", "/api/v1/analyze/upload", "authenticated", "upload", "upload file"),
    _rule("POST", "/api/v1/analyze/analyze", "authenticated", "analysis", "submit analysis"),
    # M10: the history listing. Declared before the {analysis_id} wildcard
    # below, as a matter of declaring the exact path first even though the
    # wildcard cannot match it -- the two-segment and one-segment paths are
    # distinct under _path_pattern, and matching on that is a subtlety worth
    # not depending on.
    _rule("GET", "/api/v1/analyze", "authenticated", "default", "analysis history"),
    _rule("GET", "/api/v1/analyze/{analysis_id}", "authenticated", "default", "analysis result"),
    _rule(
        "GET",
        "/api/v1/analyze/{analysis_id}/stream",
        "authenticated",
        "default",
        "SSE progress",
    ),
    _rule(
        "GET",
        "/api/v1/analyze/{analysis_id}/findings/{finding_id}/evidence",
        "authenticated",
        "default",
        "risk finding evidence",
    ),
    # -- authenticated: reports -----------------------------------------
    _rule("GET", "/api/v1/reports/summary/download", "authenticated", "report", "summary PDF"),
    _rule("GET", "/api/v1/reports/{analysis_id}", "authenticated", "report", "report metadata"),
    _rule("GET", "/api/v1/reports/{analysis_id}/download", "authenticated", "report", "report PDF"),
    # -- authenticated: model and dataset inventory ---------------------
    _rule("GET", "/api/v1/models/compatibility", "authenticated", "default", "compat matrix"),
    _rule("GET", "/api/v1/models", "authenticated", "default", "model list"),
    # Must precede the {target_analyzer} wildcard below: match_rule is
    # first-match, so a later literal route would be swallowed by it.
    _rule(
        "GET",
        "/api/v1/models/provenance",
        "authenticated",
        "default",
        "recorded metric evidence classes",
    ),
    # Admin-only: verifying binding re-hashes every artifact, including the
    # 1.4 GB random forest. The recorded digest is readable by any
    # authenticated caller; recomputing it is not.
    _rule(
        "GET",
        "/api/v1/models/provenance/verify",
        "admin",
        "admin",
        "re-hash artifacts to verify binding",
    ),
    # Model selection endpoints (literal paths, before the {target_analyzer}
    # wildcard so they are not swallowed by it).
    _rule(
        "GET",
        "/api/v1/models/algorithms",
        "authenticated",
        "default",
        "list the three supported ML algorithm families",
    ),
    _rule(
        "GET",
        "/api/v1/models/routes",
        "authenticated",
        "default",
        "list authoritative production format routes",
    ),
    _rule(
        "GET",
        "/api/v1/models/selection",
        "authenticated",
        "default",
        "per-route model selection matrix",
    ),
    _rule(
        "GET",
        "/api/v1/models/selection/{route}",
        "authenticated",
        "default",
        "selection detail for one route",
    ),
    _rule(
        "GET",
        "/api/v1/models/selection/history",
        "authenticated",
        "default",
        "selection and override history",
    ),
    _rule(
        "POST",
        "/api/v1/models/selection/{route}/override",
        "admin",
        "admin",
        "administrator override of route selection",
    ),
    _rule(
        "POST",
        "/api/v1/models/selection/{route}/algorithm",
        "admin",
        "admin",
        "select the exact candidate for a route and algorithm family",
    ),
    _rule(
        "POST",
        "/api/v1/models/selection/reevaluate",
        "admin",
        "admin",
        "re-run automatic selection for all routes",
    ),
    _rule(
        "GET",
        "/api/v1/models/{target_analyzer}",
        "authenticated",
        "default",
        "models by target",
    ),
    _rule("GET", "/api/v1/datasets", "authenticated", "default", "dataset list"),
    _rule("GET", "/api/v1/datasets/{name}", "authenticated", "default", "dataset detail"),
    _rule(
        "GET",
        "/api/v1/datasets/{name}/inventory",
        "authenticated",
        "default",
        "dataset inventory record",
    ),
    # Admin-only: deeper validation tiers read multi-gigabyte dataset content and
    # are deliberately not available to a read-only authenticated caller.
    _rule(
        "GET",
        "/api/v1/datasets/{name}/validate",
        "admin",
        "admin",
        "run dataset validation tier",
    ),
    # -- admin: changes the system's verdict-producing behaviour ---------
    _rule("POST", "/api/v1/models/activate", "admin", "admin", "switch active model"),
    _rule(
        "POST",
        "/api/v1/models/activate-exact",
        "admin",
        "admin",
        "activate one exact model identity",
    ),
    _rule(
        "POST",
        "/api/v1/models/deactivate-exact",
        "admin",
        "admin",
        "deactivate one exact model identity",
    ),
    _rule(
        "POST",
        "/api/v1/models/deactivate-subtype",
        "admin",
        "admin",
        "deactivate one PE subtype without touching siblings",
    ),
    _rule(
        "POST",
        "/api/v1/models/refresh",
        "admin",
        "admin",
        "re-read lifecycle state in this API process",
    ),
    # Admin-only: candidate inspection re-hashes an experimental artifact and
    # exposes its path/identity. Read-only, but not an anonymous inventory.
    _rule(
        "GET",
        "/api/v1/models/candidates/{name}/{version}/verify",
        "admin",
        "admin",
        "load an exact candidate and verify its artifact schema",
    ),
    _rule(
        "GET",
        "/api/v1/models/candidates/{name}/{version}",
        "admin",
        "admin",
        "inspect an exact experimental candidate",
    ),
    # -- authenticated: security-intelligence layer ----------------------
    # Read-only analysis of the caller's own upload, so it carries the same
    # access as the analysis workflow rather than admin rights.
    _rule(
        "POST",
        "/api/v1/security-intelligence/yara/scan",
        "authenticated",
        "analysis",
        "YARA scan uploaded bytes",
    ),
    _rule(
        "POST",
        "/api/v1/security-intelligence/ioc/extract",
        "authenticated",
        "analysis",
        "IOC extraction from uploaded bytes",
    ),
    _rule(
        "POST",
        "/api/v1/security-intelligence/capa/scan",
        "authenticated",
        "analysis",
        "capa scan uploaded bytes",
    ),
    _rule(
        "GET",
        "/api/v1/security-intelligence/threat-intel/lookup",
        "authenticated",
        "default",
        "threat-intel indicator lookup",
    ),
    _rule(
        "POST",
        "/api/v1/security-intelligence/stix/export",
        "authenticated",
        "report",
        "export STIX bundle",
    ),
    _rule(
        "POST",
        "/api/v1/security-intelligence/stix/import",
        "authenticated",
        "report",
        "validate STIX bundle",
    ),
    _rule(
        "GET",
        "/api/v1/security-intelligence/attck/techniques",
        "authenticated",
        "default",
        "ATT&CK technique list",
    ),
    _rule(
        "GET",
        "/api/v1/security-intelligence/attck/coverage",
        "authenticated",
        "report",
        "ATT&CK detection coverage report",
    ),
    _rule(
        "GET",
        "/api/v1/security-intelligence/attck/coverage/techniques",
        "authenticated",
        "report",
        "ATT&CK coverage technique rows",
    ),
    _rule(
        "GET",
        "/api/v1/security-intelligence/attck/coverage/gaps",
        "authenticated",
        "report",
        "ATT&CK coverage gaps",
    ),
    _rule(
        "GET",
        "/api/v1/security-intelligence/attck/coverage/mappings",
        "authenticated",
        "report",
        "ATT&CK detector mappings",
    ),
    _rule(
        "GET",
        "/api/v1/security-intelligence/attck/coverage/techniques/{technique_id}",
        "authenticated",
        "report",
        "ATT&CK coverage detail for one technique",
    ),
    _rule(
        "GET",
        "/api/v1/security-intelligence/attck/coverage/export",
        "authenticated",
        "report",
        "export ATT&CK Navigator layer",
    ),
    _rule(
        "GET",
        "/api/v1/security-intelligence/explain/{analysis_id}",
        "authenticated",
        "default",
        "explain analysis evidence",
    ),
    # -- authenticated: investigation workspace -----------------------------
    # Case ownership is enforced inside the store; the policy gate keeps the
    # endpoints authenticated-only.
    _rule("GET", "/api/v1/cases", "authenticated", "default", "list investigation cases"),
    _rule("POST", "/api/v1/cases", "authenticated", "default", "create investigation case"),
    _rule(
        "GET", "/api/v1/cases/{case_id}", "authenticated", "default", "investigation case detail"
    ),
    _rule(
        "PATCH", "/api/v1/cases/{case_id}", "authenticated", "default", "update investigation case"
    ),
    _rule(
        "DELETE",
        "/api/v1/cases/{case_id}",
        "authenticated",
        "default",
        "delete investigation case",
    ),
    _rule(
        "POST",
        "/api/v1/cases/{case_id}/analyses",
        "authenticated",
        "default",
        "link analysis to case",
    ),
    _rule(
        "DELETE",
        "/api/v1/cases/{case_id}/analyses/{analysis_id}",
        "authenticated",
        "default",
        "unlink analysis from case",
    ),
    _rule(
        "GET",
        "/api/v1/cases/{case_id}/evidence",
        "authenticated",
        "default",
        "evidence linked to a case",
    ),
    _rule(
        "POST",
        "/api/v1/cases/{case_id}/notes",
        "authenticated",
        "default",
        "add analyst note",
    ),
    _rule(
        "GET",
        "/api/v1/cases/{case_id}/timeline",
        "authenticated",
        "default",
        "case timeline",
    ),
    _rule(
        "POST",
        "/api/v1/cases/{case_id}/export",
        "authenticated",
        "report",
        "build evidence package",
    ),
    _rule(
        "GET",
        "/api/v1/cases/{case_id}/export/download",
        "authenticated",
        "report",
        "download evidence package",
    ),
    _rule(
        "GET",
        "/api/v1/cases/{case_id}/exports",
        "authenticated",
        "default",
        "list case exports",
    ),
    # -- authenticated: threat intelligence (cross-analysis pivot & graph) --
    _rule(
        "GET",
        "/api/v1/threat-intel/pivot",
        "authenticated",
        "default",
        "pivot from one IOC to related analyses",
    ),
    _rule(
        "GET",
        "/api/v1/threat-intel/graph",
        "authenticated",
        "default",
        "evidence-backed threat relationship graph",
    ),
    _rule(
        "GET",
        "/api/v1/analyze/{analysis_id}/attribution",
        "authenticated",
        "default",
        "analysis attribution",
    ),
    _rule(
        "POST",
        "/api/v1/analyze/{analysis_id}/attribution/{attribution_id}/review",
        "authenticated",
        "default",
        "review analysis attribution",
    ),
    _rule(
        "GET",
        "/api/v1/attribution/families",
        "authenticated",
        "default",
        "attributed malware families",
    ),
    _rule(
        "GET",
        "/api/v1/attribution/campaigns",
        "authenticated",
        "default",
        "attributed campaigns",
    ),
    # -- authenticated: YARA rule management -------------------------------
    _rule(
        "GET",
        "/api/v1/yara/rules",
        "authenticated",
        "default",
        "list YARA rules",
    ),
    _rule(
        "POST",
        "/api/v1/yara/rules",
        "authenticated",
        "default",
        "create YARA rule",
    ),
    _rule(
        "GET",
        "/api/v1/yara/rules/{rule_id}",
        "authenticated",
        "default",
        "get YARA rule",
    ),
    _rule(
        "PATCH",
        "/api/v1/yara/rules/{rule_id}",
        "authenticated",
        "default",
        "update YARA rule",
    ),
    _rule(
        "DELETE",
        "/api/v1/yara/rules/{rule_id}",
        "authenticated",
        "default",
        "delete YARA rule",
    ),
    _rule(
        "POST",
        "/api/v1/yara/rules/{rule_id}/validate",
        "authenticated",
        "default",
        "validate YARA rule",
    ),
    _rule(
        "GET",
        "/api/v1/yara/rules/{rule_id}/versions",
        "authenticated",
        "default",
        "list YARA rule versions",
    ),
    _rule(
        "GET",
        "/api/v1/yara/rules/{rule_id}/versions/{version_id}",
        "authenticated",
        "default",
        "get YARA rule version",
    ),
    _rule(
        "POST",
        "/api/v1/yara/rules/{rule_id}/test",
        "authenticated",
        "default",
        "test YARA rule",
    ),
    _rule(
        "GET",
        "/api/v1/yara/tests/{test_id}",
        "authenticated",
        "default",
        "get YARA test result",
    ),
    _rule(
        "GET",
        "/api/v1/yara/ruleset",
        "authenticated",
        "default",
        "get active YARA ruleset",
    ),
    _rule(
        "POST",
        "/api/v1/yara/rules/{rule_id}/activate",
        "admin",
        "admin",
        "activate YARA rule (global detection policy)",
    ),
    _rule(
        "POST",
        "/api/v1/yara/rules/{rule_id}/deactivate",
        "admin",
        "admin",
        "deactivate YARA rule (global detection policy)",
    ),
    _rule(
        "POST",
        "/api/v1/yara/ruleset/rollback",
        "admin",
        "admin",
        "rollback YARA ruleset (global detection policy)",
    ),
    # -- authenticated: watchlist management ----------------------------------
    _rule(
        "POST",
        "/api/v1/watchlist",
        "authenticated",
        "default",
        "create watchlist entry",
    ),
    _rule(
        "GET",
        "/api/v1/watchlist",
        "authenticated",
        "default",
        "list watchlist entries",
    ),
    _rule(
        "GET",
        "/api/v1/watchlist/{entry_id}",
        "authenticated",
        "default",
        "get watchlist entry",
    ),
    _rule(
        "PATCH",
        "/api/v1/watchlist/{entry_id}",
        "authenticated",
        "default",
        "update watchlist entry",
    ),
    _rule(
        "DELETE",
        "/api/v1/watchlist/{entry_id}",
        "authenticated",
        "default",
        "delete watchlist entry",
    ),
    # -- authenticated: alert management --------------------------------------
    _rule(
        "GET",
        "/api/v1/alerts",
        "authenticated",
        "default",
        "list alerts",
    ),
    _rule(
        "GET",
        "/api/v1/alerts/{alert_id}",
        "authenticated",
        "default",
        "get alert",
    ),
    _rule(
        "POST",
        "/api/v1/alerts/{alert_id}/acknowledge",
        "authenticated",
        "default",
        "acknowledge alert",
    ),
    _rule(
        "POST",
        "/api/v1/alerts/{alert_id}/resolve",
        "authenticated",
        "default",
        "resolve alert",
    ),
    _rule(
        "POST",
        "/api/v1/alerts/{alert_id}/dismiss",
        "authenticated",
        "default",
        "dismiss alert",
    ),
    # -- admin: notification configuration ------------------------------------
    _rule(
        "GET",
        "/api/v1/notifications/config",
        "admin",
        "default",
        "get notification config",
    ),
    _rule(
        "POST",
        "/api/v1/notifications/config",
        "admin",
        "default",
        "create/update notification config",
    ),
    # -- authenticated: cross-analysis similarity ---------------------------------
    _rule(
        "GET",
        "/api/v1/similarity/samples/{sample_id}/similar",
        "authenticated",
        "default",
        "find samples similar to one sample",
    ),
    _rule(
        "GET",
        "/api/v1/similarity/clusters",
        "authenticated",
        "default",
        "list similarity clusters",
    ),
    # -- rescan: user-owned jobs, admin-only policy and destructive cleanup --
    _rule(
        "GET",
        "/api/v1/rescan/eligibility",
        "authenticated",
        "analysis",
        "preview rescan eligibility",
    ),
    _rule(
        "POST",
        "/api/v1/rescan/jobs",
        "authenticated",
        "analysis",
        "create owned rescan job",
    ),
    _rule(
        "GET",
        "/api/v1/rescan/jobs",
        "authenticated",
        "default",
        "list owned rescan jobs",
    ),
    _rule(
        "GET",
        "/api/v1/rescan/jobs/{job_id}",
        "authenticated",
        "default",
        "owned rescan job detail",
    ),
    _rule(
        "POST",
        "/api/v1/rescan/jobs/{job_id}/cancel",
        "authenticated",
        "analysis",
        "cancel owned rescan job",
    ),
    _rule(
        "GET",
        "/api/v1/rescan/jobs/{job_id}/records",
        "authenticated",
        "default",
        "owned rescan job records",
    ),
    _rule(
        "GET",
        "/api/v1/analyses/{analysis_id}/rescans",
        "authenticated",
        "default",
        "rescans for an owned analysis",
    ),
    _rule(
        "GET",
        "/api/v1/rescan/schedules",
        "admin",
        "admin",
        "list global rescan schedules",
    ),
    _rule(
        "POST",
        "/api/v1/rescan/schedules",
        "admin",
        "admin",
        "create global rescan schedule",
    ),
    _rule(
        "PUT",
        "/api/v1/rescan/schedules/{schedule_id}",
        "admin",
        "admin",
        "update global rescan schedule",
    ),
    _rule(
        "GET",
        "/api/v1/rescan/config",
        "authenticated",
        "default",
        "rescan and retention configuration",
    ),
    _rule(
        "POST",
        "/api/v1/rescan/retention/cleanup",
        "admin",
        "admin",
        "managed retention cleanup",
    ),
    # -- authenticated: dashboard pages ----------------------------------
    _rule("GET", "/dashboard", "authenticated", "default", "dashboard"),
    _rule("GET", "/dashboard/upload", "authenticated", "default", "upload page"),
    _rule("GET", "/dashboard/history", "authenticated", "default", "history page"),
    _rule("GET", "/dashboard/analyses", "authenticated", "default", "analyses page"),
    _rule("GET", "/dashboard/reports", "authenticated", "default", "reports page"),
    _rule("GET", "/dashboard/cases", "authenticated", "default", "investigation cases page"),
    _rule("GET", "/dashboard/cases/new", "authenticated", "default", "new investigation case form"),
    _rule("POST", "/dashboard/cases", "authenticated", "default", "create investigation case"),
    _rule(
        "GET", "/dashboard/cases/{case_id}", "authenticated", "default", "investigation case page"
    ),
    _rule("GET", "/dashboard/about", "authenticated", "default", "about page"),
    _rule("GET", "/dashboard/models", "authenticated", "default", "models page"),
    _rule("GET", "/dashboard/yara", "authenticated", "default", "YARA workbench page"),
    _rule(
        "GET", "/dashboard/threat-intel", "authenticated", "default", "threat intelligence page"
    ),
    _rule(
        "GET", "/dashboard/attack-coverage", "authenticated", "default", "ATT&CK coverage page"
    ),
    _rule(
        "GET", "/dashboard/attribution", "authenticated", "default", "attribution explorer page"
    ),
    _rule("GET", "/dashboard/analysis/{analysis_id}", "authenticated", "default", "analysis page"),
    _rule(
        "GET",
        "/dashboard/analysis/{analysis_id}/model-explanation",
        "authenticated",
        "default",
        "model explanation page",
    ),
    _rule(
        "GET",
        "/dashboard/analysis/{analysis_id}/findings/{finding_id}",
        "authenticated",
        "default",
        "risk finding evidence page",
    ),
    _rule(
        "POST",
        "/dashboard/analysis/{analysis_id}/cases",
        "authenticated",
        "default",
        "link analysis to a case",
    ),
    _rule("GET", "/dashboard/watchlist", "authenticated", "default", "watchlist page"),
    _rule("GET", "/dashboard/alerts", "authenticated", "default", "alerts page"),
    _rule(
        "GET",
        "/dashboard/feedback/evaluation",
        "authenticated",
        "default",
        "feedback evaluation page",
    ),
    _rule(
        "POST",
        "/dashboard/analysis/{analysis_id}/feedback",
        "authenticated",
        "default",
        "submit analyst feedback from dashboard",
    ),
    # -- authenticated: analyst feedback --------------------------------------
    _rule(
        "POST",
        "/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        "authenticated",
        "default",
        "submit analyst feedback",
    ),
    _rule(
        "GET",
        "/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        "authenticated",
        "default",
        "get analyst feedback for analysis",
    ),
    _rule(
        "GET",
        "/api/v1/analyst-feedback/feedback",
        "authenticated",
        "default",
        "list analyst feedback",
    ),
    _rule(
        "PATCH",
        "/api/v1/analyst-feedback/feedback/{feedback_id}",
        "authenticated",
        "default",
        "update analyst feedback",
    ),
    _rule(
        "DELETE",
        "/api/v1/analyst-feedback/feedback/{feedback_id}",
        "authenticated",
        "default",
        "delete analyst feedback",
    ),
    _rule(
        "GET",
        "/api/v1/analyst-feedback/feedback/evaluation",
        "authenticated",
        "default",
        "feedback evaluation metrics",
    ),
    _rule(
        "GET",
        "/api/v1/analyst-feedback/feedback/export",
        "authenticated",
        "default",
        "export feedback dataset",
    ),
    _rule(
        "GET",
        "/api/v1/analyst-feedback/feedback/{feedback_id}/audit",
        "authenticated",
        "default",
        "get audit trail for feedback",
    ),
)

#: Paths matched only as a prefix (static assets).
#: Keyword arguments, because the positional order of ``Rule`` puts
#: ``csrf_required`` (a bool) fifth: passing "static assets" positionally landed
#: a truthy string in ``csrf_required`` and ``None`` in ``note``.
PREFIX_RULES: tuple[Rule, ...] = (
    Rule(
        "GET",
        "/static",
        "public",
        bucket="none",
        note="static assets",
    ),
    Rule(
        "GET",
        "/assets",
        "public",
        bucket="none",
        note="React build assets",
    ),
)

#: Rate limit per bucket, in requests per ``rate_limit_window_seconds``.
_BUCKET_SETTING = {
    "login": "login_rate_limit_per_minute",
    "upload": "upload_rate_limit_per_minute",
    "analysis": "analysis_rate_limit_per_minute",
    "report": "report_rate_limit_per_minute",
    "admin": "admin_rate_limit_per_minute",
    "default": "rate_limit_per_minute",
}


def _trailing_normalised(path: str) -> str:
    if len(path) > 1 and path.endswith("/"):
        return path.rstrip("/") or "/"
    return path


def match_rule(method: str, path: str) -> Rule | None:
    """Return the policy rule for a request, or ``None`` when there is none.

    ``None`` is the deny-by-default answer: the caller must reject the request
    rather than let it through unauthenticated.
    """
    method = method.upper()
    normalised = _trailing_normalised(path)
    for rule in POLICY:
        if rule.matches(method, normalised):
            return rule
    for rule in PREFIX_RULES:
        if rule.matches(method, normalised) or normalised.startswith(rule.path + "/"):
            return rule
    return None


def is_protected_path(path: str) -> bool:
    return _trailing_normalised(path).startswith(PROTECTED_PREFIXES)


def requires_admin(rule: Rule | None) -> bool:
    return bool(rule and rule.access == "admin")


def required_scope(rule: Rule | None) -> Scope | None:
    """Scope a bearer token needs for this rule.

    Derived from the existing access level and method so every route inherits
    the policy instead of declaring a second, drift-prone scope table. Roles
    are still checked separately: scopes restrict tokens, they never grant a
    role the token holder does not have.
    """
    if rule is None or rule.access == "public":
        return None
    if rule.access == "admin":
        return "admin"
    if rule.method in ("GET", "HEAD", "OPTIONS"):
        return "read"
    return "write"


def bearer_scope_allowed(principal: Principal | None, rule: Rule | None) -> bool:
    """Fail closed for bearer tokens with absent, partial or malformed scopes."""
    if principal is None or not principal.is_bearer:
        return True
    needed = required_scope(rule)
    return needed is None or needed in principal.scopes


def bucket_limit(bucket: RateBucket) -> int:
    """Resolve a bucket to its configured requests-per-window allowance."""
    if bucket == "none":
        return 0
    return int(getattr(settings, _BUCKET_SETTING[bucket]))
