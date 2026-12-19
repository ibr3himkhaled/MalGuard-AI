from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncGenerator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from config.settings import settings
from malguard.api.routes import (
    alerts,
    analyst_feedback,
    analyze,
    attribution,
    auth,
    cases,
    datasets,
    desktop,
    health,
    models,
    notifications,
    reports,
    rescan,
    security_intelligence,
    similarity,
    threat_intel,
    ui,
    watchlist,
    yara_rules,
)
from malguard.common.utils.file_utils import cleanup_orphaned_uploads
from malguard.common.utils.logger import get_logger, setup_logging
from malguard.core.exceptions import (
    FileTooLarge,
    FileTypeNotSupported,
    MalGuardError,
    PathTraversalDetected,
)
from malguard.db.bootstrap import bootstrap_database, drain_database
from malguard.execution.pool import analysis_pool
from malguard.frontend.spa import register_spa
from malguard.security.headers import SecurityHeadersMiddleware
from malguard.security.middleware import SecurityMiddleware
from malguard.security.upload_admission import UploadAdmissionMiddleware

logger = get_logger("server")

#: How long shutdown waits for already-started analyses to reach a terminal
#: state before reclaiming the worker pool and releasing the database. Bounded
#: so a wedged sample cannot prevent the process from exiting.
SHUTDOWN_DRAIN_SECONDS = 30.0

# Only the static mount is served from here; templates are rendered by
# ``malguard.dashboard.routes``, which owns the Jinja environment.
static_dir = Path(__file__).parent.parent / "dashboard" / "static"


def _warm_route_fields(app: FastAPI) -> None:
    """Force FastAPI's lazy per-route pydantic work to happen at startup.

    Touching ``response_field`` on a route that has not built it yet builds it,
    and ``openapi()`` walks every route and its dependant. Both are cheap here
    and expensive on the event loop, which is the whole point. Never raises: a
    warm-up that can stop the application starting is worse than a slow first
    request.
    """
    try:
        for route in app.routes:
            for attribute in ("response_field", "stream_item_field"):
                getattr(route, attribute, None)
            for field in (getattr(route, "response_fields", None) or {}).values():
                getattr(field, "validate", None)
            dependant = getattr(route, "dependant", None)
            if dependant is not None:
                getattr(dependant, "body_params", None)
                getattr(dependant, "dependencies", None)
        app.openapi()
    except Exception:  # pragma: no cover - warm-up must never break startup
        logger.debug("route field warm-up skipped", exc_info=True)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    setup_logging()
    if not settings.secret_key:  # pragma: no cover - validator guarantees a value
        logger.error("MALGUARD_SECRET_KEY is not set; sessions will not survive a restart")
    # The database is opened before anything that could need it, and on a worker
    # thread: this runs inside the event loop, and SQLite is a blocking store.
    # Startup ordering is deliberate -- a wrong schema is a hard failure here
    # rather than a request-time error on the first upload, and recovery runs
    # only once the schema is known good.
    await run_in_threadpool(bootstrap_database)
    # Migrate legacy plaintext notification secrets before delivery starts.
    # An ephemeral development key is deliberately refused; defer migration
    # until the operator supplies a stable MALGUARD_SECRET_KEY.
    try:
        from malguard.security.secret_encryption import (
            migrate_legacy_notification_secrets,
        )

        migrated_secrets = await run_in_threadpool(
            migrate_legacy_notification_secrets
        )
    except RuntimeError:
        # Keep the log static: exception messages can contain sensitive data.
        logger.warning(
            "Legacy notification secret migration deferred; configure a stable "
            "MALGUARD_SECRET_KEY before sending email notifications."
        )
    else:
        if migrated_secrets:
            logger.info("Legacy notification secrets were encrypted at startup")
    # Shipped heuristic rules live in the database-backed store the scanner
    # reads. Seeding is idempotent and never re-enables a rule an operator
    # disabled.
    try:
        from malguard.forensics.yara_rules import seed_shipped_yara_rules

        await run_in_threadpool(seed_shipped_yara_rules)
    except Exception:
        logger.exception("shipped YARA rule seeding failed")
    # Keep one analysis timeout plus a grace window: another worker may have a
    # live upload with this same path, and startup must not delete it.
    removed = cleanup_orphaned_uploads(
        settings.upload_path,
        max_age_seconds=settings.analysis_timeout_seconds + 60,
    )
    if removed:
        logger.info("Removed %d orphaned upload(s) on startup", len(removed))
    analysis_pool.start()
    # Build every route's response field and the OpenAPI schema now, on a worker
    # thread. FastAPI constructs a pydantic TypeAdapter for a response model
    # lazily, and that construction was measured taking 176 ms on the event loop
    # the first time a route was used (C6, traced on CI). Paying it at startup
    # keeps the first request of a run from blocking the loop.
    await run_in_threadpool(_warm_route_fields, app)
    try:
        from malguard.forensics.rescan_store import rescan_store
        rescan_store.recover_interrupted()
        rescan_store.start_scheduler()
    except Exception:
        logger.exception("rescan startup recovery/scheduler failed")
    try:
        yield
    finally:
        try:
            from malguard.forensics.rescan_store import rescan_store
            rescan_store.stop_scheduler()
        except Exception:
            logger.exception("rescan scheduler stop failed")
        # Shutdown order is load-bearing. Jobs that are already running are
        # allowed to finish *first*, while the worker pool is still up and the
        # engine is still open, so a result cannot be written through a pool
        # that is being torn down. Only then are the workers reclaimed and the
        # connections released. The wait is bounded, so a wedged sample delays
        # shutdown rather than preventing it, and a drain that times out is
        # logged rather than assumed.
        from malguard.execution.executor import analysis_executor

        if not await analysis_executor.wait_idle(timeout=SHUTDOWN_DRAIN_SECONDS):
            logger.warning(
                "%d analysis job(s) still in flight after %.0fs; shutting down anyway",
                analysis_executor.in_flight,
                SHUTDOWN_DRAIN_SECONDS,
            )
        analysis_pool.shutdown()
        await run_in_threadpool(drain_database)


def create_app() -> FastAPI:
    docs_url = "/docs" if settings.enable_openapi else None
    redoc_url = "/redoc" if settings.enable_openapi else None
    openapi_url = "/openapi.json" if settings.enable_openapi else None

    app = FastAPI(
        title="MalGuard AI",
        description="File type detection and risk analysis API. A malware verdict is only "
        "issued when the registered model accepts the analysis features; otherwise the "
        "verdict is inconclusive.",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
    )

    # Registration order matters: ``add_middleware`` inserts at position 0, so
    # the LAST registration ends up outermost. The desired outside-in order is
    #   SecurityHeaders -> CORS -> Security -> UploadAdmission -> app
    # so CORS must be registered second: otherwise preflight OPTIONS requests
    # hit the deny-by-default policy (which has no OPTIONS rules) and every
    # cross-origin call fails before it starts. Security headers go on last so
    # that even a CORS or policy rejection carries them. Upload admission is
    # registered first (innermost): authentication and rate limiting decide
    # *who* may upload before a body slot is spent, and the body gate still runs
    # before FastAPI parses the multipart stream.
    app.add_middleware(UploadAdmissionMiddleware)
    app.add_middleware(SecurityMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=settings.cors_allow_credentials,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-CSRF-Token", "Accept"],
        expose_headers=[
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
            "Retry-After",
        ],
        max_age=600,
    )
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(FileTypeNotSupported)
    async def file_type_not_supported_handler(request: Request, exc: FileTypeNotSupported):
        return JSONResponse(
            status_code=422,
            content={"detail": str(exc), "error": "file_type_not_supported"},
        )

    @app.exception_handler(FileTooLarge)
    async def file_too_large_handler(request: Request, exc: FileTooLarge):
        return JSONResponse(
            status_code=413,
            content={"detail": str(exc), "error": "file_too_large"},
        )

    @app.exception_handler(PathTraversalDetected)
    async def path_traversal_handler(request: Request, exc: PathTraversalDetected):
        return JSONResponse(
            status_code=422,
            content={"detail": str(exc), "error": "path_traversal_detected"},
        )

    @app.exception_handler(MalGuardError)
    async def malguard_error_handler(request: Request, exc: MalGuardError):
        return JSONResponse(
            status_code=400,
            content={"detail": str(exc), "error": "malguard_error"},
        )

    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", include_in_schema=False)
    async def root():
        return RedirectResponse(url="/dashboard")

    # The built React console is registered before the Jinja router so its
    # production paths win. With no build (or MALGUARD_FRONTEND_LEGACY=1) the
    # existing templates keep serving, which is the rollback path.
    register_spa(app)

    from malguard.dashboard.routes import router as dashboard_router

    app.include_router(dashboard_router)

    app.include_router(health.router, prefix="/api/v1", tags=["health"])
    app.include_router(desktop.router, tags=["desktop"])
    app.include_router(ui.router, prefix="/api/v1", tags=["ui"])
    app.include_router(auth.router)
    app.include_router(analyze.router, prefix="/api/v1/analyze", tags=["analyze"])
    app.include_router(models.router, prefix="/api/v1/models", tags=["models"])
    app.include_router(datasets.router, prefix="/api/v1/datasets", tags=["datasets"])
    app.include_router(reports.router, prefix="/api/v1/reports", tags=["reports"])
    app.include_router(
        threat_intel.router, prefix="/api/v1/threat-intel", tags=["threat-intel"]
    )
    app.include_router(
        similarity.router, prefix="/api/v1/similarity", tags=["threat-intel"]
    )
    app.include_router(
        yara_rules.router, prefix="/api/v1/yara", tags=["threat-intel"]
    )
    app.include_router(
        watchlist.router, prefix="/api/v1/watchlist", tags=["watchlist"]
    )
    app.include_router(alerts.router, prefix="/api/v1/alerts", tags=["alerts"])
    app.include_router(
        notifications.router, prefix="/api/v1", tags=["notifications"]
    )
    app.include_router(
        analyst_feedback.router, prefix="/api/v1/analyst-feedback", tags=["analyst-feedback"]
    )
    app.include_router(cases.router, prefix="/api/v1/cases", tags=["investigation"])
    app.include_router(attribution.router, prefix="/api/v1", tags=["attribution"])
    app.include_router(rescan.router, prefix="/api/v1", tags=["rescan"])
    app.include_router(
        security_intelligence.router,
        prefix="/api/v1/security-intelligence",
        tags=["security-intelligence"],
    )

    return app


app = create_app()
