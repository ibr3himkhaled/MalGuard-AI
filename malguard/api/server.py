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
    auth,
    cases,
    datasets,
    health,
    models,
    notifications,
    reports,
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

logger = get_logger("server")

#: How long shutdown waits for already-started analyses to reach a terminal
#: state before reclaiming the worker pool and releasing the database. Bounded
#: so a wedged sample cannot prevent the process from exiting.
SHUTDOWN_DRAIN_SECONDS = 30.0

# Only the static mount is served from here; templates are rendered by
# ``malguard.dashboard.routes``, which owns the Jinja environment.
static_dir = Path(__file__).parent.parent / "dashboard" / "static"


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
    removed = cleanup_orphaned_uploads(settings.upload_path)
    if removed:
        logger.info("Removed %d orphaned upload(s) on startup", removed)
    analysis_pool.start()
    try:
        yield
    finally:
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
    #   SecurityHeaders -> CORS -> Security -> app
    # so CORS must be registered second: otherwise preflight OPTIONS requests
    # hit the deny-by-default policy (which has no OPTIONS rules) and every
    # cross-origin call fails before it starts. Security headers go on last so
    # that even a CORS or policy rejection carries them.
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
    # Direct route registration (include_router has issues with this router)
    for route in yara_rules.router.routes:
        app.routes.append(route)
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
    # Direct route registration (include_router has issues with this router)
    from fastapi.routing import APIRoute
    for route in analyst_feedback.router.routes:
        if isinstance(route, APIRoute):
            app.routes.append(
                APIRoute(
                    path="/api/v1/analyst-feedback" + route.path,
                    endpoint=route.endpoint,
                    methods=route.methods,
                    name=route.name,
                    response_model=route.response_model,
                    status_code=route.status_code,
                    tags=route.tags,
                    dependencies=route.dependencies,
                    summary=route.summary,
                    description=route.description,
                    response_description=route.response_description,
                    deprecated=route.deprecated,
                    operation_id=route.operation_id,
                    response_class=route.response_class,
                )
            )
    app.include_router(cases.router, prefix="/api/v1/cases", tags=["investigation"])
    app.include_router(
        security_intelligence.router,
        prefix="/api/v1/security-intelligence",
        tags=["security-intelligence"],
    )

    return app


app = create_app()
