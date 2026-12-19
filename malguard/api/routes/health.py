from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter, Response

from config.settings import settings
from malguard.api.analysis_store import analysis_store
from malguard.api.routes.models import registry as model_registry
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.common.utils.logger import get_logger
from malguard.db.bootstrap import database_status

router = APIRouter(tags=["health"])

logger = get_logger("routes.health")

SERVICE_VERSION = "3.0.0"


def _failed(check: str, exc: Exception) -> dict:
    """Log the failure and return only its class name.

    Exception messages routinely contain absolute paths or DSNs, and the
    detailed health payload is designed to be safe to republish.
    """
    logger.exception("health check failed: %s", check)
    return {"ok": False, "detail": type(exc).__name__}


def _check_model() -> dict:
    """Report the active production model inventory, without naming any single
    contract as load-bearing.

    The check used to assert that ``target_analyzer='universal'`` had an active
    model. The universal model is retired from PE production and deactivated,
    and no single contract is privileged any more: a deployment is model-healthy
    when its registry holds at least one active model, and the payload names
    every active model so an operator can see what is actually serving.
    """
    try:
        # The models route's registry, not a fresh one: a new ModelRegistry()
        # re-reads every sidecar on every health request, which is a directory
        # scan this check does not need and the models route already caches.
        active = [
            (record.get("name"), record.get("version"), record.get("target_analyzer"))
            for record in model_registry.list_models()
            if record.get("is_active")
        ]
    except Exception as exc:
        return _failed("model", exc)
    if not active:
        return {"ok": False, "detail": "no active model registered in the production registry"}
    return {
        "ok": True,
        "active_model": f"{active[0][0]} v{active[0][1]}",
        "active_models": [f"{name} v{version}" for name, version, _ in sorted(active)],
        "active_count": len(active),
    }


def _check_storage(upload_dir: Path) -> dict:
    try:
        safe_ensure_dir(upload_dir)
        probe = upload_dir / ".healthcheck"
        probe.write_bytes(b"ok")
        probe.unlink()
    except Exception as exc:
        return _failed("storage", exc)
    # No path. The write probe above is what proves the directory is usable, and
    # ``/health`` is authenticated today but is also the payload most likely to
    # be republished on a status page -- where "/srv/data/uploads is fine" is
    # noise and "the upload directory is writable" is the whole message.
    return {"ok": True}


def _check_history() -> dict:
    try:
        return {
            "ok": True,
            "completed_analyses": analysis_store.count(),
            "in_flight_analyses": analysis_store.pending_count(),
        }
    except Exception as exc:
        return _failed("history", exc)


def _check_database() -> dict:
    """Report that the schema is present and current, never where it lives.

    Distinct from ``history``: a readable history on a schema that is behind the
    migration head is a deployment that will fail on the next startup, and an
    operator needs to see that here rather than at the next deploy. The DSN and
    the filesystem path are deliberately absent -- ``/health`` is authenticated
    today, but a health payload is the kind of thing that ends up in a public
    status page, and a schema revision is useful there while a path is not.
    """
    try:
        return database_status()
    except Exception as exc:  # pragma: no cover - database_status catches its own
        return {**_failed("database", exc), "backend": "unknown"}


def _check_reports() -> dict:
    """Report whether reports can be persisted, not where they would go.

    Same reason as ``_check_storage``: the path is omitted so no check in this
    payload disagrees with the database check about disclosing one.
    """
    try:
        report_dir = settings.report_path
        return {"ok": True, "persisted": report_dir.is_dir()}
    except Exception as exc:
        return _failed("reports", exc)


def _build_checks() -> dict[str, dict]:
    """Every check touches the filesystem or parses the history store, so the
    whole block is built in a worker thread: ``/health`` must stay fast even
    while uploads are saturating the disk (audit defect C6, milestone M4)."""
    return {
        "model": _check_model(),
        "storage": _check_storage(settings.upload_path),
        "history": _check_history(),
        "database": _check_database(),
        "reports": _check_reports(),
    }


@router.get("/health/live")
async def liveness():
    """Minimal liveness probe. The only endpoint that stays public.

    It reports *whether the process is answering* and nothing else -- no
    version, no filesystem paths, no model name, no counts. The detailed
    ``/health`` response below does disclose all of those, so it requires an
    authenticated principal (see ``docs/security/AUTHORIZATION.md``).
    """
    return {"status": "alive"}


@router.get("/health")
async def health_check(response: Response):
    checks = await asyncio.to_thread(_build_checks)
    healthy = all(c.get("ok") for c in checks.values())
    if not healthy:
        response.status_code = 503
    return {
        "status": "healthy" if healthy else "degraded",
        "service": "MalGuard AI",
        "version": SERVICE_VERSION,
        "checks": checks,
    }
