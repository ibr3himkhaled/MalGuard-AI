"""Container entrypoint: a production Uvicorn run, and nothing else.

The image's ``ENTRYPOINT`` points here rather than at a Uvicorn command line, for
two reasons that a command line cannot express.

**It reports the database target, and it no longer refuses to migrate.** On
2026-09-29 a container that ran ``alembic upgrade head`` on boot rewrote the
production database, and the entrypoint answered by forcing the migration flag
off for every deployment. That left an older install serving a stale schema: the
first INSERT against a new column returned 500, which is a wall a user cannot
act on. The safety that incident called for now lives where the migration
happens -- ``malguard.db.bootstrap`` takes the verified pre-migration backup,
restores it if the upgrade fails, refuses a database that is not recognisably
MalGuard's own, and refuses to serve a schema that did not land at head. The
flag is therefore honoured here, and overridden only in the test environment,
where a suite must never migrate a file it did not create.

**It logs the resolved database target before serving.** The M10.1 lesson is
that a switch being set is not evidence that it took effect, and that a process
which silently opens the wrong database is worse than one which refuses. The
resolved target, and what decided it, is printed at startup, so a wrong target is
visible in the first thirty lines of the log rather than in a customer's data.

Usage
-----
    python -m malguard.api.server_entry
    python -m malguard.api.server_entry --port 9000 --check-only
"""

from __future__ import annotations

import argparse
import logging
import sys

from config.database import resolve_database
from malguard.db.bootstrap import database_status

logger = logging.getLogger("malguard.entrypoint")

#: Uvicorn is told to wait this long for in-flight requests. The application's
#: own drain is 30s (SHUTDOWN_DRAIN_SECONDS in malguard.api.server) and it has to
#: finish before the process may exit, so this must be the larger number. Getting
#: this backwards does not fail loudly: Uvicorn simply kills the process while the
#: drain is running, and analyses that were nearly finished are recorded as
#: failed.
GRACEFUL_SHUTDOWN_SECONDS = 60

#: How long a container that never becomes healthy is given before Docker marks
#: it unhealthy and the restart policy takes over.
STARTUP_LOG = "MalGuard starting: env=%s migrate_on_startup=%s (%s) -> %s"

def _in_test_environment() -> bool:
    """Whether this process is a test run rather than a deployment.

    Asked of the interpreter, not of ``settings.env``: the settings object is
    built once at import, so an environment variable set later never reaches it,
    and "test" is not a deployment environment any build ships with. A test
    process must never migrate a database it did not create; a deployment must
    be able to migrate its own.
    """
    import os

    return "pytest" in sys.modules or "PYTEST_CURRENT_TEST" in os.environ


def _apply_startup_migration_policy() -> bool:
    """Force the migration flag off in a test run only.

    Returns whether it was forced, so the startup line says which of the two
    decided the value the process will actually use.
    """
    from config.settings import settings

    forced = _in_test_environment()
    if forced:
        settings.migrate_on_startup = False
    return forced


def _log_startup(forced: bool = False) -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )
    resolved = resolve_database()
    from config.settings import settings

    print(
        STARTUP_LOG
        % (
            settings.env,
            settings.migrate_on_startup,
            "forced off: test run" if forced else "from configuration",
            resolved.path if resolved.path else resolved.url,
        ),
        flush=True,
    )
    print(resolved.describe(), flush=True)

    # One schema line for every startup method, so a run against the wrong file
    # shows up before it serves. A missing SQLite file is reported, not created:
    # --check-only is a diagnostic, not a first run.
    target_missing = bool(
        resolved.is_sqlite and resolved.path is not None and not resolved.path.exists()
    )
    status: dict[str, object] = {}
    if target_missing:
        print(f"database schema    : missing ({resolved.path}); not created", flush=True)
    else:
        status = database_status()
        revision = status.get("schema_revision") or "(unstamped)"
        current = "yes" if status.get("schema_current") else "no"
        print(f"database schema    : revision={revision} current={current}", flush=True)

    if not settings.secret_key:
        # Not fatal: the app generates an ephemeral one and logs loudly, so an
        # operator can still reach the health endpoint and diagnose. Sessions
        # will not survive a restart, which is the real consequence.
        logger.error(
            "MALGUARD_SECRET_KEY is not set; sessions and CSRF tokens will not "
            "survive a restart. Set it before serving real traffic."
        )
    if not settings.migrate_on_startup and status and not status.get("schema_current", True):
        status = database_status()
        if not status.get("schema_current", True):
            logger.warning(
                "the database is at %s but that is not the schema this code "
                "expects; the container is serving a stale schema on purpose. Run "
                "'python -m malguard.db.migrate_verified --show', then "
                "'--upgrade --expect-path %s' once you have decided to migrate.",
                status.get("schema_revision"),
                resolved.path,
            )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run MalGuard under Uvicorn.")
    ap.add_argument("--host", default=None, help="override MALGUARD_HOST")
    ap.add_argument("--port", type=int, default=None, help="override MALGUARD_PORT")
    ap.add_argument(
        "--check-only",
        action="store_true",
        help="resolve and print the database target, then exit without serving",
    )
    args = ap.parse_args(argv)

    from config.settings import settings

    forced = _apply_startup_migration_policy()

    _log_startup(forced=forced)

    if args.check_only:
        print("check-only: not serving.", flush=True)
        return 0

    import uvicorn

    from malguard.api.server import app

    uvicorn.run(
        app,
        host=args.host or settings.host,
        port=args.port or settings.port,
        log_level=settings.log_level.lower(),
        # Behind a reverse proxy, so that the client IP and the scheme in
        # redirects and in rate-limit keys come from the proxy's forwarding
        # headers instead of the container's own address.
        proxy_headers=True,
        # Trust forwarded headers only from configured reverse proxies.
        forwarded_allow_ips=settings.trusted_proxies or "127.0.0.1",
        timeout_graceful_shutdown=GRACEFUL_SHUTDOWN_SECONDS,
        # One worker, on purpose. See the Dockerfile note: this process holds a
        # SQLite connection and a bounded analysis thread pool, and extra workers
        # would duplicate the pool and contend for the same database file.
        workers=1,
        access_log=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
