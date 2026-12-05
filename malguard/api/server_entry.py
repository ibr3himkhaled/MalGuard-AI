"""Container entrypoint: a production Uvicorn run, and nothing else.

The image's ``ENTRYPOINT`` points here rather than at a Uvicorn command line, for
two reasons that a command line cannot express.

**It refuses to migrate.** ``MALGUARD_MIGRATE_ON_STARTUP`` is forced off at this
point, whatever the environment says. On 2026-09-29 a container that ran
``alembic upgrade head`` on boot rewrote the production database; the flag is
therefore not a default this process inherits, it is a value this process
overrides. Schema changes go through ``malguard.db.migrate_verified``, which
names the target, verifies it, backs up, and restores on failure.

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
STARTUP_LOG = "MalGuard starting: env=%s migrate_on_startup=%s (forced off) -> %s"


def _forwarded_allow_ips() -> str:
    """Return only explicitly trusted proxy IPs/networks.

    Loopback is the safe local default for a development proxy. Deployments
    behind a non-local proxy must set MALGUARD_TRUSTED_PROXIES to that proxy's
    exact IP address or CIDR network; wildcard and hostnames are rejected by
    Settings validation.
    """
    from config.settings import settings

    return ",".join(sorted(settings.trusted_proxy_set)) or "127.0.0.1,::1"


def _log_startup() -> None:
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

    # Forced, not defaulted. See the module docstring.
    settings.migrate_on_startup = False

    _log_startup()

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
        # Proxy headers are parsed only when the TCP peer matches this explicit
        # allow-list. Direct clients cannot choose their own rate-limit identity.
        proxy_headers=True,
        forwarded_allow_ips=_forwarded_allow_ips(),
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
