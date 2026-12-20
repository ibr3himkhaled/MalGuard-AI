"""Application startup and shutdown for the database.

Three jobs, in this order, and the order is the point:

1. **Create the schema if the database is empty.** A first run on a clean machine
   must work with no migration step, because the alternative is a deployment
   that cannot start until somebody remembers to run Alembic.
2. **Bring an existing database up to the current revision.** Handled by Alembic
   when the database is already stamped, so an application never silently
   depends on a schema it did not create.
3. **Close out jobs that were in flight when the process died.** A ``queued`` or
   ``processing`` row cannot be resumed -- the worker that owned it is gone --
   and leaving it in that state forever is worse than marking it failed, because
   a caller polling for a result would wait indefinitely. These are marked
   ``failed`` with ``interrupted`` set, which is a distinct, honest outcome from
   an analysis that ran and failed.

Every function here is synchronous and is called from a worker thread by the
application, because SQLite blocks and the FastAPI event loop must not.
"""

from __future__ import annotations

import contextlib
import os
from datetime import datetime, timezone

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect

from config.database import ALLOW_PRODUCTION_ENV, resolve_database, resolve_engine_url
from config.settings import settings
from malguard.common.utils.logger import get_logger

#: Importing the model package populates ``Base.metadata``; without it,
#: ``create_all`` would create no tables and ``alembic`` would autogenerate an
#: empty migration.
from malguard.db import models as _models  # noqa: F401  (import for side effects)
from malguard.db.session import (
    backend_kind,
    dispose_database,
    effective_url,
    get_engine,
    init_db,
)

logger = get_logger("db.bootstrap")


class SchemaTooOld(RuntimeError):
    """The database exists but predates this application.

    Raised instead of letting Alembic stamp over a populated database: a fresh
    ``alembic_version`` row on a database full of pre-M7 tables would produce a
    migration that believes it has already run.
    """


def _alembic_config() -> Config:
    config = Config(str(settings.alembic_ini_path))
    config.set_main_option("sqlalchemy.url", effective_url().replace("%", "%%"))
    return config


#: Tables that identify a database as MalGuard's own. A file at the default
#: path that carries other tables and none of these belongs to some other
#: application, and stamping it would hand it a schema it never had.
MALGUARD_TABLES = frozenset(
    {"alembic_version", "analyses", "risk_findings", "detection_results", "users", "cases"}
)


def _is_empty_database() -> bool:
    """Whether the target database has no application tables yet.

    Inspected through the process's own engine, so it reflects committed state
    and the pragmas (foreign keys, busy timeout) rather than a bare connection.
    """
    inspector = inspect(get_engine())
    return not inspector.has_table("alembic_version") and not inspector.has_table("analyses")


def _belongs_to_another_application() -> bool:
    """Whether the target holds tables and none of them are MalGuard's."""
    inspector = inspect(get_engine())
    tables = set(inspector.get_table_names())
    return bool(tables) and not (tables & MALGUARD_TABLES)


def _current_revision() -> str | None:
    """The revision recorded in the database, or ``None`` if it is unstamped."""
    with get_engine().connect() as connection:
        return MigrationContext.configure(connection).get_current_revision()


def _head_revision() -> str | None:
    return ScriptDirectory.from_config(_alembic_config()).get_current_head()


def _target_preexisting() -> bool:
    """Whether the resolved database file exists *right now*.

    Must be read before anything connects: opening an absent SQLite file
    creates it, so a check made after the first connection always answers
    "existed" and the guard then treats a database this run just made as
    somebody else's production data.
    """
    resolved = resolve_engine_url(effective_url())
    return resolved.path is not None and resolved.path.exists()


def create_schema_if_absent(*, preexisting: bool | None = None) -> str:
    """Create the schema on a clean database; leave an existing one alone.

    The new database is stamped at ``head`` immediately. Stamping is not
    optional bookkeeping: without it the next startup would find application
    tables with no ``alembic_version`` row, conclude the database predates the
    migration history, and refuse to start. Stamping is safe here precisely
    because the initial revision is generated from this same metadata --
    ``alembic check`` compares them and finds no difference.

    Returns what was done, for the startup log line.

    The stamp is the second half of a two-step creation, and the database guard
    runs inside it. By then the file exists -- this function just created it --
    so the guard has to be told what the filesystem looked like *before*
    ``init_db``, otherwise a first run on the default data path creates its own
    database and then refuses to stamp the protected file it just made. The
    pre-state is passed through the Alembic config, which is the only channel
    ``env.py`` can read at stamp time.

    ``preexisting`` is that pre-state. A caller that has already inspected the
    database passes it, because its own inspection may have created the file.
    """
    existed_before = _target_preexisting() if preexisting is None else preexisting
    if not _is_empty_database():
        return "existing"
    init_db()
    config = _alembic_config()
    config.attributes["database_preexisting"] = existed_before
    command.stamp(config, "head")
    logger.info("created and stamped the database schema on a clean database")
    return "created"


def upgrade_schema() -> str | None:
    """Run Alembic to ``head`` when the database is already stamped.

    A database created by :func:`create_schema_if_absent` is stamped at ``head``
    here, so there is exactly one code path that creates tables and one that
    migrates them. SQLite's DDL is not transactional, which Alembic warns about
    and which is why ``docs/database/RECOVERY_AND_BACKUP.md`` asks for a file
    backup before upgrading a populated database.
    """
    # Read before inspecting: the inspection connects, and connecting to an
    # absent SQLite file creates it.
    preexisting = _target_preexisting()
    if _is_empty_database():
        if _belongs_to_another_application():
            resolved = resolve_database()
            where = f" at {resolved.path}" if resolved.path is not None else ""
            raise SchemaTooOld(
                f"the database{where} exists and holds tables, but none of them "
                "belong to MalGuard. Refusing to stamp a database that is not "
                "this application's own; point MALGUARD_DATABASE_URL at the "
                "MalGuard database, or move the other file out of the way."
            )
        create_schema_if_absent(preexisting=preexisting)
        return "created"

    current = _current_revision()
    if current is None:
        target = resolve_engine_url(effective_url())
        where = f" at {target.path}" if target.path is not None else ""
        raise SchemaTooOld(
            f"the database{where} has application tables but no alembic_version row, "
            "so it predates the migration history. Back it up, then either import the "
            "legacy history with 'python -m malguard.db.migrate_legacy' or drop it "
            "and start again. Refusing to stamp a populated database."
        )

    head = _head_revision()
    if head is None:
        # No revision chain means no migration scripts are installed. There is
        # nothing to upgrade *to*, and running Alembic against a database with
        # no head would leave it in whatever state the environment produced.
        raise SchemaTooOld(
            "no alembic revision scripts are installed, so this build has no "
            "schema to migrate to; the installation is incomplete."
        )
    if current == head:
        return None

    if not settings.migrate_on_startup:
        # Deliberately behind head, and the operator has said not to change that.
        # Refusing to start would make the only way to *serve* such a database
        # be to migrate it, which is the opposite of what was asked. The schema
        # drift is reported by database_status() rather than hidden, so a
        # process serving a stale schema is visible on the health endpoint
        # instead of failing at the first request that needs the new column.
        logger.warning(
            "database is at %s but head is %s and MALGUARD_MIGRATE_ON_STARTUP is "
            "false; starting without migrating. The health endpoint reports the "
            "schema as not current.",
            current,
            head,
        )
        return f"{current}->{head} (not applied)"

    # Resolve the database from the engine URL this process is serving, not
    # from configuration. ``current`` was just read through the engine, so the
    # backup has to be taken of that same file: resolving configuration again
    # can name a different database (a harness redirects the engine, an
    # operator passes MALGUARD_DATABASE_URL), and the backup's revision check
    # then compares two unrelated files and refuses to migrate -- or, worse,
    # backs up a database the upgrade is not about to touch.
    resolved = resolve_engine_url(effective_url())
    if resolved.path is not None:
        # Every startup upgrade of a SQLite database takes the backup, whatever
        # path it lives at. Whether a database needs protecting and whether an
        # upgrade needs a backup are different questions, and answering the
        # second with the first meant a scratch-path upgrade ran with no way
        # back.
        return _migrate_with_backup(
            resolved.path,
            current,
            head,
            production=resolved.is_protected_existing,
        )
    logger.info("migrating the database from %s to %s", current, head)
    command.upgrade(_alembic_config(), "head")
    return f"{current}->{head}"


@contextlib.contextmanager
def _production_migration_allowed():
    """Permit this one startup migration of the default database.

    The Alembic environment refuses to migrate the protected production
    database unless the operator authorises it, which is the right default for
    a *tool*: a script pointed at the wrong file must not rewrite real history.
    An application upgrading the database it is about to serve is a different
    act, and it is the act the release needs to survive. It is allowed here
    only for a database that is recognisably MalGuard's own, only after the
    verified pre-migration backup below, and only for the duration of the
    upgrade -- the environment is restored immediately afterwards, so nothing
    else in the process inherits the permission.
    """
    previous = os.environ.get(ALLOW_PRODUCTION_ENV)
    os.environ[ALLOW_PRODUCTION_ENV] = "1"
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(ALLOW_PRODUCTION_ENV, None)
        else:
            os.environ[ALLOW_PRODUCTION_ENV] = previous


def _migrate_with_backup(path, current: str, head: str, *, production: bool) -> str:
    """Upgrade a SQLite database in place, with the CLI's own safety steps.

    An older install that installs this release must not meet a wall on its
    first upload. The steps are the ones ``malguard.db.migrate_verified``
    takes, because they are the ones that make an in-place migration
    recoverable: a verified backup of the exact revision being replaced, the
    migration itself, and a restore if it fails.

    ``production`` only decides whether the Alembic environment's authorisation
    is supplied for the duration of the upgrade. The backup is taken either
    way: an upgrade that cannot be undone is not less dangerous for having run
    on a scratch path.
    """
    from malguard.db.migrate_verified import back_up, restore

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup, digest = back_up(path, stamp, current)
    logger.warning(
        "database %s is at %s but head is %s; wrote pre-migration backup %s "
        "(sha256 %s) and migrating on startup",
        path,
        current,
        head,
        backup,
        digest,
    )
    try:
        with contextlib.ExitStack() as stack:
            if production:
                stack.enter_context(_production_migration_allowed())
            command.upgrade(_alembic_config(), "head")
    except Exception:
        logger.error(
            "migration of %s failed; restoring it from %s and stopping startup",
            path,
            backup,
        )
        restore(backup, path)
        raise
    landed = _current_revision()
    if landed != head:
        logger.error(
            "migration of %s finished at %s, not %s; refusing to serve a schema "
            "that is not the one this build expects",
            path,
            landed,
            head,
        )
        raise SchemaTooOld(
            f"the database at {path} is at {landed} after migrating, but this "
            f"build expects {head}. Refusing to start."
        )
    logger.info(
        "migrated %s -> %s on startup (backup %s)", current, landed, backup
    )
    return f"{current}->{head}"


def recover_interrupted() -> list[str]:
    """Mark jobs left in flight by a previous process as failed.

    Delegates to the store so the lifecycle rules stay in one place: a row that
    is already terminal is left alone, and the resulting rows satisfy the same
    constraints as any other failure.
    """
    from malguard.api.analysis_store import analysis_store

    recovered = analysis_store.recover_interrupted()
    if recovered:
        count = len(recovered)
        ids = ", ".join(recovered[:10]) + ("..." if len(recovered) > 10 else "")
        logger.warning(
            "closed %s unfinished analysis job(s) as interrupted: %s",
            count,
            ids,
        )
    return recovered


def _schema_was_deferred(what: str | None) -> bool:
    """Whether ``upgrade_schema`` deliberately left the target behind head.

    ``upgrade_schema`` returns one of four shapes: ``None`` (already at head),
    ``"created"``, ``"<old>-><new>"`` (migrated), or
    ``"<old>-><new> (not applied)"`` (migration declined because
    ``migrate_on_startup`` is off). Only the last means this process is about to
    serve a schema older than the model code it imports.
    """
    return isinstance(what, str) and what.endswith("(not applied)")


def bootstrap_database() -> dict[str, object]:
    """Startup: schema first, then recovery. Returns a summary for logging.

    When the operator is deliberately serving a database behind head
    (``migrate_on_startup=False``), recovery is deferred rather than attempted:
    it is written against the current ORM model and would query a column the
    older schema does not have, crashing the boot it exists to serve. The drift
    stays visible through :func:`database_status` instead -- see the stale-schema
    startup contract in ``tests/integration/test_stale_schema_startup.py``.
    """
    what = upgrade_schema()
    recovered: list[str] = []
    if _schema_was_deferred(what):
        logger.warning(
            "skipping interrupted-job recovery: the database is behind head and "
            "migration is disabled for this run (%s); recovery will run after "
            "the database is migrated",
            what,
        )
    else:
        recovered = recover_interrupted()
    if what:
        logger.info("database ready (%s)", what)
    return {"schema": what, "recovered": recovered}


def drain_database() -> None:
    """Shutdown: release pooled connections so the database file is unlocked.

    Without this a WAL file and its shared-memory companion can be left behind
    on Windows, where an open handle prevents the file being removed or replaced.
    """
    dispose_database()
    logger.info("database connections released")


def database_status() -> dict[str, object]:
    """Non-sensitive database facts for the health endpoint.

    Reports the backend *kind* and whether the schema is current, never the DSN
    or a filesystem path: a health response is the kind of thing that ends up on
    a public status page, and a schema revision is useful there while a path is
    not.

    ``ok`` means "this process is talking to a database whose schema matches the
    code it is running". A stale schema is included in ``ok`` deliberately:
    startup migrates, so a running process whose schema is behind head means the
    database was replaced or restored by some path that bypassed the normal one,
    and that deserves to be visible rather than served quietly.
    """
    status: dict[str, object] = {"backend": backend_kind(), "connected": False}
    try:
        inspector = inspect(get_engine())
        status["connected"] = True
        status["tables"] = len(inspector.get_table_names())
        if inspector.has_table("alembic_version"):
            current = _current_revision()
            head = _head_revision()
            status["schema_revision"] = current
            status["schema_current"] = current == head
        # No alembic_version means the database is not the one this code manages.
        status["ok"] = bool(status.get("schema_current", False))
    except Exception as exc:  # pragma: no cover - only on a broken database
        logger.warning("database health check failed: %s", type(exc).__name__)
        status["error"] = "database unavailable"
        status["ok"] = False
    return status
