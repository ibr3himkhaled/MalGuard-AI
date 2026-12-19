"""Alembic environment.

M7 changes two things about how this file behaves.

**The URL comes from settings, not from ``alembic.ini``.** The ini file used to
carry a hardcoded PostgreSQL DSN, so ``alembic upgrade head`` on a fresh
checkout tried to reach a server that was not there. It now resolves
``settings.sqlalchemy_url``, which means the same command migrates the local
SQLite file by default and a configured PostgreSQL DSN in deployment, with no
editing of a tracked file. ``-x url=...`` overrides both.

**SQLite is handled with batch mode.** SQLite cannot ``ALTER COLUMN`` or drop a
constraint in place. Alembic's batch mode rewrites the table as a copy, which
means future migrations can modify columns on the default local database instead
of forcing a PostgreSQL-only workflow.
"""

from __future__ import annotations

import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import engine_from_config, pool

# Make the repository importable when Alembic is invoked from a clean shell.
# Frozen desktop builds bundle source modules under sys._MEIPASS; the executable
# sits in dist/backend and its package root is _MEIPASS.
if getattr(sys, "frozen", False):
    REPO_ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
else:
    REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from config.database import resolve_database  # noqa: E402
from malguard.db import models  # noqa: E402,F401  (registers every table)
from malguard.db.base import Base  # noqa: E402

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def _resolve_url() -> str:
    """Settings first, then ``-x url=``, then whatever the ini supplies.

    Every branch now goes through :func:`config.database.resolve_database` (or an
    explicit override), so the provenance of the target is known and printable.
    Before the 2026-09-29 incident this returned ``settings.sqlalchemy_url``
    with no way to ask *why*, which is how ``MALGUARD_DATA_DIR`` could be set,
    visibly ignored, and never reported.
    """
    override = context.get_x_argument(as_dictionary=True).get("url")
    if override:
        if not override.strip().startswith("sqlite"):
            return override
        # Re-resolve through the same code path so the canonical path and the
        # production check work for an -x override too.
        import os

        return resolve_database(environ={**os.environ, "MALGUARD_DATABASE_URL": override}).url
    configured = config.get_main_option("sqlalchemy.url", "")
    if configured:
        return configured
    return resolve_database().url


def _announce(url: str) -> None:
    """Print the effective target, then refuse the production database.

    Alembic's own output says which *revision* it is moving, never which
    *file*. A migration is a destructive operation; it should name its target
    and it should be checked.

    The guard is applied to ``url`` -- whatever is about to be opened -- rather
    than to the process configuration, so an ``-x url=...`` override is held to
    the same standard. Deciding the target and checking a *different* target is
    how a guard ends up protecting the wrong file.
    """
    import os

    from config.database import assert_disposable_run

    resolved = resolve_database(environ={**os.environ, "MALGUARD_DATABASE_URL": url})
    # ``bootstrap.create_schema_if_absent`` creates an absent database and then
    # stamps it, so by the time this runs the file exists. It passes the state
    # from before it created the file, because creating an absent database
    # destroys nothing and the file being stamped is the one it just made. A
    # database that already existed when the run started is still protected.
    preexisting = getattr(config, "attributes", {}).get("database_preexisting")
    assert_disposable_run(
        "run alembic migrations",
        expect_path=resolved.path,
        stream=sys.stderr,
        resolved=resolved,
        preexisting=preexisting,
    )


def _is_sqlite(url: str) -> bool:
    return url.startswith("sqlite")


def run_migrations_offline() -> None:
    """Emit SQL to stdout without connecting.

    Useful for reviewing a migration before running it, and for generating the
    PostgreSQL DDL from a SQLite-configured checkout.
    """
    url = _resolve_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
        render_as_batch=_is_sqlite(url),
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    url = _resolve_url()
    _announce(url)
    section = config.get_section(config.config_ini_section, {}) or {}
    section["sqlalchemy.url"] = url
    connectable = engine_from_config(section, prefix="sqlalchemy.", poolclass=pool.NullPool)

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
            # Required for any future ALTER on SQLite.
            render_as_batch=_is_sqlite(url),
        )
        with context.begin_transaction():
            context.run_migrations()
    connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
