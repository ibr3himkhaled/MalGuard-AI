"""Engine and session management.

Two properties matter more than anything else here.

**Nothing connects at import time.** The previous version built the engine in
module scope, so merely importing :mod:`malguard.db.session` tried to reach
whatever ``database_url`` happened to be configured. That made the module
unusable in tests and in the Alembic ``env.py``, and it meant a typo in a DSN
surfaced as an import error rather than a startup error.

**A test process never builds an engine for the protected database.** Since
M15.1 :func:`use_database` and :func:`get_engine` refuse, before any connection
exists, to target the protected production file while the test-isolation guard
is engaged (see :mod:`config.database`). Production, benchmark and operator
paths are unchanged.

**The engine is re-pointable.** Tests need a private database per test, and the
legacy importer needs to run against a database it is given rather than the
ambient one. :func:`use_database` swaps the engine and disposes the old one, and
:func:`reset_database` puts the configured URL back.

The engine is created lazily and cached, so importing this module in a worker
subprocess that never touches the database costs nothing.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from config import database as database_config
from config.settings import settings
from malguard.common.utils.logger import get_logger

logger = get_logger("db.session")

_lock = threading.Lock()
_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_current_url: str | None = None
#: A URL installed by :func:`use_database`, kept separately from ``_current_url``
#: so that disposing the engine does not silently revert it. Application
#: shutdown disposes the engine, and without this a test that pinned a private
#: database would fall back to the configured one the next time anything asked
#: for a session -- mid-test, and invisibly.
_override_url: str | None = None


def _apply_sqlite_pragmas(engine: Engine) -> None:
    """Configure SQLite per connection.

    Three pragmas, each earning its place:

    ``foreign_keys=ON``
        SQLite ignores foreign keys unless asked, per connection. Without this
        the schema's referential integrity is documentation rather than
        behaviour, and the tests that assert it would pass vacuously.
    ``journal_mode=WAL``
        Readers do not block on a writer. The dashboard polls history while
        analyses are still landing.
    ``busy_timeout``
        A write collision waits instead of raising "database is locked".
    """
    busy_timeout_ms = settings.database_busy_timeout_ms
    wal = settings.database_sqlite_wal

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_connection: Any, _record: Any) -> None:  # pragma: no cover
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            if wal:
                # WAL is a persistent property of the file; setting it on every
                # connect is harmless and keeps a fresh file consistent.
                cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        finally:
            cursor.close()


def _assert_target_allowed(url: str, purpose: str) -> None:
    """M15.1: fail closed when a test run's engine is pointed at production.

    Inert in production processes (the guard is engaged only by the pytest
    session), and it runs *before* an engine exists, so a refused target
    produces no connection, no WAL sidecar and no write.
    """
    database_config.assert_test_database_target_disposable(url, purpose=purpose)


def _build_engine(url: str) -> Engine:
    """Create an engine suited to ``url``.

    SQLite needs two adjustments: ``check_same_thread=False`` because analysis
    persistence runs on M4's relay thread pool, not on the thread that created
    the engine; and an explicit file parent directory, because a checkout may
    not have ``data/`` yet.
    """
    kwargs: dict[str, Any] = {"pool_pre_ping": True, "future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30.0}
        if url.startswith("sqlite:///"):
            raw = url[len("sqlite:///") :]
            if raw and raw != ":memory:":
                Path(raw).expanduser().parent.mkdir(parents=True, exist_ok=True)
    else:
        # PostgreSQL: recycle below the usual server-side idle timeout and keep
        # the pool small enough for a single API process.
        kwargs.update(pool_size=5, max_overflow=10, pool_recycle=1800)
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        _apply_sqlite_pragmas(engine)
    return engine


def get_engine() -> Engine:
    """Return the process-wide engine, creating it on first use.

    Resolves through :func:`effective_url` rather than reading the setting
    directly, so a :func:`use_database` override is honoured when the engine is
    rebuilt after :func:`dispose_database`. Reading the setting here would make
    every rebuild silently revert to the configured database, which is invisible
    until records written to one database are read from another.
    """
    global _engine, _session_factory, _current_url
    with _lock:
        if _engine is None:
            url = effective_url()
            _assert_target_allowed(url, "build the engine")
            _engine = _build_engine(url)
            _session_factory = sessionmaker(
                bind=_engine, autocommit=False, autoflush=False, expire_on_commit=False
            )
            _current_url = url
            logger.debug("database engine created")
        return _engine


def get_session_factory() -> sessionmaker[Session]:
    get_engine()
    assert _session_factory is not None  # noqa: S101 - set by get_engine
    return _session_factory


def current_url() -> str | None:
    """The URL the current engine was built from, or ``None`` if never built.

    Used by diagnostics to prove which database is in play without ever
    returning it to a client.
    """
    return _current_url


def effective_url() -> str:
    """The URL this process would use, whether or not an engine exists yet.

    Needed by startup code that must inspect or migrate the database before
    anything has opened a connection. Internal use only: the value is a DSN and
    must not be returned by an endpoint.
    """
    return _override_url or _current_url or settings.sqlalchemy_url


def use_database(url: str) -> None:
    """Point the process at ``url``, disposing any previous engine.

    The URL is remembered as an *override* that survives
    :func:`dispose_database`, so a caller that redirects the store (the test
    harness) keeps its redirect across an application shutdown. Callers that
    want the configured database back use :func:`reset_database`.
    """
    global _engine, _session_factory, _current_url, _override_url
    _assert_target_allowed(url, "re-point the engine")
    with _lock:
        _override_url = url
        if _engine is not None and url == _current_url:
            return
        if _engine is not None:
            _engine.dispose()
        _engine = _build_engine(url)
        _session_factory = sessionmaker(
            bind=_engine, autocommit=False, autoflush=False, expire_on_commit=False
        )
        _current_url = url
        logger.debug("database engine re-pointed")


def reset_database() -> None:
    """Return to the URL the settings describe, dropping any override."""
    global _override_url
    with _lock:
        _override_url = None
    use_database(settings.sqlalchemy_url)


def dispose_database() -> None:
    """Drop the engine without creating a replacement.

    Any :func:`use_database` override is retained, so a later session is rebuilt
    against the same database rather than against the configured default.
    """
    global _engine, _session_factory, _current_url
    with _lock:
        if _engine is not None:
            _engine.dispose()
        _engine = None
        _session_factory = None
        _current_url = None


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional scope: commit on success, roll back on any exception.

    Every persistence operation goes through this so that a failure part-way
    through writing an analysis cannot leave a half-written record behind.
    """
    session = get_session_factory()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_db() -> Iterator[Session]:
    """FastAPI dependency yielding a request-scoped session.

    Commits on clean exit, rolls back on error. Intended for read-only route
    dependencies; anything that must not block the event loop belongs behind
    :func:`session_scope` on a worker thread instead.
    """
    session = get_session_factory()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_db() -> None:
    """Create the schema directly from the models.

    This exists for the test harness and for ``python -m malguard.db.init_db``;
    the supported way to build a real database is Alembic. Creating tables from
    metadata bypasses the migration history, so a deployment that uses it will
    not match the version recorded in ``alembic_version``.
    """
    from malguard.db import models  # noqa: F401  (import registers the tables)
    from malguard.db.base import Base

    Base.metadata.create_all(bind=get_engine())


def describe_backend() -> str:
    """A non-sensitive description of the backend, safe to log or serve.

    Deliberately reports only the scheme and, for SQLite, the file name. A DSN
    can carry a password, so it must never reach a log line or an API response.
    """
    url = effective_url()
    if url.startswith("sqlite"):
        raw = url[len("sqlite:///") :] or ""
        return f"sqlite:{Path(raw).name or 'memory'}" if raw else "sqlite::memory:"
    scheme = url.split(":", 1)[0]
    return scheme or "unknown"


def backend_kind() -> str:
    """The dialect name alone, with no path and no host.

    This is what belongs in a public health response. ``describe_backend``
    includes the SQLite file name, which is a storage location and therefore not
    something an unauthenticated caller should learn; the dialect is enough to
    answer "is this deployment using a real database".
    """
    url = effective_url()
    if url.startswith("sqlite"):
        return "sqlite"
    scheme = url.split(":", 1)[0]
    return scheme or "unknown"
