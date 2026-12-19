"""Which database will actually be used, and proof that it is safe to touch.

Why this module exists
-----------------------

On 2026-09-29 an agent was told not to modify the production database. It set
``MALGUARD_DATA_DIR`` to a temporary directory, ran ``alembic upgrade head``,
and migrated the production database anyway.

The cause was not a typo. It was that this project had **two settings that both
claim to control the database, and the one that is documented as the isolation
switch is silently overridden**:

* ``.env`` ships ``MALGUARD_DATABASE_URL=sqlite:///./data/malguard.db``.
* :attr:`Settings.sqlalchemy_url` returns ``database_url`` whenever it is
  non-empty, and only falls back to ``data_dir``/``database_path`` otherwise.
* Alembic, FastAPI, the CLI and every worker connect through
  ``settings.sqlalchemy_url``.

So ``MALGUARD_DATA_DIR`` was read faithfully into ``settings.data_dir`` -- the
value visibly changed -- and then thrown away. The isolation switch worked; the
database URL just ignored it. Nothing warned, because both settings were
individually valid.

The lesson encoded here is that **an environment variable being set is not
evidence that it took effect**. A switch that can be overridden by a file on
disk is not a switch. This module resolves the target once, names the input
that decided it, and refuses to proceed when the answer is the production
database unless the caller has explicitly said that is what it meant.

Precedence (highest first)
--------------------------

1. ``MALGUARD_DATABASE_URL`` in the **process environment** -- an explicit
   target the operator typed for this run.
2. ``MALGUARD_DATA_DIR`` in the **process environment** -- isolate to a
   directory, e.g. a test or benchmark run.
3. ``database_url`` from **any settings source** (including ``.env``) -- the
   deployment default, e.g. a PostgreSQL DSN.
4. ``data_dir`` -> ``<data_dir>/malguard.db``.
5. The built-in default ``<project>/data/malguard.db``.

Rule 2 sits below rule 1 on purpose. A deployment that pins a PostgreSQL DSN in
``.env`` and also sets ``MALGUARD_DATA_DIR`` for its upload scratch space must
keep talking to PostgreSQL; silently switching it to SQLite would be its own
incident. The supported way to isolate a run is therefore to set
``MALGUARD_DATABASE_URL`` for that run, or to leave ``.env``'s value empty --
which is what ``.env`` now does. ``DATABASE_URL`` is a stronger statement than
``DATA_DIR`` and is treated as one.

Fail-closed behaviour
---------------------

:func:`require_disposable` raises unless the resolved target is *provably* not
the protected production database. It is deliberately hard to satisfy by
accident: it compares resolved **canonical** paths, not strings, so ``./data``,
``data\\malguard.db`` and an absolute path to the same file are all recognised.
The one escape hatch, ``MALGUARD_ALLOW_PRODUCTION_DB``, exists for the incident
response itself and is recorded in the audit report.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

#: Filename inside the data directory. Matches ``Settings.database_path``.
DB_FILENAME = "malguard.db"

#: The escape hatch. Deliberately awkward to set by accident.
ALLOW_PRODUCTION_ENV = "MALGUARD_ALLOW_PRODUCTION_DB"

#: Signals that the current run is a test/benchmark and must not touch
#: production. Alembic and the seed script honour it; see ``require_disposable``.
REQUIRE_DISPOSABLE_ENV = "MALGUARD_REQUIRE_DISPOSABLE_DB"

#: Explicit opt-in for a separately provisioned disposable non-SQLite test DB.
#: This does not verify its identity; it is an operator assertion.
TEST_ALLOW_NON_SQLITE_ENV = "MALGUARD_TEST_ALLOW_NON_SQLITE_DB"


class UnsafeDatabaseTargetError(RuntimeError):
    """Raised when an operation would touch a database it must not touch.

    This is a ``RuntimeError`` and not an ``AssertionError`` on purpose: it is
    raised from Alembic's ``env.py`` and from scripts where ``-O`` strips
    assertions, and a guard that can be compiled away is not a guard.
    """


@dataclass(frozen=True)
class ResolvedDatabase:
    """The one answer to "which database will this process use?"."""

    url: str
    #: Canonical filesystem path, or ``None`` for a non-SQLite URL (PostgreSQL).
    path: Path | None
    #: Which precedence rule decided this. Shown before every destructive run.
    source: str
    is_sqlite: bool

    @property
    def is_production_default(self) -> bool:
        """True when this resolves to a database a normal launch uses.

        That is the repository ``<project>/data`` file and, on Windows, the
        platform default ``%LOCALAPPDATA%\\MalGuard\\database`` -- the file every
        normal Windows startup opens. Treating only the repository path as
        protected would let a destructive tool rewrite the durable user database.
        """
        if self.path is None:
            return False
        protected = {PRODUCTION_DB, _platform_default_db()} - {None}
        return _canonical(self.path) in protected

    @property
    def is_protected_existing(self) -> bool:
        """True when the target is the production database *and it already exists*.

        This is the property that matters for a destructive operation. Creating
        a database that is not there yet destroys nothing, so a fresh checkout
        can run ``alembic upgrade head`` without ceremony. Rewriting a database
        that holds real history does destroy something, so that needs explicit
        authorisation even when the operator is deploying deliberately.
        """
        return self.is_production_default and self.path is not None and self.path.exists()

    def describe(self) -> str:
        lines = [
            f"resolved database url : {self.url}",
            f"  decided by          : {self.source}",
        ]
        if self.path is not None:
            lines.append(f"  canonical path      : {self.path}")
            exists = "yes" if self.path.exists() else "no (will be created)"
            lines.append(f"  file exists         : {exists}")
        else:
            lines.append("  canonical path      : (not a SQLite file)")
        lines.append(f"  production default  : {'YES' if self.is_production_default else 'no'}")
        lines.append(f"  protected + existing: {'YES' if self.is_protected_existing else 'no'}")
        return "\n".join(lines)


def _canonical(path: Path) -> Path:
    """Absolute, symlink-resolved, normalised path.

    ``Path.resolve()`` collapses ``..`` and follows symlinks, so two spellings
    of the same file compare equal. String comparison would not, which is how a
    guard on ``"./data/malguard.db"`` gets bypassed by an absolute path.
    """
    return path.expanduser().resolve()


PRODUCTION_DB: Path = _canonical(REPO_ROOT / "data" / DB_FILENAME)


def default_data_dir(environ: Mapping[str, str] | None = None) -> Path:
    """The platform default data directory, independent of the CWD.

    Windows uses ``%LOCALAPPDATA%\\MalGuard\\database`` -- the same directory the
    packaged desktop app and ``run_gui.bat`` use, so every normal Windows launch
    opens one database. Other platforms keep the repository-local ``data/``
    convention this project has always had.

    ``LOCALAPPDATA`` is required rather than guessed: falling back to the
    repository or a temp directory would produce exactly the split-database
    behaviour this function exists to prevent.
    """
    env = os.environ if environ is None else environ
    if sys.platform == "win32":
        local = env.get("LOCALAPPDATA", "").strip()
        if not local:
            raise UnsafeDatabaseTargetError(
                "LOCALAPPDATA is not set, so the default Windows data directory "
                "(%LOCALAPPDATA%\\MalGuard\\database) cannot be resolved. Set "
                "MALGUARD_DATA_DIR or MALGUARD_DATABASE_URL explicitly."
            )
        return Path(local).expanduser() / "MalGuard" / "database"
    return REPO_ROOT / "data"


def _platform_default_db() -> Path | None:
    """The platform default database file, or ``None`` when it cannot resolve."""
    try:
        return _canonical(default_data_dir() / DB_FILENAME)
    except UnsafeDatabaseTargetError:
        return None


def _sqlite_url(path: Path) -> str:
    # Absolute, so the URL does not depend on the process working directory.
    # A relative URL is how "same command, different target" surprises happen.
    return f"sqlite:///{_canonical(path).as_posix()}"


def _data_dir_path(raw: str) -> Path:
    """Absolute data directory. Relative values resolve against the repo root.

    ``MALGUARD_DATA_DIR=./data`` used to resolve against the process working
    directory, so the same configuration opened different files depending on
    where it was launched. The documented convention is repo-relative, so that
    is what a relative value means here.
    """
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = REPO_ROOT / path
    return path


def resolve_engine_url(url: str) -> ResolvedDatabase:
    """Describe an already-built engine URL, for startup diagnostics."""
    return _from_url(url, "engine URL")


def resolve_database(
    *,
    environ: Mapping[str, str] | None = None,
    settings: Any = None,
) -> ResolvedDatabase:
    """Resolve the effective database target, naming the input that decided it.

    ``settings`` is injected rather than imported so this is testable without
    mutating process-wide state, and so the precedence rules can be asserted
    directly. Pass ``None`` to use the real singleton.
    """
    env = os.environ if environ is None else environ

    # 1. explicit URL typed into the process environment
    explicit_url = env.get("MALGUARD_DATABASE_URL", "").strip()
    if explicit_url:
        return _from_url(explicit_url, "MALGUARD_DATABASE_URL (process environment)")

    if settings is None:
        from config.settings import settings as settings_singleton

        settings = settings_singleton

    # 2. explicit data directory typed into the process environment
    env_data_dir = env.get("MALGUARD_DATA_DIR", "").strip()
    if env_data_dir:
        data_dir = _data_dir_path(env_data_dir)
        return ResolvedDatabase(
            url=_sqlite_url(data_dir / DB_FILENAME),
            path=_canonical(data_dir / DB_FILENAME),
            source="MALGUARD_DATA_DIR (process environment)",
            is_sqlite=True,
        )

    # 3. a database_url from any settings source, .env included
    configured_url = str(getattr(settings, "database_url", "") or "").strip()
    if configured_url:
        return _from_url(
            configured_url, "MALGUARD_DATABASE_URL (settings/.env) -- overrides MALGUARD_DATA_DIR"
        )

    # 4/5. data_dir, then the built-in default
    data_dir = str(getattr(settings, "data_dir", "") or "").strip()
    if data_dir:
        resolved_dir = _data_dir_path(data_dir)
        return ResolvedDatabase(
            url=_sqlite_url(resolved_dir / DB_FILENAME),
            path=_canonical(resolved_dir / DB_FILENAME),
            source="MALGUARD_DATA_DIR (settings)",
            is_sqlite=True,
        )
    # 5. the platform default, independent of the process working directory
    fallback = default_data_dir(env)
    source = (
        "platform default (%LOCALAPPDATA%\\MalGuard\\database)"
        if sys.platform == "win32"
        else "built-in default (<repo>/data)"
    )
    return ResolvedDatabase(
        url=_sqlite_url(fallback / DB_FILENAME),
        path=_canonical(fallback / DB_FILENAME),
        source=source,
        is_sqlite=True,
    )


def _from_url(url: str, source: str) -> ResolvedDatabase:
    """Parse a SQLAlchemy URL into a canonical filesystem path.

    Delegated to :func:`sqlalchemy.engine.make_url` rather than hand-parsed.
    Hand-parsing is subtly wrong and was wrong here: for
    ``sqlite:///./data/malguard.db`` a naive ``url.split("://")[1]`` yields
    ``/data/malguard.db``, which ``Path()`` reads as rooted at the *drive root*,
    producing ``D:\\data\\malguard.db`` instead of ``D:\\MalGuard\\data\\malguard.db``.
    The canonical path then does not match the production database, the
    fail-closed guard compares equal to nothing, and it **does not fire** -- a
    fail-open in the guard that was supposed to prevent exactly this incident.
    SQLAlchemy already encodes the correct interpretation of every form
    (``sqlite:///rel``, ``sqlite:////abs``, ``sqlite:///C:/win``, ``:memory:``),
    so it is the only thing that should be decoding them.
    """
    from sqlalchemy.engine import make_url

    try:
        parsed = make_url(url)
    except Exception as exc:  # noqa: BLE001 - surfaced to the operator verbatim
        raise UnsafeDatabaseTargetError(
            f"cannot parse database URL from {source}: {url!r} ({exc})"
        ) from exc

    if parsed.get_backend_name() != "sqlite":
        return ResolvedDatabase(url=url, path=None, source=source, is_sqlite=False)

    database = parsed.database
    if not database or database == ":memory:":
        return ResolvedDatabase(url=url, path=None, source=source, is_sqlite=True)

    # SQLAlchemy treats a leading "//" as a POSIX absolute path, so
    # ``sqlite:////C:/temp/b.db`` yields ``/C:/temp/b.db`` -- which ``Path``
    # turns into the *drive-relative* ``C:temp\b.db``. That resolves against the
    # current directory on C:, i.e. somewhere else entirely, so it would never
    # match the production file and the guard would not fire. Operators write
    # the four-slash form out of habit, so it is normalised here rather than
    # left to resolve somewhere unexpected.
    if re.match(r"^/[A-Za-z]:[\\/]", database):
        database = database[1:]

    raw = Path(database)
    if not raw.is_absolute():
        # Relative URLs resolve against the project root, matching the existing
        # convention in Settings.alembic_ini_path, so the target does not depend
        # on the process working directory.
        raw = REPO_ROOT / raw
    return ResolvedDatabase(
        url=url,
        path=_canonical(raw),
        source=source,
        is_sqlite=True,
    )


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def require_disposable(
    resolved: ResolvedDatabase,
    *,
    purpose: str,
    expect_path: Path | None = None,
    environ: Mapping[str, str] | None = None,
    preexisting: bool | None = None,
) -> ResolvedDatabase:
    """Fail closed unless this run may write to the resolved database.

    ``purpose`` names the operation, so the error says what was being attempted
    rather than a generic refusal.

    ``expect_path`` is the stronger form: the caller states the file it intends
    to use and the resolved target must match it. This is what catches the
    original class of failure -- the caller believes it redirected, the
    configuration disagrees, and the mismatch is detected *before* a write
    rather than after.

    ``preexisting`` is the state of the target *before this run created it*.
    Protection is about destroying something that is already there, so a
    bootstrap that created an absent file and then stamps it is not touching a
    protected database -- the file it stamps is the one it just made. Callers
    that created the file themselves pass ``False``; everything else leaves
    this ``None`` and the live filesystem decides.
    """
    env = os.environ if environ is None else environ
    protected_existing = (
        resolved.is_protected_existing
        if preexisting is None
        else resolved.is_production_default and resolved.path is not None and preexisting
    )

    if expect_path is not None and resolved.path is not None:
        if _canonical(expect_path) != resolved.path:
            raise UnsafeDatabaseTargetError(
                f"refusing to {purpose}: the caller asked for "
                f"{_canonical(expect_path)} but configuration resolves to "
                f"{resolved.path}\n"
                f"  source: {resolved.source}\n"
                f"  Fix the configuration; do not bypass this check."
            )

    if protected_existing and not _truthy(env.get(ALLOW_PRODUCTION_ENV)):
        raise UnsafeDatabaseTargetError(
            f"refusing to {purpose} on the protected production database:\n"
            f"  {resolved.path}  (exists, holds real analysis history)\n"
            f"  source: {resolved.source}\n"
            f"  Point the run at a disposable copy instead, for example:\n"
            f"    $env:MALGUARD_DATABASE_URL = 'sqlite:///<temp>/malguard.db'\n"
            f"  If the production database is genuinely the intended target, set "
            f"{ALLOW_PRODUCTION_ENV}=1 and record why in the audit report."
        )
    if _truthy(env.get(REQUIRE_DISPOSABLE_ENV)) and not _truthy(env.get(ALLOW_PRODUCTION_ENV)):
        # Only the production path is refused here. Refusing every target would
        # make the flag refuse the disposable runs it exists to protect: it says
        # "this run must not touch production", not "this run must not run". The
        # check above already covers production-that-exists, so this one adds the
        # case where production has not been created yet but is still the target.
        if resolved.is_production_default:
            raise UnsafeDatabaseTargetError(
                f"refusing to {purpose}: {REQUIRE_DISPOSABLE_ENV} is set, so this run "
                f"must use a disposable database, but the target resolves to "
                f"the production database:\n"
                f"  {resolved.path}\n"
                f"  source: {resolved.source}\n"
                f"  Point it somewhere temporary, for example:\n"
                f"    $env:MALGUARD_DATA_DIR = '<temp>/data'\n"
                f"  (Setting only MALGUARD_DATABASE_URL is not sufficient: the "
                f"credential stores follow MALGUARD_DATA_DIR, not the SQLAlchemy target.)"
            )
    return resolved


def assert_disposable_run(
    purpose: str,
    *,
    expect_path: Path | None = None,
    stream: Any = None,
    resolved: ResolvedDatabase | None = None,
    preexisting: bool | None = None,
) -> ResolvedDatabase:
    """Resolve, print, verify -- the standard preamble for a destructive run.

    Prints the effective target and its provenance *before* the operation, which
    is the only way a human reviewing a transcript can tell which database was
    actually used. Cheap, and it turns a silent redirect into a visible one.

    ``resolved`` lets a caller that has *already* decided the target pass it in
    rather than have it recomputed. That matters: a caller which selects a
    target by some route other than the environment (an ``alembic -x url=``
    override, say) and then lets this re-resolve from the environment gets two
    different answers, and the guard ends up checking a file that is not the one
    about to be opened. Resolve once, check that.
    """
    out = stream if stream is not None else sys.stderr
    target = resolve_database() if resolved is None else resolved
    print(f"[database] about to {purpose}", file=out)
    print(target.describe(), file=out)
    # Always enforced, not only in "declared destructive" mode.
    # require_disposable refuses exactly two cases: the protected database
    # already exists, or REQUIRE_DISPOSABLE_DB is set. A fresh checkout creates a
    # new file and is unaffected; a deployment that rewrites the production
    # database must say so explicitly. That is the fail-closed behaviour -- the
    # default answer to "may I touch the production database?" is no.
    return require_disposable(
        target, purpose=purpose, expect_path=expect_path, preexisting=preexisting
    )


#: Files that hold credentials and are *not* in the database. These follow
#: ``Settings.data_dir`` rather than the resolved SQLAlchemy target, so a run
#: that redirected the database to a temporary directory can still write to
#: production through them. On 2026-09-29 a benchmark aimed at a disposable
#: database created ``data/users.json`` containing an admin account, because the
#: database guard could not see it.
CREDENTIAL_STORE_ENV = "MALGUARD_REQUIRE_DISPOSABLE_STORES"

CREDENTIAL_STORES = ("users.json", "sessions.json", "api_tokens.json")


def require_disposable_stores(
    *,
    purpose: str,
    settings: Any = None,
    environ: Mapping[str, str] | None = None,
    stream: Any = None,
) -> list[Path]:
    """Refuse to run when the credential stores point at the production directory.

    The database guard answers "which SQLite file will this run open?". This
    answers the question it cannot: "which files will it also write?". A
    disposable benchmark that creates users is still a run that touched
    production if those users land in ``data/users.json``.

    Redirected by ``MALGUARD_DATA_DIR``, the way a person would expect a
    disposable run to behave. Checked rather than assumed, because a caller can
    set ``MALGUARD_DATABASE_URL`` on its own and leave ``data_dir`` alone -- which
    is exactly what happened.
    """
    env = os.environ if environ is None else environ
    if settings is None:
        from config.settings import settings as settings_singleton

        settings = settings_singleton

    out = stream if stream is not None else sys.stderr
    resolved_data = getattr(settings, "data_path", None)
    if resolved_data is None:
        resolved_data = getattr(settings, "data_dir", "") or "."
    data_dir = _canonical(Path(resolved_data))
    production_dir = _canonical(REPO_ROOT / "data")

    if data_dir == production_dir:
        if _truthy(env.get(CREDENTIAL_STORE_ENV)) and not _truthy(env.get(ALLOW_PRODUCTION_ENV)):
            raise UnsafeDatabaseTargetError(
                f"refusing to {purpose}: {CREDENTIAL_STORE_ENV} is set, so the credential "
                f"stores must be redirected, but they resolve inside {production_dir}\n"
                f"  Point the run at a disposable data directory, for example:\n"
                f"    $env:MALGUARD_DATA_DIR = '<temp>/data'\n"
                f"  Redirecting the database alone is not enough: {', '.join(CREDENTIAL_STORES)} "
                f"follow data_dir, not the SQLAlchemy target."
            )
        return [data_dir / name for name in CREDENTIAL_STORES]

    paths = [data_dir / name for name in CREDENTIAL_STORES]
    print(f"[database] credential stores in {data_dir}", file=out)
    return paths


# ---------------------------------------------------------------------------
# M15.1 -- in-process test-isolation guard for engine construction
# ---------------------------------------------------------------------------
#
# :func:`require_disposable` protects the entry points that already declare
# themselves destructive (Alembic, the migration script, the seed script). The
# gap M15.1 closes is the process-wide engine in :mod:`malguard.db.session`:
# ``use_database`` / ``get_engine`` accepted any URL, so a test that resolved to
# the protected file without passing through the conftest fixtures connected
# silently. During the M15.1 investigation the 2026-10-23 07:41 byte event left
# the written-page signature of exactly such a WAL-mode connection (verified on
# sandbox copies: a checkpoint only moves main-file bytes, never the logical
# content). This guard makes that class of access fail closed *before* a
# connection exists.
#
# Engagement is not keyed to a single environment variable that could be
# silently absent: the pytest session turns the module flag on in
# ``pytest_configure`` and propagates it to worker subprocesses through
# ``MALGUARD_TEST_DATABASE_GUARD``, which those subprocesses honour when they
# import this module afresh. Released in ``pytest_unconfigure``.

#: Set by the pytest session so worker subprocesses (which import this module
#: anew without inheriting Python state) run guarded too.
TEST_DATABASE_GUARD_ENV = "MALGUARD_TEST_DATABASE_GUARD"

#: Carries the parent session's *derived* protected target set to subprocesses.
#: A worker that inherits the test environment reads the test database URL out
#: of the environment (pydantic-settings), so re-resolving "production"
#: settings inside the worker would protect the temporary database against
#: itself. The parent session freezes the answer and ships it.
TEST_PROTECTED_DB_ENV = "MALGUARD_TEST_PROTECTED_DATABASES"

_engaged: bool = False
_protected_targets: frozenset[str] | None = None


def engage_test_database_guard() -> None:
    """Arm the engine-target guard for the remainder of this process.

    Idempotent. Called by the pytest session from ``pytest_configure``, which
    runs *before* the session fixture redirects the settings singleton, so the
    protected target set is derived from the untouched production
    configuration. Calling it after the redirect would protect the temporary
    database against itself. Production entry points never call this, so
    ``require_disposable`` remains the only production-facing gate.
    """
    global _engaged, _protected_targets
    _engaged = True
    _protected_targets = _compute_protected_targets()


def release_test_database_guard() -> None:
    """Disarm the engine-target guard (end of the pytest session)."""
    global _engaged
    _engaged = False


def test_database_guard_engaged() -> bool:
    """Whether engine construction must refuse protected targets right now.

    Either the in-process flag is set (the current pytest session) or the
    environment carries the engagement marker (a worker subprocess that
    inherited it from the session).
    """
    return _engaged or _truthy(os.environ.get(TEST_DATABASE_GUARD_ENV))


def protected_database_targets() -> frozenset[str]:
    """Every filesystem location the production configuration can resolve to.

    Case-normalised canonical paths, so ``data/malguard.db``, an absolute path,
    a symlink alias and any differing case compare equal on Windows.

    In the engaging (parent) process the set is derived from the production
    configuration with the isolation overrides emptied. In a worker subprocess
    the parent session's set is shipped through ``MALGUARD_TEST_PROTECTED_DB_
    ENV`` instead of re-derived, because a worker inheriting the test
    environment would read the *test* database URL out of pydantic-settings and
    protect the temporary database against itself.
    """
    global _protected_targets
    if _protected_targets is not None:
        return _protected_targets
    propagated = os.environ.get(TEST_PROTECTED_DB_ENV, "").strip()
    if propagated:
        _protected_targets = frozenset(
            os.path.normcase(part.strip()) for part in propagated.split(";") if part.strip()
        )
        return _protected_targets
    _protected_targets = _compute_protected_targets()
    return _protected_targets


def _compute_protected_targets() -> frozenset[str]:
    targets = {os.path.normcase(str(PRODUCTION_DB))}
    # The ambient environment is kept (LOCALAPPDATA decides the Windows
    # default) but the two isolation overrides are emptied, so this describes
    # the production configuration rather than a redirected test run.
    resolved = resolve_database(
        environ={
            **os.environ,
            "MALGUARD_DATABASE_URL": "",
            "MALGUARD_DATA_DIR": "",
        }
    )
    if resolved.path is not None:
        targets.add(os.path.normcase(str(_canonical(resolved.path))))
    return frozenset(targets)


def assert_test_database_target_disposable(url: str, *, purpose: str) -> None:
    """Refuse database targets whose disposability cannot be established.

    SQLite file targets are checked against canonical protected paths. In-memory
    SQLite remains allowed. External/non-SQLite databases are refused by
    default because this process cannot infer whether a remote DSN points at a
    production or disposable instance.
    """
    if not test_database_guard_engaged():
        return
    if _truthy(os.environ.get(ALLOW_PRODUCTION_ENV)):
        # Same escape hatch as Alembic's guard: explicit, documented, audited.
        return
    parsed = _from_url(url, f"engine target ({purpose})")
    if not parsed.is_sqlite and not _truthy(
        os.environ.get(TEST_ALLOW_NON_SQLITE_ENV)
    ):
        raise UnsafeDatabaseTargetError(
            f"refusing to {purpose}: non-SQLite database targets cannot be "
            "verified as disposable while the test database guard is active. "
            f"Set {TEST_ALLOW_NON_SQLITE_ENV}=1 only when this URL points to a "
            "dedicated disposable test database. The opt-in is an operator "
            "assertion; it does not verify the remote database identity."
        )
    if parsed.path is None:
        return  # in-memory SQLite, or an explicitly opted-in external database
    if os.path.normcase(str(parsed.path)) not in protected_database_targets():
        return
    raise UnsafeDatabaseTargetError(
        f"refusing to {purpose}: this test run's engine target resolves to the "
        f"protected production database:\n"
        f"  {parsed.path}\n"
        f"  decided by: {parsed.source}\n"
        "  A test must use a disposable database. The session fixture in "
        "tests/conftest.py installs one automatically; do not re-point the "
        "engine at the protected file."
    )
