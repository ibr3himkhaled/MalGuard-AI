"""Explicit, verified, reversible database migration. The only sanctioned path.

Container startup must never rewrite an existing database, and this module is the
reason that is a rule rather than a hope: ``malguard.db`` was written by an
agent running ``alembic upgrade head`` on 2026-09-29, and the M10.1 isolation
fix put guards around the *resolution* of the target. This adds the guard around
the *action*.

Every step refuses rather than proceeds:

* the resolved target is printed, with what decided it, before anything else;
* ``--expect-path`` must match the canonical path exactly, so a command aimed at
  the wrong database cannot run;
* production is refused unless ``--allow-production`` is given *and* the caller
  has set the authorisation environment variable, so one flag is not enough;
* a backup is taken and re-opened before the migration starts;
* the current revision and the intended target are both named;
* a failure restores the backup and re-raises.

Rollback is by file restore, not by ``alembic downgrade``. SQLite's DDL is not
transactional, so a half-applied downgrade is a worse outcome than the original
state, and ``docs/database/RECOVERY_AND_BACKUP.md`` already says to restore the
file. This script automates that rather than pretending to.

Usage
-----
    python -m malguard.db.migrate_verified --show
    python -m malguard.db.migrate_verified --upgrade --expect-path /srv/data/malguard.db
    python -m malguard.db.migrate_verified --upgrade --expect-path ./data/malguard.db \\
        --allow-production
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from config.database import (
    ALLOW_PRODUCTION_ENV,
    ResolvedDatabase,
    resolve_database,
)
from malguard.db.bootstrap import _alembic_config, _current_revision, _head_revision

ALLOW_ENV = ALLOW_PRODUCTION_ENV
BACKUP_SUFFIX = ".pre-migrate"


def _truthy(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def describe(resolved: ResolvedDatabase) -> str:
    return resolved.describe()


def require_target(
    resolved: ResolvedDatabase,
    *,
    expect_path: Path | None,
    allow_production: bool,
    environ: dict[str, str] | None = None,
) -> None:
    """Refuse unless this migration is aimed at exactly the intended database."""
    env = os.environ if environ is None else environ
    if expect_path is not None and resolved.path is not None:
        want = expect_path.expanduser().resolve()
        if want != resolved.path:
            raise SystemExit(
                "refusing to migrate: --expect-path does not match the resolved target\n"
                f"  --expect-path : {want}\n"
                f"  resolved      : {resolved.path}\n"
                "If the resolved target is wrong, set MALGUARD_DATA_DIR or "
                "MALGUARD_DATABASE_URL to the database you meant."
            )
    if resolved.is_protected_existing:
        if not allow_production:
            raise SystemExit(
                "refusing to migrate the production database without --allow-production\n"
                + describe(resolved)
            )
        if not _truthy(env.get(ALLOW_ENV)):
            raise SystemExit(
                f"--allow-production also requires {ALLOW_ENV}=1 in the environment.\n"
                "Two independent signals are required, so that a single stray flag "
                "cannot rewrite a database that holds real history."
            )


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def back_up(path: Path, stamp: str, expect_revision: str | None) -> tuple[Path, str]:
    """Take a consistent single-file backup, then prove it is restorable.

    Three things here are not optional, and each one was found by a test failing
    rather than by foresight:

    * **SQLite's backup API, not ``shutil.copy2``.** The database is in WAL mode.
      A file copy of a WAL database copies the *main file only*, so any
      transaction still living in ``-wal`` is left behind -- the "backup" then
      restores to a state that never existed, and it drags ``-wal``/``-shm``
      along under the backup's own name. ``Connection.backup()`` folds the WAL in
      and produces one self-contained file.
    * **Re-open the copy read-only and check its integrity.** An unverified
      backup is a hope.
    * **Compare the copy's revision against the source.** Restoring a backup
      that is at a different revision is not a rollback.
    """
    import sqlite3

    dest = path.with_name(f"{path.name}{BACKUP_SUFFIX}.{stamp}{path.suffix}")
    if dest.exists():
        # Two migrations inside the same second must not share a filename: the
        # second copy would overwrite the first, and the surviving backup would
        # no longer describe the state the first migration replaced.
        raise SystemExit(
            f"backup {dest} already exists; refusing to overwrite a backup of a "
            "different state"
        )
    source = sqlite3.connect(str(path))
    try:
        target = sqlite3.connect(str(dest))
        try:
            source.backup(target)
        finally:
            target.close()
    finally:
        source.close()
    for sidecar in (
        dest.with_name(dest.name + "-wal"),
        dest.with_name(dest.name + "-shm"),
    ):
        if sidecar.exists():
            sidecar.unlink()

    digest = sha256(dest)
    con = sqlite3.connect(f"file:{dest.as_posix()}?mode=ro", uri=True)
    try:
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        row = con.execute("SELECT version_num FROM alembic_version").fetchone()
        copied_revision = row[0] if row else None
    finally:
        con.close()
    if integrity != "ok":
        raise SystemExit(f"backup {dest} failed its integrity check: {integrity}")
    if copied_revision != expect_revision:
        raise SystemExit(
            f"backup {dest} records revision {copied_revision!r} but the source "
            f"records {expect_revision!r}; refusing to migrate against a backup "
            "that would not restore the same state"
        )
    return dest, digest


def read_revision(path: Path | str) -> str | None:
    """Read ``alembic_version`` without opening the database read-write.

    ``--show`` must not modify the file it describes. Opening a WAL database
    through the normal engine bumps the header change counter, so the read-write
    engine is the wrong tool even for a query that changes nothing: the first
    version of this script printed "nothing was written" while quietly rewriting
    byte 18 of the production header. A read-only URI connection cannot do that.

    Accepts a ``str`` as well as a ``Path`` because this is also the shape an
    operator or a container health probe reaches for, and a helper that only
    works when handed the exact type its annotation names fails with an
    AttributeError on ``path.is_file`` rather than doing the obvious thing.
    """
    import sqlite3

    path = Path(path)
    if not path.is_file():
        return None
    con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT version_num FROM alembic_version").fetchone()
    except sqlite3.OperationalError:
        return None
    finally:
        con.close()
    return str(row[0]) if row else None


def restore(backup: Path, target: Path) -> None:
    """Put ``target`` back exactly as it was, including the WAL sidecars.

    Copying the ``.db`` alone would leave a stale ``-wal`` from the failed
    attempt next to it, and SQLite would replay that WAL over the restored file
    on the next open -- quietly undoing the restore.

    The engine is disposed first. On Windows it holds an open handle on the
    ``-wal`` file, so deleting the sidecar while a connection is live raises
    ``PermissionError`` -- and the version of this function that skipped the
    dispose failed exactly that way during testing.
    """
    from malguard.db.session import dispose_database, use_database

    url = f"sqlite:///{target.as_posix()}"
    dispose_database()
    for sidecar in (
        target.with_name(target.name + "-wal"),
        target.with_name(target.name + "-shm"),
    ):
        if sidecar.exists():
            sidecar.unlink()
    shutil.copy2(backup, target)
    use_database(url)
    print(f"restored {target} from {backup}")


def run(args: argparse.Namespace) -> int:
    resolved = resolve_database()
    print("=== effective database target ===")
    print(describe(resolved))
    print()

    if resolved.path is None:
        raise SystemExit("refusing to migrate: target is not a SQLite file")

    current = read_revision(resolved.path) if not args.upgrade else _current_revision()
    head = _head_revision()
    print("=== revisions ===")
    print(f"  current revision    : {current or '(unstamped)'}")
    print(f"  intended target     : {head or '(no migrations)'}")
    print()

    if not args.upgrade:
        print("--show only; nothing was written.")
        return 0

    current = _current_revision()
    print("=== revisions (read-write, the migration is about to run) ===")
    print(f"  current revision    : {current or '(unstamped)'}")
    print(f"  intended target     : {head or '(no migrations)'}")
    print()

    require_target(resolved, expect_path=args.expect_path, allow_production=args.allow_production)

    if current == head:
        print(f"already at head ({head}); nothing to do.")
        return 0

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    print("=== backup ===")
    backup, digest = back_up(resolved.path, stamp, current)
    print(f"  backup  : {backup}")
    print(f"  sha256  : {digest}")
    print(f"  restore : python -m malguard.db.migrate_verified --restore {backup}")
    print()

    from alembic import command

    try:
        command.upgrade(_alembic_config(), "head")
    except Exception as exc:
        print(f"\nMIGRATION FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("restoring the backup; the database is returned to its prior state.", file=sys.stderr)
        restore(backup, resolved.path)
        print(
            "the failure above is the real problem; the restore only stopped it "
            "getting worse. Do not retry until the cause is understood.",
            file=sys.stderr,
        )
        raise
    print(f"migrated {current} -> {head}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--show", action="store_true", help="print the target and revisions, then stop")
    ap.add_argument("--upgrade", action="store_true", help="back up, then migrate to head")
    ap.add_argument(
        "--expect-path", type=Path, default=None, help="fail unless this is the resolved target"
    )
    ap.add_argument(
        "--allow-production",
        action="store_true",
        help=f"permit the protected production database (also needs {ALLOW_ENV}=1)",
    )
    ap.add_argument("--restore", type=Path, default=None, help="restore a backup and exit")
    ap.add_argument(
        "--yes",
        action="store_true",
        help="accepted for scripting; this script is never interactive",
    )
    args = ap.parse_args(argv)

    if args.restore is not None:
        resolved = resolve_database()
        if resolved.path is None:
            raise SystemExit("cannot restore: target is not a SQLite file")
        restore(args.restore, resolved.path)
        return 0

    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
