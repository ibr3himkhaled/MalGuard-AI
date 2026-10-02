"""Operator CLI for the one-shot legacy ``analyses.json`` import.

    python -m malguard.db.migrate_legacy validate
    python -m malguard.db.migrate_legacy import --dry-run
    python -m malguard.db.migrate_legacy import
    python -m malguard.db.migrate_legacy verify
    python -m malguard.db.migrate_legacy list
    python -m malguard.db.migrate_legacy rollback

This is the only supported way to move pre-M7 history into the database, and it
is deliberately a *command*, not something the application does on startup. The
reasons are worth stating, because they are the reason this file is worth
existing:

* **The application never reads the legacy file.** Once this runs, the JSON is an
  inert archive that a restore can still use, rather than a live store that can
  silently disagree with the database.
* **An import that guesses is worse than no import.** So ``import`` validates
  first, backs the source up and verifies the backup's digest, and refuses
  outright if anything is wrong. There is no ``--skip-bad-records``.
* **Nothing is deleted.** The source is never removed, renamed or truncated --
  not here, not by a rollback. Rollback deletes rows from the *database*, and the
  file is still exactly where it was.
* **Every run is recorded** in ``legacy_imports`` with the source digest and the
  exact ids it created, so a rollback is precise rather than a timestamp guess.

The recommended sequence is the four-step one: ``validate``, then ``import
--dry-run``, then ``import``, then ``verify``. ``--dry-run`` is the one that
matters most, because it is the only chance to see what would happen before it
happens.

Exit codes are meant to be scripted: ``0`` success, ``1`` the database disagrees
with the source, ``2`` the source is unusable or the operator declined.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from config.settings import settings
from malguard.common.utils.logger import get_logger, setup_logging
from malguard.db import legacy_migration as legacy
from malguard.db.legacy_migration import MigrationError

logger = get_logger("db.migrate_legacy")

#: Operator-facing exit codes.
OK = 0
DISAGREEMENT = 1
UNUSABLE = 2


def _echo(message: str = "") -> None:
    print(message)  # noqa: T201 - interactive CLI


def _fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)  # noqa: T201 - interactive CLI
    return UNUSABLE


def _resolve(args: argparse.Namespace) -> Path:
    """The source file, explicit or default, as an absolute path."""
    if args.source:
        return Path(args.source).expanduser().resolve()
    return legacy.default_source(settings.data_path).resolve()


def _require_file(path: Path) -> Path | int:
    if not path.exists():
        return _fail(f"no legacy history file at {path}")
    return path


def _ready_database() -> int | None:
    """Make sure the schema exists before any command that reads or writes it.

    ``validate`` deliberately does not do this -- it is the one command that must
    work against a machine that has never run the application, and it must not
    create anything as a side effect of asking a question. Every other command
    needs the tables, and an operator who has a JSON file and no database should
    not have to start the application first to get one.
    """
    from malguard.db.bootstrap import create_schema_if_absent

    try:
        create_schema_if_absent()
    except Exception as exc:  # noqa: BLE001 - reported, not raised, for an operator
        return _fail(f"could not prepare the database: {type(exc).__name__}: {exc}")
    return None


# --------------------------------------------------------------------- validate


def _cmd_validate(args: argparse.Namespace) -> int:
    path = _require_file(_resolve(args))
    if isinstance(path, int):
        return path

    report = legacy.validate_source(path)
    _echo(f"source          : {path}")
    _echo(f"sha256          : {report.sha256}")
    _echo(f"records         : {report.record_count}")
    _echo(f"  with model    : {report.with_ml_count}")
    _echo(f"  static only   : {report.legacy_only_count}")
    _echo(f"  terminal      : {report.terminal_count}")

    if not report.ok:
        _echo()
        _echo(f"{len(report.problems)} problem(s) found; the import will refuse to run:")
        for problem in report.problems[:50]:
            _echo(f"  - {problem}")
        if len(report.problems) > 50:
            _echo(f"  ... and {len(report.problems) - 50} more")
        _echo()
        _echo("The database has not been touched. Fix the source, or restore it from a backup.")
        return UNUSABLE

    _echo()
    _echo("Structure is valid. Next: python -m malguard.db.migrate_legacy import --dry-run")
    return OK


# ----------------------------------------------------------------------- import


def _cmd_import(args: argparse.Namespace) -> int:
    path = _require_file(_resolve(args))
    if isinstance(path, int):
        return path
    not_ready = _ready_database()
    if not_ready is not None:
        return not_ready

    if args.dry_run:
        _echo("DRY RUN -- nothing will be written.\n")

    try:
        report = legacy.import_legacy_history(path, dry_run=args.dry_run)
    except MigrationError as exc:
        return _fail(str(exc))

    _echo(report.summary())
    if report.backup_path:
        _echo(f"backup verified : {report.backup_path}")
    if report.already_imported:
        _echo("This source has already been imported. Nothing to do.")

    if args.dry_run:
        _echo()
        _echo("Nothing was written. To perform the import for real, drop --dry-run.")
        return OK

    if report.imported == 0 and report.skipped_existing and not args.force:
        _echo()
        _echo("Every record was already present; this run changed nothing.")
        return OK

    _echo()
    _echo("Next: python -m malguard.db.migrate_legacy verify")
    return OK


# ----------------------------------------------------------------------- verify


def _cmd_verify(args: argparse.Namespace) -> int:
    path = _require_file(_resolve(args))
    if isinstance(path, int):
        return path
    not_ready = _ready_database()
    if not_ready is not None:
        return not_ready

    result = legacy.verify_migrated(path)
    _echo(f"source            : {result['source']}")
    _echo(f"sha256            : {result['source_sha256']}")
    _echo(f"records in source : {result['records_in_source']}")
    _echo(f"records matched   : {result['records_matched']}")

    if result["ok"]:
        _echo()
        _echo("The database agrees with the source on every record checked.")
        return OK

    _echo()
    _echo(f"{len(result['mismatches'])} mismatch(es):")
    for mismatch in result["mismatches"][:50]:
        _echo(f"  - {mismatch}")
    if len(result["mismatches"]) > 50:
        _echo(f"  ... and {len(result['mismatches']) - 50} more")
    _echo()
    _echo("The database is not a faithful copy of the source. Do not treat this")
    _echo("migration as complete; the backup taken at import time is intact.")
    return DISAGREEMENT


# ------------------------------------------------------------------------- list


def _count(value: int | None) -> str:
    """Render a count that may be NULL.

    ``rolled_back_count`` is NULL until a rollback happens, and ``{:>13}`` on a
    None raises, so the column is rendered explicitly rather than crashing on
    the one row an operator most wants to see.
    """
    return "-" if value is None else str(value)


def _cmd_list(args: argparse.Namespace) -> int:
    not_ready = _ready_database()
    if not_ready is not None:
        return not_ready

    runs = legacy.import_history_list()
    if not runs:
        _echo("No legacy import has been recorded in this database.")
        return OK

    _echo(f"{'imported at':<28}{'records':>8}{'imported':>10}{'rolled back':>13}  active")
    for run in runs:
        _echo(
            f"{run['imported_at']:<28}{run['record_count']:>8}"
            f"{_count(run['imported_count']):>10}{_count(run['rolled_back_count']):>13}"
            f"  {'yes' if run['active'] else 'no'}"
        )
        _echo(f"    source     : {run['source_path']}")
        _echo(f"    sha256     : {run['source_sha256']}")
        if run["rolled_back_at"]:
            _echo(f"    rolled back: {run['rolled_back_at']}")
        if run["notes"]:
            # One free-text column, not a list: printing it per character would
            # be worse than useless, and an operator reading this needs the
            # import's own record of what it did.
            for line in str(run["notes"]).splitlines():
                _echo(f"    note       : {line}")
    return OK


# --------------------------------------------------------------------- rollback


def _cmd_rollback(args: argparse.Namespace) -> int:
    not_ready = _ready_database()
    if not_ready is not None:
        return not_ready

    runs = legacy.import_history_list()
    active = [run for run in runs if run["active"]]

    if args.source:
        # Look the named file up among *all* recorded runs, not just the active
        # ones, so "you already rolled that back" and "that file was never
        # imported here" are distinguishable. Both are mistakes worth reporting
        # rather than answering with a cheerful success.
        path = _resolve(args)
        if not path.exists():
            return _fail(f"no such file: {path}")
        match = next((r for r in runs if r["source_path"] == str(path)), None)
        if match is None:
            known = "\n".join(f"    {r['source_path']}" for r in runs) or "    (none)"
            return _fail(f"no import is recorded for {path}\n  imports in this database:\n{known}")
        if not match["active"]:
            return _fail(
                f"the import of {path} was already rolled back at {match['rolled_back_at']}"
            )
        return _confirm_and_rollback(args, path, match["source_sha256"])

    if not active:
        _echo("Nothing to roll back: no active import in this database.")
        return OK

    return _confirm_and_rollback(args, Path(active[0]["source_path"]), active[0]["source_sha256"])


def _confirm_and_rollback(args: argparse.Namespace, path: Path, digest: str) -> int:
    """The confirmation prompt and the delete, shared by both entry paths."""
    if not args.yes:
        _echo("About to remove the rows imported from:")
        _echo(f"  {path}")
        _echo()
        _echo("This deletes those rows from the DATABASE. The legacy JSON file is")
        _echo("not touched -- it stays exactly where it is, and re-importing is")
        _echo("possible at any time.")
        _echo()
        _echo("Re-run with --yes to proceed.")
        return UNUSABLE

    try:
        report = legacy.rollback_import(path, source_sha256=digest)
    except MigrationError as exc:
        return _fail(str(exc))

    # Not ``report.summary()``: that renders an import ("imported 0 of 152..."),
    # which is actively misleading for a rollback. Say what was deleted.
    _echo(
        f"rolled back {report.rolled_back} of {report.expected} record(s) imported from {path.name}"
    )
    if report.notes:
        for line in report.notes:
            _echo(f"  {line}")
    _echo("The legacy JSON file is unchanged and can be re-imported at any time.")
    return OK


# -------------------------------------------------------------------------- main


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m malguard.db.migrate_legacy",
        description=(
            "Import pre-M7 analysis history from analyses.json into the database. "
            "The source file is never deleted."
        ),
        epilog=(
            "Recommended order: validate -> import --dry-run -> import -> verify. "
            "See docs/database/MIGRATION_GUIDE.md."
        ),
    )
    parser.add_argument(
        "--source",
        help=f"Legacy file to read (default: {legacy.default_source(settings.data_path)})",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("validate", help="Check the source structure; write nothing")

    importer = sub.add_parser("import", help="Import the source into the database (idempotent)")
    importer.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would happen and write nothing",
    )
    importer.add_argument(
        "--force",
        action="store_true",
        help="Report a no-op import as success (for scripted checks)",
    )

    sub.add_parser("verify", help="Compare the database against the source, record by record")
    sub.add_parser("list", help="Show the imports recorded in this database")

    rollback = sub.add_parser(
        "rollback", help="Remove the rows an import created (the source is kept)"
    )
    rollback.add_argument(
        "--yes",
        action="store_true",
        help="Proceed without the confirmation prompt",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return UNUSABLE

    setup_logging()

    handlers = {
        "validate": _cmd_validate,
        "import": _cmd_import,
        "verify": _cmd_verify,
        "list": _cmd_list,
        "rollback": _cmd_rollback,
    }
    try:
        return handlers[args.command](args)
    except MigrationError as exc:
        return _fail(str(exc))
    except SQLAlchemyError as exc:
        # A database problem is the operator's to fix, not a crash to read a
        # traceback out of. The source file is untouched in every case here,
        # because the importer's writes all happen inside one transaction.
        logger.exception("database error during %s", args.command)
        return _fail(
            f"database error: {type(exc).__name__}: {exc}\n"
            f"  Nothing in the source file was changed. See "
            f"docs/database/RECOVERY_AND_BACKUP.md."
        )
    except KeyboardInterrupt:  # pragma: no cover - interactive
        _echo()
        return _fail("interrupted; see 'list' to see what was recorded")


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
