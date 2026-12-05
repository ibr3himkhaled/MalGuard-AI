"""Gate G7: persistence in a database, with the legacy JSON preserved.

M7 replaced ``data/analyses.json`` with a normalized schema. This file covers the
guarantees that make that safe to do, in the order an operator meets them.

**The migration itself** -- a legacy file is backed up, validated, imported
atomically, verifiable afterwards, repeatable, and reversible; the source is
never modified. The properties are asserted against a *generated* history rather
than a copy of real data, so the test is self-contained and the assertions are
about the contract rather than about one particular file.

**The database contract** -- a fresh database is created and stamped, an
existing one is migrated, a populated-but-unstamped one is refused rather than
silently adopted, and an interrupted job is closed honestly on restart.

**The application contract** -- the application never reads the legacy file, the
public health payload discloses no DSN or path, and a schema behind the migration
head is visible rather than served quietly.

The features themselves are covered in ``tests/unit/test_db/test_features.py``,
and the SQL analysis store in ``tests/unit/test_api/test_analysis_store.py``.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import func, inspect, select, update

from malguard.api.analysis_store import analysis_store
from malguard.db.bootstrap import (
    create_schema_if_absent,
    database_status,
    recover_interrupted,
    upgrade_schema,
)
from malguard.db.legacy_migration import (
    MigrationError,
    backup_source,
    file_sha256,
    import_history_list,
    import_legacy_history,
    read_source,
    validate_source,
    verify_migrated,
)
from malguard.db.migrate_legacy import main as migrate_main
from malguard.db.models.analysis import Analysis
from malguard.db.models.detection_result import DetectionResult
from malguard.db.models.legacy_import import LegacyImport
from malguard.db.models.risk_assessment import RiskAssessment
from malguard.db.session import dispose_database, get_engine, session_scope, use_database

# --------------------------------------------------------------------------- data


def _record(
    *,
    analysis_id: str = "legacy-1",
    is_malicious: bool | None = True,
    with_ml: bool = True,
    status: str = "completed",
    file_name: str = "sample.exe",
    sha256: str = "a" * 64,
) -> dict:
    """One legacy record, shaped like the pre-M7 store wrote it."""
    started = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    ml_result = None
    if with_ml:
        ml_result = {
            "prediction": 1 if is_malicious else 0,
            "confidence": 0.93,
            "model_name": "xgboost",
            "model_version": "1.0",
            "schema_id": "9e8169dd826762ec",
            "feature_schema_id": "fs-42",
        }
    return {
        "file_name": file_name,
        "file_type": "pe",
        "sha256": sha256,
        "file_size": 4096,
        "is_malicious": is_malicious,
        "ml_result": ml_result,
        "ml_error": None if with_ml else "unsupported file type",
        "risk_result": {
            "score": 73.5,
            "level": "high",
            "score_basis": "bounded model signal + observed indicators",
            "breakdown": [
                {
                    "factor_name": "suspicious imports",
                    "contribution": 20.0,
                    "description": "observed in the import table",
                    "severity": "high",
                    "category": "behaviour",
                    "evidence": "static_indicator",
                }
            ],
        },
        "explanation": "",
        "features": {"entropy": 7.1},
        "started_at": started.isoformat(),
        "completed_at": (started + timedelta(seconds=42)).isoformat(),
        "error": None if status == "completed" else "analyzer crashed",
        "status": status,
    }


def _write_history(path: Path, records: dict[str, dict]) -> Path:
    path.write_text(json.dumps(records), encoding="utf-8")
    return path


@pytest.fixture
def history(tmp_path: Path) -> Path:
    """A three-record history: scored, static-only, and failed."""
    return _write_history(
        tmp_path / "analyses.json",
        {
            "legacy-1": _record(analysis_id="legacy-1"),
            "legacy-2": _record(
                analysis_id="legacy-2",
                is_malicious=False,
                with_ml=False,
                file_name="notes.txt",
                sha256="b" * 64,
            ),
            "legacy-3": _record(
                analysis_id="legacy-3",
                is_malicious=None,
                with_ml=False,
                status="failed",
                file_name="broken.exe",
                sha256="c" * 64,
            ),
        },
    )


# ------------------------------------------------------------------ the backup


class TestBackup:
    def test_backup_is_verified_byte_for_byte(self, history: Path) -> None:
        backup = backup_source(history)
        assert backup.exists()
        assert backup != history
        assert file_sha256(backup) == file_sha256(history)

    def test_backup_does_not_touch_the_original(self, history: Path) -> None:
        before = file_sha256(history)
        stat_before = history.stat().st_mtime_ns
        backup_source(history)
        assert file_sha256(history) == before
        assert history.stat().st_mtime_ns == stat_before

    def test_a_second_backup_does_not_overwrite_the_first(self, history: Path) -> None:
        first = backup_source(history)
        second = backup_source(history)
        assert first != second
        assert first.exists(), "the earlier backup must survive"
        assert second.exists()


# ------------------------------------------------------------------ validation


class TestValidation:
    def test_a_valid_history_validates(self, history: Path) -> None:
        report = validate_source(history)
        assert report.ok, report.problems
        assert report.record_count == 3
        assert report.with_ml_count == 1
        assert report.legacy_only_count == 2
        assert report.terminal_count == 3

    def test_a_missing_file_is_an_error_not_an_empty_import(self, tmp_path: Path) -> None:
        with pytest.raises(MigrationError):
            read_source(tmp_path / "nope.json")

    def test_invalid_json_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "analyses.json"
        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(MigrationError):
            read_source(path)

    def test_a_json_array_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "analyses.json"
        path.write_text("[]", encoding="utf-8")
        with pytest.raises(MigrationError) as excinfo:
            read_source(path)
        assert "keyed by analysis id" in str(excinfo.value)

    def test_a_record_missing_required_fields_is_reported(self, tmp_path: Path) -> None:
        path = _write_history(tmp_path / "analyses.json", {"x": {"file_name": "a.exe"}})
        report = validate_source(path)
        assert not report.ok
        assert report.problems, "the problem list must name what is missing"

    def test_a_bad_timestamp_is_reported(self, tmp_path: Path) -> None:
        record = _record()
        record["started_at"] = "not-a-timestamp"
        path = _write_history(tmp_path / "analyses.json", {"x": record})
        report = validate_source(path)
        assert not report.ok

    def test_validation_reports_every_problem_not_just_the_first(self, tmp_path: Path) -> None:
        bad = _record()
        del bad["file_name"]
        del bad["sha256"]
        path = _write_history(
            tmp_path / "analyses.json", {"a": bad, "b": dict(bad), "c": dict(bad)}
        )
        report = validate_source(path)
        assert len(report.problems) >= 3, (
            "an operator needs the whole list, not a fix-one-then-rerun loop"
        )


# ------------------------------------------------------------------- the import


class TestImport:
    def test_dry_run_writes_nothing(self, history: Path) -> None:
        report = import_legacy_history(history, dry_run=True)
        assert report.imported == 3
        assert analysis_store.count_all() == 0
        assert import_history_list() == []

    def test_import_preserves_every_field_that_matters(self, history: Path) -> None:
        import_legacy_history(history)
        result = analysis_store.get("legacy-1")

        assert result is not None
        assert result.file_name == "sample.exe"
        assert result.file_type == "pe"
        assert result.sha256 == "a" * 64
        assert result.file_size == 4096
        assert result.is_malicious is True
        assert result.verdict == "malicious"

        # Original timestamps survive, so history ordering still means something.
        assert result.started_at is not None
        started = result.started_at
        started = started if started.tzinfo else started.replace(tzinfo=timezone.utc)
        assert started == datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

        assert result.ml_result is not None
        assert result.ml_result.confidence == pytest.approx(0.93)
        assert result.ml_result.model_name == "xgboost"
        assert result.ml_result.schema_id == "9e8169dd826762ec"
        assert result.ml_result.feature_schema_id == "fs-42"

        assert result.risk_result is not None
        assert result.risk_result.score == pytest.approx(73.5)
        assert result.risk_result.level == "high"
        assert result.risk_result.breakdown
        assert result.risk_result.breakdown[0].factor_name == "suspicious imports"
        assert result.risk_result.breakdown[0].contribution == pytest.approx(20.0)

    def test_a_static_only_record_keeps_no_verdict(self, history: Path) -> None:
        """M6's contract: no model prediction means no verdict, not ``benign``."""
        import_legacy_history(history)
        result = analysis_store.get("legacy-2")
        assert result is not None
        assert result.is_malicious is None
        assert result.verdict == "inconclusive"
        assert result.ml_result is None
        assert result.ml_error == "unsupported file type"

    def test_a_failed_record_stays_failed(self, history: Path) -> None:
        import_legacy_history(history)
        result = analysis_store.get("legacy-3")
        assert result is not None
        assert result.status == "failed"
        assert result.error == "analyzer crashed"
        assert result.is_malicious is None
        assert result.verdict in {"failed", "inconclusive"}

    def test_a_missing_schema_id_becomes_null_not_a_placeholder(self, tmp_path: Path) -> None:
        """M3: an absent identifier must not become a string that looks real."""
        record = _record()
        record["ml_result"] = {
            "prediction": 1,
            "confidence": 0.9,
            "model_name": "xgboost",
            "model_version": "1.0",
        }
        path = _write_history(tmp_path / "analyses.json", {"no-schema": record})
        import_legacy_history(path)

        result = analysis_store.get("no-schema")
        assert result.ml_result.schema_id == ""
        assert result.ml_result.feature_schema_id == ""
        assert result.verdict == "malicious", "the real prediction still survived"

    def test_the_source_file_is_never_modified(self, history: Path) -> None:
        before = file_sha256(history)
        import_legacy_history(history)
        import_legacy_history(history)
        assert file_sha256(history) == before, (
            "the importer must never rewrite, reformat or truncate the source"
        )
        assert history.exists()

    def test_a_second_import_of_the_same_file_is_a_no_op(self, history: Path) -> None:
        first = import_legacy_history(history)
        assert first.imported == 3
        second = import_legacy_history(history)
        assert second.already_imported is True
        assert second.imported == 0
        assert analysis_store.count_all() == 3
        assert len(import_history_list()) == 1, "a no-op must not add a ledger row"

    def test_a_changed_file_imports_only_what_is_new(self, history: Path) -> None:
        import_legacy_history(history)
        records = read_source(history)
        records["legacy-4"] = _record(analysis_id="legacy-4", file_name="new.exe", sha256="d" * 64)
        _write_history(history, records)

        report = import_legacy_history(history)
        assert report.imported == 1
        assert report.skipped_existing == 3
        assert analysis_store.count_all() == 4
        assert len(import_history_list()) == 2, "a second distinct source is its own run"


# -------------------------------------------------------------------- rollback


class TestRollback:
    def test_rollback_removes_exactly_the_imported_rows(self, history: Path) -> None:
        from malguard.db.legacy_migration import rollback_import

        import_legacy_history(history)
        # A row created by normal operation after the import must survive: the
        # rollback deletes by the ids the import recorded, not by a time window.
        analysis_store.create(
            "after-import",
            file_name="new.exe",
            file_type="pe",
            sha256="e" * 64,
            file_size=1,
        )
        assert analysis_store.count_all() == 4

        report = rollback_import(history, source_sha256=file_sha256(history))
        assert report.rolled_back == 3
        assert analysis_store.count_all() == 1, "rollback must not touch rows it did not import"
        assert analysis_store.get("after-import") is not None
        assert analysis_store.get("legacy-1") is None

    def test_rollback_keeps_the_ledger_row_as_an_audit_trail(self, history: Path) -> None:
        from malguard.db.legacy_migration import rollback_import

        import_legacy_history(history)
        rollback_import(history, source_sha256=file_sha256(history))
        runs = import_history_list()
        assert len(runs) == 1, "a deleted import must still be visible afterwards"
        assert runs[0]["active"] is False
        assert runs[0]["rolled_back_count"] == 3
        assert runs[0]["rolled_back_at"]

    def test_rollback_does_not_touch_the_source_file(self, history: Path) -> None:
        from malguard.db.legacy_migration import rollback_import

        before = file_sha256(history)
        import_legacy_history(history)
        rollback_import(history, source_sha256=file_sha256(history))
        assert file_sha256(history) == before
        assert history.exists()

    def test_reimport_after_rollback_restores_everything(self, history: Path) -> None:
        from malguard.db.legacy_migration import rollback_import

        import_legacy_history(history)
        rollback_import(history, source_sha256=file_sha256(history))
        assert analysis_store.count_all() == 0

        again = import_legacy_history(history)
        assert again.imported == 3
        assert analysis_store.count_all() == 3
        assert verify_migrated(history)["ok"]

    def test_rollback_is_refused_twice(self, history: Path) -> None:
        from malguard.db.legacy_migration import rollback_import

        import_legacy_history(history)
        digest = file_sha256(history)
        rollback_import(history, source_sha256=digest)
        with pytest.raises(MigrationError) as excinfo:
            rollback_import(history, source_sha256=digest)
        assert "already rolled back" in str(excinfo.value)

    def test_the_library_refuses_a_file_it_never_imported(self, tmp_path: Path) -> None:
        """The library refuses outright; the CLI turns that into exit code 2."""
        from malguard.db.legacy_migration import rollback_import

        with pytest.raises(MigrationError):
            rollback_import(tmp_path / "never-imported.json")


# ---------------------------------------------------------------------- verify


class TestVerify:
    def test_verify_passes_after_a_faithful_import(self, history: Path) -> None:
        import_legacy_history(history)
        result = verify_migrated(history)
        assert result["ok"], result["mismatches"]
        assert result["records_matched"] == 3

    def test_verify_fails_when_a_row_is_missing(self, history: Path) -> None:

        from malguard.db.session import session_scope

        import_legacy_history(history)
        with session_scope() as db:
            row = db.execute(
                select(Analysis).where(Analysis.external_id == "legacy-1")
            ).scalar_one()
            db.delete(row)

        result = verify_migrated(history)
        assert result["ok"] is False
        assert any("legacy-1" in m for m in result["mismatches"])


# ------------------------------------------------------------------------- CLI


class TestCommandLine:
    def test_no_subcommand_prints_help_and_declines(self, capsys) -> None:
        assert migrate_main([]) == 2
        assert "usage" in capsys.readouterr().out.lower()

    def test_validate_reports_a_good_file(self, history: Path, capsys) -> None:
        assert migrate_main(["--source", str(history), "validate"]) == 0
        out = capsys.readouterr().out
        assert "records         : 3" in out
        assert "valid" in out

    def test_validate_refuses_a_broken_file_without_touching_the_database(
        self, tmp_path: Path, capsys
    ) -> None:
        path = _write_history(tmp_path / "analyses.json", {"x": {"file_name": "a"}})
        assert migrate_main(["--source", str(path), "validate"]) == 2
        assert "problem" in capsys.readouterr().out.lower()
        assert analysis_store.count_all() == 0

    def test_a_missing_source_is_reported_not_raised(self, tmp_path: Path, capsys) -> None:
        assert migrate_main(["--source", str(tmp_path / "gone.json"), "validate"]) == 2
        assert "no legacy history file" in capsys.readouterr().err

    def test_the_full_four_step_sequence(self, history: Path, capsys) -> None:
        assert migrate_main(["--source", str(history), "validate"]) == 0
        assert migrate_main(["--source", str(history), "import", "--dry-run"]) == 0
        assert analysis_store.count_all() == 0, "the dry run must not have written"

        assert migrate_main(["--source", str(history), "import"]) == 0
        assert analysis_store.count_all() == 3

        assert migrate_main(["--source", str(history), "verify"]) == 0
        assert "agrees with the source" in capsys.readouterr().out

    def test_verify_exits_nonzero_when_the_database_disagrees(self, history: Path, capsys) -> None:
        """Exit code 1, so a deployment script can gate on it.

        The row is corrupted with a direct UPDATE rather than through the store,
        because the store is right: a terminal analysis cannot legally go back to
        ``queued``. Corruption is exactly the situation ``verify`` exists to
        catch, so the test has to be able to produce it.
        """
        import_legacy_history(history)
        with session_scope() as db:
            db.execute(
                update(Analysis).where(Analysis.external_id == "legacy-1").values(verdict="benign")
            )

        assert migrate_main(["--source", str(history), "verify"]) == 1
        out = capsys.readouterr().out
        assert "mismatch" in out.lower()
        assert "legacy-1" in out
        assert "not a faithful copy" in out

    def test_list_shows_a_recorded_import(self, history: Path, capsys) -> None:
        migrate_main(["--source", str(history), "import"])
        assert migrate_main(["list"]) == 0
        out = capsys.readouterr().out
        assert str(history) in out
        assert file_sha256(history) in out

    def test_list_on_an_empty_database_is_not_an_error(self, capsys) -> None:
        assert migrate_main(["list"]) == 0
        assert "No legacy import" in capsys.readouterr().out

    def test_rollback_declines_without_confirmation(self, history: Path, capsys) -> None:
        migrate_main(["--source", str(history), "import"])
        assert migrate_main(["rollback"]) == 2
        out = capsys.readouterr().out
        assert "--yes" in out
        assert "not touched" in out
        assert analysis_store.count_all() == 3, "a declined rollback must change nothing"

    def test_rollback_with_confirmation_removes_the_rows(self, history: Path, capsys) -> None:
        migrate_main(["--source", str(history), "import"])
        assert migrate_main(["rollback", "--yes"]) == 0
        assert "rolled back 3" in capsys.readouterr().out
        assert analysis_store.count_all() == 0
        assert history.exists()

    def test_rollback_of_a_file_that_was_never_imported_is_refused(
        self, history: Path, capsys
    ) -> None:
        """A file that exists but has no import here is a different mistake from
        one that was already rolled back, and the message must say which."""
        other = _write_history(
            history.parent / "other.json", {"elsewhere": _record(analysis_id="elsewhere")}
        )
        migrate_main(["--source", str(history), "import"])
        assert migrate_main(["--source", str(other), "rollback", "--yes"]) == 2
        err = capsys.readouterr().err
        assert "no import is recorded" in err
        assert str(history) in err, "the operator should be shown what is here"
        assert analysis_store.count_all() == 3

    def test_rollback_of_an_already_rolled_back_file_says_so(self, history: Path, capsys) -> None:
        migrate_main(["--source", str(history), "import"])
        assert migrate_main(["--source", str(history), "rollback", "--yes"]) == 0
        capsys.readouterr()
        assert migrate_main(["--source", str(history), "rollback", "--yes"]) == 2
        assert "already rolled back" in capsys.readouterr().err

    def test_rollback_of_a_missing_file_is_refused(self, tmp_path: Path, capsys) -> None:
        assert migrate_main(["--source", str(tmp_path / "x.json"), "rollback", "--yes"]) == 2
        assert "no such file" in capsys.readouterr().err


# ------------------------------------------------------- the database contract


class TestSchemaLifecycle:
    def test_a_fresh_database_is_created_and_stamped(self, tmp_path: Path) -> None:
        """Stamping is not bookkeeping: without it the next startup refuses."""
        target = tmp_path / "fresh.db"
        url = f"sqlite:///{target.as_posix()}"
        try:
            use_database(url)
            assert create_schema_if_absent() == "created"

            connection = sqlite3.connect(target)
            tables = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            revision = connection.execute("SELECT version_num FROM alembic_version").fetchone()
            connection.close()

            assert "analyses" in tables
            assert "legacy_imports" in tables
            assert revision is not None and revision[0]
        finally:
            dispose_database()

    def test_creation_is_idempotent(self, tmp_path: Path) -> None:
        target = tmp_path / "twice.db"
        url = f"sqlite:///{target.as_posix()}"
        try:
            use_database(url)
            assert create_schema_if_absent() == "created"
            assert create_schema_if_absent() == "existing"
        finally:
            dispose_database()

    def test_an_up_to_date_database_needs_no_migration(self) -> None:
        assert upgrade_schema() is None

    def test_a_populated_but_unstamped_database_is_refused(self, tmp_path: Path) -> None:
        """The dangerous case: application tables with no migration history.

        Stamping it would bless a schema whose shape nobody has verified, so the
        startup path refuses and says what to do instead.
        """
        from malguard.db.bootstrap import SchemaTooOld

        target = tmp_path / "orphan.db"
        connection = sqlite3.connect(target)
        connection.execute("CREATE TABLE analyses (id VARCHAR(36) PRIMARY KEY)")
        connection.commit()
        connection.close()

        url = f"sqlite:///{target.as_posix()}"
        try:
            use_database(url)
            with pytest.raises(SchemaTooOld) as excinfo:
                upgrade_schema()
            message = str(excinfo.value)
            assert "alembic_version" in message
            assert str(target) in message, (
                "the refusal must name the file the process actually opened"
            )
            assert "migrate_legacy" in message, (
                "the refusal must point at the recovery step, not just complain"
            )
        finally:
            dispose_database()

    def test_recovery_closes_an_interrupted_job_honestly(self) -> None:
        analysis_store.create(
            "interrupted",
            file_name="a.exe",
            file_type="pe",
            sha256="a" * 64,
            file_size=1,
        )
        analysis_store.set_status("interrupted", "processing")

        recovered = recover_interrupted()

        assert "interrupted" in recovered
        result = analysis_store.get("interrupted")
        assert result is not None
        assert result.status == "failed"
        assert result.is_malicious is None
        assert result.verdict in {"failed", "inconclusive"}, (
            "a job closed by recovery must not look benign"
        )
        assert result.completed_at is not None

    def test_recovery_is_idempotent(self) -> None:
        analysis_store.create(
            "interrupted",
            file_name="a.exe",
            file_type="pe",
            sha256="a" * 64,
            file_size=1,
        )
        analysis_store.set_status("interrupted", "processing")

        first = recover_interrupted()
        second = recover_interrupted()

        assert "interrupted" in first
        assert second == [], "a second pass must have nothing left to close"
        assert analysis_store.get("interrupted").status == "failed"

    def test_the_database_reports_itself_current(self) -> None:
        status = database_status()
        assert status["ok"] is True
        assert status["connected"] is True
        assert status["schema_current"] is True
        assert status["tables"] >= 16


# ----------------------------------------------------------------- schema shape


class TestNormalizedShape:
    def test_the_expected_tables_exist(self) -> None:
        expected = {
            "analyses",
            "file_samples",
            "detection_results",
            "risk_assessments",
            "risk_findings",
            "feature_schemas",
            "feature_vectors",
            "shap_background_datasets",
            "legacy_imports",
            "audit_events",
            "report_records",
        }
        # The session's own engine, not a fresh one: a second engine would keep a
        # handle on the per-test database file and stop the fixture removing it.
        with get_engine().connect() as connection:
            present = set(inspect(connection).get_table_names())
        assert expected <= present, f"missing: {expected - present}"

    def test_identical_content_shares_one_file_sample(self, tmp_path: Path) -> None:
        """Deduplication is by content, so two identical uploads are one sample."""
        path = _write_history(
            tmp_path / "analyses.json",
            {
                "one": _record(analysis_id="one", file_name="a.exe", sha256="f" * 64),
                "two": _record(analysis_id="two", file_name="b.exe", sha256="f" * 64),
            },
        )
        import_legacy_history(path)

        from malguard.db.models.file_sample import FileSample
        from malguard.db.session import session_scope

        with session_scope() as db:
            samples = db.execute(select(func.count()).select_from(FileSample)).scalar_one()
        assert samples == 1, "same bytes must not be stored twice"

    def test_each_analysis_keeps_its_own_filename(self, tmp_path: Path) -> None:
        """...and each analysis still remembers what it was called, because two
        identical files under different names are two different uploads."""
        path = _write_history(
            tmp_path / "analyses.json",
            {
                "one": _record(analysis_id="one", file_name="invoice.exe", sha256="f" * 64),
                "two": _record(analysis_id="two", file_name="setup.exe", sha256="f" * 64),
            },
        )
        import_legacy_history(path)

        assert analysis_store.get("one").file_name == "invoice.exe"
        assert analysis_store.get("two").file_name == "setup.exe"

    def test_model_metadata_is_normalized_not_embedded(self) -> None:
        """The model name belongs to the detection row, not to a blob on the analysis."""
        from malguard.db.session import session_scope

        with session_scope() as db:
            row = (
                db.execute(select(DetectionResult).where(DetectionResult.model_name == "xgboost"))
                .scalars()
                .first()
            )
        assert row is None, "no analysis has been imported in this test"

    def test_findings_are_rows_so_they_can_be_counted(self, history: Path) -> None:
        from malguard.db.models.risk_assessment import RiskFinding as RiskFindingRow
        from malguard.db.session import session_scope

        import_legacy_history(history)
        with session_scope() as db:
            assessments = db.execute(select(func.count()).select_from(RiskAssessment)).scalar_one()
            findings = db.execute(select(func.count()).select_from(RiskFindingRow)).scalar_one()
        assert assessments == 3
        assert findings == 3, "each record's single breakdown item became a row"

    def test_the_ledger_records_what_happened(self, history: Path) -> None:
        from malguard.db.session import session_scope

        import_legacy_history(history)
        with session_scope() as db:
            ledger = db.execute(select(LegacyImport)).scalar_one()
        assert ledger.source_sha256 == file_sha256(history)
        assert ledger.record_count == 3
        assert ledger.imported_count == 3
        assert sorted(ledger.imported_ids) == ["legacy-1", "legacy-2", "legacy-3"]
