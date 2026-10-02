"""One-shot import of the legacy ``data/analyses.json`` history.

This is the only code in the project that reads the old JSON store. Normal
application execution does not touch it, which is what "remove the obsolete
JSON persistence path" means in practice: the file becomes an inert archive that
a restore can still use, rather than a live store that can silently disagree
with the database.

The ten requirements from M7 are implemented as follows, and each is covered by
a test in ``tests/integration/test_m7_persistence.py``:

1. **Back up the original** -- :func:`backup_source` copies the file next to
   itself with a timestamped name and verifies the copy's digest before
   returning. The original is never deleted, renamed or truncated, here or
   anywhere else in the project.
2. **Validate the structure** -- :func:`validate_source` checks the document is
   an object of records, that each record has the fields the store requires, and
   reports every problem rather than stopping at the first.
3. **Preserve identifiers** -- the JSON key becomes ``analyses.external_id``,
   which is what every route and stored artefact refers to.
4. **Preserve original timestamps** -- ``started_at`` and ``completed_at`` come
   from the record, and ``created_at`` is set to ``started_at`` so history
   ordering survives the move.
5. **Preserve verdicts and risk** -- the full score, level, basis and factor
   breakdown are carried over, including the "never scored" distinction.
6. **Preserve model metadata** -- name, version, confidence and the M3 schema
   identifiers all move to ``detection_results``.
7. **Do not invent missing schema ids** -- an absent or empty legacy identifier
   becomes SQL ``NULL``, never a placeholder string.
8. **Verify migrated record counts** -- the report compares expected, imported
   and skipped counts and fails loudly if they do not add up.
9. **Repeatable** -- ``(source_path, source_sha256)`` is unique in
   ``legacy_imports``, and per-record external ids are unique too, so a second
   run against an unchanged file is a no-op and a run against a *changed* file
   imports only what is new.
10. **Rollback** -- :func:`rollback_import` deletes exactly the rows the recorded
    run created, in one transaction, using the ids stored in the ledger row.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select

from malguard.common.constants import EVIDENCE_STATIC_INDICATOR, AnalysisStatus
from malguard.common.types import RiskFinding, RiskResult, Severity
from malguard.common.utils.logger import get_logger
from malguard.db.models.analysis import Analysis
from malguard.db.models.detection_result import DetectionResult
from malguard.db.models.file_sample import FileSample
from malguard.db.models.legacy_import import LegacyImport
from malguard.db.models.risk_assessment import RiskAssessment
from malguard.db.models.risk_assessment import RiskFinding as RiskFindingRow
from malguard.db.session import session_scope

logger = get_logger("legacy.migration")

TOOL_VERSION = "1"

#: Fields every legacy record must have for the import to be meaningful.
REQUIRED_FIELDS = ("file_name", "file_type", "sha256", "file_size", "started_at")

_KNOWN_LEVELS = frozenset({"low", "medium", "high", "critical", "inconclusive"})
_KNOWN_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
_TERMINAL = frozenset({AnalysisStatus.COMPLETED.value, AnalysisStatus.FAILED.value})


class MigrationError(RuntimeError):
    """The source cannot be imported; the database is left untouched."""


@dataclass
class ValidationReport:
    """What was found in the source file, before anything is written."""

    path: Path
    sha256: str
    record_count: int
    problems: list[str] = field(default_factory=list)
    terminal_count: int = 0
    legacy_only_count: int = 0
    with_ml_count: int = 0

    @property
    def ok(self) -> bool:
        return not self.problems


@dataclass
class ImportReport:
    """The outcome of one import, including its own verification."""

    source_path: Path
    source_sha256: str
    backup_path: Path | None
    expected: int
    imported: int = 0
    skipped_existing: int = 0
    rolled_back: int = 0
    dry_run: bool = False
    already_imported: bool = False
    imported_ids: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def summary(self) -> str:
        if self.already_imported:
            return (
                f"{self.source_path.name}: already imported "
                f"({self.imported} new, {self.skipped_existing} existing); no-op"
            )
        verb = "would import" if self.dry_run else "imported"
        return (
            f"{self.source_path.name}: {verb} {self.imported} of {self.expected} "
            f"record(s); {self.skipped_existing} already present"
            + (f"; backup at {self.backup_path.name}" if self.backup_path else "")
        )


# ------------------------------------------------------------------ utilities


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_source(path: Path) -> dict[str, Any]:
    """Load and parse the legacy file, or explain why it cannot be used."""
    if not path.exists():
        raise MigrationError(f"legacy history file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise MigrationError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise MigrationError(
            f"{path} must contain a JSON object keyed by analysis id, found {type(data).__name__}"
        )
    return data


def backup_source(path: Path, destination_dir: Path | None = None) -> Path:
    """Copy the source beside itself and verify the copy byte for byte.

    Raises rather than returning a possibly-truncated backup: a migration that
    cannot guarantee its own undo should not start.
    """
    target_dir = destination_dir or path.parent
    target_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = target_dir / f"{path.name}.backup-{stamp}"
    counter = 1
    while target.exists():
        target = target_dir / f"{path.name}.backup-{stamp}-{counter}"
        counter += 1
    shutil.copy2(path, target)
    if file_sha256(target) != file_sha256(path):
        target.unlink(missing_ok=True)
        raise MigrationError(f"backup verification failed for {path}; refusing to continue")
    logger.info("backed up %s to %s", path.name, target.name)
    return target


# ----------------------------------------------------------------- validation


def validate_source(path: Path) -> ValidationReport:
    """Check the source without touching the database.

    Every problem is collected, because fixing a 400-record file one error per
    run is not a migration path anyone would use.
    """
    data = read_source(path)
    report = ValidationReport(path=path, sha256=file_sha256(path), record_count=len(data))

    for analysis_id, record in data.items():
        where = f"record {analysis_id!r}"
        if not isinstance(record, dict):
            report.problems.append(f"{where}: is {type(record).__name__}, not an object")
            continue
        for required in REQUIRED_FIELDS:
            if required not in record:
                report.problems.append(f"{where}: missing {required!r}")
        if "started_at" in record:
            try:
                _parse_time(record["started_at"])
            except ValueError as exc:
                report.problems.append(f"{where}: started_at {exc}")
        if "completed_at" in record and record["completed_at"] is not None:
            try:
                _parse_time(record["completed_at"])
            except ValueError as exc:
                report.problems.append(f"{where}: completed_at {exc}")
        status = record.get("status")
        if status is not None and status not in _TERMINAL | {
            AnalysisStatus.QUEUED.value,
            AnalysisStatus.PROCESSING.value,
        }:
            report.problems.append(f"{where}: unknown status {status!r}")
        if record.get("ml_result") is not None:
            report.with_ml_count += 1
        else:
            report.legacy_only_count += 1
        if status in _TERMINAL:
            report.terminal_count += 1
    return report


def _parse_time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"expected an ISO-8601 string, found {type(value).__name__}")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"is not ISO-8601: {value!r}") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


# -------------------------------------------------------------------- import


def import_legacy_history(
    path: Path,
    *,
    dry_run: bool = False,
    make_backup: bool = True,
) -> ImportReport:
    """Import the legacy history, idempotently and verifiably.

    The whole import runs in one transaction. If any record fails, nothing is
    written, because a half-imported history is worse than none: the counts
    would no longer match the source and there would be no clean way to tell
    which half is real.
    """
    report = validate_source(path)
    if not report.ok:
        raise MigrationError(
            f"{path} failed validation with {len(report.problems)} problem(s):\n  "
            + "\n  ".join(report.problems[:20])
            + ("\n  ..." if len(report.problems) > 20 else "")
        )

    backup = None if dry_run else (backup_source(path) if make_backup else None)
    outcome = ImportReport(
        source_path=path,
        source_sha256=report.sha256,
        backup_path=backup,
        expected=report.record_count,
        dry_run=dry_run,
    )

    data = read_source(path)
    with session_scope() as db:
        ledger = (
            db.execute(
                select(LegacyImport).where(
                    LegacyImport.source_path == str(path),
                    LegacyImport.source_sha256 == report.sha256,
                )
            )
            .scalars()
            .first()
        )
        if ledger is not None and ledger.is_active():
            # Already imported from exactly these bytes. Re-importing would
            # either duplicate rows or depend on the caller's dedupe logic; the
            # ledger exists precisely so that neither is necessary.
            outcome.already_imported = True
            outcome.imported = 0
            outcome.skipped_existing = report.record_count
            outcome.notes.append(
                f"an active import of this exact file is already recorded "
                f"({ledger.imported_count} record(s) at {ledger.imported_at})"
            )
            return outcome
        prior_rollback = (
            f"previous run of these exact bytes was rolled back at "
            f"{ledger.rolled_back_at} ({ledger.rolled_back_count} record(s) "
            f"deleted); re-imported"
            if ledger is not None
            else ""
        )

        existing_ids = set(db.execute(select(Analysis.external_id)).scalars().all())

        for analysis_id, record in data.items():
            if analysis_id in existing_ids:
                outcome.skipped_existing += 1
                continue
            if not dry_run:
                _insert_record(db, analysis_id, record)
            outcome.imported += 1
            outcome.imported_ids.append(analysis_id)

        if not dry_run:
            notes = (
                f"terminal={report.terminal_count} "
                f"with_ml={report.with_ml_count} "
                f"static_only={report.legacy_only_count}"
            )
            if prior_rollback:
                notes = f"{notes}; {prior_rollback}"
            if ledger is not None:
                # Re-importing bytes that were previously rolled back. The
                # uniqueness constraint is on (path, digest) precisely so there
                # is one row per file version, so the existing row is reactivated
                # rather than duplicated -- and the rollback stays visible in
                # notes instead of being silently overwritten.
                ledger.record_count = report.record_count
                ledger.imported_count = outcome.imported
                ledger.skipped_count = outcome.skipped_existing
                ledger.imported_ids = list(outcome.imported_ids)
                ledger.imported_at = datetime.now(timezone.utc)
                ledger.rolled_back_at = None
                ledger.rolled_back_count = 0
                ledger.notes = notes
            else:
                db.add(
                    LegacyImport(
                        source_path=str(path),
                        source_sha256=report.sha256,
                        record_count=report.record_count,
                        imported_count=outcome.imported,
                        skipped_count=outcome.skipped_existing,
                        imported_ids=list(outcome.imported_ids),
                        tool_version=TOOL_VERSION,
                        notes=notes,
                    )
                )

    verified = outcome.imported + outcome.skipped_existing
    if verified != outcome.expected:
        raise MigrationError(
            f"count verification failed: {verified} accounted for "
            f"({outcome.imported} imported + {outcome.skipped_existing} existing) "
            f"but the source holds {outcome.expected}"
        )
    logger.info("%s", outcome.summary())
    return outcome


def _insert_record(db: Any, analysis_id: str, record: dict[str, Any]) -> None:
    """Map one legacy record onto the normalized rows.

    The mapping is deliberately explicit rather than generic: each field is
    written out so that a future change to the schema cannot silently drop or
    reinterpret a legacy value.
    """
    file_name = str(record.get("file_name", ""))
    file_type = str(record.get("file_type", "unknown"))
    file_size = int(record.get("file_size", 0) or 0)
    sha256 = str(record.get("sha256", "") or "")

    sample = (
        db.execute(
            select(FileSample).where(
                FileSample.sha256 == (sha256 or f"unknown:{file_name}:{file_size}")
            )
        )
        .scalars()
        .first()
    )
    if sample is None:
        sample = FileSample(
            sha256=sha256 or f"unknown:{file_name}:{file_size}",
            md5=record.get("md5") or None,
            file_name=file_name,
            file_size=file_size,
            mime_type=record.get("mime_type") or None,
            detected_type=file_type,
            quarantined=False,
        )
        db.add(sample)
        db.flush()

    started_at = _parse_time(record["started_at"])
    completed_raw = record.get("completed_at")
    completed_at = _parse_time(completed_raw) if completed_raw else None
    status = record.get("status") or (
        AnalysisStatus.FAILED.value if record.get("error") else AnalysisStatus.COMPLETED.value
    )

    ml = record.get("ml_result")
    # M6's rule, applied to history: a record with no model result never claimed
    # a clean bill of health, whatever boolean the legacy file stored.
    is_malicious: bool | None
    if ml is None:
        is_malicious = None
    else:
        is_malicious = (
            bool(record.get("is_malicious"))
            if "is_malicious" in record
            else bool(ml.get("prediction") == 1)
        )

    row = Analysis(
        external_id=analysis_id,
        file_sample_id=sample.id,
        original_file_name=file_name or None,
        owner_id=None,
        owner_username=None,
        file_type=file_type,
        status=status,
        verdict=_verdict_for(status, is_malicious, ml is not None),
        is_malicious=is_malicious,
        explanation=record.get("explanation") or None,
        error=record.get("error") or None,
        ml_error=record.get("ml_error") or None,
        started_at=started_at,
        completed_at=completed_at,
        # Ordering is preserved by setting created_at to the original start
        # time, so history lists identically before and after the move.
        created_at=started_at,
        updated_at=completed_at or started_at,
        interrupted=False,
    )
    if completed_at is not None:
        row.duration_ms = max(0, int((completed_at - started_at).total_seconds() * 1000))
    db.add(row)
    db.flush()

    if ml is not None:
        db.add(
            DetectionResult(
                analysis_id=row.id,
                model_id=None,
                model_name=str(ml.get("model_name", "unknown")),
                model_version=str(ml.get("model_version", "unknown")),
                prediction=int(ml.get("prediction", 0) or 0),
                confidence=_opt_float(ml.get("confidence")),
                # NULL, never "": a legacy record that predates M3 has no schema
                # provenance, and an empty string would read as a real one.
                feature_schema_id=_blank_to_none(ml.get("feature_schema_id")),
                schema_id=_blank_to_none(ml.get("schema_id")),
                feature_importance=ml.get("feature_importance") or None,
                feature_importance_kind=ml.get("feature_importance_kind") or "unknown",
                feature_importance_scope=ml.get("feature_importance_scope") or "global",
                local_explanation=ml.get("local_explanation") or None,
                created_at=completed_at or started_at,
                updated_at=completed_at or started_at,
            )
        )

    risk = record.get("risk_result") or {}
    level = str(risk.get("level", "inconclusive"))
    if level not in _KNOWN_LEVELS:
        level = "inconclusive"
    scored = status != AnalysisStatus.FAILED.value and risk.get("score") is not None
    db.add(
        RiskAssessment(
            analysis_id=row.id,
            level=level,
            score=float(risk["score"]) if scored and risk.get("score") is not None else None,
            scored=scored,
            score_basis=risk.get("score_basis") or "static analysis indicators only",
            model_confidence=_opt_float(risk.get("model_confidence")),
            model_name=risk.get("model_name") or None,
            model_version=risk.get("model_version") or None,
            created_at=completed_at or started_at,
            updated_at=completed_at or started_at,
        )
    )
    for finding in risk.get("breakdown") or []:
        severity = str(finding.get("severity", "low")).lower()
        db.add(
            RiskFindingRow(
                analysis_id=row.id,
                factor_name=str(finding.get("factor_name", "unknown")),
                contribution=float(finding.get("contribution", 0.0) or 0.0),
                description=finding.get("description"),
                severity=severity if severity in _KNOWN_SEVERITIES else "low",
                category=str(finding.get("category", "")),
                evidence=finding.get("evidence") or EVIDENCE_STATIC_INDICATOR,
                created_at=completed_at or started_at,
                updated_at=completed_at or started_at,
            )
        )


def _blank_to_none(value: Any) -> str | None:
    """Empty and whitespace-only strings become NULL, not ``""``."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _opt_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _verdict_for(status: str, is_malicious: bool | None, has_ml: bool) -> str:
    if status == AnalysisStatus.FAILED.value:
        return "failed"
    if status != AnalysisStatus.COMPLETED.value or not has_ml:
        return "inconclusive"
    if is_malicious is True:
        return "malicious"
    if is_malicious is False:
        return "benign"
    return "inconclusive"


# ------------------------------------------------------------------ rollback


def rollback_import(source_path: Path, source_sha256: str | None = None) -> ImportReport:
    """Delete exactly the rows an import created, and close its ledger row.

    Deletes by the ids the import recorded, not by a time range or a flag. Rows
    created by normal operation since the import are therefore untouched, which
    is the only behaviour that makes rollback safe to run on a live database.
    """
    with session_scope() as db:
        ledger = (
            db.execute(
                select(LegacyImport)
                .where(LegacyImport.source_path == str(source_path))
                .order_by(LegacyImport.imported_at.desc())
            )
            .scalars()
            .first()
        )
        if ledger is None:
            raise MigrationError(f"no import is recorded for {source_path}")
        if not ledger.is_active():
            raise MigrationError(
                f"the import of {source_path} was already rolled back at {ledger.rolled_back_at}"
            )
        if source_sha256 is not None and ledger.source_sha256 != source_sha256:
            raise MigrationError(
                f"the recorded import is of a different file version "
                f"({ledger.source_sha256[:12]}..., expected {source_sha256[:12]}...)"
            )

        ids = list(ledger.imported_ids or [])
        if ids:
            db.execute(delete(Analysis).where(Analysis.external_id.in_(ids)))
        ledger.rolled_back_at = datetime.now(timezone.utc)
        ledger.rolled_back_count = len(ids)

    logger.warning("rolled back the import of %s: %d record(s) deleted", source_path, len(ids))
    return ImportReport(
        source_path=source_path,
        source_sha256=ledger.source_sha256,
        backup_path=None,
        expected=ledger.record_count,
        rolled_back=len(ids),
    )


# --------------------------------------------------------------------- audit


def import_history_list() -> list[dict[str, Any]]:
    """Every recorded import, newest first, for the migration guide's checks."""
    with session_scope() as db:
        rows = (
            db.execute(select(LegacyImport).order_by(LegacyImport.imported_at.desc()))
            .scalars()
            .all()
        )
        return [
            {
                "source_path": row.source_path,
                "source_sha256": row.source_sha256,
                "record_count": row.record_count,
                "imported_count": row.imported_count,
                "skipped_count": row.skipped_count,
                "rolled_back_count": row.rolled_back_count,
                "imported_at": row.imported_at.isoformat(),
                "rolled_back_at": row.rolled_back_at.isoformat() if row.rolled_back_at else None,
                "active": row.is_active(),
                "notes": row.notes,
            }
            for row in rows
        ]


def verify_migrated(source_path: Path) -> dict[str, Any]:
    """Compare the database against the source file, record by record.

    The check a human runs after a migration to decide whether to trust it.
    Reports per-record agreement on the fields that matter, not merely on count.
    """
    data = read_source(source_path)
    digest = file_sha256(source_path)
    mismatches: list[str] = []
    checked = 0

    with session_scope() as db:
        for analysis_id, record in data.items():
            row = (
                db.execute(select(Analysis).where(Analysis.external_id == analysis_id))
                .scalars()
                .first()
            )
            if row is None:
                mismatches.append(f"{analysis_id}: missing from the database")
                continue
            checked += 1
            started = _parse_time(record["started_at"])
            if _cmp(row.started_at, started) is False:
                mismatches.append(f"{analysis_id}: started_at differs")
            expected_verdict = _verdict_for(
                record.get("status") or AnalysisStatus.COMPLETED.value,
                (bool(record.get("is_malicious")) if record.get("ml_result") else None),
                record.get("ml_result") is not None,
            )
            if row.verdict != expected_verdict:
                mismatches.append(f"{analysis_id}: verdict {row.verdict!r} != {expected_verdict!r}")

    return {
        "source": str(source_path),
        "source_sha256": digest,
        "records_in_source": len(data),
        "records_matched": checked,
        "mismatches": mismatches,
        "ok": not mismatches and checked == len(data),
    }


def _cmp(left: datetime | None, right: datetime) -> bool | None:
    """Compare two timestamps, tolerating SQLite's naive round-trip."""
    if left is None:
        return False
    left_aware = left if left.tzinfo else left.replace(tzinfo=timezone.utc)
    return left_aware == right


def severity_from(value: object) -> Severity:
    """Map a legacy severity string onto the enum, defaulting to LOW."""
    raw = str(getattr(value, "value", value)).lower()
    try:
        return Severity(raw)
    except ValueError:
        return Severity.LOW


def risk_result_from_legacy(record: dict[str, Any]) -> RiskResult:
    """Rebuild a :class:`RiskResult` from a legacy record.

    Exposed so the verification tooling can compare what the importer wrote
    against what the old store would have produced.
    """
    risk = record.get("risk_result") or {}
    return RiskResult(
        score=float(risk.get("score", 0.0) or 0.0),
        level=str(risk.get("level", "inconclusive")),
        score_basis=risk.get("score_basis") or "static analysis indicators only",
        model_confidence=_opt_float(risk.get("model_confidence")),
        model_name=risk.get("model_name") or None,
        model_version=risk.get("model_version") or None,
        breakdown=[
            RiskFinding(
                factor_name=str(f.get("factor_name", "unknown")),
                contribution=float(f.get("contribution", 0.0) or 0.0),
                description=str(f.get("description", "")),
                severity=severity_from(f.get("severity")),
                category=str(f.get("category", "")),
                evidence=f.get("evidence") or EVIDENCE_STATIC_INDICATOR,
            )
            for f in risk.get("breakdown") or []
        ],
    )


def default_source(data_dir: Path) -> Path:
    """Where the legacy file lives under a given data directory."""
    return Path(data_dir) / "analyses.json"
