"""SQL-backed analysis persistence.

M7 replaces the JSON file with a relational store. The public surface is
deliberately unchanged -- ``create``, ``set_status``, ``save``, ``get``,
``get_status``, ``list``, ``list_results``, ``list_all``, ``count`` and
``pending_count`` keep their signatures and their return types, and
:class:`~malguard.common.types.AnalysisResult` is still what callers get back.
That keeps the routes, the dashboard and the M4 executor working against an
unchanged contract while the storage underneath moves from a dict to a
transactional schema.

What genuinely changed, and why it is not cosmetic:

* **A durable row exists from the moment a job is accepted.** The JSON store
  held everything in memory and rewrote the whole file per write, so a crash
  lost accepted-but-unfinished work and two writers could interleave.
* **Status transitions are validated and conditional.** ``set_status`` refuses
  an illegal move, and implements it as ``UPDATE ... WHERE status = <expected>``
  so two workers cannot both win a terminal transition.
* **Ownership is a column, not a convention.**
* **The obsolete JSON path is gone from normal execution.** Reading and writing
  ``data/analyses.json`` now happens only inside the one-shot legacy importer.

Every method opens its own short transaction through
:func:`malguard.db.session.session_scope`. Nothing here holds a session across a
thread boundary, and nothing here is called from the event loop directly.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any, cast

from sqlalchemy import delete, func, or_, select
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, defer, selectinload
from sqlalchemy.sql.elements import ColumnElement

from malguard.common.constants import (
    EVIDENCE_STATIC_INDICATOR,
    AnalysisStatus,
    RiskLevel,
    Verdict,
)
from malguard.common.types import AnalysisResult, MLResult, RiskFinding, RiskResult, Severity
from malguard.common.utils.logger import get_logger
from malguard.db.models.analysis import Analysis
from malguard.db.models.detection_result import DetectionResult
from malguard.db.models.file_sample import FileSample
from malguard.db.models.risk_assessment import RiskAssessment
from malguard.db.models.risk_assessment import RiskFinding as RiskFindingRow
from malguard.db.models.sample_fingerprint import SampleFingerprint
from malguard.db.models.security_intelligence import (
    SecurityIntelligenceEvidence,
    SecurityIntelligenceRun,
)
from malguard.db.models.user import User
from malguard.db.session import session_scope
from malguard.history.query import (
    HistoryPage,
    HistoryQuery,
    escape_like,
)
from malguard.ml.explainability.local_explanation import (
    METHOD_NONE,
    SCOPE_GLOBAL,
    SCOPE_LOCAL,
    UNIT_LOG_ODDS,
    FeatureProvenance,
    LocalExplanation,
)
from malguard.risk.outcome import stored_verdict_for

# --------------------------------------------------------------------------
# Observability fields (M10 provenance, M11 trace/evidence/diagnostics and the
# PE Authenticode record). These are producer output, not derived scores, and
# they used to live only in a process-local dict: a restart dropped them from
# an otherwise-complete analysis. They are now written to
# ``analyses.observability`` in the same transaction as the result.
# --------------------------------------------------------------------------

#: Largest evidence page a caller may request. A page is a bounded read of one
#: analysis, never the whole table, so an accidental large ``limit`` cannot
#: turn a detail view into a memory problem.
MAX_EVIDENCE_PAGE = 500

#: Fixed, path-free text recorded when the queryable projection could not be
#: written. The exception detail (and any statement/path it mentions) stays in
#: the log; a client only needs to know the full payload is still authoritative.
_SI_PROJECTION_ERROR = "evidence projection could not be persisted"

#: Fields carried from an AnalysisResult into the durable observability payload.
OBSERVABILITY_FIELDS = (
    "structural_validation",
    "extraction_provenance",
    "feature_diagnostics",
    "analysis_trace",
    "analysis_evidence",
    "consistency_report",
    "deobfuscation",
    # Primary/embedded/decoded language facts, kept beside (not inside) the
    # deobfuscation result so the legacy decoder-language value stays immutable.
    "language_metadata",
    "authenticode",
    "ml_governance",
    # The outcome reason and the findings behind it are evidence about the
    # decision, not the decision itself. The decision is a column; these two
    # ride the observability payload so a detail view keeps its explanation
    # across a restart without a second migration.
    "outcome_reason",
    "outcome_evidence",
    # Per-finding evidence snapshot captured by the risk engine. Keyed by the
    # stable finding id; absence means a historical row, not empty evidence.
    "finding_evidence",
)


def _observability_payload(result: AnalysisResult) -> dict[str, Any] | None:
    """The JSON-serializable observability fields this result carries.

    Worker frames are JSON, so these values are already plain JSON. Absent
    fields stay absent -- null is not evidence.
    """
    payload = {
        field: getattr(result, field)
        for field in OBSERVABILITY_FIELDS
        if getattr(result, field, None) is not None
    }
    return payload or None


logger = get_logger("analysis_store")

_TERMINAL_STATUSES = frozenset({AnalysisStatus.COMPLETED.value, AnalysisStatus.FAILED.value})

#: The only status moves the system permits. A job cannot skip ``processing``,
#: and nothing leaves a terminal state -- including a late write from a worker
#: whose result arrives after the job was already closed out as failed.
ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    AnalysisStatus.QUEUED.value: frozenset(
        {AnalysisStatus.PROCESSING.value, AnalysisStatus.FAILED.value}
    ),
    AnalysisStatus.PROCESSING.value: frozenset(
        {AnalysisStatus.COMPLETED.value, AnalysisStatus.FAILED.value}
    ),
    AnalysisStatus.COMPLETED.value: frozenset(),
    AnalysisStatus.FAILED.value: frozenset(),
}

#: Status a job gets when it is found unfinished at startup. ``failed`` rather
#: than a fifth status, because "we never finished this" is a failure of the run
#: and must not be readable as "scanned and clean".
INTERRUPTED_ERROR = "interrupted: the application restarted before this analysis finished"


class InvalidTransition(RuntimeError):
    """Raised when a status change is not permitted from the current state."""


class AnalysisStore:
    """Transactional persistence for analysis jobs.

    Deliberately stateless apart from its configuration: there is no in-memory
    dict to fall out of step with the database, and no lock to serialise
    readers, because the database does that.
    """


    def create(
        self,
        analysis_id: str,
        file_name: str = "",
        file_type: str = "unknown",
        sha256: str = "",
        file_size: int = 0,
        owner_username: str | None = None,
        upload_path: str | None = None,
    ) -> AnalysisResult:
        """Record a durably-accepted job, before any analysis has run.

        Committed, not buffered: if the process dies immediately after this
        returns, the job is still on disk and startup recovery will close it out
        as interrupted rather than losing it.
        """
        started_at = datetime.now(timezone.utc)
        with session_scope() as db:
            self._sync_owner(db, owner_username)
            owner = self._owner_id(db, owner_username)
            sample = self._get_or_create_sample(
                db,
                sha256=sha256,
                file_name=file_name,
                file_type=file_type,
                file_size=file_size,
                upload_path=upload_path,
            )
            row = Analysis(
                external_id=analysis_id,
                file_sample_id=sample.id,
                original_file_name=file_name or None,
                owner_id=owner,
                owner_username=owner_username,
                file_type=file_type,
                status=AnalysisStatus.QUEUED.value,
                verdict=Verdict.INCONCLUSIVE.value,
                is_malicious=None,
                explanation=None,
                started_at=started_at,
            )
            db.add(row)
            try:
                db.flush()
            except IntegrityError as exc:
                raise ValueError(f"analysis id already recorded: {analysis_id}") from exc
            return self._to_result(db, self._load_fresh(db, row))


    def set_status(
        self,
        analysis_id: str,
        status: str,
        *,
        error: str | None = None,
        expected: str | None = None,
    ) -> AnalysisResult | None:
        """Move a job to ``status``, refusing an illegal or stale move.

        ``expected`` is optional optimistic concurrency: pass the status the
        caller believes is current and the update only applies if that is still
        true. Without it the read and the write are separate statements, so two
        workers could both believe they performed the final transition.
        """
        if status not in {s.value for s in AnalysisStatus}:
            raise ValueError(f"unknown analysis status: {status!r}")
        with session_scope() as db:
            row = self._require_row(db, analysis_id)
            current = row.status
            if expected is not None and current != expected:
                logger.warning(
                    "refusing stale transition %s -> %s for %s (expected %s)",
                    current,
                    status,
                    analysis_id,
                    expected,
                )
                return None
            if status == current:
                return self._to_result(db, self._load_fresh(db, row))
            if status not in ALLOWED_TRANSITIONS[current]:
                raise InvalidTransition(
                    f"cannot move analysis {analysis_id} from {current!r} to {status!r}"
                )
            completed_at = (
                datetime.now(timezone.utc)
                if status in _TERMINAL_STATUSES and row.completed_at is None
                else None
            )
            if not _safe_update_status(
                db,
                analysis_id,
                current,
                status,
                completed_at=completed_at,
                error=error,
            ):
                logger.warning("lost race updating %s from %s to %s", analysis_id, current, status)
                return None
            db.flush()
            return self._to_result(db, self._load_fresh(db, row))

    def save(
        self,
        analysis_id: str,
        result: AnalysisResult,
        *,
        quarantined: bool = False,
    ) -> AnalysisResult:
        """Persist a finished analysis and everything derived from it.

        The job row, its detection result, its risk assessment and its findings
        are written in a single transaction, so a reader can never observe a
        completed job whose risk score is missing. Security Intelligence
        evidence rides in the same transaction, but in its own savepoint: a
        failure of the evidence projection must not roll back the detection.

        ``quarantined`` records that a copy of the sample was retained in the
        quarantine directory when this result was saved. It is sticky: a later
        analysis of the same bytes must not clear it.
        """
        with session_scope() as db:
            row = self._require_row(db, analysis_id)
            if row.status in _TERMINAL_STATUSES and row.status != result.status:
                raise InvalidTransition(
                    f"analysis {analysis_id} is already {row.status!r}; "
                    f"refusing to overwrite with {result.status!r}"
                )
            self._apply_result(db, row, result, quarantined=quarantined)
            self._persist_security_intelligence(db, row, result)
            # Fingerprints ride in their own savepoint alongside SI evidence:
            # a fingerprint failure must not roll back the detection.
            self._persist_fingerprints(db, row, result)
            db.flush()
            result_obj = self._to_result(
                db,
                self._load_fresh(db, row),
                include_security_intelligence=True,
            )
        # Index IOC observations after commit so pivot/graph sees persisted evidence.
        # Skip transient rescan pipeline rows; they are deleted after comparison and
        # must not pollute pivot/graph with non-existent analysis ids.
        if not str(analysis_id).startswith("rescan-"):
            try:
                from malguard.forensics.ioc_index import ioc_index
                ioc_index.index_analysis(analysis_id)
            except Exception:  # noqa: BLE001
                logger.exception("could not index IOC observations for analysis %s", analysis_id)
        return result_obj

    def _persist_fingerprints(
        self,
        db: Session,
        row: Analysis,
        result: AnalysisResult,
    ) -> None:
        """Persist similarity fingerprints in their own savepoint.

        Fingerprints are generated in the executor while the sample file still
        exists and carried on the result. A fingerprint failure is logged and
        skipped; it never rolls back the detection.
        """
        fps = result.similarity_fingerprints
        if not isinstance(fps, list):
            return
        try:
            with db.begin_nested():
                from sqlalchemy import delete

                db.execute(
                    delete(SampleFingerprint).where(
                        SampleFingerprint.sample_sha256 == row.file_sample.sha256
                    )
                )
                for fp in fps:
                    db.add(
                        SampleFingerprint(
                            sample_sha256=row.file_sample.sha256,
                            analysis_id=row.external_id,
                            file_type=result.file_type,
                            file_subtype=result.pe_subtype,
                            algorithm=fp.get("algorithm", "unknown"),
                            algorithm_version=fp.get("algorithm_version", "1.0"),
                            fingerprint_value=fp.get("fingerprint_value", ""),
                            feature_summary=fp.get("feature_summary"),
                            similarity_threshold=fp.get("similarity_threshold"),
                        )
                    )
                db.flush()
        except Exception:  # noqa: BLE001 - fingerprint failure must not fail analysis
            logger.exception(
                "could not persist similarity fingerprints for analysis %s",
                row.external_id,
            )

    def fail(
        self,
        analysis_id: str,
        error: str,
        *,
        started_at: datetime | None = None,
    ) -> AnalysisResult | None:
        """Close a job out as failed with a reason, from any live state."""
        with session_scope() as db:
            row = self._row_or_none(db, analysis_id)
            if row is None:
                return None
            if row.status in _TERMINAL_STATUSES:
                return self._to_result(db, self._load_fresh(db, row))
            row.status = AnalysisStatus.FAILED.value
            row.verdict = Verdict.FAILED.value
            row.is_malicious = None
            row.error = error
            row.completed_at = datetime.now(timezone.utc)
            if started_at is not None:
                row.started_at = started_at
            self._upsert_risk(
                db,
                row,
                RiskResult(score=0.0, level=RiskLevel.INCONCLUSIVE.value, breakdown=[]),
                scored=False,
            )
            db.flush()
            return self._to_result(db, self._load_fresh(db, row))

    def recover_interrupted(self) -> list[str]:
        """Close out every unfinished job. Run once at startup.

        A restart genuinely does discard queued and in-flight work: the relay
        threads and worker processes that owned those jobs died with the previous
        process. Rather than leaving rows that read as permanently ``processing``,
        each is marked failed and flagged ``interrupted`` so an operator can tell
        a crash from a genuine analysis failure.

        Returns the external ids that were closed out.
        """
        closed: list[str] = []
        with session_scope() as db:
            rows = (
                db.execute(select(Analysis).where(Analysis.status.not_in(_TERMINAL_STATUSES)))
                .scalars()
                .all()
            )
            now = datetime.now(timezone.utc)
            for row in rows:
                row.status = AnalysisStatus.FAILED.value
                row.verdict = Verdict.FAILED.value
                row.is_malicious = None
                row.error = INTERRUPTED_ERROR
                row.interrupted = True
                row.completed_at = now
                self._upsert_risk(
                    db,
                    row,
                    RiskResult(score=0.0, level=RiskLevel.INCONCLUSIVE.value, breakdown=[]),
                    scored=False,
                )
                closed.append(row.external_id)
        if closed:
            count = len(closed)
            ids = ", ".join(closed[:10]) + ("..." if len(closed) > 10 else "")
            logger.warning(
                "closed %s unfinished analysis job(s) as interrupted: %s",
                count,
                ids,
            )
        return closed


    def get(self, analysis_id: str) -> AnalysisResult | None:
        with session_scope() as db:
            row = self._row_or_none(db, analysis_id)
            if row is None:
                return None
            # A single record is the only read that hydrates evidence. History
            # listings stay bounded: they must not pull every observation for
            # every row just to render a verdict badge.
            return self._to_result(db, row, include_security_intelligence=True)

    def delete(self, analysis_id: str) -> bool:
        """Delete analysis row and dependents. Internal use (Phase 12 transient rescans)."""
        with session_scope() as db:
            row = (
                db.execute(
                    select(Analysis).where(Analysis.external_id == analysis_id)
                )
                .scalars()
                .first()
            )
            if row is None:
                return False
            db.delete(row)
            db.flush()
        return True

    def get_status(self, analysis_id: str) -> str | None:
        with session_scope() as db:
            row = self._row_or_none(db, analysis_id)
            return row.status if row is not None else None

    def list_evidence(
        self,
        analysis_id: str,
        *,
        owner_user_id: str | None = None,
        include_all: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any] | None:
        """One bounded page of normalized evidence for one analysis.

        Returns ``None`` when the analysis does not exist **or** the caller may
        not see it, which is the same 404 the detail route already gives: a
        distinguishable "forbidden" would confirm that the id is real.

        The page is ordered by the store's original position, then by
        ``evidence_id`` as a total tie-breaker, and ``limit`` is clamped so a
        caller cannot turn this into an unbounded read. If the normalized
        projection failed, the page is empty and carries the same
        ``persistence_error`` the full result exposes; it never invents
        evidence that was not written.
        """
        limit = max(1, min(int(limit), MAX_EVIDENCE_PAGE))
        offset = max(0, int(offset))
        query = HistoryQuery(owner_user_id=owner_user_id, include_all=include_all)
        with session_scope() as db:
            scope = self._owner_predicate(db, query)
            row_id = (
                db.execute(
                    select(Analysis.id).where(
                        Analysis.external_id == analysis_id, *scope
                    )
                )
                .scalars()
                .first()
            )
            if row_id is None:
                return None
            clauses = (SecurityIntelligenceEvidence.analysis_id == row_id,)
            total = int(
                db.execute(
                    select(func.count())
                    .select_from(SecurityIntelligenceEvidence)
                    .where(*clauses)
                ).scalar_one()
            )
            rows = (
                db.execute(
                    select(SecurityIntelligenceEvidence)
                    .where(*clauses)
                    .order_by(
                        SecurityIntelligenceEvidence.ordinal,
                        SecurityIntelligenceEvidence.evidence_id,
                    )
                    .offset(offset)
                    .limit(limit)
                )
                .scalars()
                .all()
            )
            items = [dict(row.payload or {}) for row in rows]
            page: dict[str, Any] = {
                "analysis_id": analysis_id,
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(items) < total,
                "items": items,
            }
            persistence_error = (
                db.execute(
                    select(SecurityIntelligenceRun.persistence_error).where(
                        SecurityIntelligenceRun.analysis_id == row_id
                    )
                )
                .scalars()
                .first()
            )
            if persistence_error:
                page["persistence_error"] = persistence_error
            return page

    def list(self) -> list[tuple[str, AnalysisResult]]:
        """Finished analyses, oldest first, as ``(analysis_id, result)``.

        The id is returned alongside the result because :class:`AnalysisResult`
        deliberately carries no identifier: it is a value object describing one
        analysis, and the API addresses analyses by id. Pairing them here is what
        lets a caller render a history list without a second lookup.
        """
        with session_scope() as db:
            rows = self._select_rows(db, _TERMINAL_STATUSES, newest_first=False)
            return [
                (row.external_id, self._to_result(db, row, include_observability=False))
                for row in rows
            ]

    def list_results(self) -> Sequence[AnalysisResult]:
        return [r for _, r in self.list()]

    def list_all(self) -> Sequence[tuple[str, AnalysisResult]]:
        with session_scope() as db:
            rows = self._select_rows(db, None, newest_first=False)
            return [
                (row.external_id, self._to_result(db, row, include_observability=False))
                for row in rows
            ]

    def count(self) -> int:
        with session_scope() as db:
            return int(
                db.execute(
                    select(func.count())
                    .select_from(Analysis)
                    .where(Analysis.status.in_(_TERMINAL_STATUSES))
                ).scalar_one()
            )

    def history_page(self, query: HistoryQuery) -> HistoryPage:
        """One bounded, filtered, ownership-scoped page of finished analyses.

        The whole of M10's history requirement lands here. Three decisions are
        made in this method rather than in the route, because a route that
        builds its own ``WHERE`` clause is a route that can forget one of them:

        * **Scope first.** The ownership predicate is part of the same statement
          as the filters and the same transaction as the count, so ``total`` is
          the number of rows *this caller* may see, not the size of the table.
          Counting before scoping would let a total leak the existence of other
          users' analyses, and would make the pager lie.
        * **Order last, with a tie-breaker.** ``created_at`` is not a total
          order, so a batch accepted inside one clock tick can paginate with rows
          repeated on one page and missing from the next. ``external_id`` is
          unique and appended to make the order total.
        * **No eager loading on the count.** The count is ``COUNT(*)`` over
          filtered rows; the verdict facet counts are a grouped aggregate. Both
          avoid hydrating results just to throw them away, which is what made
          the old all-rows ``list()`` expensive.

        ``query.offset`` is honoured, but a caller is expected to have clamped
        ``query.page`` to the real page count; asking for page 99 of a 2-page
        history returns an empty page rather than an error, which is what a
        stale bookmark should do.
        """
        with session_scope() as db:
            scope = self._owner_predicate(db, query)
            base = self._history_filtered(db, query, scope)

            total = int(
                db.execute(select(func.count()).select_from(Analysis).where(*base)).scalar_one()
            )

            # Facet counts deliberately drop the verdict predicate but keep every
            # other filter, so the UI can show "12 malicious" next to the current
            # selection and switching to it keeps the same date range and search.
            facet_scope = self._owner_predicate(db, query)
            facet_base = self._history_filtered(db, query, facet_scope, include_verdict=False)
            rows = db.execute(
                select(
                    func.coalesce(Analysis.system_outcome, Analysis.verdict),
                    func.count(),
                )
                .where(*facet_base)
                .group_by(func.coalesce(Analysis.system_outcome, Analysis.verdict))
            ).all()
            verdict_counts = {str(v or "unknown"): int(n) for v, n in rows}

            stmt = self._select_rows(
                db,
                _TERMINAL_STATUSES,
                newest_first=True,
                limit=query.page_size,
                offset=query.offset,
                where=base,
            )
            summaries = self._history_coverage_summaries(
                db,
                [(row.external_id, row.file_type) for row in stmt],
            )
            items: list[tuple[str, AnalysisResult]] = []
            for row in stmt:
                result = self._to_result(db, row, include_observability=False)
                result.core_analysis_summary = summaries.get(row.external_id)
                items.append((row.external_id, result))
            return HistoryPage(
                items=items,
                total=total,
                page=query.page,
                page_size=query.page_size,
                verdict_counts=verdict_counts,
            )

    def history_counts(self, query: HistoryQuery) -> dict[str, int]:
        """Verdict tallies for a principal across all of their visible history.

        Separate from :meth:`history_page` because the dashboard's stat tiles
        describe the user's whole history, not the page they happen to be on.
        Without that distinction, a dashboard that filtered to "malicious" would
        report zero benign scans, which reads as "no benign scans exist".
        """
        with session_scope() as db:
            scope = self._owner_predicate(db, query)
            rows = db.execute(
                select(
                    func.coalesce(Analysis.system_outcome, Analysis.verdict),
                    func.count(),
                )
                .where(*self._history_filtered(db, query, scope, include_verdict=False))
                .group_by(func.coalesce(Analysis.system_outcome, Analysis.verdict))
            ).all()
            return {str(v or "unknown"): int(n) for v, n in rows}

    # ------------------------------------------------------ history internals

    # ``Sequence`` rather than ``list`` throughout this section: the class
    # defines a ``list`` method, so the bare name ``list`` resolves to that
    # method inside the class body and is not usable as a type -- not even as
    # ``list[...]``.

    def _owner_predicate(self, db: Session, query: HistoryQuery) -> Sequence[ColumnElement[bool]]:
        """Restrict to rows this principal may see.

        A non-administrator sees their own rows *and* rows with no owner. The
        unowned rows are the imported pre-auth history: they have no account to
        attribute them to, and hiding them from a signed-in user would make the
        product look like it had erased real scans. An administrator sees
        everything, and the bypass is reachable only by constructing the query
        with ``include_all`` from the authenticated role, never from a request
        parameter.

        The caller's M5 id is translated to the M7 ``users.id`` surrogate
        through ``users.external_id`` rather than joined on ``username``, so a
        renamed account does not lose sight of the analyses it submitted.
        """
        if query.include_all:
            return []
        if not query.owner_user_id:
            return [Analysis.owner_id.is_(None)]
        mine = select(User.id).where(User.external_id == query.owner_user_id)
        return [
            or_(
                Analysis.owner_id.in_(mine),
                # Pre-ownership and anonymous rows carry no owner_id at all.
                # ``.is_(None)`` is required rather than ``== None``: the latter
                # is evaluated as ``= NULL`` and never matches.
                Analysis.owner_id.is_(None),
            )
        ]

    def _history_filtered(
        self,
        db: Session,
        query: HistoryQuery,
        scope: Sequence[ColumnElement[bool]],
        *,
        include_verdict: bool = True,
    ) -> Sequence[ColumnElement[bool]]:
        """Build the ``WHERE`` clauses for a history listing.

        Every clause here is a bound-parameter expression built from the
        SQLAlchemy expression language. No caller-supplied string is ever
        concatenated into SQL, which is why the search term and the file-type
        filter can be offered to users at all.
        """
        clauses: list[ColumnElement[bool]] = [
            *scope,
            Analysis.status.in_(_TERMINAL_STATUSES),
        ]
        if include_verdict and query.verdict:
            clauses.append(
                func.coalesce(Analysis.system_outcome, Analysis.verdict)
                == query.verdict
            )
        if query.file_type:
            clauses.append(Analysis.file_type == query.file_type)

        if query.date_from:
            clauses.append(Analysis.created_at >= _start_of_day(query.date_from))
        if query.date_to:
            # Half-open on the following day so "to 2026-09-28" includes
            # 23:59:59.999999 on the 28th. A ``<=`` against a midnight would
            # silently drop everything the user asked to include.
            clauses.append(Analysis.created_at < _start_of_day_next(query.date_to))

        if query.search:
            # ``escape_like`` neutralises ``%``/``_``/``\`` in the user's term
            # and the ``escape`` argument tells SQLAlchemy how to unescape them.
            # Without both, searching for ``%`` matches every row and the
            # feature reads as "search works" while silently returning all of
            # history regardless of the term.
            pattern = f"%{escape_like(query.search)}%"
            clauses.append(
                or_(
                    Analysis.original_file_name.ilike(pattern, escape="\\"),
                    FileSample.sha256.ilike(pattern, escape="\\"),
                )
            )
            # The search reaches FileSample, so the join is not optional.
            return [Analysis.file_sample_id == FileSample.id, *clauses]
        return clauses

    def pending_count(self) -> int:
        with session_scope() as db:
            return int(
                db.execute(
                    select(func.count())
                    .select_from(Analysis)
                    .where(Analysis.status.not_in(_TERMINAL_STATUSES))
                ).scalar_one()
            )

    def count_all(self) -> int:
        with session_scope() as db:
            return int(db.execute(select(func.count()).select_from(Analysis)).scalar_one())

    def _finished(self) -> Sequence[tuple[str, AnalysisResult]]:
        with session_scope() as db:
            rows = self._select_rows(db, _TERMINAL_STATUSES, newest_first=False)
            return [
                (row.external_id, self._to_result(db, row, include_observability=False))
                for row in rows
            ]

    def _select_rows(
        self,
        db: Session,
        statuses: Iterable[str] | None,
        *,
        newest_first: bool = True,
        owner_id: str | None = None,
        limit: int | None = None,
        offset: int = 0,
        where: Sequence = (),
    ) -> Sequence[Analysis]:
        stmt = select(Analysis).options(
            selectinload(Analysis.detection),
            selectinload(Analysis.risk),
            selectinload(Analysis.findings),
            selectinload(Analysis.file_sample),
            # History rows need identity, verdict and risk, never the
            # per-analysis observability payload. Deferring it keeps a page
            # read proportional to the page, not to every stored evidence blob.
            defer(Analysis.observability),
        )
        if statuses is not None:
            stmt = stmt.where(Analysis.status.in_(frozenset(statuses)))
        if owner_id is not None:
            stmt = stmt.where(Analysis.owner_id == owner_id)
        for clause in where:
            stmt = stmt.where(clause)
        # ``external_id`` rides in the same direction as ``created_at`` so that
        # "newest first" means one thing rather than two: among rows sharing an
        # instant, the newest id leads. What matters for correctness is only
        # that the order is *total* and *stable* across queries; the direction
        # merely has to be a fixed choice rather than a query-plan accident.
        primary, secondary = (
            (Analysis.created_at.desc(), Analysis.external_id.desc())
            if newest_first
            else (Analysis.created_at.asc(), Analysis.external_id.asc())
        )
        stmt = stmt.order_by(primary, secondary)
        if limit is not None:
            stmt = stmt.offset(offset).limit(limit)
        return list(db.execute(stmt).scalars().unique().all())

    def list_for_owner(
        self, owner_id: str | None, *, include_all: bool, limit: int = 100
    ) -> Sequence[tuple[str, AnalysisResult]]:
        """Finished analyses visible to one account.

        ``include_all`` is the administrator bypass and is decided by the caller
        from the authenticated role, never from a request parameter.
        """
        with session_scope() as db:
            stmt = (
                select(Analysis)
                .options(
                    selectinload(Analysis.detection),
                    selectinload(Analysis.risk),
                    selectinload(Analysis.findings),
                    selectinload(Analysis.file_sample),
                    defer(Analysis.observability),
                )
                .where(Analysis.status.in_(_TERMINAL_STATUSES))
                .order_by(Analysis.created_at.desc())
                .limit(limit)
            )
            if not include_all:
                stmt = stmt.where(Analysis.owner_id == owner_id)
            rows = db.execute(stmt).scalars().unique().all()
            return [
                (row.external_id, self._to_result(db, row, include_observability=False))
                for row in rows
            ]

    def owner_of(self, analysis_id: str) -> str | None:
        with session_scope() as db:
            row = self._row_or_none(db, analysis_id)
            return row.owner_username if row is not None else None

    def owner_identity_of(self, analysis_id: str) -> str | None:
        """The analysis owner's **M5** user id, or ``None`` when it has none.

        This is the value :func:`malguard.security.authorization.authorize_analysis`
        needs, and it is deliberately not :attr:`owner_of`. That method returns
        the username, which an owner may change, and which is not the string in
        ``Principal.user_id``. Comparing a stored surrogate key to a principal's
        id, or comparing two different kinds of identifier, both fail open into
        the shared-history branch -- so the id that M5 minted is what travels.
        """
        with session_scope() as db:
            # ``select_from(Analysis)`` is required, not cosmetic. Both entities
            # appear in the WHERE clause, so without an explicit left side
            # SQLAlchemy cannot tell which one the join is anchored on and
            # raises instead of guessing.
            row = (
                db.execute(
                    select(User.external_id)
                    .select_from(Analysis)
                    .join(User, Analysis.owner_id == User.id)
                    .where(Analysis.external_id == analysis_id)
                )
                .scalars()
                .first()
            )
            return row

    def visible_to(self, analysis_id: str, owner_user_id: str | None, *, include_all: bool) -> bool:
        """Whether this principal may read one analysis, decided in the store.

        The same predicate as the history listing, applied to a single row, so
        a detail view and its own history entry cannot disagree about who may
        see a record.
        """
        query = HistoryQuery(owner_user_id=owner_user_id, include_all=include_all)
        with session_scope() as db:
            scope = self._owner_predicate(db, query)
            found = (
                db.execute(
                    select(Analysis.external_id).where(Analysis.external_id == analysis_id, *scope)
                )
                .scalars()
                .first()
            )
            return found is not None


    @staticmethod
    def _row_or_none(db: Session, analysis_id: str) -> Analysis | None:
        return (
            db.execute(
                select(Analysis)
                .options(
                    selectinload(Analysis.detection),
                    selectinload(Analysis.risk),
                    selectinload(Analysis.findings),
                    selectinload(Analysis.file_sample),
                )
                .where(Analysis.external_id == analysis_id)
            )
            .scalars()
            .first()
        )

    @staticmethod
    def _load_fresh(db: Session, row: Analysis) -> Analysis:
        """Re-read a row with its children, after this session has written them.

        A row that was just given a ``DetectionResult`` still reports
        ``row.detection is None``: the relationship was loaded before the child
        existed. Re-reading is what makes the value handed back to the caller
        match the transaction that was just committed, instead of the state the
        row was in before the write.

        This issues a real ``SELECT`` after expiring the instance, rather than
        ``Session.get()``. Both are needed: ``get()`` ignores ``options`` for an
        already-present instance, and a ``SELECT`` will not overwrite a
        relationship attribute that is already loaded and not expired -- which is
        precisely the stale ``detection = None`` this method exists to clear.
        """
        db.expire(row)
        reloaded = (
            db.execute(
                select(Analysis)
                .options(
                    selectinload(Analysis.detection),
                    selectinload(Analysis.risk),
                    selectinload(Analysis.findings),
                    selectinload(Analysis.file_sample),
                )
                .where(Analysis.external_id == row.external_id)
            )
            .scalars()
            .first()
        )
        return reloaded if reloaded is not None else row

    @staticmethod
    def _require_row(db: Session, analysis_id: str) -> Analysis:
        row = AnalysisStore._row_or_none(db, analysis_id)
        if row is None:
            raise KeyError(f"no such analysis: {analysis_id}")
        return row

    @staticmethod
    def _sync_owner(db: Session, username: str | None) -> None:
        """Mirror an M5 account into ``users`` so the FK can exist.

        Credentials stay in M5's store. This is an identity row only, written
        lazily for accounts that actually submit analyses.
        """
        if not username:
            return
        existing = db.execute(select(User).where(User.username == username)).scalars().first()
        if existing is not None:
            return
        from malguard.security.user_store import user_store

        # ``get_by_username``, not ``get``: ``get`` matches on the M5 user *id*,
        # so passing a username would return None and this would silently
        # create a role-less "viewer" mirror for every analysis.
        record = user_store.get_by_username(username)
        db.add(
            User(
                external_id=str(record["id"]) if record else username,
                username=username,
                role=str((record or {}).get("role", "viewer")),
                disabled=bool((record or {}).get("disabled", False)),
            )
        )
        db.flush()

    @staticmethod
    def _owner_id(db: Session, username: str | None) -> object | None:
        if not username:
            return None
        return db.execute(select(User.id).where(User.username == username)).scalars().first()

    @staticmethod
    def _get_or_create_sample(
        db: Session,
        *,
        sha256: str,
        file_name: str,
        file_type: str,
        file_size: int,
        upload_path: str | None,
    ) -> FileSample:
        """Reuse the metadata row for a file we have already seen.

        A legacy run with an empty hash cannot be de-duplicated meaningfully, so
        those get their own row keyed by a synthetic unique value rather than
        colliding on ``""``.
        """
        key = sha256 or f"unknown:{file_name}:{file_size}"
        sample = db.execute(select(FileSample).where(FileSample.sha256 == key)).scalars().first()
        if sample is not None:
            return sample
        sample = FileSample(
            sha256=key,
            file_name=file_name,
            file_size=file_size,
            detected_type=file_type,
            upload_path=upload_path,
            quarantined=False,
        )
        db.add(sample)
        db.flush()
        return sample

    def _apply_result(
        self,
        db: Session,
        row: Analysis,
        result: AnalysisResult,
        *,
        quarantined: bool = False,
    ) -> None:
        row.file_type = result.file_type
        row.status = result.status
        row.verdict = _verdict_for(result)
        row.system_outcome = result.verdict
        row.verdict_basis = result.verdict_basis
        row.is_malicious = result.is_malicious
        row.explanation = result.explanation or None
        row.error = result.error
        row.ml_error = result.ml_error
        # Written unconditionally, including as NULL. A stale subtype left on the
        # row after a re-analysis that could no longer determine one would be
        # worse than no value at all.
        row.pe_subtype = result.pe_subtype
        # Producer output (evidence, diagnostics, Authenticode) rides with the
        # result. Written here so one transaction publishes it or nothing does.
        row.observability = _observability_payload(result)
        row.completed_at = _aware(result.completed_at) or datetime.now(timezone.utc)
        if row.started_at is None:  # pragma: no cover - column is NOT NULL
            row.started_at = _aware(result.started_at)
        # Both sides are normalised to aware UTC first: SQLite hands back naive
        # datetimes, so subtracting a stored ``started_at`` from a freshly built
        # aware ``completed_at`` raises rather than returning a duration.
        started = _aware(row.started_at)
        finished = _aware(row.completed_at)
        if started is not None and finished is not None:
            row.duration_ms = max(0, int((finished - started).total_seconds() * 1000))

        self._upsert_detection(db, row, result.ml_result)
        self._upsert_risk(db, row, result.risk_result, scored=result.is_scored)
        if quarantined and row.file_sample is not None:
            row.file_sample.quarantined = True

    def _persist_security_intelligence(
        self,
        db: Session,
        row: Analysis,
        result: AnalysisResult,
    ) -> None:
        """Store the Security Intelligence payload and its queryable projection.

        The payload is the compatibility contract: it is the exact dictionary
        the detail, explain, STIX and report paths already read. The projection
        is a convenience for bounded, filterable retrieval and can always be
        rebuilt from the payload.

        Both live in savepoints inside the analysis transaction so a failure
        here cannot roll back the detection or risk result. A projection
        failure is recorded on the run and surfaced on read; the payload keeps
        every observation. A complete failure is logged and marked on the
        in-process result, which then still commits as a normal analysis.
        """
        envelope = result.analysis_evidence
        if not isinstance(envelope, dict):
            return
        si = envelope.get("security_intelligence")
        if not isinstance(si, dict):
            return
        # ``persistence_error`` is added when reading a failed projection; it
        # is a status, not evidence, so it must not be written back as payload.
        payload = {key: value for key, value in si.items() if key != "persistence_error"}
        try:
            with db.begin_nested():
                run = (
                    db.execute(
                        select(SecurityIntelligenceRun).where(
                            SecurityIntelligenceRun.analysis_id == row.id
                        )
                    )
                    .scalars()
                    .first()
                )
                if run is None:
                    run = SecurityIntelligenceRun(analysis_id=row.id)
                    db.add(run)
                run.file_sha256 = str(payload.get("file_sha256") or "") or None
                run.file_type = str(payload.get("file_type") or "") or None
                run.payload = payload
                run.evidence_count = _evidence_count(payload)
                run.persistence_error = None
                db.flush()
                try:
                    with db.begin_nested():
                        self._write_security_intelligence(db, row, run, payload)
                        db.flush()
                except Exception:
                    logger.exception(
                        "could not persist the normalized Security Intelligence "
                        "projection for analysis %s; the full payload is stored",
                        row.external_id,
                    )
                    run.persistence_error = _SI_PROJECTION_ERROR
        except Exception:
            logger.exception(
                "could not persist Security Intelligence evidence for analysis %s",
                row.external_id,
            )
            # The analysis transaction must still commit. Keep the failure
            # visible in this process; a restart legitimately has no evidence.
            result.analysis_evidence = {
                **envelope,
                "security_intelligence": {
                    **payload,
                    "persistence_error": _SI_PROJECTION_ERROR,
                },
            }

    @staticmethod
    def _write_security_intelligence(
        db: Session,
        row: Analysis,
        run: SecurityIntelligenceRun,
        payload: dict[str, Any],
    ) -> None:
        """Rewrite the normalized rows for one run.

        Deletion is scoped to this analysis and happens inside the projection
        savepoint. It replaces a previous projection of the *same* evidence
        list; it never drops observations, and correlation is carried by
        ``related_evidence_ids`` rather than by removing duplicates here.
        """
        db.execute(
            delete(SecurityIntelligenceEvidence).where(
                SecurityIntelligenceEvidence.analysis_id == row.id
            )
        )
        evidence = payload.get("evidence")
        items = evidence.get("evidence") if isinstance(evidence, dict) else None
        if not isinstance(items, list):
            return
        for ordinal, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            related = item.get("related_evidence_ids")
            db.add(
                SecurityIntelligenceEvidence(
                    run_id=run.id,
                    analysis_id=row.id,
                    evidence_id=str(item.get("evidence_id") or f"{run.id}:{ordinal}"),
                    ordinal=ordinal,
                    engine=_required_text(item.get("engine")),
                    engine_version=_optional_text(item.get("engine_version")),
                    component=_required_text(item.get("component")),
                    finding_type=_required_text(item.get("finding_type")),
                    severity=_required_text(item.get("severity"), "informational"),
                    confidence=_required_text(item.get("confidence"), "unverified"),
                    confidence_basis=_optional_text(item.get("confidence_basis")),
                    source=_required_text(item.get("source"), "file_system"),
                    indicator_type=_optional_text(item.get("indicator_type")),
                    indicator_value=_optional_text(item.get("indicator_value")),
                    attck_technique_id=_optional_text(item.get("attck_technique_id")),
                    observed_at=_optional_text(item.get("observed_at")),
                    raw_evidence_reference=_optional_text(
                        item.get("raw_evidence_reference")
                    ),
                    related_evidence_ids=(
                        [str(value) for value in related]
                        if isinstance(related, list)
                        else []
                    ),
                    payload=dict(item),
                )
            )

    @staticmethod
    def _upsert_detection(db: Session, row: Analysis, ml: MLResult | None) -> None:
        existing = (
            db.execute(select(DetectionResult).where(DetectionResult.analysis_id == row.id))
            .scalars()
            .first()
        )
        if ml is None:
            if existing is not None:
                # An inference that was withheld leaves no detection row at all,
                # which is the honest representation of "no prediction".
                db.delete(existing)
            return
        payload = {
            "model_id": None,
            "model_name": ml.model_name,
            "model_version": ml.model_version,
            "prediction": int(ml.prediction),
            "confidence": float(ml.confidence) if ml.confidence is not None else None,
            "feature_schema_id": ml.feature_schema_id or None,
            "schema_id": ml.schema_id or None,
            "feature_importance": ml.feature_importance or None,
            "feature_importance_kind": ml.feature_importance_kind or "unknown",
            "feature_importance_scope": ml.feature_importance_scope or SCOPE_GLOBAL,
            "local_explanation": ml.local_explanation.as_dict() if ml.local_explanation else None,
        }
        if existing is None:
            db.add(DetectionResult(analysis_id=row.id, **payload))
        else:
            for key, value in payload.items():
                setattr(existing, key, value)

    @staticmethod
    def _upsert_risk(
        db: Session,
        row: Analysis,
        risk: RiskResult,
        *,
        scored: bool,
    ) -> None:
        existing = (
            db.execute(select(RiskAssessment).where(RiskAssessment.analysis_id == row.id))
            .scalars()
            .first()
        )
        level = risk.level if risk.level in _KNOWN_LEVELS else RiskLevel.INCONCLUSIVE.value
        payload = {
            "level": level,
            "score": float(risk.score) if scored else None,
            "scored": bool(scored),
            "score_basis": risk.score_basis,
            "model_confidence": risk.model_confidence,
            "model_name": risk.model_name,
            "model_version": risk.model_version,
        }
        if existing is None:
            existing = RiskAssessment(analysis_id=row.id, **payload)
            db.add(existing)
        else:
            for key, value in payload.items():
                setattr(existing, key, value)

        db.execute(delete(RiskFindingRow).where(RiskFindingRow.analysis_id == row.id))
        for finding in risk.breakdown or ():
            db.add(
                RiskFindingRow(
                    analysis_id=row.id,
                    factor_name=finding.factor_name,
                    contribution=float(finding.contribution),
                    description=finding.description,
                    severity=_severity_of(finding.severity),
                    category=finding.category or "",
                    evidence=getattr(finding, "evidence", EVIDENCE_STATIC_INDICATOR),
                )
            )

    # ------------------------------------------------- row -> AnalysisResult

    @staticmethod
    def _history_coverage_summaries(
        db: Session,
        rows: Sequence[tuple[str, str]],
    ) -> dict[str, dict[str, Any]]:
        """Compact core/optional coverage labels for history rows.

        Reads only small JSON scalar/object paths from ``observability`` in one
        query per page, never the full per-analysis evidence blob. Older rows
        derive a conservative summary from recorded extraction/structural/ML
        status; missing facts stay ``unknown``.
        """
        if not rows:
            return {}
        ids = [analysis_id for analysis_id, _ in rows]
        file_types = {analysis_id: file_type for analysis_id, file_type in rows}
        obs = Analysis.observability
        coverage_path = obs["analysis_evidence"]["security_intelligence"][
            "extended_risk"
        ]["coverage"]
        core_path = coverage_path["core_analysis"]
        optional_path = coverage_path["optional_enrichment"]
        try:
            records = db.execute(
                select(
                    Analysis.external_id,
                    core_path["status"].as_string(),
                    core_path["complete"].as_boolean(),
                    core_path["label"].as_string(),
                    optional_path["status"].as_string(),
                    optional_path["label"].as_string(),
                    obs["extraction_provenance"]["status"].as_string(),
                    obs["structural_validation"]["status"].as_string(),
                    obs["ml_governance"]["inference"]["inference_status"].as_string(),
                    obs["ml_governance"]["inference"]["reason"].as_string(),
                    # The archive member-walk verdict lives in the same coverage
                    # envelope; the list summary must read it like the in-run
                    # rule does or the two disagree about one analysis.
                    coverage_path["archive_member_inspection"]["complete"].as_boolean(),
                ).where(Analysis.external_id.in_(ids))
            ).all()
        except Exception:  # noqa: BLE001 - history summary is optional metadata
            logger.debug("history coverage summary unavailable", exc_info=True)
            return {}

        from malguard.common.analysis_state import (
            CORE_STATUS_LABELS,
            OPTIONAL_STATUS_LABELS,
            derive_core_analysis,
            derive_optional_enrichment,
            ml_coverage_state,
        )

        def as_bool(raw: Any) -> bool | None:
            if isinstance(raw, bool):
                return raw
            if isinstance(raw, (int, float)):
                return bool(raw)
            if isinstance(raw, str):
                text = raw.strip().lower()
                if text in {"1", "true", "yes", "on"}:
                    return True
                if text in {"0", "false", "no", "off"}:
                    return False
            return None

        summaries: dict[str, dict[str, Any]] = {}
        for (
            analysis_id,
            core_status,
            core_complete_raw,
            core_label,
            optional_status,
            optional_label,
            extraction,
            structural,
            ml_status,
            ml_reason,
            archive_members_complete_raw,
        ) in records:
            core_complete = as_bool(core_complete_raw)
            if (
                isinstance(core_status, str)
                and core_status
                and isinstance(core_complete, bool)
            ):
                core = {
                    "status": core_status,
                    "complete": core_complete,
                    "label": (
                        core_label
                        if isinstance(core_label, str) and core_label
                        else CORE_STATUS_LABELS.get(core_status, "Analysis Unknown")
                    ),
                }
            else:
                core = derive_core_analysis(
                    extraction_status=extraction,
                    model_input_status=extraction,
                    structural_status=structural,
                    ml_coverage=ml_coverage_state(ml_status),
                    ml_status=ml_status,
                    ml_reason=ml_reason,
                    core_engine_states=None,
                    file_type=file_types.get(analysis_id),
                    archive_member_inspection_complete=as_bool(
                        archive_members_complete_raw
                    ),
                )
            if isinstance(optional_status, str) and optional_status:
                optional = {
                    "status": optional_status,
                    "label": (
                        optional_label
                        if isinstance(optional_label, str) and optional_label
                        else OPTIONAL_STATUS_LABELS.get(
                            optional_status, "Optional Enrichment Unknown"
                        )
                    ),
                }
            else:
                optional = derive_optional_enrichment(None)
            summaries[str(analysis_id)] = {
                "analysis_complete": bool(core.get("complete")),
                "core_analysis_status": str(core.get("status") or "unknown"),
                "core_analysis_label": str(core.get("label") or "Analysis Unknown"),
                "optional_enrichment_status": str(
                    optional.get("status") or "unknown"
                ),
                "optional_enrichment_label": str(
                    optional.get("label") or "Optional Enrichment Unknown"
                ),
            }
        return summaries

    def _to_result(
        self,
        db: Session,
        row: Analysis,
        *,
        include_security_intelligence: bool = False,
        include_observability: bool = True,
    ) -> AnalysisResult:
        sample = row.file_sample
        result = AnalysisResult(
            # The name this analysis was given, which differs from the
            # sample's canonical name whenever the same bytes were uploaded
            # under more than one filename.
            file_name=(row.original_file_name or (sample.file_name if sample else "")),
            file_type=row.file_type,
            sha256=sample.sha256 if sample else "",
            file_size=sample.file_size if sample else 0,
            is_malicious=row.is_malicious,
            ml_result=_ml_from_row(row.detection),
            risk_result=_risk_from_row(row.risk, row.findings),
            explanation=row.explanation or "",
            features={},
            started_at=_aware_required(row.started_at),
            completed_at=_aware(row.completed_at) if row.completed_at else None,
            error=row.error,
            status=row.status,
            ml_error=row.ml_error,
            pe_subtype=row.pe_subtype,
            # ``verdict`` is the legacy four-value column; the exact outcome is
            # carried separately so a historical row keeps what was stored and
            # a new row keeps ``suspicious`` / ``low_risk``.
            stored_verdict=row.verdict,
            system_outcome=row.system_outcome,
            verdict_basis=getattr(row, "verdict_basis", None),
        )
        # Re-attach the persisted observability payload (M10 provenance and
        # M11 trace / evidence / diagnostics, plus Authenticode). It survives a
        # restart because it is a column, not process memory. An absent field
        # stays None: absence is never upgraded into evidence.
        observability = dict(row.observability or {}) if include_observability else {}
        if include_security_intelligence:
            stored = self._security_intelligence_of(db, row)
            if stored is not None:
                # The normalized evidence table wins over the copy in the
                # observability payload, which may predate it. Merge only this
                # key so an envelope that also carries future fields is kept.
                envelope = observability.get("analysis_evidence")
                merged = dict(envelope) if isinstance(envelope, dict) else {}
                merged["security_intelligence"] = stored
                observability["analysis_evidence"] = merged
        for field_name, value in observability.items():
            if value is not None and getattr(result, field_name, None) is None:
                setattr(result, field_name, value)
        _restore_ml_governance(result)
        return result

    @staticmethod
    def _security_intelligence_of(
        db: Session, row: Analysis
    ) -> dict[str, Any] | None:
        """The persisted payload for one analysis, or ``None`` when none exists.

        The caller must have asked for it explicitly: this is the only query
        that opens the evidence payload, and only detail-style reads do.
        """
        run = (
            db.execute(
                select(SecurityIntelligenceRun).where(
                    SecurityIntelligenceRun.analysis_id == row.id
                )
            )
            .scalars()
            .first()
        )
        if run is None:
            return None
        payload = dict(run.payload or {})
        if run.persistence_error:
            payload["persistence_error"] = run.persistence_error
        try:
            from malguard.forensics.attribution import attribution_store

            attr = attribution_store.get_current(str(row.external_id))
            attr["reviews"] = attribution_store.list_reviews(str(row.external_id))
            payload["attribution"] = attr
        except Exception:
            logger.debug("attribution unavailable for analysis %s", row.external_id, exc_info=True)
        return payload

    def list_security_intelligence_summaries(
        self,
        *,
        limit: int = 500,
        owner_user_id: str | None = None,
        include_all: bool = False,
    ) -> list[dict[str, Any]]:
        """Bounded SI payload summaries for coverage aggregation.

        Returns minimal per-analysis records (analysis_id, file_type, verdict,
        created_at, SI payload). Ownership-scoped like history reads. The limit
        is clamped to prevent unbounded reads on the coverage path.
        """
        limit = max(1, min(int(limit), 2000))
        query = HistoryQuery(owner_user_id=owner_user_id, include_all=include_all)
        with session_scope() as db:
            scope = self._owner_predicate(db, query)
            stmt = (
                select(Analysis, SecurityIntelligenceRun)
                .join(SecurityIntelligenceRun, SecurityIntelligenceRun.analysis_id == Analysis.id)
                .where(*scope)
                .order_by(Analysis.created_at.desc(), Analysis.external_id.desc())
                .limit(limit)
            )
            rows = db.execute(stmt).all()
            out: list[dict[str, Any]] = []
            for analysis, run in rows:
                payload = dict(run.payload or {})
                if run.persistence_error:
                    payload["persistence_error"] = run.persistence_error
                out.append(
                    {
                        "analysis_id": analysis.external_id,
                        "file_type": analysis.file_type,
                        "verdict": analysis.verdict,
                        "created_at": _aware_required(analysis.created_at).isoformat()
                        if analysis.created_at
                        else None,
                        "security_intelligence": payload,
                    }
                )
            return out


_KNOWN_LEVELS = frozenset({level.value for level in RiskLevel} | {"inconclusive"})
_KNOWN_SEVERITIES = frozenset({"low", "medium", "high", "critical"})


def _severity_of(value: object) -> str:
    raw = getattr(value, "value", value)
    text = str(raw).lower()
    return text if text in _KNOWN_SEVERITIES else "low"


def _evidence_count(payload: dict[str, Any]) -> int:
    """The observation count the producer stated, else the list length.

    Both are derived from the payload itself; a missing or malformed count is
    never invented as a non-zero number.
    """
    evidence = payload.get("evidence")
    if not isinstance(evidence, dict):
        return 0
    count = evidence.get("evidence_count")
    try:
        return max(0, int(count))
    except (TypeError, ValueError):
        items = evidence.get("evidence")
        return len(items) if isinstance(items, list) else 0


def _required_text(value: object, default: str = "") -> str:
    return default if value is None or value == "" else str(value)


def _optional_text(value: object) -> str | None:
    return None if value is None else str(value)


def _verdict_for(result: AnalysisResult) -> str:
    """The legacy verdict column value for an outcome.

    ``analyses.verdict`` has always had four values and a CHECK constraint that
    still enforces them. An evidence-based outcome uses the same four where it
    can; ``suspicious`` and ``low_risk`` are stored as ``inconclusive`` in that
    column because neither asserts a terminal conclusion. The exact outcome is
    written to ``analyses.system_outcome``.

    Delegating the outcome itself to :attr:`AnalysisResult.verdict` keeps one
    derivation of the fact: the column is a storage encoding, not a second
    opinion.
    """
    return stored_verdict_for(result.verdict)


def _aware(value: datetime | None) -> datetime | None:
    """Attach UTC to a naive datetime read back from SQLite.

    SQLite has no timezone-aware storage, so a value written as aware comes back
    naive. Normalising here keeps every timestamp the application handles
    comparable with the aware ones it creates.
    """
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def _aware_required(value: datetime) -> datetime:
    """:func:`_aware` for a ``NOT NULL`` column, where the value is always there.

    Kept separate so the signature stays total: the column cannot be null, so
    there is no reason for the caller to handle a ``None`` that cannot occur.
    """
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def _restore_ml_governance(result: AnalysisResult) -> None:
    """Copy the persisted ML serving policy back onto the reconstructed result."""
    governance = result.ml_governance
    ml = result.ml_result
    if not isinstance(governance, dict) or ml is None:
        return
    if "threshold" in governance:
        ml.threshold = governance.get("threshold")
    ml.threshold_source = str(governance.get("threshold_source") or "")
    ml.calibration_status = str(
        governance.get("calibration_status") or "not_recorded"
    )
    ml.enforcement_eligible = bool(governance.get("enforcement_eligible", True))
    ml.enforcement_reason = str(governance.get("enforcement_reason") or "")
    ml.configured_enforcement_mode = str(
        governance.get("configured_enforcement_mode") or ""
    )
    ml.effective_enforcement_mode = str(
        governance.get("effective_enforcement_mode") or ""
    )
    ml.experimental = bool(governance.get("experimental", False))
    # The serving flag is derived from the effective mode and eligibility, so a
    # legacy record that stored ``report_only=false`` beside a report-only mode
    # cannot stay self-contradictory. The model's class is preserved as the
    # shadow answer below when the record omitted it.
    report_only = governance.get("report_only")
    effective_mode = str(governance.get("effective_enforcement_mode") or "")
    eligible = governance.get("enforcement_eligible")
    derived_report_only = (
        effective_mode in {"report_only", "shadow", "disabled", "inactive"}
        or eligible is False
    )
    if report_only is None:
        report_only = derived_report_only
    else:
        # A stale ``False`` beside an effectively report-only mode is the
        # contradiction this restore exists to remove.
        report_only = bool(report_only) or derived_report_only
    ml.report_only = bool(report_only)
    if ml.report_only:
        shadow, source, reason = _legacy_shadow_class(governance, ml)
        ml.shadow_prediction = shadow
        ml.shadow_prediction_source = source
        ml.shadow_prediction_unavailable_reason = reason
        # Keep the reloaded payload self-consistent: the consistency checks
        # compare the governance block with the result's own ML fields.
        governance["shadow_prediction"] = shadow
        governance["shadow_prediction_source"] = source
        governance["shadow_prediction_unavailable_reason"] = reason
    else:
        ml.shadow_prediction = None
        ml.shadow_prediction_source = None
        ml.shadow_prediction_unavailable_reason = None


#: Threshold sources whose decision rule is the project's own post-hoc
#: ``int(confidence >= threshold)``. A native estimator rule is excluded: its
#: class boundary lives inside the artifact and is not recoverable here.
_LEGACY_POST_HOC_THRESHOLD_SOURCES = frozenset(
    {"sidecar.threshold", "provenance.threshold"}
)
_UNRECOVERABLE_CLASS = (
    "historical model class is unavailable: the legacy report-only row stored "
    "no shadow prediction and no verified score-and-threshold rule"
)


def _legacy_shadow_class(
    governance: dict[str, Any], ml
) -> tuple[int | None, str | None, str | None]:
    """Recover a legacy report-only class without trusting the placeholder.

    Precedence: an explicitly stored binary shadow class, then a class
    reconstructed from a positive-class score and a verified post-hoc
    threshold. The enforcement-safe ``prediction`` placeholder is never used as
    evidence of the model's answer.
    """
    stored = governance.get("shadow_prediction")
    if stored is not None:
        if isinstance(stored, bool):
            return None, None, "stored shadow_prediction is not a binary class"
        try:
            value = int(stored)
        except (TypeError, ValueError):
            return None, None, "stored shadow_prediction is not a binary class"
        if value in (0, 1):
            return value, "recorded", None
        return None, None, "stored shadow_prediction is not a binary class"

    source = str(getattr(ml, "threshold_source", "") or "")
    confidence = getattr(ml, "confidence", None)
    threshold = getattr(ml, "threshold", None)
    if source not in _LEGACY_POST_HOC_THRESHOLD_SOURCES:
        return None, None, _UNRECOVERABLE_CLASS
    if (
        isinstance(confidence, bool)
        or not isinstance(confidence, (int, float))
        or not math.isfinite(float(confidence))
        or not 0.0 <= float(confidence) <= 1.0
        or isinstance(threshold, bool)
        or not isinstance(threshold, (int, float))
        or not math.isfinite(float(threshold))
        or not 0.0 < float(threshold) < 1.0
    ):
        return None, None, _UNRECOVERABLE_CLASS
    # Verified project rule for both accepted sources: positive (malicious)
    # class when the positive-class score meets or exceeds the frozen threshold.
    value = int(float(confidence) >= float(threshold))
    return value, "reconstructed_from_positive_class_score", None


def _ml_from_row(row: DetectionResult | None) -> MLResult | None:
    if row is None:
        return None
    return MLResult(
        prediction=int(row.prediction),
        confidence=float(row.confidence) if row.confidence is not None else 0.0,
        model_name=row.model_name,
        model_version=row.model_version,
        feature_schema_id=row.feature_schema_id or "",
        schema_id=row.schema_id or "",
        feature_importance=row.feature_importance or {},
        feature_importance_kind=row.feature_importance_kind or "unknown",
        feature_importance_scope=row.feature_importance_scope or SCOPE_GLOBAL,
        local_explanation=_explanation_from_dict(row.local_explanation),
    )


def _explanation_from_dict(data: dict | None) -> LocalExplanation | None:
    if not data:
        return None
    return LocalExplanation(
        method=data.get("method", METHOD_NONE),
        scope=data.get("scope", SCOPE_LOCAL),
        unit=data.get("unit", UNIT_LOG_ODDS),
        baseline=data.get("baseline", "zero-feature reference row"),
        base_value=data.get("base_value", 0.0),
        contributions=tuple(
            (c["feature"], c["contribution"]) for c in data.get("contributions", [])
        ),
        feature_values=tuple(
            (f["feature"], f["value"]) for f in data.get("feature_values", [])
        ),
        feature_provenance=tuple(
            FeatureProvenance(
                feature=str(item.get("feature", "")),
                position=int(item.get("position", -1)),
                value=float(item.get("value", 0.0)),
                value_type=str(item.get("value_type", "")),
                measurement_status=str(item.get("measurement_status", "")),
                transform=str(item.get("transform", "")),
                schema_id=str(item.get("schema_id", "")),
            )
            for item in data.get("feature_provenance", [])
        ),
        total_contribution=data.get("total_contribution", 0.0),
        reference_output=data.get("reference_output", 0.0),
        additivity_error=data.get("additivity_error", 0.0),
        verified=bool(data.get("verified", False)),
        omitted=data.get("omitted", 0),
        reason=data.get("reason"),
    )


_KNOWN_SEVERITIES = frozenset(level.value for level in Severity)


def _start_of_day(iso_date: str) -> datetime:
    """Naive-local midnight for a ``YYYY-MM-DD`` string.

    ``created_at`` is stored as naive UTC by :meth:`create`, so the bound is
    built naive too. Mixing an aware and a naive comparison in SQLite is
    undefined, and a filter that silently returns nothing is worse than one that
    is off by a day at a boundary.
    """
    return datetime.strptime(iso_date, "%Y-%m-%d")


def _start_of_day_next(iso_date: str) -> datetime:
    """Midnight after ``iso_date``, for an inclusive upper bound."""
    return _start_of_day(iso_date) + timedelta(days=1)


def _severity_from(raw: str) -> Severity:
    """A finding's severity, defaulting to LOW for a value we cannot vouch for.

    Deliberately local rather than shared with the legacy importer: the store
    reads rows that the importer wrote, and it must not grow a dependency on the
    one-shot migration tool to do so.
    """
    return Severity(raw) if raw in _KNOWN_SEVERITIES else Severity.LOW


def _risk_from_row(row: RiskAssessment | None, findings: Sequence[RiskFindingRow]) -> RiskResult:
    if row is None:
        return RiskResult(score=0.0, level=RiskLevel.INCONCLUSIVE.value, breakdown=[])
    return RiskResult(
        # An unscored analysis reports 0.0 for backwards compatibility with the
        # pre-M7 contract, but ``scored`` on the row is what distinguishes it
        # from a real zero, and the summary PDF reads that flag rather than
        # averaging this value.
        score=float(row.score) if row.scored and row.score is not None else 0.0,
        level=row.level,
        score_basis=row.score_basis or "static analysis indicators only",
        model_confidence=row.model_confidence,
        model_name=row.model_name,
        model_version=row.model_version,
        breakdown=[
            RiskFinding(
                factor_name=f.factor_name,
                contribution=f.contribution,
                description=f.description or "",
                severity=_severity_from(f.severity),
                category=f.category,
                evidence=f.evidence,
            )
            for f in findings
        ],
    )


def _safe_update_status(
    db: Session,
    analysis_id: str,
    expected: str,
    new: str,
    *,
    completed_at: datetime | None = None,
    error: str | None = None,
) -> bool:
    """Apply a status change only if the row is still in ``expected``.

    Returns False when another writer got there first, which is how a duplicate
    terminal transition is prevented rather than merely discouraged.

    Every column the transition depends on is written in the *same* statement as
    the guard. Writing only ``status`` and letting the ORM flush the rest
    separately would split one logical transition across two statements, and
    would in fact be impossible: ``ck_analyses_terminal_has_completed_at`` means
    a terminal ``status`` with a NULL ``completed_at`` is rejected by the
    database, so a guarded update that omitted the timestamp could never commit.
    Keeping them together also means the guard and the data land atomically, so a
    lost race cannot leave a half-applied transition behind.
    """
    from sqlalchemy import update as sa_update

    values: dict[str, object] = {
        "status": new,
        "updated_at": datetime.now(timezone.utc),
    }
    if completed_at is not None:
        values["completed_at"] = completed_at
    if error is not None:
        values["error"] = error

    # `Session.execute` is typed as returning `Result` even for DML, but a
    # DELETE/UPDATE really does yield a `CursorResult` with a rowcount.
    transitioned = cast(
        CursorResult[Any],
        db.execute(
            sa_update(Analysis)
            .where(Analysis.external_id == analysis_id, Analysis.status == expected)
            .values(**values)
        ),
    )
    return transitioned.rowcount == 1


#: Process-wide store. Construction performs no I/O, so importing this module in
#: a worker subprocess or in Alembic's ``env.py`` is safe.
analysis_store = AnalysisStore()
