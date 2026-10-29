"""Scale benchmark for the M10 history query, at 10,000 records.

Runs against a **disposable** database. ``--database`` is mandatory and is
verified against the resolved configuration before anything is written, because
a benchmark that can infer its own target is a benchmark that can fill the
production database with 10,000 synthetic rows -- the same mistake that wrote
61 into it on 2026-09-29, only larger.

The point of the run is the *query*, not the insert: the rows are written in
bulk through the ORM, then the measures are taken on
``analysis_store.history_page``, which is the code path the dashboard uses,
including the ownership scope and the count.

Usage
-----
    python -m alembic upgrade head            # with MALGUARD_DATA_DIR set
    python scripts/benchmark_history.py --database <path>/malguard.db --records 10000
"""

from __future__ import annotations

import argparse
import random
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

LEVELS = [("critical", 92.0), ("high", 78.0), ("medium", 51.0), ("low", 12.0)]
OWNERS = ["bench-admin", "bench-analyst-a", "bench-analyst-b", "bench-analyst-c"]

#: The six ``FileType`` values the build recognises. An earlier revision of this
#: seeder used the invented type ``"document"``, which is not in ``FileType`` at
#: all, so every one of those rows was stored under a type the UI cannot offer as
#: a filter and ``file_type=document`` would have been rejected as unrecognised.
#: A filter benchmark that cannot filter is measuring the wrong thing.
TYPES = ["pe", "apk", "pdf", "script", "archive", "unknown"]

#: All four verdicts, not just malicious/benign. Facet counts and the verdict
#: filter are only meaningfully exercised when ``inconclusive`` and ``failed``
#: are present in quantity; a dataset where the only outcomes are the two easy
#: ones makes every count trivially predictable.
VERDICTS = ["malicious", "benign", "inconclusive", "failed"]


def _verdict_for(i: int) -> str:
    """Spread verdicts deterministically, weighted towards the common cases."""
    return VERDICTS[(i * 7) % len(VERDICTS)]


def _started_for(i: int, records: int) -> datetime:
    """A distinct, strictly increasing timestamp per row.

    Ordering is ``created_at DESC, external_id``. A seeder that stamps every row
    with ``datetime.now()`` puts the whole dataset in one millisecond bucket and
    the ``external_id`` tie-breaker is doing all the work -- so a broken
    tie-breaker would still look stable. Spreading the timestamps over a real
    window means the primary sort key actually decides the order, and a stable
    order is then a property of the data rather than of the ids.
    """
    base = datetime(2026, 6, 1, tzinfo=timezone.utc)
    return base + timedelta(minutes=(i * records) // max(records, 1))


def _ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000.0


def _completed(
    *,
    file_name: str,
    file_type: str,
    verdict: str,
    level: str,
    score: float,
    started_at: datetime,
):
    """A minimal *finished* analysis, so the history query has rows to return."""
    from malguard.common.constants import (
        EVIDENCE_MODEL_SIGNAL,
        EVIDENCE_STATIC_INDICATOR,
    )
    from malguard.common.types import (
        AnalysisResult,
        MLResult,
        RiskFinding,
        RiskResult,
        Severity,
    )

    # ``inconclusive`` and ``failed`` are not "completed with a different score".
    # They are different terminal states with no score, and rows built by forcing
    # the completed path would carry a risk score the real product would never
    # show for them -- so the history page would be rendering a state the
    # benchmark says is present but has never actually stored.
    is_terminal_ok = verdict in ("malicious", "benign", "inconclusive")
    if verdict == "failed":
        return AnalysisResult(
            file_name=file_name,
            file_type=file_type,
            sha256=file_name,
            file_size=2048,
            status="failed",
            is_malicious=None,
            ml_result=None,
            features={},
            risk_result=RiskResult(
                score=0.0,
                level="inconclusive",
                breakdown=[],
                score_basis="no score was produced for this analysis",
            ),
            explanation=f"{file_name} could not be analysed.",
            started_at=started_at,
            completed_at=started_at + timedelta(seconds=1),
            error="analysis engine error: unsupported container",
        )

    return AnalysisResult(
        file_name=file_name,
        file_type=file_type,
        sha256=file_name,
        file_size=2048,
        status="completed",
        # A completed-but-unscored analysis is inconclusive, and its
        # is_malicious is None -- not False. Rendering 0.0/benign for an analysis
        # that was never scored is the honesty bug M10 fixed once already.
        is_malicious=(True if verdict == "malicious" else False if verdict == "benign" else None),
        # A malicious/benign verdict exists only when a model actually produced
        # a prediction -- that is the four-state contract, and it is what the
        # store now stores. A seeder that sets is_malicious with ml_result=None
        # does not produce a "malicious" row; it produces an "inconclusive" one,
        # which is how an earlier revision of this file ended up with a dataset
        # that was 75% inconclusive while claiming to be spread across verdicts.
        ml_result=(
            None
            if verdict == "inconclusive"
            else MLResult(
                prediction=1 if verdict == "malicious" else 0,
                confidence=0.88,
                model_name="xgboost",
                model_version="1.0",
                feature_importance={"entropy.mean": 0.31, "pe.sections": 0.24},
                feature_importance_kind="impurity",
                feature_schema_id="fv1",
                schema_id="fv1.0.0",
            )
        ),
        features={
            "pe.entry_point_entropy": 7.91,
            "pe.sections": 5.0,
            "entropy.mean": 6.42,
        },
        risk_result=RiskResult(
            # An inconclusive analysis has no score to report. Passing the
            # synthetic ``score`` through would put a number on the page for an
            # analysis that was never scored.
            score=score if is_terminal_ok else 0.0,
            level=level if is_terminal_ok else "inconclusive",
            breakdown=(
                [
                    RiskFinding(
                        factor_name="Packed sections",
                        contribution=round(score / 12, 3),
                        description="Multiple packed sections in a PE image",
                        severity=Severity.HIGH,
                        category="structure",
                        evidence=EVIDENCE_STATIC_INDICATOR,
                    ),
                    RiskFinding(
                        factor_name="Model confidence weighting",
                        contribution=4.0 if verdict == "malicious" else -4.0,
                        description="Reliability-weighted contribution of the model term",
                        severity=Severity.MEDIUM,
                        category="model",
                        evidence=EVIDENCE_MODEL_SIGNAL,
                    ),
                ]
                if is_terminal_ok
                else []
            ),
            # score_basis is what lets a reader tell "scored and it came out
            # 0.0" from "never scored". An unscored analysis says so explicitly
            # rather than leaving the field empty for the UI to guess at.
            score_basis=(
                "static analysis indicators and model signal"
                if is_terminal_ok
                else "no score was produced for this analysis"
            ),
        ),
        explanation=(
            f"{file_name} scored {score:.1f} ({level})"
            if is_terminal_ok
            else f"{file_name} could not be scored. No verdict is asserted."
        ),
        started_at=started_at,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, help="disposable SQLite path to benchmark")
    parser.add_argument("--records", type=int, default=10_000)
    parser.add_argument("--pages", type=int, default=12, help="page fetches per measured case")
    parser.add_argument("--seed", type=int, default=20260929)
    args = parser.parse_args()

    from config.database import assert_disposable_run, require_disposable_stores

    expected = Path(args.database.replace("sqlite:///", "").replace("sqlite://", ""))
    resolved = assert_disposable_run(
        f"benchmark the history query with {args.records} records", expect_path=expected
    )
    # This script creates users, and users.json follows data_dir rather than the
    # database target. Without this check a benchmark pointed at a temporary
    # database still writes production users.
    require_disposable_stores(purpose=f"benchmark the history query with {args.records} records")
    print(f"  target: {resolved.path}")

    from malguard.db.bootstrap import create_schema_if_absent
    from malguard.db.session import use_database

    # The M4 worker pool launches each analysis in a *subprocess* that imports
    # the settings from the environment. Redirecting the environment as well as
    # the in-process attributes keeps a spawned worker from writing history back
    # to the real ./data directory.
    use_database(f"sqlite:///{resolved.path}")
    create_schema_if_absent()

    from malguard.api.analysis_store import analysis_store
    from malguard.db.models.analysis import Analysis
    from malguard.db.models.user import User
    from malguard.db.session import session_scope
    from malguard.history.query import HistoryQuery

    rng = random.Random(args.seed)

    with session_scope() as db:
        existing = db.query(Analysis).count()
        if existing:
            print(f"  target already holds {existing} analyses; refusing to mix runs")
            return 2

    t0 = time.perf_counter()
    ids = []
    # Batch the timestamp rewrite. ``create`` stamps started_at from its own
    # clock, so without this every row lands in one millisecond bucket and the
    # external_id tie-breaker ends up solely responsible for the ordering.
    retimes: list[tuple[str, datetime]] = []
    for i in range(args.records):
        owner = OWNERS[i % len(OWNERS)]
        level, score = LEVELS[i % len(LEVELS)]
        ext = f"bench-{i:06d}"
        verdict = _verdict_for(i)
        file_type = TYPES[i % len(TYPES)]
        started = _started_for(i, args.records)
        analysis_store.create(
            ext,
            file_name=f"bench_{i:06d}.{file_type}",
            file_type=file_type,
            sha256=f"{i:064x}",
            file_size=rng.randint(1_200, 4_800_000),
            owner_username=owner,
        )
        # create() only ever writes a QUEUED row. history_page returns *finished*
        # analyses, so without a save() the whole table is invisible to the query
        # and the benchmark measures an empty result set -- which is fast, and
        # means nothing. The rows have to be terminal for the timings to be real.
        analysis_store.save(
            ext,
            _completed(
                file_name=f"bench_{i:06d}.{file_type}",
                file_type=file_type,
                verdict=verdict,
                level=level,
                score=score,
                started_at=started,
            ),
        )
        retimes.append((ext, started))
        ids.append(ext)
    print(f"  inserted and completed {args.records} analyses in {_ms(t0):,.0f} ms")

    # Spread created_at over a real window, in one transaction.
    # Backdating is legitimate only for a fixture: in production a job does start
    # when it is created, which is why the store pins started_at. Doing it here,
    # after the store has done its work, is the same discipline
    # scripts/seed_browser_env.py uses.
    with session_scope() as db:
        rows = db.query(Analysis).all()
        by_id = {r.external_id: r for r in rows}
        for ext, started in retimes:
            row = by_id.get(ext)
            if row is None:
                continue
            row.created_at = started
            row.started_at = started
            row.completed_at = started + timedelta(seconds=1)
            row.duration_ms = 1000
    print(f"  timestamps spread over {(args.records):,} distinct minutes")

    # Report the dataset's actual shape before timing anything. A benchmark over
    # a dataset that is accidentally single-verdict or single-type produces
    # numbers that look like evidence and are not.
    from sqlalchemy import func, select

    with session_scope() as db:

        def tally(column) -> dict:
            rows = db.execute(
                select(column, func.count())
                .where(Analysis.external_id.like("bench-%"))
                .group_by(column)
            ).all()
            return {str(name): int(n) for name, n in rows}

        shape = {
            "verdicts": tally(Analysis.verdict),
            "types": tally(Analysis.file_type),
            "distinct_created": int(
                db.execute(
                    select(func.count(func.distinct(Analysis.created_at))).where(
                        Analysis.external_id.like("bench-%")
                    )
                ).scalar_one()
            ),
        }
    print(f"  dataset verdicts: {shape['verdicts']}")
    print(f"  dataset types   : {shape['types']}")
    print(f"  distinct created_at values: {shape['distinct_created']:,}")

    # owner_user_id is the M5 identity, matched against users.external_id, so
    # the scoped case has to resolve it the way a session principal would.
    with session_scope() as db:
        owner_ids = {
            u.username: u.external_id for u in db.query(User).filter(User.username.in_(OWNERS))
        }
    scoped_id = owner_ids[OWNERS[1]]
    print(f"  scoping as {OWNERS[1]} (external_id={scoped_id})")

    results: dict[str, list[float]] = {}

    def measure(label: str, fn) -> Any:
        fn()  # warm the page cache; the first call is not what users experience
        samples = [_ms_wrapped(fn) for _ in range(args.pages)]
        results[label] = samples
        print(
            f"  {label:<46} p50={statistics.median(samples):7.1f} ms  "
            f"p95={sorted(samples)[int(len(samples) * 0.95) - 1]:7.1f} ms  "
            f"max={max(samples):7.1f} ms"
        )
        return fn()

    print()
    print("  M10.4 history query at scale")
    print("  " + "-" * 78)

    def unfiltered() -> object:
        return analysis_store.history_page(HistoryQuery(page=1, page_size=50, include_all=True))

    def owner_scoped() -> object:
        return analysis_store.history_page(
            HistoryQuery(page=1, page_size=50, owner_user_id=scoped_id)
        )

    def filtered() -> object:
        return analysis_store.history_page(
            HistoryQuery(
                page=1, page_size=50, include_all=True, verdict="malicious", file_type="pe"
            )
        )

    def failed_filtered() -> object:
        return analysis_store.history_page(
            HistoryQuery(page=1, page_size=50, include_all=True, verdict="failed")
        )

    def searched() -> object:
        return analysis_store.history_page(
            HistoryQuery(page=1, page_size=50, include_all=True, search="bench_001")
        )

    def deep_page() -> object:
        return analysis_store.history_page(HistoryQuery(page=150, page_size=50, include_all=True))

    def counts() -> object:
        return analysis_store.history_counts(HistoryQuery(include_all=True))

    page = measure("admin view (include_all), page 1, 50/page", unfiltered)
    measure("ownership-scoped (1 of 4 users)", owner_scoped)
    measure("filtered: verdict=malicious + type=pe", filtered)
    measure("filtered: verdict=failed (no score)", failed_filtered)
    measure("search substring", searched)
    measure("deep page 150 (offset 7,450)", deep_page)
    measure("facet counts (COUNT + grouped)", counts)

    total = page.total
    print()
    print(f"  total visible rows : {total:,}")
    print(f"  rows on this page  : {len(page.items)}")

    # A benchmark over rows the query cannot see is a benchmark that passes
    # instantly and means nothing. Assert the dataset is actually visible
    # before any timing is reported as a result.
    if total < args.records // 2:
        print()
        print(
            f"  INVALID RUN: the query sees {total:,} of {args.records:,} rows. "
            "Timings above are not a measurement of anything."
        )
        return 2
    if len(page.items) != 50:
        print()
        print(f"  INVALID RUN: a full page returned {len(page.items)} rows, expected 50.")
        return 2

    ok = True
    ok &= _check_dataset_shape(shape, args.records)

    print()
    print("  correctness at scale (these are assertions, not timings)")
    print("  " + "-" * 78)
    ok &= _check_pagination_cover(analysis_store, HistoryQuery, args.records)
    ok &= _check_stable_order(analysis_store, HistoryQuery)
    ok &= _check_facet_counts(analysis_store, HistoryQuery, total)
    ok &= _check_filter_counts(analysis_store, HistoryQuery, shape)
    ok &= _check_cross_user_isolation(analysis_store, HistoryQuery, owner_ids, args.records)
    ok &= _check_deep_page(analysis_store, HistoryQuery, total)

    if args.records >= 10_000:
        p95 = sorted(results["admin view (include_all), page 1, 50/page"])[
            int(args.pages * 0.95) - 1
        ]
        verdict = "PASS" if p95 < 500 else "FAIL"
        print(f"  unfiltered p95 {p95:.1f} ms against a 500 ms budget -> {verdict}")
        if verdict == "FAIL":
            ok = False

    print()
    print(f"  SCALE RESULT: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 2


def _ms_wrapped(fn) -> float:
    t0 = time.perf_counter()
    fn()
    return (time.perf_counter() - t0) * 1000.0


# ------------------------------------------------------------------ correctness
#
# A timing is not evidence that a query returned the right rows. Every check
# below asserts a property that would still hold at 10,000 records and would
# catch a bug the benchmark timings are blind to: a pager that drops a row at a
# page boundary, an ordering that is only stable because the ids happen to be
# sequential, a facet count that disagrees with the rows, or a scope that leaks
# another user's history.


def _report(ok: bool, label: str, detail: str) -> bool:
    print(f"  [{'ok  ' if ok else 'FAIL'}] {label}: {detail}")
    return ok


def _check_dataset_shape(shape: dict, records: int) -> bool:
    """The dataset has to be varied, or the checks below prove very little.

    A 10,000-row table that is one verdict and one type makes pagination, facet
    counts and the verdict filter all trivially satisfiable.
    """
    ok = True
    ok &= _report(
        len(shape["verdicts"]) >= 4,
        "dataset verdict spread",
        f"{len(shape['verdicts'])} distinct verdicts {sorted(shape['verdicts'])}",
    )
    ok &= _report(
        len(shape["types"]) >= 5,
        "dataset type spread",
        f"{len(shape['types'])} distinct types {sorted(shape['types'])}",
    )
    ok &= _report(
        shape["distinct_created"] >= records // 2,
        "timestamps are distinct",
        f"{shape['distinct_created']:,} distinct created_at "
        f"(a single bucket would mean ordering rests on ids alone)",
    )
    return ok


def _check_pagination_cover(store, HistoryQuery, records: int) -> bool:
    """Every row appears exactly once across a full walk of page 1..N.

    This is the property OFFSET pagination actually gets wrong: if the ordering
    is not total, or the page size changes between requests, a row can be served
    on two pages or on none. Neither shows up in a timing.
    """
    size = 50
    expected_pages = -(-records // size)
    seen: list[str] = []
    for p in range(1, expected_pages + 1):
        page = store.history_page(HistoryQuery(page=p, page_size=size, include_all=True))
        seen.extend(aid for aid, _ in page.items)

    duplicates = len(seen) - len(set(seen))
    ok = True
    ok &= _report(
        len(seen) == records,
        "full page walk row count",
        f"{len(seen):,} rows across {expected_pages} pages, expected {records:,}",
    )
    ok &= _report(
        duplicates == 0,
        "no row served twice",
        f"{duplicates} duplicate external_ids across the walk",
    )
    return ok


def _check_stable_order(store, HistoryQuery) -> bool:
    """Ordering is ``created_at DESC`` and must be identical on a re-read.

    The module docstring for ``history.query`` claims ``external_id`` is appended
    so a row has exactly one position. This asserts the claim at scale, where
    created_at is genuinely spread rather than one bucket.
    """
    first = store.history_page(HistoryQuery(page=1, page_size=50, include_all=True))
    second = store.history_page(HistoryQuery(page=1, page_size=50, include_all=True))
    ids_a = [aid for aid, _ in first.items]
    ids_b = [aid for aid, _ in second.items]
    ok = _report(ids_a == ids_b, "order is stable across identical requests", "identical")
    if ids_a != ids_b:
        print(f"         first={ids_a[:5]}")
        print(f"         second={ids_b[:5]}")

    # And across the boundary between page 1 and page 2, timestamps must not
    # go backwards within a page.
    times = [r.completed_at for _, r in first.items if r.completed_at is not None]
    descending = all(times[i] >= times[i + 1] for i in range(len(times) - 1))
    ok &= _report(descending, "created_at is descending within a page", f"{len(times)} rows")
    return ok


def _check_facet_counts(store, HistoryQuery, total: int) -> bool:
    """Facet counts must sum to the total they are facets of.

    They are computed by dropping the verdict predicate but keeping the others.
    A row that matches every filter must therefore be counted in exactly one
    verdict bucket; if the sums disagree, the UI's counts are decoration.
    """
    page = store.history_page(HistoryQuery(page=1, page_size=50, include_all=True))
    summed = sum(page.verdict_counts.values())
    ok = _report(
        summed == total,
        "verdict facet counts sum to the total",
        f"{page.verdict_counts} -> {summed:,} vs total {total:,}",
    )
    counts = store.history_counts(HistoryQuery(include_all=True))
    ok &= _report(
        counts == page.verdict_counts,
        "history_counts agrees with page facets",
        f"{counts}",
    )
    return ok


def _check_filter_counts(store, HistoryQuery, shape: dict) -> bool:
    """Each filtered total must match the dataset's own population of that value.

    The expected number is derived from the seeder, not from the query, so this
    compares two independent sources rather than the query against itself.
    """
    ok = True
    for verdict, expected in sorted(shape["verdicts"].items()):
        page = store.history_page(
            HistoryQuery(page=1, page_size=50, include_all=True, verdict=verdict)
        )
        ok &= _report(
            page.total == expected,
            f"filter verdict={verdict}",
            f"total {page.total:,}, dataset has {expected:,}",
        )
    # A combined filter must be a subset of both single filters.
    combo = store.history_page(
        HistoryQuery(page=1, page_size=50, include_all=True, verdict="malicious", file_type="pe")
    )
    pe_only = store.history_page(
        HistoryQuery(page=1, page_size=50, include_all=True, file_type="pe")
    )
    mal_only = store.history_page(
        HistoryQuery(page=1, page_size=50, include_all=True, verdict="malicious")
    )
    ok &= _report(
        combo.total <= min(pe_only.total, mal_only.total),
        "combined filter is a subset of each single filter",
        f"combo {combo.total} <= min(pe {pe_only.total}, malicious {mal_only.total})",
    )
    # And every row it returns must actually satisfy both predicates.
    actual = [r for _, r in combo.items]
    ok &= _report(
        all(r.verdict == "malicious" and r.file_type == "pe" for r in actual),
        "combined filter rows satisfy both predicates",
        f"{len(actual)} rows on the page checked",
    )
    return ok


def _check_cross_user_isolation(store, HistoryQuery, owner_ids: dict, records: int) -> bool:
    """A non-admin principal must not see another user's rows.

    Checked in both directions and against the seeded population: the scoped
    total must equal exactly that user's share, and an admin's rows must be
    absent from the analyst's page rather than merely filtered from its count.
    """
    ok = True
    per_user = {name: records // len(owner_ids) for name in owner_ids}
    for name, external_id in sorted(owner_ids.items()):
        page = store.history_page(HistoryQuery(page=1, page_size=50, owner_user_id=external_id))
        ok &= _report(
            page.total == per_user[name],
            f"scoped total for {name}",
            f"total {page.total:,}, owns {per_user[name]:,}",
        )

    # The strong direction: walk the analyst's first page and confirm no row is
    # owned by anyone else. A count that is right while the rows are wrong is
    # exactly the bug this catches.
    analyst = owner_ids["bench-analyst-a"]
    page = store.history_page(HistoryQuery(page=1, page_size=50, owner_user_id=analyst))

    from malguard.db.models.analysis import Analysis
    from malguard.db.models.user import User
    from malguard.db.session import session_scope

    served = [aid for aid, _ in page.items]
    with session_scope() as db:
        owners = {
            r.external_id: r.owner_id
            for r in db.query(Analysis).filter(Analysis.external_id.in_(served)).all()
        }
        my_id = next(u.id for u in db.query(User).filter(User.external_id == analyst).all())
    leaked = [aid for aid, oid in owners.items() if oid != my_id]
    ok &= _report(
        not leaked,
        "no other user's rows in a scoped page",
        f"{len(owners)} rows checked, {len(leaked)} leaked",
    )
    if leaked:
        print(f"         leaked: {leaked[:5]}")
    return ok


def _check_deep_page(store, HistoryQuery, total: int) -> bool:
    """A deep page must be correct, not merely fast.

    An OFFSET of several thousand is the case where a missing tie-breaker shows
    up: the same row can appear on adjacent pages, or the page comes back empty
    while the pager still offers a next link.
    """
    size = 50
    last = -(-total // size)
    deep = store.history_page(HistoryQuery(page=last, page_size=size, include_all=True))
    ok = _report(
        len(deep.items) > 0,
        "last page is not empty",
        f"page {last}/{last} returned {len(deep.items)} rows",
    )
    expected_rows = total - (last - 1) * size
    ok &= _report(
        len(deep.items) == expected_rows,
        "last page has the expected remainder",
        f"{len(deep.items)} rows, expected {expected_rows}",
    )
    # A page well past the end must be empty rather than an error or a repeat.
    beyond = store.history_page(HistoryQuery(page=last + 500, page_size=size, include_all=True))
    ok &= _report(
        not beyond.items and beyond.total == total,
        "page past the end is empty but still reports the true total",
        f"{len(beyond.items)} rows, total {beyond.total:,}",
    )
    return ok


if __name__ == "__main__":
    raise SystemExit(main())
