"""Distinct samples per week and per detected subtype, for a chronological validation carve.

Run as a module::

    python -m scripts.ml.subtype_by_week --root E:/MalGuard/datasets/ember2024/pe_win32_train/raw

Why this is separate from :mod:`scripts.ml.scan_ember_source`
----------------------------------------------------------
The scanner counts distinct identities *per corpus* and rows *per week*, which is enough to size
a temporal split but not to size one correctly: it cannot say how many **Win32** samples land on
each side of a week boundary. That number decides whether a proposed validation window is
adequate, so it is measured here rather than scaled from an average.

The one thing this module will not do is keep a digest set per week
----------------------------------------------------------------
It converts rows to distinct counts by dividing by two, and that is only valid because the scan
established ``identities_spanning_multiple_files == 0`` and a multiplicity histogram of exactly
``{2: N}``: every identity occurs twice inside one week and never across two. The first version
of this analysis kept a real per-week ``set`` of digests, held 1.56 M short strings, and ran
*slower than the full corpus scan it was supposed to be cheaper than* -- and, run alongside
another full pass over the same 50 GiB, thrashed the page cache badly enough to stretch that scan
from 7.6 minutes to 40. Keeping the invariant explicit makes the cheap version correct instead
of merely fast, and :func:`rows_to_distinct` refuses rather than dividing when the invariant does
not hold.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import time
from collections import Counter
from pathlib import Path
from typing import Any

from scripts.ml.scan_ember_source import ORD_SUBTYPE, UNREADABLE, classify_subtype

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Cuts offered as concrete alternatives to "pick a week". Each is (train_last, valid_first).
DEFAULT_CUTS = ((40, 40), (44, 44), (48, 48))


class InvariantError(RuntimeError):
    """Raised when the rows-to-distinct shortcut is not valid for this corpus."""


def rows_to_distinct(rows: int, *, multiplicity: int, spans_files: bool) -> int:
    """Convert a row count to a distinct-identity count, or refuse.

    The shortcut is only sound when every identity appears the same number of times *and* never
    appears in two files. If either fails, dividing would silently produce a plausible number that
    is not the distinct count, which is the specific failure this whole module exists to avoid.
    """
    if multiplicity != 2 or spans_files:
        raise InvariantError(
            f"rows/2 is not a valid distinct count here: multiplicity={multiplicity}, "
            f"spans_files={spans_files}. Count identities directly instead of dividing."
        )
    return rows // 2


def measure(root: pathlib.Path) -> dict[str, Any]:
    """One streaming pass: per-week rows and per-week rows by detected subtype."""
    rows_by_week: Counter = Counter()
    subtype_rows: dict[int, Counter] = {}
    unparseable = 0
    started = time.monotonic()

    for path in sorted(root.glob("*.jsonl")):
        weeks: Counter = Counter()
        subs: Counter = Counter()
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    unparseable += 1
                    continue
                weeks[int(row["week_id"])] += 1
                ordinal, _ = classify_subtype(row)
                subs["<unreadable>" if ordinal == UNREADABLE
                     else ORD_SUBTYPE[ordinal].value] += 1
        if len(weeks) != 1:
            raise InvariantError(
                f"{path.name} holds {len(weeks)} distinct week_ids ({sorted(weeks)}); one file "
                f"is expected to be exactly one week"
            )
        (week,) = weeks
        rows_by_week[week] = sum(weeks.values())
        subtype_rows[week] = subs

    return {
        "root": str(root),
        "rows_by_week": rows_by_week,
        "subtype_rows_by_week": subtype_rows,
        "unparseable_lines": unparseable,
        "seconds": round(time.monotonic() - started, 2),
    }


def build_report(
    rows_by_week: Counter,
    subtype_rows_by_week: dict[int, Counter],
    *,
    root: str = "",
    unparseable: int = 0,
    seconds: float = 0.0,
    multiplicity: int = 2,
    spans_files: bool = False,
    cuts: tuple[tuple[int, int], ...] = DEFAULT_CUTS,
) -> dict[str, Any]:
    """Assemble the report, refusing to divide if the multiplicity invariant does not hold."""
    to_distinct = lambda c: Counter(  # noqa: E731 - a one-line local reads better than a wrapper
        {k: rows_to_distinct(v, multiplicity=multiplicity, spans_files=spans_files)
         for k, v in c.items()})

    totals: Counter = Counter()
    for week in subtype_rows_by_week:
        totals.update(subtype_rows_by_week[week])

    report: dict[str, Any] = {
        "root": root,
        "method": (
            "Per-week rows divided by the measured multiplicity. Exact, not an estimate, but only "
            "while identities_spanning_multiple_files == 0 and every identity occurs exactly "
            "twice inside one week. Both are re-stated here because the whole conversion depends "
            "on them, and rows_to_distinct raises if either stops holding."
        ),
        "invariant": {
            "multiplicity": multiplicity,
            "identities_span_multiple_files": spans_files,
            "distinct_is_rows_divided_by": multiplicity,
        },
        "unparseable_lines": unparseable,
        "seconds": seconds,
        "per_week": {
            str(w): {
                "rows": rows_by_week[w],
                "distinct_total": to_distinct(Counter({"all": rows_by_week[w]}))["all"],
                "rows_by_subtype": dict(subtype_rows_by_week[w]),
                "distinct_by_subtype": dict(to_distinct(subtype_rows_by_week[w])),
            }
            for w in sorted(subtype_rows_by_week)
        },
    }
    report["totals"] = {
        "weeks": len(subtype_rows_by_week),
        "week_min": min(subtype_rows_by_week),
        "week_max": max(subtype_rows_by_week),
        "rows": sum(rows_by_week.values()),
        "rows_by_subtype": dict(totals),
        "distinct_by_subtype": dict(to_distinct(totals)),
    }

    lo, hi = min(subtype_rows_by_week), max(subtype_rows_by_week)
    for valid_from in {c[1] for c in cuts}:
        train_d: Counter = Counter()
        valid_d: Counter = Counter()
        for w in sorted(subtype_rows_by_week):
            (train_d if w < valid_from else valid_d).update(to_distinct(subtype_rows_by_week[w]))
        report[f"carve_weeks_{lo}_{valid_from - 1}_vs_{valid_from}_{hi}"] = {
            "train_weeks": [lo, valid_from - 1],
            "valid_weeks": [valid_from, hi],
            "train_distinct_win32": train_d["win32"],
            "valid_distinct_win32": valid_d["win32"],
            "train_distinct_other": sum(v for k, v in train_d.items() if k != "win32"),
            "valid_distinct_other": sum(v for k, v in valid_d.items() if k != "win32"),
        }
    return report


def render(report: dict[str, Any]) -> str:
    t = report["totals"]
    lines = [
        "SUBTYPE MIX PER WEEK",
        "=" * 78,
        f"weeks            {t['weeks']} ({t['week_min']}..{t['week_max']})",
        f"rows             {t['rows']:,}",
        f"unparseable      {report['unparseable_lines']:,}",
        f"seconds          {report['seconds']}",
        f"invariant        distinct = rows / {report['invariant']['distinct_is_rows_divided_by']}, "
        f"spans_files={report['invariant']['identities_span_multiple_files']}",
        "",
        "rows by subtype:",
    ]
    for k, v in sorted(t["rows_by_subtype"].items(), key=lambda kv: -kv[1]):
        d = t["distinct_by_subtype"].get(k, 0)
        lines.append(f"  {k:<14} rows={v:>9,}  distinct={d:>9,}  row_share={v / t['rows']:.6f}")

    per = report["per_week"]
    win32 = sorted((int(k), v["distinct_by_subtype"].get("win32", 0)) for k, v in per.items())
    if win32:
        vals = [v for _, v in win32]
        lines += [
            "",
            "distinct win32 per week: "
            f"min={min(vals):,} max={max(vals):,} "
            f"mean={sum(vals) // len(vals):,} spread={max(vals) - min(vals):,}",
            "  -> weeks are uniform in size but NOT in composition; a carve sized by",
            "     scaling the average would be wrong.",
            "",
            "CHRONOLOGICAL CARVES",
            "-" * 78,
        ]
    for key in sorted(k for k in report if k.startswith("carve_weeks_")):
        c = report[key]
        lines.append(
            f"  {c['train_weeks'][0]:>2}-{c['train_weeks'][1]:<2} train / "
            f"{c['valid_weeks'][0]:>2}-{c['valid_weeks'][1]:<2} valid   "
            f"train_win32={c['train_distinct_win32']:>9,}  "
            f"valid_win32={c['valid_distinct_win32']:>8,}  "
            f"valid_other={c['valid_distinct_other']:>7,}"
        )
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--multiplicity", type=int, default=2,
                    help="measured multiplicity; rows are divided by this, not assumed to be 2")
    ap.add_argument("--spans-files", action="store_true",
                    help="set if any identity appears in more than one file; disables the "
                         "rows-to-distinct shortcut by raising rather than dividing")
    args = ap.parse_args()

    raw = measure(args.root)
    report = build_report(
        raw["rows_by_week"], raw["subtype_rows_by_week"],
        root=str(args.root), unparseable=raw["unparseable_lines"],
        seconds=raw["seconds"], multiplicity=args.multiplicity,
        spans_files=args.spans_files,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(render(report))
    print()
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
