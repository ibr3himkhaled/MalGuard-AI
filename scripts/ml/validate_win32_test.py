"""Decide whether the EMBER2024 Win32 **test** corpus is suitable for evaluation.

Run as a module::

    python -m scripts.ml.validate_win32_test \\
        --raw datasets/ember2024/pe_win32_test/raw \\
        --json experiments/exp-002-pe-dotnet-win64/win32-test-validation.json

Why this exists
---------------
``Win32_train.zip`` was not fetched. Win32 is the least-covered subtype in the PE
corpus -- 4 distinct training samples and **zero benign Win32 examples** -- so
before anyone spends 12 GB and a training run on closing that gap, the questions
worth answering are cheap ones: does this corpus have the labels, the balance, the
temporal structure and the feature compatibility that an evaluation set needs?

Those questions are answered by inspection of the rows, not by assumption. In
particular the subtype is re-derived from the PE header inside each row and
compared against the ``file_type`` field the publisher supplies. A 100%-agreement
result would mean the field is redundant; disagreement would mean the field cannot
be trusted as a label, which is a finding in its own right.

What is deliberately *not* concluded
------------------------------------
A clean pass here means the corpus is suitable **for measurement**. It does not
make Win32 trainable, and it does not license a subtype support claim: this split
contains no training data, and the repository's claim policy requires distinct
*training* samples, not distinct evaluation samples. :class:`PESubtype.WIN32` stays
unsupported for ML prediction either way; what changes is that the reason becomes
"measured, and here is the number" instead of "never measured at all".
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

from malguard.ml.pe_constants import decode_pe_enum, machine_code
from malguard.ml.pe_subtypes import CLR_HEADER_FEATURE, PESubtype, detect_pe_subtype

REPO_ROOT = Path(__file__).resolve().parents[2]

#: ``2024-09-22_2024-09-28_Win32_test.jsonl``
FILENAME_RE = re.compile(
    r"^(?P<start>\d{4}-\d{2}-\d{2})_(?P<end>\d{4}-\d{2}-\d{2})"
    r"_(?P<declared>\w+?)_(?P<split>train|test)\.jsonl$"
)

#: The index of the CLR Runtime Header inside a PE's data directory table.
#: ``COM_DESCRIPTOR`` is directory entry 14 in the specification; EMBER's list is
#: zero-based and carries an extra leading entry, so the CLR header lands at 15.
#: This matches ``dd_15_size`` in the production feature contract.
CLR_DIRECTORY_INDEX = 15

#: ISO week boundaries are midnight-to-midnight, and EMBER assigns a sample to a
#: week by submission time. A file submitted a few hours before midnight on the
#: final day of week N and released in week N+1 lands just outside its own file's
#: window. One day of slack absorbs that boundary without hiding a real drift,
#: which would show up as weeks rather than hours.
WEEK_BOUNDARY_SLACK_DAYS = 1

#: A subtype slice needs at least this many benign rows before an FPR computed on
#: it means anything. Stated so it can be disagreed with.
MIN_BENIGN_PER_SUBTYPE = 1_000


def iter_rows(path: Path) -> Iterator[dict[str, Any]]:
    """Stream one row at a time. The split is 11 GB; it is never loaded."""
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield json.loads(line)


def dig(row: dict[str, Any], path: tuple[str, ...]) -> Any:
    node: Any = row
    for key in path:
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def machine_value(row: dict[str, Any]) -> float | None:
    """The COFF machine code as a number.

    EMBER stores this as the PE constant's *name*
    (``"IMAGE_FILE_MACHINE_I386"``), not as ``332``. Decoding through the same
    :data:`MACHINE_CODES` table the feature extractor uses is what makes the
    comparison against the detected subtype meaningful rather than a lookup in a
    different vocabulary.
    """
    raw = dig(row, ("header", "coff", "machine"))
    if raw is None:
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    return machine_code(str(raw))


def clr_header_size(row: dict[str, Any]) -> float | None:
    """The CLR Runtime Header size, read from data directory entry 15."""
    directories = row.get("datadirectories")
    if not isinstance(directories, list) or len(directories) <= CLR_DIRECTORY_INDEX:
        return None
    entry = directories[CLR_DIRECTORY_INDEX]
    if not isinstance(entry, dict):
        return None
    name = entry.get("name")
    # The index is the contract, but a COM_DESCRIPTOR label confirms the position
    # rather than assuming it. A mismatch means EMBER's table differs from the
    # feature contract and every CLR reading would be wrong.
    if name is not None and str(name).upper() != "COM_DESCRIPTOR":
        raise SystemExit(
            f"data directory {CLR_DIRECTORY_INDEX} is labelled {name!r}, not "
            "'COM_DESCRIPTOR'; dd_15_size would be read from the wrong entry"
        )
    return _as_float(entry.get("size"))


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def subtype_from_row(row: dict[str, Any]) -> tuple[PESubtype, list[str]]:
    """Feature-detected subtype, plus the reasons detection could not complete.

    Uses the production detector on values read straight out of the row's PE
    header, so a disagreement with the publisher's ``file_type`` field is a
    disagreement about the *data*, not about two implementations of the rule.
    """
    features: dict[str, Any] = {
        "machine": machine_value(row),
        CLR_HEADER_FEATURE: clr_header_size(row),
    }
    missing = [name for name, value in features.items() if value is None]
    if missing:
        return PESubtype.UNKNOWN, missing
    return detect_pe_subtype(features).subtype, []


def validate(raw: Path) -> dict[str, Any]:
    files = sorted(raw.glob("*.jsonl"))
    if not files:
        raise SystemExit(f"no .jsonl files under {raw}")

    labels: Counter[int] = Counter()
    subtypes: Counter[str] = Counter()
    declared_types: Counter[str] = Counter()
    machines: Counter[str] = Counter()
    disagreements: Counter[str] = Counter()
    incomplete: Counter[str] = Counter()
    seen_hashes: dict[str, int] = {}
    duplicates = 0
    duplicate_hashes: set[str] = set()
    weeks: Counter[int] = Counter()
    per_week: list[dict[str, Any]] = []
    filename_mismatches: list[str] = []
    per_detected: dict[str, dict[str, Any]] = {
        s.value: {"rows": 0, "benign": 0, "malicious": 0, "hashes": set()}
        for s in PESubtype
    }
    per_detected["<unreadable>"] = {
        "rows": 0, "benign": 0, "malicious": 0, "hashes": set()
    }
    derived = 0
    unreadable = 0
    total = 0

    for path in files:
        match = FILENAME_RE.match(path.name)
        if not match:
            filename_mismatches.append(path.name)
            continue
        if match.group("split") != "test":
            filename_mismatches.append(f"{path.name} (not a test split)")

        rows = benign = malformed = 0
        week_start = match.group("start")
        week_end = match.group("end")
        first_submission: list[int] = []

        for row in iter_rows(path):
            rows += 1
            total += 1
            label = row.get("label")
            labels[label] += 1
            if label == 0:
                benign += 1
            declared_types[str(row.get("file_type"))] += 1
            week = row.get("week_id")
            weeks[week] += 1

            digest = row.get("sha256")
            if isinstance(digest, str):
                seen_hashes[digest] = seen_hashes.get(digest, 0) + 1
                if seen_hashes[digest] == 2:
                    duplicates += 1
                    duplicate_hashes.add(digest)
            else:
                incomplete["row_without_sha256"] += 1

            submitted = row.get("first_submission_date")
            if isinstance(submitted, int):
                first_submission.append(submitted)

            machine_value_here = machine_value(row)
            name = (
                decode_pe_enum(machine_value_here)
                if machine_value_here is not None else None
            )
            machines[name if name else "<absent>"] += 1

            detected, missing = subtype_from_row(row)
            declared = str(row.get("file_type") or "").strip().lower()
            if missing:
                # A row whose PE header omits a field the detector needs was not
                # classified as anything -- it could not be classified. Counting it
                # as ``unknown`` would merge "the detector ran and recognised
                # nothing" with "the detector had nothing to read", and the
                # distinction is the same one ``detect_pe_subtype`` draws when it
                # refuses a null reading instead of filing it as native.
                incomplete[f"missing_{'_and_'.join(missing)}"] += 1
                unreadable += 1
            else:
                derived += 1
                subtypes[detected.value] += 1
                if declared and declared != detected.value:
                    disagreements[f"{declared or '<absent>'} -> {detected.value}"] += 1

            # Per-detected-subtype class balance and de-duplication. This is the
            # measurement that matters: a Win32 slice with no benign rows cannot
            # produce an FPR no matter how many rows it holds.
            slot = per_detected["<unreadable>" if missing else detected.value]
            slot["rows"] += 1
            if label == 0:
                slot["benign"] += 1
            else:
                slot["malicious"] += 1
            if isinstance(digest, str):
                slot["hashes"].add(digest)

        if first_submission:
            lo = dt.datetime.fromtimestamp(min(first_submission), dt.timezone.utc)
            hi = dt.datetime.fromtimestamp(max(first_submission), dt.timezone.utc)
            slack = dt.timedelta(days=WEEK_BOUNDARY_SLACK_DAYS)
            window_lo = dt.date.fromisoformat(week_start) - slack
            window_hi = dt.date.fromisoformat(week_end) + slack
            inside = lo.date() >= window_lo and hi.date() <= window_hi
            # Recorded so a reader can tell a one-sample boundary effect from a
            # week genuinely filed under the wrong name.
            spill = max(
                0,
                (window_lo - lo.date()).days,
                (hi.date() - window_hi).days,
            )
        else:
            lo = hi = None
            inside = False
            spill = None
        per_week.append({
            "file": path.name,
            "declared_window": f"{week_start}..{week_end}",
            "rows": rows,
            "benign": benign,
            "malicious": rows - benign,
            "first_submission_min": lo.isoformat() if lo else None,
            "first_submission_max": hi.isoformat() if hi else None,
            "window_matches_submissions": bool(inside),
            "days_outside_window": spill,
        })

    distinct = len(seen_hashes)
    label_total = sum(labels.values())
    malignant = label_total - labels[0]
    duplicate_share = duplicates / total if total else 0.0

    detected_report: dict[str, Any] = {}
    for name, slot in per_detected.items():
        if not slot["rows"]:
            continue
        n_distinct = len(slot["hashes"])
        detected_report[name] = {
            "rows": slot["rows"],
            "distinct_sha256": n_distinct,
            "duplicate_share": round(1.0 - n_distinct / slot["rows"], 6),
            "benign": slot["benign"],
            "malicious": slot["malicious"],
            "benign_share": round(slot["benign"] / slot["rows"], 6),
            "usable_for_fpr": slot["benign"] >= MIN_BENIGN_PER_SUBTYPE,
        }

    # ``derived`` was accumulated per row; it is cross-checked against the subtype
    # tallies here so the two cannot drift apart.
    assert derived == sum(subtypes.values()), (derived, dict(subtypes))
    assert derived + unreadable == total, (derived, unreadable, total)
    derivable_share = derived / total if total else 0.0

    # Three of these checks are properties of *this split being usable as an
    # evaluation set*; one is a property of the publisher's labels. They are kept
    # separate because only the last one is a claim about somebody else's data.
    checks = {
        # Usable as an evaluation set.
        "has_both_classes": bool(labels[0] and malignant),
        "has_a_usable_benign_majority_for_fpr": labels[0] >= MIN_BENIGN_PER_SUBTYPE,
        # EMBER2024 lists each sample twice across its archive structure: the
        # .NET and Win64 corpora in this repository show the same 1.99x. This is
        # a known property of the source, absorbed by the pipeline's de-duplication,
        # so it is checked against that rate rather than against zero.
        "duplicate_rate_matches_the_dotnet_win64_corpora": (
            abs(duplicate_share - 0.5) <= 0.05
        ),
        "every_file_is_a_named_test_week": not filename_mismatches,
        "submissions_fall_inside_declared_windows": all(
            w["window_matches_submissions"] for w in per_week
        ),
        # A handful of rows omit a field the detector needs. Reported, and allowed
        # for at a stated rate rather than demanded to be zero -- an absolute zero
        # would make this check fail on any real corpus and stop being read.
        "subtype_derivable_from_most_rows": derivable_share >= 0.99,
        # The only check that is a statement about the publisher's labels.
        "declared_file_type_agrees_with_pe_header": not disagreements,
    }

    return {
        "source": "https://huggingface.co/datasets/joyce8/EMBER2024",
        "revision": "3d23efef7c0f0b702c5024400cfff4c3744a3832",
        "split": "test",
        "raw": str(raw),
        "totals": {
            "rows": total,
            "distinct_sha256": distinct,
            "duplicate_rows": duplicates,
            "duplicate_share": duplicates / total if total else None,
            "benign": labels[0],
            "malicious": malignant,
            "benign_share": labels[0] / total if total else None,
        },
        "subtypes_from_pe_header": dict(subtypes),
        "subtypes_from_pe_header_detail": detected_report,
        "rows_classified": derived,
        "rows_unreadable": unreadable,
        "subtype_derivable_share": round(derivable_share, 6),
        "declared_file_types": dict(declared_types),
        "machine_codes": dict(machines),
        "declared_versus_detected_disagreements": dict(disagreements),
        "incompleteness": dict(incomplete),
        "filename_problems": filename_mismatches,
        "week_id_range": [min(weeks), max(weeks)] if weeks else None,
        "distinct_week_ids": len(weeks),
        "per_week": per_week,
        "checks": checks,
        "suitability": (
            "usable as a Win32 evaluation set once the rows whose PE headers "
            "disagree with the file_type field are excluded; see checks"
            if all(checks.values())
            else "NOT usable as a Win32-only set -- see checks"
        ),
        "what_this_does_not_establish": [
            "this split contains no training data, so Win32 remains untrainable "
            "from it and unsupported for ML prediction",
            "a clean measurement here does not satisfy the claim policy, which "
            "counts distinct *training* samples",
            f"the repository's PE training corpus still holds {PESubtype.WIN32.value} "
            "training samples measured in a single digit",
            "the publisher's 'Win32' file_type is a label, not a guarantee: rows "
            "detected as dotnet, win64 or unknown must be excluded from a Win32 "
            "slice before any measurement is taken from them",
        ],
    }


def render(report: dict[str, Any]) -> None:
    t = report["totals"]
    print("=" * 100)
    print("EMBER2024 Win32 TEST CORPUS -- SUITABILITY VALIDATION")
    print("=" * 100)
    print(f"  revision   {report['revision']}")
    print(f"  files      {len(report['per_week'])} weekly JSONL")
    print(f"  rows       {t['rows']:,}   distinct sha256 {t['distinct_sha256']:,}   "
          f"duplicate rows {t['duplicate_rows']:,} "
          f"({t['duplicate_share'] * 100:.3f}%)")
    print(f"  labels     benign {t['benign']:,}  malicious {t['malicious']:,}  "
          f"benign share {t['benign_share']:.4f}")
    print(f"  weeks      {report['distinct_week_ids']} distinct week_id values, "
          f"range {report['week_id_range']}")

    print("\n  SUBTYPE DERIVED FROM THE PE HEADER (not from file names)")
    for name, n in sorted(report["subtypes_from_pe_header"].items(), key=lambda kv: -kv[1]):
        detail = report["subtypes_from_pe_header_detail"][name]
        flag = "" if detail["usable_for_fpr"] else "   <-- too few benign rows for an FPR"
        print(f"    {name:<10} {n:>9,}  distinct {detail['distinct_sha256']:>9,}  "
              f"benign {detail['benign']:>8,}  mal {detail['malicious']:>8,}  "
              f"benign% {detail['benign_share']:.4f}{flag}")
    unreadable = report["subtypes_from_pe_header_detail"].get("<unreadable>")
    if unreadable and unreadable["rows"]:
        print(f"    {'<unreadable>':<10} {unreadable['rows']:>9,}  "
              f"(PE header omits a field the detector needs -- not classified)")
    print(f"    derivable from a PE header: {report['subtype_derivable_share'] * 100:.3f}% "
          f"of rows  ({report['rows_classified']:,} classified, "
          f"{report['rows_unreadable']:,} unreadable)")

    print("\n  PUBLISHER'S file_type FIELD")
    for name, n in sorted(report["declared_file_types"].items(), key=lambda kv: -kv[1]):
        print(f"    {name:<10} {n:>10,}")
    if report["declared_versus_detected_disagreements"]:
        print("\n  DISAGREEMENTS (declared -> detected)")
        for name, n in sorted(report["declared_versus_detected_disagreements"].items(),
                              key=lambda kv: -kv[1]):
            print(f"    {name:<28} {n:>10,}")
    else:
        print("\n  DISAGREEMENTS: none")

    if report["incompleteness"]:
        print("\n  INCOMPLETE ROWS")
        for name, n in sorted(report["incompleteness"].items(), key=lambda kv: -kv[1]):
            print(f"    {name:<40} {n:>10,}")

    print("\n  PER-WEEK")
    print(f"    {'file':<44} {'rows':>9} {'benign':>8} {'malicious':>10} "
          f"{'in window':>10} {'days out':>9}")
    for w in report["per_week"]:
        print(f"    {w['file']:<44} {w['rows']:>9,} {w['benign']:>8,} "
              f"{w['malicious']:>10,} "
              f"{str(w['window_matches_submissions']):>10} "
              f"{w['days_outside_window']:>9}")

    print("\n  MACHINE CODES")
    for name, n in sorted(report["machine_codes"].items(), key=lambda kv: -kv[1]):
        print(f"    {name:<28} {n:>10,}")

    print("\n  CHECKS")
    for name, ok in report["checks"].items():
        print(f"    [{'PASS' if ok else 'FAIL'}] {name}")

    print(f"\n  VERDICT: {report['suitability']}")
    print("\n  THIS DOES NOT ESTABLISH")
    for note in report["what_this_does_not_establish"]:
        print(f"    - {note}")
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--raw", type=Path,
                        default=REPO_ROOT / "datasets" / "ember2024" /
                        "pe_win32_test" / "raw")
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)

    report = validate(args.raw.resolve())
    render(report)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0 if all(report["checks"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())