"""Build the PE subtype inventory from extracted PE metadata, not from filenames.

The brief this answers is "which PE subtypes does MalGuard actually have, and
which of them does it actually train on". The naive answer -- read the subtype
token out of the EMBER2024 filename -- is wrong here, and the script proves it
wrong rather than asserting it:

* every ``*_challenge_malicious.jsonl`` file has **no subtype token at all**, so
  the challenge set labels itself 100% ``unknown``. The challenge set is 73.8%
  Win32/malformed and 13.3% .NET; a filename-derived inventory reports one
  meaningless bucket and hides both facts;
* the train files say ``Dot_Net`` and ``Win64``, and the 373-column schema-1.2.0
  corpus disagrees on some rows -- including a handful of genuinely 32-bit
  machine images filed under ``Win64``. Those are real corpus defects.

So the inventory here is derived from the *features* via the production
:func:`malguard.ml.pe_subtypes.detect_pe_subtype`, and the filename label is kept
only as a column to disagree with. Two derived labels for the same row is a
finding, not a nuisance, so both are reported.

Requires a **schema-1.2.0** corpus. The v1.0.0 contract encodes ``machine`` as an
opaque ``stable_string_key`` that carries no machine width, so width detection on
it classifies every native image as ``unknown`` -- a confident, total, wrong
answer. The script refuses rather than emitting it.

    python -m scripts.ml.subtype_inventory \\
        --cache experiments/exp-002-pe-dotnet-win64/cache \\
        --cache-key e412ee4ac6809f43 \\
        --json experiments/exp-002-pe-dotnet-win64/subtype-inventory.json
"""

from __future__ import annotations

import argparse
import collections
import datetime
import json
from pathlib import Path
from typing import Any

import numpy as np

from malguard.ml.pe_subtypes import CLR_HEADER_FEATURE, PESubtype, detect_pe_subtype
from malguard.ml.training.preparation import _SPLIT_NAMES
from malguard.ml.training.selection import SplitBundle, make_temporal_split

from scripts.ml.score_incumbent import (
    _DedupeView,
    _load_corpus_cache,
    _rebuild_split,
    _subtypes,
)

#: The canonical machine feature. Its *value* differs between contracts -- an
#: opaque hash under 1.0.0, the canonical PE constant under 1.2.0 -- but the name
#: is stable, which is the only reason this can be written once.
MACHINE_FEATURE = "machine"


def detect_subtypes(
    X: np.ndarray, feature_names: list[str], rows: np.ndarray
) -> np.ndarray:
    """Feature-detected subtype for ``rows``, as a fixed-width bytes array.

    Calls the production detector per row rather than re-deriving the rule, so an
    inventory cannot drift from the gate that would actually refuse a prediction
    at inference time.
    """
    for needed in (MACHINE_FEATURE, CLR_HEADER_FEATURE):
        if needed not in feature_names:
            raise SystemExit(
                f"corpus has no {needed!r} column, so the subtype cannot be "
                f"derived from PE metadata. Columns present: {feature_names[:6]}..."
            )
    i_machine = feature_names.index(MACHINE_FEATURE)
    i_clr = feature_names.index(CLR_HEADER_FEATURE)

    # Read the two columns once, as a contiguous block. Row-major selection of a
    # memmap is a strided read per row otherwise; this is the same data at the
    # same cost and a fraction of the I/O.
    machine = np.asarray(X[rows, i_machine], dtype=np.float64)
    clr = np.asarray(X[rows, i_clr], dtype=np.float64)

    out = np.empty(rows.size, dtype="S16")
    for i in range(rows.size):
        out[i] = detect_pe_subtype(
            {MACHINE_FEATURE: machine[i], CLR_HEADER_FEATURE: clr[i]}
        ).subtype.value.encode()
    return out


def _week(monday_ordinal: int) -> str:
    return datetime.date.fromordinal(int(monday_ordinal)).isoformat()


def _describe(
    row_index: np.ndarray,
    *,
    ids: np.ndarray,
    y: np.ndarray,
    weeks: np.ndarray,
) -> dict[str, Any]:
    """Volume and class distribution for the rows at ``row_index``.

    ``row_index`` is an array of physical row indices, **not** a boolean mask. That
    distinction is load-bearing: ``row_index.sum()`` is the sum of row *offsets*,
    so calling this on an index array while summing it yields a number in the
    hundreds of millions for a corpus with fewer than two million rows. Every count
    below is a count of rows, never a sum of indices.

    Both row counts are reported because they answer different questions. Physical
    rows are what the corpus contains; distinct samples are how many independent
    things were observed. With a duplication rate near 50% they differ by 2x, and
    only the second one is evidence.
    """
    n = int(row_index.size)
    if n == 0:
        return {
            "present": False,
            "physical_rows": 0,
            "distinct_samples": 0,
            "benign": 0,
            "malicious": 0,
            "benign_share": None,
            "weeks": 0,
            "first_week": None,
            "last_week": None,
        }
    yy = y[row_index]
    w = np.unique(weeks[row_index])
    return {
        "present": True,
        "physical_rows": n,
        "distinct_samples": int(np.unique(ids[row_index]).size),
        "benign": int((yy == 0).sum()),
        "malicious": int((yy == 1).sum()),
        "benign_share": round(float((yy == 0).mean()), 6),
        "weeks": int(w.size),
        "first_week": _week(int(w[0])),
        "last_week": _week(int(w[-1])),
    }


def build_report(
    cache: Path,
    cache_key: str,
    *,
    validation_fraction: float,
) -> dict[str, Any]:
    corpus = _load_corpus_cache(cache, cache_key)
    names = list(corpus["feature_names"])
    schema_version = corpus["meta"].get("schema_version")
    if not str(schema_version).startswith("1.2"):
        raise SystemExit(
            f"cache key {cache_key} is schema {schema_version}, not 1.2.x. "
            "`machine` under the v1.0.0 contract is an opaque stable_string_key "
            "with no machine width in it, so width-based subtype detection on this "
            "corpus would classify every native image as 'unknown' -- a total and "
            "confidently wrong answer. Point --cache-key at the 373-column "
            "schema-1.2.0 PE corpus."
        )

    n = int(corpus["y"].size)
    all_rows = np.arange(n)
    ids = _subtypes(corpus["ids"])
    y = corpus["y"]
    weeks = corpus["weeks"]
    codes = corpus["codes"]
    filename_labels = _subtypes(corpus["subtypes"])

    detected = detect_subtypes(corpus["X"], names, all_rows)

    # --- filename label vs feature-detected label -----------------------------
    # Not a debugging aid. This table is the evidence that the filename token is
    # not a reliable subtype claim, which is what licenses every subtype number
    # in this report to come from the features instead.
    disagreements: dict[str, dict[str, int]] = {}
    pairs = collections.Counter(
        (f.decode(), d.decode()) for f, d in zip(filename_labels.tolist(), detected.tolist())
    )
    for (f_label, d_label), count in sorted(pairs.items()):
        disagreements.setdefault(f_label, {})[d_label] = count
    disagreeing_rows = sum(
        c for (f_label, d_label), c in pairs.items() if f_label != d_label
    )

    # --- model-level splits ---------------------------------------------------
    bundle: SplitBundle
    bundle, kept, dedup_audit = _rebuild_split(
        corpus, validation_fraction=validation_fraction, challenge_fraction=0.1
    )
    # Index spaces, because conflating them is how a count silently describes the
    # wrong rows:
    #
    #   physical space -- the cache as written: every row of every source file,
    #                     duplicates included. Size ``n``. ``detected`` lives here.
    #   kept space     -- ``kept``, one index per row surviving de-duplication.
    #                     Every ``SplitBundle`` mask is *physical* space restricted
    #                     to ``kept``, so bundle masks and ``detected`` are directly
    #                     comparable while corpus-wide counts must be filtered.
    #
    # So: a subtype's corpus-wide counts come from ``kept`` filtered by subtype; a
    # subtype's per-split counts come from the bundle mask filtered by subtype. The
    # two are intersected, not concatenated, so no row is counted twice.
    kept_mask = np.zeros(n, dtype=bool)
    kept_mask[kept] = True

    # Multiplicity of each kept row in physical space, so "how many physical rows
    # does this distinct sample account for" is answerable.
    _, physical_inverse, physical_counts = np.unique(
        ids, return_inverse=True, return_counts=True
    )
    kept_multiplicity = physical_counts[physical_inverse[kept]]

    def kept_of_subtype(label: bytes) -> np.ndarray:
        """Physical indices of surviving rows whose subtype is ``label``."""
        return kept[detected[kept] == label]

    split_index = {
        "train": bundle.train,
        "validation": bundle.validation,
        "test": bundle.test,
        "challenge": bundle.challenge,
    }

    subtypes = [s.value for s in PESubtype]
    inventory: dict[str, Any] = {}
    for sub in subtypes:
        label = sub.encode()
        sub_kept = kept_of_subtype(label)
        entry: dict[str, Any] = {
            "subtype": sub,
            "corpus": _describe(sub_kept, ids=ids, y=y, weeks=weeks),
            "splits": {
                name: _describe(rows[detected[rows] == label], ids=ids, y=y, weeks=weeks)
                for name, rows in split_index.items()
            },
            "filename_labels_for_these_rows": {
                f.decode(): int(c)
                for f, c in collections.Counter(
                    filename_labels[sub_kept].tolist()
                ).items()
            },
            # Physical rows behind each distinct sample. Two copies of one binary
            # is one observation, so a subtype whose "50,000 samples" are 25,000
            # binaries each seen twice is half as evidenced as it looks.
            "physical_rows_behind_these_samples": int(kept_multiplicity[
                np.searchsorted(kept, sub_kept)
            ].sum()),
            "samples_drawn_from_a_duplicated_group": int(
                (kept_multiplicity[np.searchsorted(kept, sub_kept)] > 1).sum()
            ),
        }
        # Training presence is the number that decides whether the subtype can be
        # claimed. The threshold below is a *stated policy*, not a statistic: the
        # point is that the claim is refused by a rule a reader can check, rather
        # than by judgement after seeing the numbers.
        train_distinct = entry["splits"]["train"]["distinct_samples"]
        entry["training_coverage"] = {
            "distinct_training_samples": train_distinct,
            "sufficient_for_claim": bool(train_distinct >= MIN_TRAINING_SAMPLES),
            "policy": (
                f"a subtype is claimable only with >= {MIN_TRAINING_SAMPLES} "
                "distinct training samples; below that the model has not seen the "
                "subtype in training and its score there measures extrapolation, "
                "not capability"
            ),
        }
        inventory[sub] = entry

    report: dict[str, Any] = {
        "corpus": {
            "cache": str(cache),
            "cache_key": cache_key,
            "schema_id": corpus["meta"].get("schema_id"),
            "schema_version": schema_version,
            "n_features": len(names),
            "physical_rows": n,
            "distinct_samples": int(np.unique(ids).size),
            "rows_kept_after_dedup": int(kept.size),
            "dedup": dedup_audit.to_dict().get("volume"),
            "split_sizes": bundle.sizes(),
            "split_strategy": "temporal (earlier weeks train, later weeks test)",
            "subtype_source": (
                "extracted PE metadata via production detect_pe_subtype, applied "
                "to every row; filename tokens are reported only for comparison"
            ),
        },
        "policy": {
            "min_distinct_training_samples": MIN_TRAINING_SAMPLES,
        },
        "filename_label_vs_detected": {
            "counts": disagreements,
            "rows_where_they_disagree": disagreeing_rows,
            "disagreement_fraction": round(disagreeing_rows / n, 6),
        },
        "inventory": inventory,
    }
    return report


#: Subtypes at or above this many *distinct* training samples are the ones whose
#: behaviour can be read off training rather than inferred from extrapolation.
#: Deliberately a round, low number, and deliberately public: the claim boundary
#: should be a rule someone can check, not a judgement made after seeing results.
MIN_TRAINING_SAMPLES = 1000


def render(report: dict[str, Any]) -> None:
    c = report["corpus"]
    print("=" * 100)
    print(f"PE SUBTYPE INVENTORY   cache_key={c['cache_key']}")
    print(f"schema {c['schema_id']} ({c['schema_version']}), {c['n_features']} features")
    print(f"{c['physical_rows']:,} physical rows -> {c['rows_kept_after_dedup']:,} after "
          f"de-duplication ({c['distinct_samples']:,} distinct samples overall)")
    print(f"splits {c['split_sizes']}  ({c['split_strategy']})")
    print("=" * 100)

    print("\nWHERE EACH SUBTYPE COMES FROM -- features, not filenames")
    print(f"  {'subtype':<9} {'rows':>10} {'distinct':>10} {'benign':>9} {'malicious':>10} "
          f"{'benign%':>8}  weeks")
    for sub, e in report["inventory"].items():
        d = e["corpus"]
        share = "  n/a" if d["benign_share"] is None else f"{d['benign_share']:8.4f}"
        print(f"  {sub:<9} {d['physical_rows']:>10,} {d['distinct_samples']:>10,} "
              f"{d['benign']:>9,} {d['malicious']:>10,} {share}  "
              f"{d['weeks']} ({d['first_week']} .. {d['last_week']})")

    print("\nPRESENCE BY SPLIT  (distinct samples)")
    header = f"  {'subtype':<9} {'train':>10} {'valid':>10} {'test':>10} {'challenge':>11}" \
             f"  {'claimable':>10}"
    print(header)
    for sub, e in report["inventory"].items():
        s = e["splits"]
        print(f"  {sub:<9} {s['train']['distinct_samples']:>10,} "
              f"{s['validation']['distinct_samples']:>10,} "
              f"{s['test']['distinct_samples']:>10,} "
              f"{s['challenge']['distinct_samples']:>11,}  "
              f"{('yes' if e['training_coverage']['sufficient_for_claim'] else 'NO'):>10}")

    print(f"\n  claimable = >= {report['policy']['min_distinct_training_samples']:,} "
          f"distinct training samples")

    print("\nTRAINING COVERAGE DETAIL")
    for sub, e in report["inventory"].items():
        tc = e["training_coverage"]
        print(f"  {sub:<9} distinct={tc['distinct_training_samples']:>8,}  "
              f"physical rows behind them={e['physical_rows_behind_these_samples']:>8,}  "
              f"from a duplicated group="
              f"{e['samples_drawn_from_a_duplicated_group']:>6,}  "
              f"verdict={'claimable' if tc['sufficient_for_claim'] else 'NOT CLAIMABLE'}")

    fd = report["filename_label_vs_detected"]
    print("\nFILENAME TOKEN vs DETECTED SUBTYPE  (why filenames are not used)")
    print(f"  {'filename says':<16} {'-> detected':<14} {'rows':>12}")
    for f_label, targets in fd["counts"].items():
        for d_label, count in targets.items():
            mark = "   <-- disagrees" if f_label != d_label else ""
            print(f"  {f_label:<16} {'-> ' + d_label:<14} {count:>12,}{mark}")
    print(f"  rows where they disagree: {fd['rows_where_they_disagree']:,} "
          f"({fd['disagreement_fraction']:.2%})")
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--cache-key", default="e412ee4ac6809f43",
                        help="the 373-column schema-1.2.0 PE corpus. This is not "
                             "optional: subtype detection needs canonical machine "
                             "codes, which only 1.2.x carries.")
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)

    report = build_report(
        args.cache, args.cache_key, validation_fraction=args.validation_fraction
    )
    render(report)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
