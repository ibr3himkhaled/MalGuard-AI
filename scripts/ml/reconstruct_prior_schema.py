"""Rebuild the exact feature matrix a prior-schema model was fitted on, then prove it.

Why this exists
---------------
M12.1's model is the one whose challenge FNR is widely quoted as **0.08456**, and
the brief asks where that number comes from. It cannot be decomposed from M12.1's
own record: that run had no feature-based subtype detection, so its challenge block
is a single ``by_subtype: null`` bucket over all 6,315 rows. Decomposing it means
re-scoring the model, and re-scoring it needs the matrix it was fitted on.

Sprint 2 replaced schema 1.1.0 with 1.2.0. The column **names and order are
byte-identical** -- verified, not assumed -- but two column **values** differ:

===================  ==========================  ==========================
Feature              1.1.0                       1.2.0
===================  ==========================  ==========================
``machine``          ``stable_string_key(name)``  canonical ``uint16``
``subsystem``        ``stable_string_key(name)``  canonical ``uint16``
===================  ==========================  ==========================

1.1.0 already carried the repairs to defects 1 and 2, so ``timestamp``,
``size_of_headers``, ``size_of_image``, ``vc_0_size`` and ``vc_1_size`` are correct
in both and need no reconstruction. (``hist_std`` differs by <=3 ULP between two
formulations that are both correct; it is reported as an un-reconstructible
residual rather than silently ignored.)

So the whole matrix is recoverable by rewriting two columns -- for the subset of
rows being scored, not the corpus.

Self-verification
-----------------
The reconstruction is not trusted because it looks right. It is checked against a
number M12.1 published independently: scoring the rebuilt matrix must return
challenge FNR 0.08456 (TP 5,781 / FN 534) over the same 6,315 rows. A
reconstruction that reproduced its own target by construction would prove nothing,
so the target is read from M12.1's ``metrics.json``, not from this run.

A caveat that cannot be papered over: rows whose 1.2.0 ``machine`` sits in the
reserved band have no recoverable name, because the 1.2.0 encoding deliberately
made unknown enumerators irreversible. Those rows are counted and reported, and
the reconstruction refuses to report a verification if any of them are in scope.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np

from malguard.ml.pe_constants import MACHINE_CODES, SUBSYSTEM_CODES, RESERVED_BAND_START
from malguard.ml.universal_features import stable_string_key
from scripts.ml.score_incumbent import _load_corpus_cache, _rebuild_split, _subtypes

#: Columns whose 1.2.0 value cannot be inverted to the 1.1.0 value.
REENCODED: dict[str, dict[int, str]] = {
    "machine": {code: name for name, code in MACHINE_CODES.items()},
    "subsystem": {code: name for name, code in SUBSYSTEM_CODES.items()},
}


def reverse_table(column: str) -> dict[float, float]:
    """1.2.0 canonical value -> the 1.1.0 value the same file produced.

    Built from the specification tables rather than observed, so a code with no
    row in this corpus still has a defined 1.1.0 value.
    """
    table = REENCODED[column]
    return {float(code): stable_string_key(name) for code, name in table.items()}


def reconstruct_block(
    block: np.ndarray, names: list[str]
) -> tuple[np.ndarray, dict[str, Any]]:
    """Rewrite the re-encoded columns of a feature block into 1.1.0 semantics.

    Operates on an in-memory block of already-gathered rows, so the cost is
    proportional to the rows being scored rather than to the corpus.
    """
    out = block.copy()
    audit: dict[str, Any] = {}
    for column in REENCODED:
        i = names.index(column)
        table = reverse_table(column)
        observed = np.unique(out[:, i])
        unrecoverable = observed[observed >= RESERVED_BAND_START]
        if unrecoverable.size:
            raise SystemExit(
                f"{column}: {unrecoverable.size} distinct values sit in the reserved "
                f"band (>= {RESERVED_BAND_START}) and have no recoverable "
                "enumerator name, so the 1.1.0 value cannot be derived. Rows "
                "carrying one are unverifiable; refusing rather than guessing."
            )
        missing = [float(v) for v in observed if float(v) not in table]
        if missing:
            raise SystemExit(
                f"{column}: {len(missing)} observed canonical values are not in the "
                f"PE specification table, e.g. {missing[:5]}. The reverse encoding "
                "would be a guess."
            )
        out[:, i] = np.array([table[float(v)] for v in out[:, i]], dtype=np.float64)
        audit[column] = {
            "distinct_1_2_0_values": int(observed.size),
            "distinct_1_1_0_values": int(np.unique(out[:, i]).size),
            "examples": [
                {
                    "canonical": float(v),
                    "canonical_name": next(
                        (n for n, c in MACHINE_CODES.items() if c == int(v))
                        if column == "machine"
                        else (n for n, c in SUBSYSTEM_CODES.items() if c == int(v)),
                        None,
                    ),
                    "digest_1_1_0": table[float(v)],
                }
                for v in observed[:4]
            ],
        }
    return out, audit


def hybrid_block(
    corpus: dict[str, Any],
    legacy: dict[str, Any],
    rows: np.ndarray,
    names: list[str],
    *,
    override_from_pe: tuple[str, ...] = (),
) -> tuple[np.ndarray, dict[str, Any]]:
    """Rebuild the fitted matrix by taking every shared column from the legacy cache.

    The 231-column universal contract is an exact **prefix** of the 373-column PE
    contract (verified here, not assumed), so a model fitted on 373 columns whose
    first 231 came from the v1.0.0 extractor can be rebuilt by copying columns
    ``0..230`` from a cache that *was* produced by that extractor, and columns
    ``231..372`` from the PE cache.

    This is strictly more authoritative than inverting two columns by hand, because
    it uses the extractor's real output rather than a reconstruction of it. Which
    of the two is right is an empirical question -- answered by whether the
    result reproduces the recorded challenge confusion matrix -- which is why
    :func:`reconstruct_block` is kept and both are reported.

    ``override_from_pe`` names shared columns to take from the PE cache instead.
    It exists to *test* a hypothesis about a residual discrepancy: if a column's
    value is the only thing standing between a rebuild and an exact reproduction,
    naming it and seeing the figure change settles it.
    """
    legacy_names = list(legacy["feature_names"])
    if names[: len(legacy_names)] != legacy_names:
        raise SystemExit(
            "the 231-column contract is not a prefix of the 373-column contract, so "
            "the hybrid rebuild is not valid. Shared names: "
            f"{len(set(legacy_names) & set(names))}"
        )
    n_shared = len(legacy_names)
    out = np.empty((rows.size, len(names)), dtype=np.float64)
    out[:, :n_shared] = np.asarray(legacy["X"][rows, :n_shared], dtype=np.float64)
    out[:, n_shared:] = np.asarray(corpus["X"][rows, n_shared:], dtype=np.float64)
    overridden = []
    for column in override_from_pe:
        i = names.index(column)
        out[:, i] = np.asarray(corpus["X"][rows, i], dtype=np.float64)
        overridden.append(column)
    return out, {
        "method": "hybrid: shared columns copied from the legacy-extracted cache",
        "columns_from_legacy_cache": n_shared - len(overridden),
        "columns_from_pe_cache": len(names) - n_shared + len(overridden),
        "overridden_from_pe": overridden,
        "legacy_cache_key": legacy["meta"].get("cache_key", "807803cd0a630b7d"),
        "legacy_schema_version": legacy["meta"].get("schema_version"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--source-matrix", default="e412ee4ac6809f43")
    parser.add_argument("--legacy-matrix", default="807803cd0a630b7d")
    parser.add_argument("--artifact", type=Path,
                        default=Path("experiments/exp-001-dotnet-pe/exp-001-dotnet-pe.joblib"))
    parser.add_argument("--recorded-metrics", type=Path,
                        default=Path("experiments/exp-001-dotnet-pe/metrics.json"))
    parser.add_argument("--threshold", type=float, default=None,
                        help="defaults to the threshold the recorded metrics used")
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)

    import joblib
    from sklearn.metrics import recall_score

    payload = joblib.load(args.artifact)
    fitted_names = list(payload["feature_names"])
    estimator = payload["estimator"]

    corpus = _load_corpus_cache(args.cache, args.source_matrix)
    legacy = _load_corpus_cache(args.cache, args.legacy_matrix)
    corpus_names = list(corpus["feature_names"])
    if fitted_names != corpus_names:
        # Order matters here: names are gathered by position, and this script's
        # whole claim is that 1.1.0 and 1.2.0 share a column list.
        raise SystemExit(
            f"the artifact's {len(fitted_names)} column names are not identical, in "
            f"order, to the corpus's {len(corpus_names)}. Reconstruction by column "
            "rewrite is only valid when the two contracts agree on every column "
            "and its position."
        )
    print(f"column contract: identical, {len(fitted_names)} columns, order verified")

    recorded = json.loads(args.recorded_metrics.read_text(encoding="utf-8"))
    target = recorded["metrics"]["challenge"]
    threshold = (
        args.threshold
        if args.threshold is not None
        else float(recorded["threshold"]["value"])
    )

    bundle, _, _ = _rebuild_split(
        corpus, validation_fraction=args.validation_fraction, challenge_fraction=0.1
    )
    ids = _subtypes(corpus["ids"])

    results: dict[str, Any] = {
        "artifact": str(args.artifact),
        "schema_at_training": {
            "schema_id": payload.get("schema_id"),
            "schema_version": payload.get("schema_version"),
        },
        "source_matrix_schema": {
            "cache_key": args.source_matrix,
            "schema_id": corpus["meta"].get("schema_id"),
            "schema_version": corpus["meta"].get("schema_version"),
        },
        "legacy_matrix_schema": {
            "cache_key": args.legacy_matrix,
            "schema_id": legacy["meta"].get("schema_id"),
            "schema_version": legacy["meta"].get("schema_version"),
        },
        "columns_rewritten_by_reencode_method": sorted(REENCODED),
        "methods": {},
        "recorded_target": {
            "source": str(args.recorded_metrics),
            "threshold": threshold,
            "n_rows": target["n_rows"],
            "tp": target["tp"],
            "fn": target["fn"],
            "recall": target["recall"],
            "fnr": target["false_negative_rate"],
        },
    }

    print()
    print("=" * 92)
    print("RECONSTRUCTING M12.1's FITTED MATRIX FROM 1.2.0 EXTRACTION")
    print("=" * 92)

    def evaluate(name: str) -> dict[str, Any]:
        rows = getattr(bundle, name)
        y = corpus["y"][rows]
        scores = estimator.predict_proba(block)[:, 1]
        pred = (scores >= threshold).astype(np.int64)
        tp = int(((pred == 1) & (y == 1)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        return {
            "n_rows": int(rows.size),
            "n_distinct_samples": int(np.unique(ids[rows]).size),
            "tp": tp,
            "fn": fn,
            "recall": float(recall_score(y, pred, zero_division=0)),
            "fnr": fn / max(int((y == 1).sum()), 1),
        }

    # Both rebuild strategies are scored, because which one reproduces M12.1's
    # own recorded figure is itself the evidence about which extractor that run
    # actually used.
    strategies = {
        "hybrid": lambda rows: hybrid_block(corpus, legacy, rows, corpus_names),
        # The three v1.0.0 extractor defects, expressed as column overrides. If
        # M12.1's 231 base columns came from the *repaired* 1.1.0 extractor, these
        # five columns carry real values there and 0.0 in the legacy cache.
        "hybrid_repaired_extractor": lambda rows: hybrid_block(
            corpus, legacy, rows, corpus_names,
            override_from_pe=("timestamp", "size_of_headers", "size_of_image",
                              "vc_0_size", "vc_1_size"),
        ),
        "hybrid_histstd_pe": lambda rows: hybrid_block(
            corpus, legacy, rows, corpus_names, override_from_pe=("hist_std",)
        ),
        "hybrid_reencoded_enums": lambda rows: hybrid_block(
            corpus, legacy, rows, corpus_names,
            override_from_pe=("machine", "subsystem"),
        ),
        "reencode": lambda rows: reconstruct_block(
            np.asarray(corpus["X"][rows], dtype=np.float64), corpus_names
        ),
    }
    for method, build in strategies.items():
        print(f"\n--- method: {method} ---")
        per_partition: dict[str, Any] = {}
        for name in ("test", "challenge"):
            rows = getattr(bundle, name)
            block, audit = build(rows)
            entry = evaluate(name)
            entry["rebuild_audit"] = audit
            per_partition[name] = entry
            print(f"  {name:<9} n={entry['n_rows']:>7,}  tp={entry['tp']:>6,}  "
                  f"fn={entry['fn']:>6,}  recall={entry['recall']:.5f}  "
                  f"fnr={entry['fnr']:.5f}")
        got = per_partition["challenge"]
        same = (got["tp"] == target["tp"] and got["fn"] == target["fn"]
                and got["n_rows"] == target["n_rows"])
        per_partition["verification"] = {
            "target_tp": target["tp"], "reconstructed_tp": got["tp"],
            "target_fn": target["fn"], "reconstructed_fn": got["fn"],
            "target_fnr": target["false_negative_rate"],
            "reconstructed_fnr": got["fnr"],
            "identical": bool(same),
        }
        results["methods"][method] = per_partition
        print(f"  VERIFICATION: tp {got['tp']:,} vs recorded {target['tp']:,} | "
              f"fn {got['fn']:,} vs {target['fn']:,} | identical: {same}")

    verified = [
        m for m, v in results["methods"].items() if v["verification"]["identical"]
    ]
    results["verification_passed"] = bool(verified)
    results["verified_method"] = verified[0] if verified else None
    results["unreconstructible_residual"] = {
        "column": "hist_std",
        "reason": (
            "1.1.0 and 1.2.0 compute the population standard deviation with "
            "different but individually correct formulations; the measured "
            "disagreement is <=3 ULP on 11 of 900 sampled rows. The hybrid rebuild "
            "avoids this entirely by copying the column from the legacy cache."
        ),
    }

    print()
    print("=" * 92)
    if verified:
        print(f"VERIFIED: the {verified[0]!r} rebuild reproduces M12.1's "
              f"independently recorded\nchallenge confusion matrix (tp "
              f"{target['tp']:,} / fn {target['fn']:,} over {target['n_rows']:,} "
              f"rows), so the matrix\nrebuilt here is the one M12.1 was fitted on.")
    else:
        print("NOT VERIFIED: no rebuild reproduced M12.1's recorded challenge "
              "confusion matrix.\nThe rebuilt matrices must not be used to "
              "decompose its challenge FNR.")
        for m, v in results["methods"].items():
            ver = v["verification"]
            print(f"  {m:<10} reconstructed fnr {ver['reconstructed_fnr']:.5f} vs "
                  f"recorded {ver['target_fnr']:.5f} "
                  f"({ver['reconstructed_fn'] - ver['target_fn']:+d} false negatives)")
    print()

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0 if verified else 1


if __name__ == "__main__":
    raise SystemExit(main())
