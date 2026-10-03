"""Paired significance tests between two models on the same rows.

Point estimates of a difference in AUC are not a result. With ~180,000 test rows
the standard error of a single AUC is small enough that almost any difference
looks meaningful, and the differences this sprint actually turns on --
+0.00078 AUC for 142 features, +0.00006 for the extractor repairs -- are the
ones most likely to be noise. A *paired* test is required because both models
saw the identical rows: pairing removes the between-row variance that dominates
the unpaired standard error, so the interval answers the question actually being
asked ("is model B better than model A on this data") rather than a weaker one.

Method: stratified percentile bootstrap over rows, resampling positives and
negatives independently. Stratifying keeps the class balance fixed across
replicates so the interval is not inflated by replicates that happen to draw an
unrepresentative label mix -- which is the usual defect in an unstratified
bootstrap on a balanced test set.

The same replicates give intervals for MCC, F1, FPR and FNR, so no rate in the
report has to be quoted without one.

    python -m scripts.ml.paired_test \\
        --cache experiments/exp-002-pe-dotnet-win64/cache \\
        --corpus-cache-key e412ee4ac6809f43 \\
        --a experiments/exp-002-pe-dotnet-win64-extended/candidate-extended.joblib \\
        --b models/xgboost_v1.0.joblib \\
        --b-columns 231 \\
        --threshold-a 0.503609 --threshold-b 0.5 \\
        --label-a extended --label-b incumbent --replicates 1000
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np

from malguard.ml.training.binary_metrics import binary_metrics
from malguard.ml.training.selection import SplitBundle

from scripts.ml.score_incumbent import (
    _load_corpus_cache,
    _payload_feature_names,
    _rebuild_split,
    _subtypes,
    assert_rows_aligned,
    load_estimator,
)

SEED = 20261004


def _auc(y: np.ndarray, p: np.ndarray) -> float:
    """AUC by rank, ties averaged. Local so the bootstrap does not re-import."""
    y = np.asarray(y).astype(np.int64)
    p = np.asarray(p, dtype=np.float64)
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    if not n_pos or not n_neg:
        return float("nan")
    order = np.argsort(p, kind="mergesort")
    p_sorted = p[order]
    ranks = np.empty(p.size, dtype=np.float64)
    i = 0
    while i < p.size:
        j = i
        while j + 1 < p.size and p_sorted[j + 1] == p_sorted[i]:
            j += 1
        ranks[order[i : j + 1]] = 0.5 * (i + j) + 1.0
        i = j + 1
    return float((ranks[y == 1].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def _rate_block(y: np.ndarray, p: np.ndarray, threshold: float) -> dict[str, float]:
    d = binary_metrics(y, p, threshold=threshold).to_dict()
    return {
        "roc_auc": float(d["roc_auc"]),
        "mcc": float(d["mcc"]),
        "f1": float(d["f1"]),
        "precision": float(d["precision"]),
        "recall": float(d["recall"]),
        "false_positive_rate": float(d["false_positive_rate"]),
        "false_negative_rate": float(d["false_negative_rate"]),
    }


def _predict(artifact: Path, X: np.ndarray, rows: np.ndarray,
             names: list[str], n_columns: int | None,
             declared_override: list[str] | None = None) -> np.ndarray:
    model, _ = load_estimator(artifact)
    declared = declared_override or _payload_feature_names(artifact) or names
    if n_columns is not None and len(declared) != n_columns:
        raise SystemExit(
            f"{artifact}: declares {len(declared)} features but --*-columns says "
            f"{n_columns}"
        )
    absent = [n for n in declared if n not in set(names)]
    if absent:
        raise SystemExit(
            f"{artifact}: {len(absent)} declared feature names are absent from the "
            f"scored corpus, e.g. {absent[:6]}"
        )
    index = np.array([names.index(n) for n in declared], dtype=np.int64)
    block = np.asarray(X[rows], dtype=np.float64)[:, index]
    return model.predict_proba(block)[:, 1]


def paired(
    y: np.ndarray,
    pa: np.ndarray,
    pb: np.ndarray,
    threshold_a: float,
    threshold_b: float,
    replicates: int,
    seed: int,
) -> dict[str, Any]:
    point_a = _rate_block(y, pa, threshold_a)
    point_b = _rate_block(y, pb, threshold_b)

    pos = np.flatnonzero(y == 1)
    neg = np.flatnonzero(y == 0)
    rng = np.random.default_rng(seed)

    keys = sorted(point_a)
    deltas = {k: np.empty(replicates, dtype=np.float64) for k in keys}
    aucs_a = np.empty(replicates, dtype=np.float64)
    aucs_b = np.empty(replicates, dtype=np.float64)

    for r in range(replicates):
        idx = np.concatenate(
            [rng.choice(pos, pos.size, replace=True),
             rng.choice(neg, neg.size, replace=True)]
        )
        yy = y[idx]
        aa = pa[idx]
        bb = pb[idx]
        ba = _rate_block(yy, aa, threshold_a)
        bbm = _rate_block(yy, bb, threshold_b)
        for k in keys:
            deltas[k][r] = ba[k] - bbm[k]
        aucs_a[r] = ba["roc_auc"]
        aucs_b[r] = bbm["roc_auc"]

    def ci(samples: np.ndarray) -> list[float]:
        finite = samples[np.isfinite(samples)]
        if finite.size < replicates // 2:
            return [float("nan"), float("nan")]
        return [float(np.percentile(finite, 2.5)),
                float(np.percentile(finite, 97.5))]

    out: dict[str, Any] = {
        "method": (
            "stratified percentile bootstrap over rows, positives and negatives "
            "resampled independently; both models scored the identical rows, so "
            "the pairing removes between-row variance"
        ),
        "replicates": replicates,
        "seed": seed,
        "n_rows": int(y.size),
        "n_positive": int(pos.size),
        "n_negative": int(neg.size),
        "point_a": point_a,
        "point_b": point_b,
        "metrics": {},
    }
    for k in keys:
        lo, hi = ci(deltas[k])
        delta = point_a[k] - point_b[k]
        # A difference is called real only when the whole interval excludes zero.
        excludes_zero = bool(np.isfinite(lo) and np.isfinite(hi) and (lo > 0 or hi < 0))
        out["metrics"][k] = {
            "delta": delta,
            "ci95": [lo, hi],
            "excludes_zero": excludes_zero,
            "bootstrap_p_two_sided": float(
                2 * min((deltas[k] <= 0).mean(), (deltas[k] >= 0).mean())
            ),
        }
    out["auc_se_a"] = float(np.nanstd(aucs_a, ddof=1))
    out["auc_se_b"] = float(np.nanstd(aucs_b, ddof=1))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--corpus-cache-key", required=True)
    parser.add_argument("--a", type=Path, required=True)
    parser.add_argument("--b", type=Path, required=True)
    parser.add_argument("--a-columns", type=int, default=None)
    parser.add_argument("--b-columns", type=int, default=None)
    parser.add_argument("--a-names-cache-key", default=None,
                        help="take A's column list from this cache's meta; for an "
                             "artifact that declares no feature_names of its own")
    parser.add_argument("--b-names-cache-key", default=None,
                        help="take B's column list from this cache's meta. The "
                             "shipped production models predate the payload "
                             "feature_names field, so the only recorded statement "
                             "of what they were fitted against is the contract "
                             "they were prepared with.")
    parser.add_argument("--b-matrix-cache-key", default=None,
                        help="score B from a different cache than A; needed when "
                             "two arms share column names but not values, e.g. "
                             "the same 231 names extracted the v1.0.0 way and the "
                             "PE way")
    parser.add_argument("--threshold-a", type=float, required=True)
    parser.add_argument("--threshold-b", type=float, required=True)
    parser.add_argument("--label-a", required=True)
    parser.add_argument("--label-b", required=True)
    parser.add_argument("--replicates", type=int, default=1000)
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)

    corpus = _load_corpus_cache(args.cache, args.corpus_cache_key)
    names = list(corpus["feature_names"])
    bundle, kept, _ = _rebuild_split(
        corpus, validation_fraction=args.validation_fraction, challenge_fraction=0.1
    )

    # Rows: test plus challenge. The challenge rows carry no benigns, so they are
    # scored for FNR only and excluded from every interval that needs both
    # classes. Combining them here would let an all-positive block inflate or
    # deflate the AUC interval.
    rows = bundle.test
    y = corpus["y"][rows]
    if not ((y == 0).any() and (y == 1).any()):
        raise SystemExit("the test block has only one class; nothing to compare")

    def names_from(key: str | None) -> list[str] | None:
        if not key:
            return None
        other = _load_corpus_cache(args.cache, key)
        assert_rows_aligned(_subtypes(other["ids"]), _subtypes(corpus["ids"]))
        return list(other["feature_names"])

    pa = _predict(args.a, corpus["X"], rows, names, args.a_columns,
                  names_from(args.a_names_cache_key))

    if args.b_matrix_cache_key and args.b_matrix_cache_key != args.corpus_cache_key:
        b_corpus = _load_corpus_cache(args.cache, args.b_matrix_cache_key)
        assert_rows_aligned(_subtypes(b_corpus["ids"]), _subtypes(corpus["ids"]))
        pb = _predict(args.b, b_corpus["X"], rows,
                      list(b_corpus["feature_names"]), args.b_columns,
                      names_from(args.b_names_cache_key) or names)
    else:
        pb = _predict(args.b, corpus["X"], rows, names, args.b_columns,
                      names_from(args.b_names_cache_key))
    if np.array_equal(pa, pb):
        raise SystemExit("both models produced identical probabilities; "
                         "a paired test on identical vectors is meaningless")

    result = paired(y, pa, pb, args.threshold_a, args.threshold_b,
                    args.replicates, SEED)
    result["a"] = {"label": args.label_a, "artifact": str(args.a),
                   "threshold": args.threshold_a}
    result["b"] = {"label": args.label_b, "artifact": str(args.b),
                   "threshold": args.threshold_b}
    result["challenge_rows_excluded"] = int(bundle.challenge.size)
    result["challenge_note"] = (
        "the challenge block is all-malicious, so AUC/MCC/FPR are undefined on it "
        "and no interval is reported for it here; its FNR is reported by "
        "scripts/ml/score_incumbent.py"
    )

    print("=" * 92)
    print(f"{args.label_a} (threshold {args.threshold_a})  minus  "
          f"{args.label_b} (threshold {args.threshold_b})")
    print(f"paired over {result['n_rows']:,} test rows "
          f"({result['n_positive']:,} pos / {result['n_negative']:,} neg), "
          f"{args.replicates} stratified bootstrap replicates")
    print("=" * 92)
    print(f"\n{'metric':<22} {args.label_b:>12} {args.label_a:>12} "
          f"{'delta':>12}  {'95% CI':>22}  significant")
    for k, m in result["metrics"].items():
        lo, hi = m["ci95"]
        print(f"{k:<22} {result['point_b'][k]:>12.5f} {result['point_a'][k]:>12.5f} "
              f"{m['delta']:>+12.5f}  [{lo:>+9.5f}, {hi:>+9.5f}]  "
              f"{'yes' if m['excludes_zero'] else 'NO'}")
    print(f"\nbootstrap SE of AUC: {args.label_a} {result['auc_se_a']:.6f} | "
          f"{args.label_b} {result['auc_se_b']:.6f}")
    print("NOTE: the two thresholds differ and were chosen differently "
          f"({args.label_a} on validation, {args.label_b} not at all). Rate "
          "deltas\nbelow therefore compare operating points as well as models; "
          "AUC does not depend on the threshold and is the\nthreshold-free part "
          "of this table.")

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
