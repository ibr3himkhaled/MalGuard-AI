"""Paired, manifest-bound comparison of two PE candidate artifacts.

The question this answers is narrow and pre-registered: **on the same held-out
rows, does candidate B beat incumbent A, and by how much?** Everything that
could turn that into a selection exercise is refused:

* the rows are the frozen test split, rebuilt deterministically from the corpus
  and verified against ``split_manifest.json`` before any score is computed;
* thresholds are read from the artifacts (and one named production constant),
  never tuned on test;
* the only thresholds *derived* here are derived on **validation** scores, to
  build one equal-false-positive-rate operating point;
* no winner is declared; the script emits differences, confidence intervals and
  a paired test, and the promotion decision is made in the milestone report.

Why a paired design
-------------------
Two models scored on the same rows share the rows' difficulty. Comparing their
marginal metrics with independent confidence intervals would overstate the
uncertainty of the *difference* and hide the correlation. This script therefore
bootstraps **rows**, resampling once per iteration and scoring both models on
that same resample, and tests the thresholded disagreement with an exact McNemar
test over discordant rows.

What "undefined" means here
---------------------------
On an all-malicious challenge partition there are no true negatives, so FPR,
specificity, MCC and ROC AUC do not exist. They are emitted as ``null`` (JSON)
rather than as ``0.0``, because zero is a measurement and the absence of a
denominator is not. ``jsonable`` enforces that when the report is written.

Usage
-----
    python -m scripts.training.paired_evaluation \\
        --corpus-cache E:\\MalGuard\\caches\\exp-012-win32-v03 \\
        --split-manifest experiments/exp-012-win32-v03/split_manifest.json \\
        --baseline experiments/exp-004-win32-model/exp-004-win32-model.joblib \\
        --candidate experiments/exp-012-win32-v03/exp-012-win32-v03.joblib \\
        --baseline-production-threshold 0.41 \\
        --output-json experiments/exp-012-win32-v03/paired_evaluation.json \\
        --output-md experiments/exp-012-win32-v03/paired_evaluation.md
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.provenance import jsonable, sha256_file  # noqa: E402
from malguard.ml.split_manifest import load_manifest, members_digest  # noqa: E402
from malguard.ml.training.preparation import (  # noqa: E402
    deduplicate,
    open_cached_corpus,
)
from malguard.ml.training.selection import make_temporal_split  # noqa: E402
from scripts.ml.win32_subtype_evaluation import (  # noqa: E402
    columns_by_name,
    full_metrics,
    identity_digest,
    load_payload,
    predict,
)

#: Metrics whose paired difference is bootstrapped. ROC AUC is deliberately not
#: here: it needs a full sort per resample, and the thresholded rates plus MCC
#: are what an operating-point decision actually turns on.
BOOTSTRAP_METRICS = ("false_positive_rate", "false_negative_rate", "mcc")


# --------------------------------------------------------------------------
# Operating points
# --------------------------------------------------------------------------


def threshold_at_fpr(y: np.ndarray, p: np.ndarray, target_fpr: float) -> float:
    """Threshold whose validation FPR is at most ``target_fpr``.

    Chosen from the *negative* validation scores as an empirical quantile, with
    the "higher" convention so the realised FPR does not exceed the target on
    the data it was derived from. It is a pure function of validation scores;
    test is never consulted.
    """
    y = np.asarray(y).astype(np.int64, copy=False)
    p = np.asarray(p, dtype=np.float64, copy=False)
    negatives = np.sort(p[y == 0])
    if negatives.size == 0:
        raise ValueError("cannot derive a false-positive-rate threshold with no negatives")
    if target_fpr <= 0.0:
        return float(np.nextafter(negatives[-1], np.inf))
    if target_fpr >= 1.0:
        return 0.0
    index = int(np.floor((1.0 - target_fpr) * negatives.size))
    index = min(max(index, 0), negatives.size - 1)
    return float(negatives[index])


def _confusion(y: np.ndarray, p: np.ndarray, threshold: float) -> tuple[int, int, int, int]:
    y = np.asarray(y).astype(np.int64, copy=False)
    predicted = (np.asarray(p) >= threshold).astype(np.int64)
    tp = int(np.sum((predicted == 1) & (y == 1)))
    fp = int(np.sum((predicted == 1) & (y == 0)))
    tn = int(np.sum((predicted == 0) & (y == 0)))
    fn = int(np.sum((predicted == 0) & (y == 1)))
    return tp, fp, tn, fn


def _mcc(tp: int, fp: int, tn: int, fn: int) -> float:
    numerator = (tp * tn) - (fp * fn)
    denominator = float(
        (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    ) ** 0.5
    return float(numerator / denominator) if denominator else float("nan")


def _rates(tp: int, fp: int, tn: int, fn: int) -> dict[str, float]:
    positives = tp + fn
    negatives = tn + fp
    return {
        "false_positive_rate": float(fp / negatives) if negatives else float("nan"),
        "false_negative_rate": float(fn / positives) if positives else float("nan"),
        "mcc": _mcc(tp, fp, tn, fn),
    }


# --------------------------------------------------------------------------
# Paired statistics
# --------------------------------------------------------------------------


def mcnemar_exact(
    baseline_correct: np.ndarray, candidate_correct: np.ndarray
) -> dict[str, Any]:
    """Exact two-sided McNemar test over rows where the models disagree.

    ``b`` counts rows the baseline got right and the candidate wrong; ``c`` the
    reverse. Under the null the two are equally likely, so the statistic is
    ``Binomial(b + c, 0.5)``. Exact rather than chi-squared because a model
    pair can disagree on a small number of rows, where the asymptotic test is
    anti-conservative.
    """
    from scipy.stats import binomtest

    b = int(np.sum(baseline_correct & ~candidate_correct))
    c = int(np.sum(~baseline_correct & candidate_correct))
    n = b + c
    if n == 0:
        return {
            "baseline_only_correct": 0,
            "candidate_only_correct": 0,
            "discordant": 0,
            "p_value": None,
            "test": "exact McNemar (binomial, two-sided)",
            "note": "models agree on every row; the test is undefined, not p=1",
        }
    result = binomtest(min(b, c), n, 0.5, alternative="two-sided")
    return {
        "baseline_only_correct": b,
        "candidate_only_correct": c,
        "discordant": n,
        "p_value": float(result.pvalue),
        "test": "exact McNemar (binomial, two-sided)",
    }


def paired_bootstrap(
    y: np.ndarray,
    p_baseline: np.ndarray,
    p_candidate: np.ndarray,
    threshold_baseline: float,
    threshold_candidate: float,
    *,
    iterations: int,
    seed: int,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Percentile bootstrap of the paired metric difference (candidate - baseline).

    Rows are resampled once per iteration and both models are scored on that
    same resample, so the intervals describe the difference on shared samples
    rather than two independent experiments.
    """
    y = np.asarray(y).astype(np.int64, copy=False)
    p_baseline = np.asarray(p_baseline, dtype=np.float64, copy=False)
    p_candidate = np.asarray(p_candidate, dtype=np.float64, copy=False)
    n = y.size
    if n == 0 or iterations <= 0:
        return {"iterations": 0, "metrics": {}, "note": "no rows or iterations"}

    rng = np.random.default_rng(seed)
    samples: dict[str, list[float]] = {name: [] for name in BOOTSTRAP_METRICS}
    for _ in range(iterations):
        rows = rng.integers(0, n, size=n)
        base = _rates(*_confusion(y[rows], p_baseline[rows], threshold_baseline))
        cand = _rates(*_confusion(y[rows], p_candidate[rows], threshold_candidate))
        for name in BOOTSTRAP_METRICS:
            if np.isfinite(base[name]) and np.isfinite(cand[name]):
                samples[name].append(cand[name] - base[name])

    summary: dict[str, Any] = {}
    for name, values in samples.items():
        if not values:
            summary[name] = {
                "difference": None,
                "ci_low": None,
                "ci_high": None,
                "iterations_defined": 0,
            }
            continue
        array = np.asarray(values, dtype=np.float64)
        summary[name] = {
            "difference": float(np.median(array)),
            "ci_low": float(np.quantile(array, alpha / 2.0)),
            "ci_high": float(np.quantile(array, 1.0 - alpha / 2.0)),
            "iterations_defined": int(array.size),
            "ci_level": 1.0 - alpha,
        }
    return {
        "iterations": int(iterations),
        "seed": int(seed),
        "resampling": "rows, paired (one resample scored by both models)",
        "metrics": summary,
    }


# --------------------------------------------------------------------------
# Comparison
# --------------------------------------------------------------------------


def operating_point(
    *,
    name: str,
    description: str,
    y_validation: np.ndarray,
    y_test: np.ndarray,
    p_validation_a: np.ndarray,
    p_validation_b: np.ndarray,
    p_test_a: np.ndarray,
    p_test_b: np.ndarray,
    threshold_a: float,
    threshold_b: float,
    bootstrap: int,
    seed: int,
) -> dict[str, Any]:
    """One fixed operating point, both models, with paired statistics."""
    block: dict[str, Any] = {
        "name": name,
        "description": description,
        "thresholds": {"baseline": float(threshold_a), "candidate": float(threshold_b)},
        "validation": {
            "baseline": full_metrics(y_validation, p_validation_a, threshold_a),
            "candidate": full_metrics(y_validation, p_validation_b, threshold_b),
        },
        "test": {
            "baseline": full_metrics(y_test, p_test_a, threshold_a),
            "candidate": full_metrics(y_test, p_test_b, threshold_b),
        },
    }
    base = block["test"]["baseline"]
    cand = block["test"]["candidate"]
    block["test"]["difference_candidate_minus_baseline"] = {
        metric: (
            float(cand[metric] - base[metric])
            if np.isfinite(cand[metric]) and np.isfinite(base[metric])
            else None
        )
        for metric in (
            "roc_auc",
            "average_precision",
            "mcc",
            "f1",
            "precision",
            "recall",
            "accuracy",
            "false_positive_rate",
            "false_negative_rate",
        )
    }

    predicted_a = p_test_a >= threshold_a
    predicted_b = p_test_b >= threshold_b
    y_bool = y_test.astype(bool)
    block["mcnemar"] = mcnemar_exact(predicted_a == y_bool, predicted_b == y_bool)
    block["paired_bootstrap"] = paired_bootstrap(
        y_test,
        p_test_a,
        p_test_b,
        threshold_a,
        threshold_b,
        iterations=bootstrap,
        seed=seed,
    )
    return block


def _artifact_block(path: Path, payload: Mapping[str, Any], threshold: float) -> dict[str, Any]:
    return {
        "path": str(path),
        "sha256": sha256_file(path),
        "threshold": float(threshold),
        "threshold_objective": payload.get("threshold_objective"),
        "run_name": payload.get("run_name"),
        "schema_id": payload.get("schema_id"),
        "schema_version": payload.get("schema_version"),
        "dataset_digest": payload.get("dataset_digest"),
        "seed": payload.get("seed"),
        "n_features": len(payload.get("feature_names") or []),
        "activated": payload.get("activated"),
    }


def _markdown(report: Mapping[str, Any]) -> str:
    lines = ["# Paired candidate comparison", ""]
    protocol = report["protocol"]
    lines += [
        f"- Corpus cache key: `{protocol['cache_key']}`",
        f"- Split manifest: `{protocol['split_manifest']['path']}` "
        f"(`{protocol['split_manifest']['canonical_digest'][:16]}...`)",
        f"- Split manifest binding: **{protocol['split_manifest']['binding']}**",
        f"- Test rows: {protocol['rows']['test']:,} "
        f"({protocol['rows']['test_positive']:,} malicious / "
        f"{protocol['rows']['test_negative']:,} benign)",
        f"- Test identity digest: `{protocol['identity_digest_test']}`",
        f"- Paired bootstrap: {protocol['bootstrap_iterations']} resamples, seed "
        f"{protocol['bootstrap_seed']}",
        "",
        "| Operating point | Model | Threshold | FPR | FNR | MCC | ROC AUC |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for point in report["operating_points"]:
        for label in ("baseline", "candidate"):
            block = point["test"][label]
            lines.append(
                "| {name} | {label} | {thr:.6f} | {fpr} | {fnr} | {mcc} | {auc} |".format(
                    name=point["name"],
                    label=label,
                    thr=point["thresholds"][label],
                    fpr=_fmt(block["false_positive_rate"]),
                    fnr=_fmt(block["false_negative_rate"]),
                    mcc=_fmt(block["mcc"], 4),
                    auc=_fmt(block["roc_auc"], 4),
                )
            )
    lines += ["", "## Paired differences (candidate - baseline)", ""]
    lines += [
        "| Operating point | ΔFPR (95% CI) | ΔFNR (95% CI) | ΔMCC (95% CI) | McNemar p |",
        "| --- | --- | --- | --- | --- |",
    ]
    for point in report["operating_points"]:
        boot = point["paired_bootstrap"]["metrics"]
        mcnemar = point["mcnemar"]
        p_value = "undefined" if mcnemar["p_value"] is None else f"{mcnemar['p_value']:.4g}"
        lines.append(
            f"| {point['name']} | {_ci(boot['false_positive_rate'])} | "
            f"{_ci(boot['false_negative_rate'])} | {_ci(boot['mcc'])} | {p_value} |"
        )
    lines += [
        "",
        "Differences are defined as candidate minus baseline. A negative ΔFPR or",
        "ΔFNR favours the candidate; a positive ΔMCC favours it. `null` means the",
        "metric is undefined on these rows, not that it is zero.",
        "",
    ]
    return "\n".join(lines)


def _fmt(value: Any, digits: int = 5) -> str:
    if value is None:
        return "undefined"
    number = float(value)
    if not np.isfinite(number):
        return "undefined"
    return f"{number:.{digits}f}"


def _ci(block: Mapping[str, Any]) -> str:
    if block.get("difference") is None:
        return "undefined"
    return (
        f"{block['difference']:+.5f} "
        f"({block['ci_low']:+.5f}, {block['ci_high']:+.5f})"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.training.paired_evaluation",
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--corpus-cache", type=Path, required=True)
    parser.add_argument("--cache-key", default=None)
    parser.add_argument("--schema-id", default=PE_SCHEMA.schema_id, choices=[PE_SCHEMA.schema_id])
    parser.add_argument("--split-manifest", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument(
        "--baseline-production-threshold",
        type=float,
        default=0.41,
        help="Production sidecar threshold for the incumbent, compared like-for-like.",
    )
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--bootstrap", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=20261030)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-md", type=Path, default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:  # noqa: C901 - linear report builder
    args = build_parser().parse_args(argv)
    started = time.time()

    corpus = open_cached_corpus(args.corpus_cache, args.cache_key, schema_id=args.schema_id)
    manifest = load_manifest(args.split_manifest)
    b_model, b_thr, b_objective, b_names, b_payload = load_payload(args.baseline)
    c_model, c_thr, c_objective, c_names, c_payload = load_payload(args.candidate)
    if not b_names or not c_names:
        raise SystemExit("both artifacts must record feature_names")

    # ---- rebuild the split, then prove it against the frozen manifest ----
    kept, audit = deduplicate(corpus)
    codes = corpus.split_codes[kept]
    train_source = kept[codes == 0]
    test_rows = np.asarray(kept[codes == 1], dtype=np.int64)
    challenge_rows = np.asarray(kept[codes == 2], dtype=np.int64)
    train_rows, validation_rows, split_report = make_temporal_split(
        train_source, corpus.week_ids, validation_fraction=args.validation_fraction
    )
    split_rows = {
        "train": np.asarray(train_rows, dtype=np.int64),
        "validation": np.asarray(validation_rows, dtype=np.int64),
        "test": test_rows,
        "challenge": challenge_rows,
    }
    binding_ok, binding_issues = manifest.verify_against(
        corpus.identities,
        corpus.y,
        split_rows,
        weeks=corpus.week_ids,
        subtypes=corpus.subtypes,
    )
    if not binding_ok:
        print(
            "the rebuilt split does not match the frozen manifest; refusing to "
            "compare models on a split that cannot be bound:\n  - "
            + "\n  - ".join(binding_issues),
            file=sys.stderr,
        )
        return 5

    if manifest.rows_total != len(corpus):
        raise SystemExit(
            f"manifest covers {manifest.rows_total:,} rows but the cache holds "
            f"{len(corpus):,}"
        )
    for label, payload in (("baseline", b_payload), ("candidate", c_payload)):
        recorded = payload.get("dataset_digest")
        if recorded != manifest.dataset_digest:
            raise SystemExit(
                f"{label} artifact records dataset digest {recorded!r}, the frozen "
                f"manifest {manifest.dataset_digest!r}; these models were not trained "
                "on the same corpus"
            )

    y = corpus.y.astype(np.int64, copy=False)
    X = corpus.X
    corpus_names = list(corpus.feature_names)
    b_cols = columns_by_name(b_names, corpus_names, "baseline")
    c_cols = columns_by_name(c_names, corpus_names, "candidate")

    p_val_a = predict(b_model, X, split_rows["validation"], b_cols)
    p_val_b = predict(c_model, X, split_rows["validation"], c_cols)
    p_test_a = predict(b_model, X, test_rows, b_cols)
    p_test_b = predict(c_model, X, test_rows, c_cols)

    y_val = y[split_rows["validation"]]
    y_test = y[test_rows]
    id_test = corpus.identities[test_rows]

    # Target FPR comes from validation only: what the incumbent actually does at
    # its production threshold. The candidate is then held to the same budget.
    target_fpr = float(np.mean(p_val_a >= args.baseline_production_threshold))
    equal_a = threshold_at_fpr(y_val, p_val_a, target_fpr)
    equal_b = threshold_at_fpr(y_val, p_val_b, target_fpr)

    points = [
        operating_point(
            name="each_artifact_recorded",
            description="each model at the threshold recorded inside its own artifact",
            y_validation=y_val,
            y_test=y_test,
            p_validation_a=p_val_a,
            p_validation_b=p_val_b,
            p_test_a=p_test_a,
            p_test_b=p_test_b,
            threshold_a=b_thr,
            threshold_b=c_thr,
            bootstrap=args.bootstrap,
            seed=args.seed,
        ),
        operating_point(
            name="common_production_threshold",
            description=(
                "both models at the incumbent's shipped production threshold; "
                "like-for-like on a fixed decision rule"
            ),
            y_validation=y_val,
            y_test=y_test,
            p_validation_a=p_val_a,
            p_validation_b=p_val_b,
            p_test_a=p_test_a,
            p_test_b=p_test_b,
            threshold_a=args.baseline_production_threshold,
            threshold_b=args.baseline_production_threshold,
            bootstrap=args.bootstrap,
            seed=args.seed,
        ),
        operating_point(
            name="equal_validation_fpr",
            description=(
                "each model's threshold set on validation so its false-positive rate "
                f"matches the incumbent's validation FPR at production ({target_fpr:.6f})"
            ),
            y_validation=y_val,
            y_test=y_test,
            p_validation_a=p_val_a,
            p_validation_b=p_val_b,
            p_test_a=p_test_a,
            p_test_b=p_test_b,
            threshold_a=equal_a,
            threshold_b=equal_b,
            bootstrap=args.bootstrap,
            seed=args.seed,
        ),
    ]

    # ---- challenge: reported, never used to choose anything -------------
    challenge: dict[str, Any] = {
        "rows": int(challenge_rows.size),
        "baseline": full_metrics(
            y[challenge_rows], predict(b_model, X, challenge_rows, b_cols), b_thr
        ),
        "candidate": full_metrics(
            y[challenge_rows], predict(c_model, X, challenge_rows, c_cols), c_thr
        ),
        "note": (
            "all rows are malicious by construction, so FPR/specificity/MCC/ROC AUC "
            "are undefined and written as null. The challenge set is reported for "
            "context and was not used to select a model or a threshold."
        ),
    }

    report: dict[str, Any] = {
        "protocol": {
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(time.time() - started, 3),
            "cache_key": corpus.cache_key,
            "cache_dir": str(args.corpus_cache),
            "rows": {
                "total": int(len(corpus)),
                "deduplicated": int(kept.size),
                "train": int(split_rows["train"].size),
                "validation": int(split_rows["validation"].size),
                "test": int(test_rows.size),
                "challenge": int(challenge_rows.size),
                "test_positive": int(np.sum(y_test == 1)),
                "test_negative": int(np.sum(y_test == 0)),
                "duplicates_removed": int(len(corpus) - kept.size),
            },
            "split": split_report,
            "split_manifest": {
                "path": str(args.split_manifest),
                "canonical_digest": manifest.canonical_digest,
                "binding": "VERIFIED" if binding_ok else "FAILED",
                "issues": binding_issues,
                "test_members_digest": manifest.splits["test"].members_digest,
                "recomputed_test_members_digest": members_digest(id_test, y_test),
                "cross_split_overlap": manifest.cross_split_overlap,
            },
            "identity_digest_test": identity_digest(id_test),
            "feature_contract": {
                "schema_id": corpus.schema_id,
                "schema_version": PE_SCHEMA.schema_version,
                "n_features": len(corpus_names),
            },
            "baseline": _artifact_block(args.baseline, b_payload, b_thr),
            "candidate": _artifact_block(args.candidate, c_payload, c_thr),
            "validation_fraction": args.validation_fraction,
            "bootstrap_iterations": int(args.bootstrap),
            "bootstrap_seed": int(args.seed),
            "equal_fpr_target": {
                "target_fpr": target_fpr,
                "source": (
                    "incumbent's validation false-positive rate at the production "
                    f"threshold {args.baseline_production_threshold}; derived on "
                    "validation only"
                ),
                "baseline_threshold": float(equal_a),
                "candidate_threshold": float(equal_b),
                "realised_validation_fpr": {
                    "baseline": float(np.mean(p_val_a >= equal_a)),
                    "candidate": float(np.mean(p_val_b >= equal_b)),
                },
            },
            "test_access": (
                "test rows were read once, for final evaluation, after thresholds were "
                "fixed; no threshold, model or feature set was selected on them"
            ),
        },
        "operating_points": points,
        "challenge": challenge,
        "claims_not_made": [
            "no winner is declared; the promotion decision is made in the milestone report",
            "no threshold was selected using test scores",
            "undefined metrics are null, not zero",
            "the equal-FPR point equalises validation FPR, not test FPR",
            "the challenge set is all-malicious and is not an unbiased performance estimate",
        ],
    }

    payload = jsonable(report)
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(
        json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )
    if args.output_md is not None:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(_markdown(payload), encoding="utf-8")

    print(f"manifest binding : {'VERIFIED' if binding_ok else 'FAILED'}")
    for point in payload["operating_points"]:
        base = point["test"]["baseline"]
        cand = point["test"]["candidate"]
        print(
            f"{point['name']:<30} FPR {_fmt(base['false_positive_rate'])} -> "
            f"{_fmt(cand['false_positive_rate'])}  FNR "
            f"{_fmt(base['false_negative_rate'])} -> {_fmt(cand['false_negative_rate'])}  "
            f"MCC {_fmt(base['mcc'], 4)} -> {_fmt(cand['mcc'], 4)}"
        )
    print(f"wrote {args.output_json}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
