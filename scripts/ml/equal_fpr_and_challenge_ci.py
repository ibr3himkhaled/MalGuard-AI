"""Two comparisons the headline numbers need, and that nothing else supplies.

**1. Equal-FPR operating points.** Comparing the new model against the incumbent
at each model's own threshold compares operating points as much as models: the
incumbent shipped at an untuned 0.5, the candidates at a Youden's-J threshold
chosen on validation, and Youden's J maximises TPR - FPR, so it does not
penalise false positives. The incumbent therefore looks better on FPR for reasons
that have nothing to do with the model. Re-thresholding the incumbent so its
*test* FPR equals the candidate's and then reading its FNR answers the question
an operator actually has -- "at the same false-alarm cost, which one misses less
malware?" -- without either threshold being tuned on the rows being scored.

This is descriptive, not a selection step: no artifact is produced and no
threshold is recorded. It is computed on the test split and is labelled as such
everywhere it is reported.

**2. Wilson intervals on challenge false-negative rates.** The challenge block
is the entire argument for or against these models operationally, and a bare
rate on 842 or 814 rows invites over-reading. Intervals are computed per
subtype, because a single interval over the pooled set would mostly describe
win32 and unknown -- subtypes with essentially no training coverage.

Independence caveat, stated rather than buried: these are per-row Wilson
intervals, which assume the rows are independent Bernoulli draws. Rows sharing a
malware family are not independent, so the true intervals are wider than the ones
printed. They are a floor on the uncertainty, not a full account of it.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np
from scipy import stats

from scripts.ml.score_incumbent import (
    _load_corpus_cache,
    _payload_feature_names,
    _rebuild_split,
    _subtypes,
    feature_subtypes,
    load_estimator,
)

MODELS: list[dict[str, Any]] = [
    {
        "label": "incumbent",
        "artifact": "models/xgboost_v1.0.joblib",
        "matrix": "807803cd0a630b7d",
        "names": "807803cd0a630b7d",
        "threshold": 0.5,
        "threshold_note": "untuned library default; not recorded in the artifact",
    },
    {
        "label": "v1_0_0",
        "artifact": "experiments/exp-002-pe-dotnet-win64-v1_0_0/candidate-v1_0_0.joblib",
        "matrix": "807803cd0a630b7d",
        "names": None,
        "threshold": 0.5225427415901246,
        "threshold_note": "Youden's J on validation",
    },
    {
        "label": "control",
        "artifact": "experiments/exp-002-pe-dotnet-win64-control/candidate-control.joblib",
        "matrix": "e412ee4ac6809f43",
        "names": None,
        "threshold": 0.5175082193825671,
        "threshold_note": "Youden's J on validation",
    },
    {
        "label": "extended",
        "artifact": "experiments/exp-002-pe-dotnet-win64-extended/candidate-extended.joblib",
        "matrix": "e412ee4ac6809f43",
        "names": None,
        "threshold": 0.5036091433020536,
        "threshold_note": "Youden's J on validation",
    },
]


def _resolve_names(spec: dict[str, Any], cache: Path,
                   fallback: list[str]) -> list[str]:
    """Column list the model was fitted against.

    Three sources in order of authority: an explicit cache key (the only
    recorded statement of what the pre-payload production models were fitted
    against), the artifact's own ``feature_names``, then the scored corpus.
    """
    key = spec.get("names")
    if isinstance(key, str) and key:
        return list(_load_corpus_cache(cache, key)["feature_names"])
    return _payload_feature_names(spec["artifact"]) or fallback


def _predict(spec: dict[str, Any], corpus: dict[str, Any], rows: np.ndarray,
             declared: list[str]) -> np.ndarray:
    model, _ = load_estimator(Path(spec["artifact"]))
    names = list(corpus["feature_names"])
    absent = [n for n in declared if n not in set(names)]
    if absent:
        raise SystemExit(
            f"{spec['label']}: {len(absent)} fitted feature names are absent from "
            f"the scored corpus, e.g. {absent[:6]}"
        )
    index = np.array([names.index(n) for n in declared], dtype=np.int64)
    return model.predict_proba(np.asarray(corpus["X"][rows], dtype=np.float64)[:, index])[:, 1]


def equal_fpr(y: np.ndarray, scores: np.ndarray, target_fpr: float) -> tuple[float, float]:
    """Threshold giving the requested FPR, and the FNR there.

    The threshold is the largest value whose false-positive rate stays within
    tolerance of the target; the candidate set is taken from the observed score
    values so no interpolation invents a rate that no threshold produces.
    """
    negatives = np.sort(scores[y == 0])
    positives = scores[y == 1]
    if negatives.size == 0 or positives.size == 0:
        return float("nan"), float("nan")
    k = int(round((1.0 - target_fpr) * negatives.size))
    k = min(max(k, 0), negatives.size - 1)
    threshold = float(negatives[k])
    fnr = float((positives < threshold).mean())
    return threshold, fnr


def wilson(successes: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = successes / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--target-model", default="extended",
                        help="model whose test FPR the others are matched to")
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)

    cache = args.cache
    pe = _load_corpus_cache(cache, "e412ee4ac6809f43")
    pe_names = list(pe["feature_names"])
    bundle, kept, _ = _rebuild_split(
        pe, validation_fraction=args.validation_fraction, challenge_fraction=0.1
    )
    ids = _subtypes(pe["ids"])
    corpus_subs = _subtypes(pe["subtypes"])
    challenge_labels = feature_subtypes(pe["X"], pe_names, bundle.challenge)

    results: dict[str, Any] = {}
    per_model: dict[str, Any] = {}

    for spec in MODELS:
        label = spec["label"]
        corpus = pe if spec["matrix"] == "e412ee4ac6809f43" else _load_corpus_cache(
            cache, spec["matrix"])
        declared = _resolve_names(spec, cache, pe_names)
        p_test = _predict(spec, corpus, bundle.test, declared)
        y_test = pe["y"][bundle.test]
        thr = float(spec["threshold"])
        pred = p_test >= thr
        fpr = float(pred[y_test == 0].mean())
        fnr = float((~pred[y_test == 1]).mean())

        p_chal = _predict(spec, corpus, bundle.challenge, declared)
        miss = p_chal < thr
        lo, hi = wilson(int(miss.sum()), int(miss.size))
        by_sub: dict[str, Any] = {}
        for sub in sorted({s.decode() for s in challenge_labels}):
            m = challenge_labels == sub.encode()
            n = int(m.sum())
            k = int(miss[m].sum())
            slo, shi = wilson(k, n)
            by_sub[sub] = {
                "n": n, "missed": k, "fnr": k / n if n else None,
                "ci95": [slo, shi],
                "training_coverage": (
                    "none measurable" if sub in ("win32", "unknown") else "present"
                ),
            }

        per_model[label] = {
            "artifact": spec["artifact"],
            "matrix_cache_key": spec["matrix"],
            "threshold": thr,
            "threshold_note": spec["threshold_note"],
            "test": {"n": int(y_test.size), "fpr": fpr, "fnr": fnr},
            "challenge": {
                "n": int(miss.size), "fnr": float(miss.mean()),
                "ci95": [lo, hi], "by_subtype": by_sub,
            },
        }

    # --- equal-FPR view, anchored on the requested model
    anchor = per_model[args.target_model]
    target = anchor["test"]["fpr"]
    print("=" * 92)
    print(f"EQUAL-FPR COMPARISON  (anchor: {args.target_model}, test FPR = {target:.5f})")
    print("=" * 92)
    print(f"{'model':<12} {'threshold':>10} {'FPR':>9} {'FNR':>9} "
          f"{'matched thr':>12} {'matched FNR':>12}")
    eq: dict[str, Any] = {}
    for label, m in per_model.items():
        spec = next(s for s in MODELS if s["label"] == label)
        corpus = pe if spec["matrix"] == "e412ee4ac6809f43" else _load_corpus_cache(
            cache, spec["matrix"])
        p = _predict(spec, corpus, bundle.test, _resolve_names(spec, cache, pe_names))
        y = pe["y"][bundle.test]
        mt, mfnr = equal_fpr(y, p, target)
        eq[label] = {"matched_threshold": mt, "matched_fpr": target,
                     "matched_fnr": mfnr}
        print(f"{label:<12} {m['threshold']:>10.5f} {m['test']['fpr']:>9.5f} "
              f"{m['test']['fnr']:>9.5f} {mt:>12.5f} {mfnr:>12.5f}")
    print("\nAt equal false-alarm cost, the question is the last column: how much")
    print("malware does each model miss. Lower is better.")

    print()
    print("=" * 92)
    print("CHALLENGE FALSE-NEGATIVE RATE, per subtype (Wilson 95%, all-malicious block)")
    print("=" * 92)
    order = sorted({s for m in per_model.values()
                    for s in m["challenge"]["by_subtype"]},
                   key=lambda s: -per_model[list(per_model)[0]]["challenge"]
                   ["by_subtype"][s]["n"])
    for label, m in per_model.items():
        c = m["challenge"]
        print(f"\n{label}  overall FNR {c['fnr']:.5f}  95% CI "
              f"[{c['ci95'][0]:.5f}, {c['ci95'][1]:.5f}]  n={c['n']:,}")
        for sub in order:
            if sub not in c["by_subtype"]:
                continue
            b = c["by_subtype"][sub]
            print(f"    {sub:<9} n={b['n']:>5}  FNR={b['fnr']:.5f}  "
                  f"CI [{b['ci95'][0]:.5f}, {b['ci95'][1]:.5f}]  "
                  f"coverage: {b['training_coverage']}")

    print("\nCAVEAT: per-row Wilson intervals assume independent rows. Rows sharing a")
    print("malware family are not independent, so these intervals are a floor on")
    print("the uncertainty. Deltas between models are paired and were tested")
    print("separately (scripts/ml/paired_test.py).")

    results = {
        "equal_fpr": {"anchor": args.target_model, "target_fpr": target,
                      "per_model": eq},
        "models": per_model,
    }
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
