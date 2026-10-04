"""Attribute the challenge-set false-negative rate to PE subtypes.

The challenge block is 6,315 rows and one number. That number is an average over
four populations that differ by two orders of magnitude in training coverage, so
it answers almost no operational question. This script splits it three ways:

1. **Per subtype, per model.** Counts, distinct samples, confusion matrix, recall,
   FNR, and FPR -- with FPR reported as *undefined* where the slice has no benign
   rows rather than as zero. The challenge set is entirely malicious, so FPR there
   is not "0%", it is "not applicable"; printing 0.0 would claim the model never
   produces a false alarm on a population it never had a chance to be wrong about.
2. **Miss attribution.** For each model, the share of all challenge false
   negatives owned by each subtype: ``missed_by_subtype / total_missed``. This is
   the number that says which subtype to fix first, and it is not the same as the
   number ordered by rate -- a small population with a middling rate can own more
   misses than a large population with a worse rate.
3. **Sensitivity.** What the pooled challenge FNR would be if one subtype's
   challenge FNR equalled its own *test* FNR, holding everything else fixed. This
   is the honest size of the prize per subtype, and it is a descriptive bound, not
   a target: nothing is tuned here, and no threshold anywhere in this file was
   chosen by looking at a challenge row.

Includes the M12.1 .NET-only model alongside the incumbent and the three Sprint 2
ablation arms, because the widely-quoted 0.08456 challenge FNR belongs to M12.1
and cannot be decomposed without it.

    python -m scripts.ml.challenge_attribution \\
        --cache experiments/exp-002-pe-dotnet-win64/cache \\
        --json experiments/exp-002-pe-dotnet-win64/challenge-attribution.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np

from malguard.ml.pe_subtypes import PESubtype
from malguard.ml.training.binary_metrics import binary_metrics

from scripts.ml.score_incumbent import (
    _load_corpus_cache,
    _payload_feature_names,
    _rebuild_split,
    _subtypes,
    feature_subtypes,
    load_estimator,
)
from scripts.ml.subtype_inventory import MIN_TRAINING_SAMPLES, detect_subtypes

PE_MATRIX = "e412ee4ac6809f43"
LEGACY_MATRIX = "807803cd0a630b7d"

MODELS: list[dict[str, Any]] = [
    {
        "label": "incumbent",
        "artifact": "models/xgboost_v1.0.joblib",
        "matrix": LEGACY_MATRIX,
        "names": LEGACY_MATRIX,
        "threshold": 0.5,
        "threshold_note": "untuned library default; the artifact records no threshold",
        "role": "production",
    },
    {
        "label": "m12_1_dotnet_only",
        "artifact": "experiments/exp-001-dotnet-pe/exp-001-dotnet-pe.joblib",
        "matrix": PE_MATRIX,
        "names": None,
        "threshold": 0.5453574852038652,
        "threshold_note": "Youden's J on validation, recorded in exp-001 metrics.json",
        "role": "prior sprint, .NET-only training corpus",
        # Schema 1.1.0. Its 231 base columns came from the v1.0.0 extractor
        # *except* the five the 1.1.0 repairs fixed, and its 142 PE additions are
        # value-identical to 1.2.0. scripts/ml/reconstruct_prior_schema.py rebuilds
        # that matrix and proves the rebuild exact by reproducing M12.1's own
        # recorded challenge confusion matrix (tp 5,781 / fn 534) to the row.
        "reconstruct": {
            "legacy_matrix": LEGACY_MATRIX,
            "override_from_pe": ("timestamp", "size_of_headers", "size_of_image",
                                 "vc_0_size", "vc_1_size"),
            "verified_by": "scripts/ml/reconstruct_prior_schema.py",
            "verification": "challenge tp/fn identical to exp-001 metrics.json",
        },
    },
    {
        "label": "v1_0_0",
        "artifact": "experiments/exp-002-pe-dotnet-win64-v1_0_0/candidate-v1_0_0.joblib",
        "matrix": LEGACY_MATRIX,
        "names": None,
        "threshold": 0.5225427415901246,
        "threshold_note": "Youden's J on validation",
        "role": "ablation arm: 231-feature contract, extractor as inherited",
    },
    {
        "label": "control",
        "artifact": "experiments/exp-002-pe-dotnet-win64-control/candidate-control.joblib",
        "matrix": PE_MATRIX,
        "names": None,
        "threshold": 0.5175082193825671,
        "threshold_note": "Youden's J on validation",
        "role": "ablation arm: 231 features, extractor repaired",
    },
    {
        "label": "extended",
        "artifact": "experiments/exp-002-pe-dotnet-win64-extended/candidate-extended.joblib",
        "matrix": PE_MATRIX,
        "names": None,
        "threshold": 0.5036091433020536,
        "threshold_note": "Youden's J on validation",
        "role": "ablation arm: 373 features -- the Sprint 2 candidate",
    },
]


def _resolve_names(spec: dict[str, Any], cache: Path, fallback: list[str]) -> list[str]:
    key = spec.get("names")
    if isinstance(key, str) and key:
        return list(_load_corpus_cache(cache, key)["feature_names"])
    return _payload_feature_names(Path(spec["artifact"])) or fallback


def _feature_block(
    spec: dict[str, Any],
    corpora: dict[str, dict[str, Any]],
    rows: np.ndarray,
    declared: list[str],
) -> np.ndarray:
    """The exact feature block this model was fitted to see, for ``rows``.

    Two shapes exist and both are real state in this repository:

    * a model fitted against one of the cached contracts is read from that cache;
    * a model fitted against a contract that no longer exists -- schema 1.1.0 --
      is *rebuilt*, because the only alternative is scoring it with columns it was
      never fitted on, which produces numbers rather than an error.

    The rebuild is not a convenience: it is verified by reproducing the prior run's
    own recorded confusion matrix exactly, so using it is a checked fact rather
    than an assumption. See ``scripts/ml/reconstruct_prior_schema.py``.
    """
    corpus = corpora[spec["matrix"]]
    names = list(corpus["feature_names"])
    absent = [n for n in declared if n not in set(names)]
    if absent:
        raise SystemExit(
            f"{spec['label']}: {len(absent)} fitted feature names are absent from "
            f"the scored corpus, e.g. {absent[:6]}"
        )
    index = np.array([names.index(n) for n in declared], dtype=np.int64)

    rebuild = spec.get("reconstruct")
    if rebuild:
        legacy = corpora[rebuild["legacy_matrix"]]
        legacy_names = list(legacy["feature_names"])
        if names[: len(legacy_names)] != legacy_names:
            raise SystemExit(
                f"{spec['label']}: the 231-column contract is not a prefix of the "
                "373-column contract, so the verified rebuild does not apply"
            )
        n_shared = len(legacy_names)
        out = np.empty((rows.size, len(declared)), dtype=np.float64)
        out[:, :n_shared] = np.asarray(legacy["X"][rows, :n_shared], dtype=np.float64)
        out[:, n_shared:] = np.asarray(
            corpus["X"][rows, n_shared:], dtype=np.float64
        )
        for column in rebuild["override_from_pe"]:
            out[:, names.index(column)] = np.asarray(
                corpus["X"][rows, names.index(column)], dtype=np.float64
            )
        block = out
    else:
        block = np.asarray(corpus["X"][rows], dtype=np.float64)

    return block if index.size == block.shape[1] else block[:, index]


def _predict(
    spec: dict[str, Any],
    corpora: dict[str, dict[str, Any]],
    rows: np.ndarray,
    declared: list[str],
) -> np.ndarray:
    model, _ = load_estimator(Path(spec["artifact"]))
    block = _feature_block(spec, corpora, rows, declared)
    return model.predict_proba(block)[:, 1]


def _slice_metrics(
    y: np.ndarray, scores: np.ndarray, threshold: float, ids: np.ndarray
) -> dict[str, Any]:
    """Full metric set for one slice, with absent denominators reported as absent.

    ``binary_metrics`` already returns nan for a zero denominator; the point here
    is that a *reported* nan is not the same as an omitted key, so every field is
    emitted and a reader can tell "0.0" from "does not apply".
    """
    block = binary_metrics(y, scores, threshold=threshold).to_dict()
    block["n_distinct_samples"] = int(np.unique(ids).size)
    block["fpr_applicable"] = bool((y == 0).any())
    block["auc_applicable"] = bool(((y == 0).any()) and ((y == 1).any()))
    if not block["fpr_applicable"]:
        block["false_positive_rate_note"] = (
            "no benign rows in this slice, so FPR is undefined rather than 0"
        )
    return block


def _fmt(v: Any) -> str:
    if v is None:
        return "   n/a"
    try:
        f = float(v)
    except (TypeError, ValueError):
        return str(v)
    return "    nan" if np.isnan(f) else f"{f:.5f}"


def analyse(
    cache: Path, *, validation_fraction: float, args_anchor: str = "extended"
) -> dict[str, Any]:
    corpora = {
        PE_MATRIX: _load_corpus_cache(cache, PE_MATRIX),
        LEGACY_MATRIX: _load_corpus_cache(cache, LEGACY_MATRIX),
    }
    pe = corpora[PE_MATRIX]
    pe_names = list(pe["feature_names"])
    bundle, kept, _ = _rebuild_split(
        pe, validation_fraction=validation_fraction, challenge_fraction=0.1
    )
    ids = _subtypes(pe["ids"])
    y = pe["y"]

    # Subtypes are feature-detected on the schema-1.2.0 corpus for *every* row,
    # not just the challenge rows the filename fails to label. Using the same
    # detector everywhere means a subtype's challenge share and its training share
    # are measured the same way and are comparable.
    test_labels = detect_subtypes(pe["X"], pe_names, bundle.test)
    challenge_labels = detect_subtypes(pe["X"], pe_names, bundle.challenge)
    train_labels = detect_subtypes(pe["X"], pe_names, bundle.train)

    train_coverage = {
        s.value: int(np.unique(ids[bundle.train[train_labels == s.value.encode()]]).size)
        for s in PESubtype
    }

    # The anchor's test FPR is the reference every model is matched to. Computed
    # before the loop so it does not depend on iteration order.
    anchor_spec = next(s for s in MODELS if s["label"] == args_anchor)
    anchor_declared = _resolve_names(anchor_spec, cache, pe_names)
    anchor_fpr = float(
        (
            _predict(anchor_spec, corpora, bundle.test, anchor_declared)
            >= float(anchor_spec["threshold"])
        )[y[bundle.test] == 0].mean()
    )

    per_model: dict[str, Any] = {}
    for spec in MODELS:
        declared = _resolve_names(spec, cache, pe_names)
        thr = float(spec["threshold"])
        test_scores = _predict(spec, corpora, bundle.test, declared)
        chal_scores = _predict(spec, corpora, bundle.challenge, declared)

        y_test, y_chal = y[bundle.test], y[bundle.challenge]
        test_block = _slice_metrics(y_test, test_scores, thr, ids[bundle.test])
        chal_block = _slice_metrics(y_chal, chal_scores, thr, ids[bundle.challenge])

        by_subtype: dict[str, Any] = {}
        total_missed = int(chal_block["confusion_matrix"]["fn"])
        for sub in PESubtype:
            label = sub.encode()
            t_mask = test_labels == label
            c_mask = challenge_labels == label
            entry: dict[str, Any] = {
                "distinct_training_samples": train_coverage[sub.value],
                "claimable": bool(
                    train_coverage[sub.value] >= MIN_TRAINING_SAMPLES
                ),
                "test": (
                    dict(_slice_metrics(y_test[t_mask], test_scores[t_mask], thr,
                                        ids[bundle.test[t_mask]]), present=True)
                    if t_mask.any() else {"present": False}
                ),
                "challenge": (
                    dict(_slice_metrics(y_chal[c_mask], chal_scores[c_mask], thr,
                                        ids[bundle.challenge[c_mask]]), present=True)
                    if c_mask.any() else {"present": False}
                ),
            }
            if c_mask.any():
                missed = int(entry["challenge"]["confusion_matrix"]["fn"])
                entry["share_of_all_challenge_misses"] = (
                    missed / total_missed if total_missed else None
                )
                entry["share_of_challenge_rows"] = float(c_mask.mean())
                # Ratio of in-distribution to challenge miss rate. A large value
                # says the subtype degrades out of distribution; ~1 says the
                # challenge set is no harder than the test set for this subtype.
                test_fnr = entry["test"].get("false_negative_rate")
                chal_fnr = entry["challenge"].get("false_negative_rate")
                if test_fnr not in (None,) and not np.isnan(test_fnr) and test_fnr > 0:
                    entry["challenge_over_test_fnr"] = float(chal_fnr / test_fnr)
                else:
                    entry["challenge_over_test_fnr"] = None
            by_subtype[sub.value] = entry

        # --- sensitivity: pooled FNR if one subtype matched its test FNR -------
        # Descriptive bound. Each counterfactual moves exactly one subtype's
        # challenge false negatives and holds every other row's outcome fixed, so
        # the deltas do not sum to the pooled rate and are not meant to.
        sensitivity: dict[str, Any] = {}
        n_chal = int(bundle.challenge.size)
        base_fnr = float(chal_block["false_negative_rate"])
        for sub in PESubtype:
            c_mask = challenge_labels == sub.value.encode()
            test_fnr = by_subtype[sub.value]["test"].get("false_negative_rate")
            if not c_mask.any() or test_fnr is None or np.isnan(test_fnr):
                sensitivity[sub.value] = None
                continue
            n_sub = int(c_mask.sum())
            new_missed = int(round(test_fnr * n_sub))
            new_total = total_missed - int(
                by_subtype[sub.value]["challenge"]["confusion_matrix"]["fn"]
            ) + new_missed
            sensitivity[sub.value] = {
                "rows": n_sub,
                "counterfactual_fnr": new_missed / n_sub,
                "pooled_challenge_fnr_if_matched": new_total / n_chal,
                "pooled_absolute_reduction": base_fnr - new_total / n_chal,
                "pooled_relative_reduction": (
                    (base_fnr - new_total / n_chal) / base_fnr if base_fnr else None
                ),
            }

        # --- equal-FPR view ----------------------------------------------------
        # A challenge FNR on its own is not a comparison: it can always be lowered
        # by lowering the threshold, and M12.1 demonstrates the point at 0.264 test
        # FPR. So each model is also re-thresholded to the anchor's *test* FPR and
        # its challenge FNR read there. Neither threshold is tuned on the rows
        # being scored -- the matched threshold comes from the test split's score
        # distribution, and the challenge rows are only read afterwards.
        negatives = np.sort(test_scores[y_test == 0])
        k = min(max(int(round((1.0 - anchor_fpr) * negatives.size)), 0),
                negatives.size - 1)
        matched_threshold = float(negatives[k])
        chal_pred = chal_scores >= matched_threshold
        equal_fpr = {
            "matched_threshold": matched_threshold,
            "matched_test_fpr": anchor_fpr,
            "challenge_fnr_at_matched_fpr": float((~chal_pred[y_chal == 1]).mean()),
            "challenge_by_subtype_fnr": {
                s.value: (
                    float((~chal_pred[challenge_labels == s.value.encode()][
                        y_chal[challenge_labels == s.value.encode()] == 1
                    ]).mean())
                    if (challenge_labels == s.value.encode()).any() else None
                )
                for s in PESubtype
            },
        }

        per_model[spec["label"]] = {
            "role": spec["role"],
            "artifact": spec["artifact"],
            "matrix_cache_key": spec["matrix"],
            "matrix_rebuilt_from_prior_schema": spec.get("reconstruct"),
            "threshold": thr,
            "threshold_note": spec["threshold_note"],
            "test": test_block,
            "challenge": chal_block,
            "equal_fpr": equal_fpr,
            "by_subtype": by_subtype,
            "sensitivity_to_in_distribution_performance": sensitivity,
        }

    return {
        "protocol": {
            "cache": str(cache),
            "subtype_matrix": PE_MATRIX,
            "equal_fpr_anchor": args_anchor,
            "equal_fpr_anchor_test_fpr": anchor_fpr,
            "subtype_source": (
                "extracted PE metadata via production detect_pe_subtype on every "
                "row; EMBER2024 challenge filenames carry no subtype token"
            ),
            "split_sizes": bundle.sizes(),
            "claim_policy": f">= {MIN_TRAINING_SAMPLES:,} distinct training samples",
            "thresholds": "each model's own; chosen on validation except the "
                          "incumbent's, which is an assumed untuned default. No "
                          "threshold anywhere here was selected on a challenge row.",
            "equal_fpr_note": (
                "each model is re-thresholded so its test FPR equals the anchor's, "
                "using the test split's score distribution; the challenge rows are "
                "read only afterwards. A challenge FNR at a model's own threshold "
                "is not comparable across models, because it can always be lowered "
                "by lowering the threshold."
            ),
            "sensitivity_caveat": (
                "descriptive bound, not a target: each counterfactual moves one "
                "subtype to its test FNR and holds all other rows fixed, so the "
                "reductions do not sum to the pooled rate"
            ),
        },
        "training_coverage": train_coverage,
        "models": per_model,
    }


def render(report: dict[str, Any]) -> None:
    p = report["protocol"]
    print("=" * 104)
    print("CHALLENGE-SET FALSE-NEGATIVE ATTRIBUTION BY PE SUBTYPE")
    print("=" * 104)
    print(f"subtypes from {p['subtype_source']}")
    print(f"claim policy: {p['claim_policy']}")
    print(f"thresholds: {p['thresholds']}")

    print("\nTRAINING COVERAGE (distinct samples in the training split)")
    for sub, n in sorted(report["training_coverage"].items(), key=lambda kv: -kv[1]):
        verdict = "claimable" if n >= MIN_TRAINING_SAMPLES else "NOT CLAIMABLE"
        print(f"  {sub:<9} {n:>9,}  {verdict}")

    print()
    print("=" * 104)
    print("A CHALLENGE FNR AT EACH MODEL'S OWN THRESHOLD IS NOT A COMPARISON")
    print("=" * 104)
    print(f"each model is re-thresholded to the {p['equal_fpr_anchor']} test FPR of "
          f"{p['equal_fpr_anchor_test_fpr']:.5f}")
    print(f"{'model':<20} {'own thr':>9} {'own test FPR':>13} {'own chal FNR':>14} "
          f"{'matched thr':>12} {'chal FNR @equal FPR':>21}")
    for label, m in report["models"].items():
        e = m["equal_fpr"]
        print(f"{label:<20} {m['threshold']:>9.5f} "
              f"{_fmt(m['test']['false_positive_rate']):>13} "
              f"{_fmt(m['challenge']['false_negative_rate']):>14} "
              f"{e['matched_threshold']:>12.5f} "
              f"{_fmt(e['challenge_fnr_at_matched_fpr']):>21}")
    print(f"\n{p['equal_fpr_note']}")

    for label, m in report["models"].items():
        c, t = m["challenge"], m["test"]
        print()
        print("=" * 104)
        print(f"{label}   ({m['role']})")
        rebuilt = m.get("matrix_rebuilt_from_prior_schema")
        if rebuilt:
            print(f"  matrix: REBUILT for schema 1.1.0 from cache "
                  f"{rebuilt['legacy_matrix']} + {m['matrix_cache_key']}; "
                  f"{rebuilt['verification']}")
        print(f"  threshold {m['threshold']:.6f} -- {m['threshold_note']}")
        print(f"  test      n={t['n_rows']:>7,} distinct={t['n_distinct_samples']:>7,} "
              f"AUC={_fmt(t['roc_auc'])} FPR={_fmt(t['false_positive_rate'])} "
              f"FNR={_fmt(t['false_negative_rate'])}")
        print(f"  challenge n={c['n_rows']:>7,} distinct={c['n_distinct_samples']:>7,} "
              f"recall={_fmt(c['recall'])} FNR={_fmt(c['false_negative_rate'])}  "
              f"tp={c['confusion_matrix']['tp']:,} fn={c['confusion_matrix']['fn']:,}")

        print(f"\n  {'subtype':<9} {'chal n':>7} {'distinct':>9} {'mal':>7} {'recall':>8} "
              f"{'FNR':>8} {'FPR':>8} {'TP':>6} {'FN':>6} {'miss share':>11} "
              f"{'chal/test FNR':>13} {'train':>9} {'@eqFPR FNR':>11}")
        for sub, b in m["by_subtype"].items():
            cb = b["challenge"]
            if not cb.get("present"):
                print(f"  {sub:<9} {'absent from the challenge set':>60}")
                continue
            cm = cb["confusion_matrix"]
            ratio = b.get("challenge_over_test_fnr")
            eq = m["equal_fpr"]["challenge_by_subtype_fnr"].get(sub)
            print(f"  {sub:<9} {cb['n_rows']:>7,} {cb['n_distinct_samples']:>9,} "
                  f"{cb['n_positive']:>7,} {_fmt(cb['recall']):>8} "
                  f"{_fmt(cb['false_negative_rate']):>8} "
                  f"{'n/a' if not cb['fpr_applicable'] else _fmt(cb['false_positive_rate']):>8} "
                  f"{cm['tp']:>6,} {cm['fn']:>6,} "
                  f"{_fmt(b['share_of_all_challenge_misses']):>11} "
                  f"{_fmt(ratio) + 'x' if ratio is not None else 'n/a':>13} "
                  f"{b['distinct_training_samples']:>9,} {_fmt(eq):>11}")
        print(f"  FPR on the challenge set is undefined for every slice: the set "
              f"contains no benign rows.")

        print(f"\n  SENSITIVITY -- pooled challenge FNR if this subtype matched its "
              f"own test FNR")
        print(f"  {'subtype':<9} {'rows':>7} {'test FNR':>9} {'chal FNR':>9} "
              f"{'pooled would be':>17} {'abs. drop':>10} {'rel. drop':>10}")
        for sub, s in m["sensitivity_to_in_distribution_performance"].items():
            if s is None:
                print(f"  {sub:<9} {'-- no test rows for this subtype, so no bound':>50}")
                continue
            cb = m["by_subtype"][sub]["challenge"]
            print(f"  {sub:<9} {s['rows']:>7,} "
                  f"{_fmt(m['by_subtype'][sub]['test']['false_negative_rate']):>9} "
                  f"{_fmt(cb['false_negative_rate']):>9} "
                  f"{_fmt(s['pooled_challenge_fnr_if_matched']):>17} "
                  f"{_fmt(s['pooled_absolute_reduction']):>10} "
                  f"{_fmt(100 * s['pooled_relative_reduction']) + '%':>10}")
    print()
    print(f"CAVEAT: {p['sensitivity_caveat']}")
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--anchor", default="extended",
                        help="model whose test FPR the others are matched to")
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)
    report = analyse(
        args.cache, validation_fraction=args.validation_fraction,
        args_anchor=args.anchor,
    )
    render(report)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
