"""Choose operating points on validation, then evaluate them once on test and challenge.

The rule this script exists to enforce
-------------------------------------
A threshold is chosen using **validation labels only**, and every threshold it
chooses is frozen before test or challenge is read. The two phases are separate
functions and the ledger records which phase produced each number, so a reader can
confirm that no operating point was added, dropped or re-tuned after seeing a
held-out result.

That matters more than usual here because Youden's J -- the objective the existing
pipeline uses -- maximises ``TPR - FPR`` and therefore does not penalise false
positives at all. An operator running a malware scanner faces an explicit cost
ratio between a missed detection and a false quarantine, and Youden's J encodes no
such ratio. This script therefore selects a *family* of operating points from
several objectives, including cost-ratio-derived ones, and reports what each costs
and buys.

What is deliberately not done
-----------------------------
* No winner is declared. Which operating point to ship is a product decision that
  depends on a cost ratio the repository does not record.
* The challenge set is evaluated at the frozen points and never used to select
  one. It is an external robustness measurement, and a threshold chosen to look
  good on it would be meaningless -- the set is entirely malicious, so any
  threshold that flagged everything would score a perfect recall on it.
* The test set is not consulted during selection. It appears only in the frozen
  evaluation phase.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Callable

import numpy as np

from malguard.ml.pe_subtypes import PESubtype
from malguard.ml.training.binary_metrics import binary_metrics, select_threshold

from scripts.ml.challenge_attribution import MODELS, _feature_block, _resolve_names
from scripts.ml.score_incumbent import (
    _load_corpus_cache,
    _rebuild_split,
    _subtypes,
    load_estimator,
)
from scripts.ml.subtype_inventory import detect_subtypes

#: Validation truth and scores for the run in progress. Module-level because
#: :func:`select_threshold` takes a single-argument callable and threading two
#: arrays through every objective would obscure the objectives themselves, which
#: are the part a reader needs to check. Set exactly once, in ``main``.
_Y: np.ndarray = np.empty(0)
_P: np.ndarray = np.empty(0)


def make_objective(
    kind: str, parameter: float | None
) -> tuple[Callable[[float], float], str]:
    """Return ``(objective, human description)`` for one operating-point family.

    Cost ratios are expressed as **false negatives per false positive** -- "one
    missed detection justifies N false quarantines" -- because that is the form an
    operator can argue about. A ratio of 1 means the two errors cost the same; 50
    means a scanner should cry wolf.

    Every objective here is a function of the *validation* metrics at a candidate
    threshold. None of them can see test or challenge rows, which is what makes
    phase 1 separable from phase 2.
    """
    if kind == "youden":
        def objective(t: float) -> float:
            m = binary_metrics(_Y, _P, threshold=t)
            return m.recall - m.false_positive_rate

        return objective, "Youden's J (TPR - FPR); does not penalise false positives"

    if kind == "cost_ratio":
        assert parameter is not None
        cost_fn, cost_fp = float(parameter), 1.0

        def objective(t: float) -> float:
            m = binary_metrics(_Y, _P, threshold=t)
            # Negated: the selector maximises, and cost is to be minimised.
            return -(cost_fn * m.false_negative_rate + cost_fp * m.false_positive_rate)

        return objective, (
            f"expected cost at cost_fn:cost_fp = {parameter:g}:1 "
            f"(one missed detection justifies {parameter:g} false quarantines)"
        )

    if kind == "max_fpr":
        assert parameter is not None

        def objective(t: float) -> float:
            m = binary_metrics(_Y, _P, threshold=t)
            # A breach is dominated by any feasible threshold, so the optimiser
            # cannot trade a little recall for an FPR it was told not to exceed.
            if m.false_positive_rate > parameter:
                return -1e9 - m.false_positive_rate
            return m.recall

        return objective, f"maximise recall subject to validation FPR <= {parameter:g}"

    if kind == "min_recall":
        assert parameter is not None

        def objective(t: float) -> float:
            m = binary_metrics(_Y, _P, threshold=t)
            if m.recall < parameter:
                return -1e9 + m.recall
            return -m.false_positive_rate

        return objective, f"minimise FPR subject to validation recall >= {parameter:g}"

    raise ValueError(f"unknown objective kind {kind!r}")


def select_operating_points(
    y_validation: np.ndarray, scores: np.ndarray
) -> list[dict[str, Any]]:
    """Every candidate operating point, each chosen on validation alone."""
    global _Y, _P
    _Y, _P = y_validation, scores

    families: list[tuple[str, float | None, str]] = [
        ("library_default", None, "fixed 0.5; the library default, not tuned"),
        ("youden", None, None),  # description filled by make_objective
        ("cost_ratio", 1.0, None),
        ("cost_ratio", 10.0, None),
        ("cost_ratio", 50.0, None),
        ("max_fpr", 0.010, None),
        ("max_fpr", 0.020, None),
        ("max_fpr", 0.050, None),
        ("min_recall", 0.990, None),
        ("min_recall", 0.995, None),
    ]

    points: list[dict[str, Any]] = []
    for kind, parameter, description in families:
        if kind == "library_default":
            threshold = 0.5
            desc = description
            candidates = 1
        else:
            objective, desc = make_objective(kind, parameter)
            choice = select_threshold(
                y_validation, scores, objective=objective, name=kind
            )
            threshold = choice.value
            candidates = choice.candidates_considered
        m = binary_metrics(y_validation, scores, threshold=threshold)
        points.append(
            {
                "family": kind if parameter is None else f"{kind}:{parameter:g}",
                "objective": desc,
                "selected_on": "validation",
                "threshold": float(threshold),
                "candidates_considered": candidates,
                "validation": _slim(m),
            }
        )
    return points


def _slim(m: Any) -> dict[str, Any]:
    d = m.to_dict()
    return {
        k: d[k]
        for k in (
            "n_rows", "n_positive", "n_negative", "threshold", "tp", "fp", "tn",
            "fn", "precision", "recall", "f1", "mcc", "roc_auc",
            "false_positive_rate", "false_negative_rate",
        )
    }


def evaluate_frozen(
    y: np.ndarray, scores: np.ndarray, threshold: float, ids: np.ndarray
) -> dict[str, Any]:
    """Evaluate one *already chosen* threshold. Selection is not re-run here."""
    return _slim(binary_metrics(y, scores, threshold=threshold)) | {
        "n_distinct_samples": int(np.unique(ids).size)
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--model", default="extended",
                        help="which entry of the shared model table to analyse")
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)

    spec = next((s for s in MODELS if s["label"] == args.model), None)
    if spec is None:
        raise SystemExit(f"unknown model {args.model!r}; have {[s['label'] for s in MODELS]}")

    cache = args.cache
    corpora = {
        key: _load_corpus_cache(cache, key)
        for key in {s["matrix"] for s in MODELS}
        | {s["reconstruct"]["legacy_matrix"] for s in MODELS if s.get("reconstruct")}
    }
    pe = corpora["e412ee4ac6809f43"]
    pe_names = list(pe["feature_names"])
    bundle, _, _ = _rebuild_split(
        pe, validation_fraction=args.validation_fraction, challenge_fraction=0.1
    )
    ids = _subtypes(pe["ids"])
    declared = _resolve_names(spec, cache, pe_names)

    def scores(rows: np.ndarray) -> np.ndarray:
        model, _ = load_estimator(Path(spec["artifact"]))
        block = _feature_block(spec, corpora, rows, declared)
        return model.predict_proba(block)[:, 1]

    # ---------------- PHASE 1: selection, validation only -------------------
    val_scores = scores(bundle.validation)
    points = select_operating_points(pe["y"][bundle.validation], val_scores)

    # ---------------- PHASE 2: frozen evaluation ---------------------------
    # Thresholds are fixed above. Nothing below chooses one.
    test_scores = scores(bundle.test)
    chal_scores = scores(bundle.challenge)
    test_labels = detect_subtypes(pe["X"], pe_names, bundle.test)
    chal_labels = detect_subtypes(pe["X"], pe_names, bundle.challenge)

    for point in points:
        thr = point["threshold"]
        point["test"] = evaluate_frozen(
            pe["y"][bundle.test], test_scores, thr, ids[bundle.test]
        )
        point["challenge"] = evaluate_frozen(
            pe["y"][bundle.challenge], chal_scores, thr, ids[bundle.challenge]
        )
        point["test_by_subtype"] = {
            s.value: evaluate_frozen(
                pe["y"][bundle.test[test_labels == s.value.encode()]],
                test_scores[test_labels == s.value.encode()],
                thr,
                ids[bundle.test[test_labels == s.value.encode()]],
            )
            for s in PESubtype if (test_labels == s.value.encode()).any()
        }
        point["challenge_by_subtype"] = {
            s.value: evaluate_frozen(
                pe["y"][bundle.challenge[chal_labels == s.value.encode()]],
                chal_scores[chal_labels == s.value.encode()],
                thr,
                ids[bundle.challenge[chal_labels == s.value.encode()]],
            )
            for s in PESubtype if (chal_labels == s.value.encode()).any()
        }

    report = {
        "model": args.model,
        "artifact": spec["artifact"],
        "protocol": {
            "phase_1": "thresholds chosen on the validation split only",
            "phase_2": "each frozen threshold evaluated once on test and challenge",
            "split_sizes": bundle.sizes(),
            "challenge_note": (
                "the challenge set is entirely malicious, so precision is "
                "undefined there (there are no benign rows to be falsely positive "
                "about) and MCC is undefined for the same reason. It is reported as "
                "nan rather than 0."
            ),
            "no_winner_declared": (
                "choosing among these requires a cost ratio for a missed detection "
                "versus a false quarantine. The repository records none, so this "
                "script reports the trade-off and stops."
            ),
        },
        "operating_points": points,
    }

    print("=" * 118)
    print(f"OPERATING POINTS -- {args.model}")
    print(f"  phase 1: every threshold chosen on validation "
          f"({bundle.validation.size:,} rows) only")
    print(f"  phase 2: each frozen threshold evaluated once on test "
          f"({bundle.test.size:,} rows) and challenge ({bundle.challenge.size:,} rows)")
    print("=" * 118)

    print(f"\n{'family':<20} {'thr':>9} | {'VAL FPR':>8} {'VAL FNR':>8} "
          f"{'VAL MCC':>8} {'VAL P':>7} {'VAL R':>7}")
    for p in points:
        v = p["validation"]
        print(f"{p['family']:<20} {p['threshold']:>9.5f} | "
              f"{v['false_positive_rate']:>8.5f} {v['false_negative_rate']:>8.5f} "
              f"{v['mcc']:>8.5f} {v['precision']:>7.4f} {v['recall']:>7.4f}")

    print(f"\n{'family':<20} {'thr':>9} | {'TEST FPR':>9} {'TEST FNR':>9} "
          f"{'TEST MCC':>9} {'TEST P':>7} {'TEST R':>7} {'TEST F1':>8} "
          f"{'| CHAL FNR':>10} {'CHAL R':>8}")
    for p in points:
        t, c = p["test"], p["challenge"]
        print(f"{p['family']:<20} {p['threshold']:>9.5f} | "
              f"{t['false_positive_rate']:>9.5f} {t['false_negative_rate']:>9.5f} "
              f"{t['mcc']:>9.5f} {t['precision']:>7.4f} {t['recall']:>7.4f} "
              f"{t['f1']:>8.5f} {c['false_negative_rate']:>10.5f} {c['recall']:>8.4f}")

    print("\nPER-SUBTYPE AT EACH FROZEN POINT (test)")
    subtypes = sorted(points[0]["test_by_subtype"])
    print(f"  {'family':<20} " + " ".join(f"{s + ' FNR':>14}" for s in subtypes))
    for p in points:
        cells = " ".join(
            f"{p['test_by_subtype'][s]['false_negative_rate']:>14.5f}" for s in subtypes
        )
        print(f"  {p['family']:<20} {cells}")

    print("\nPER-SUBTYPE AT EACH FROZEN POINT (challenge)")
    csubtypes = sorted(points[0]["challenge_by_subtype"])
    print(f"  {'family':<20} " + " ".join(f"{s + ' FNR':>14}" for s in csubtypes))
    for p in points:
        cells = " ".join(
            f"{p['challenge_by_subtype'][s]['false_negative_rate']:>14.5f}"
            for s in csubtypes
        )
        print(f"  {p['family']:<20} {cells}")

    print("\nOBJECTIVES")
    for p in points:
        print(f"  {p['family']:<20} {p['objective']}")
    print(f"\n{report['protocol']['challenge_note']}")
    print(f"NO WINNER DECLARED: {report['protocol']['no_winner_declared']}")
    print()

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
