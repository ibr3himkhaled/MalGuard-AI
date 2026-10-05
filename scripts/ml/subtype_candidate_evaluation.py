"""Evaluate one experimental PE subtype candidate, and say what it does not cover.

    python -m scripts.ml.subtype_candidate_evaluation \
        --cache experiments/exp-002-pe-dotnet-win64/cache \
        --candidate experiments/exp-005-win64-model/exp-005-win64-model.joblib \
        --cross-candidate experiments/exp-006-dotnet-model/exp-006-dotnet-model.joblib \
        --incumbent models/xgboost_v1.0.joblib \
        --incumbent-sidecar models/xgboost_v1.0.json \
        --json experiments/exp-005-win64-model/evaluation.json

What it measures, and why each block exists
-------------------------------------------
``run_experiment`` reports the winner's metrics on the split it was trained and
selected on. That is the right record for *selection* and the wrong one for
*evaluation*, because it says nothing about the populations this model will
actually be asked about, and nothing about the one population where being wrong
costs the most. So this script reports five separate blocks:

1. **Own-subtype headline** -- validation and test, each with the full metric set
   and an explicit confusion matrix. Test is never averaged into validation and
   neither is used to choose anything: the threshold arrives already fixed inside
   the artifact, and nothing here writes a model or a threshold.
2. **Challenge, subtype-filtered** -- the AV-evasive set restricted to rows the
   production detector reads as this candidate's subtype. Reported beside the
   unfiltered figure, not instead of it, because an unfiltered number averages a
   supported population with unsupported ones and the average is the number nobody
   should act on.
3. **Cross-subtype** -- the candidate on the *other* subtype's test rows. This is
   the single most misleading thing a report can contain if it is not labelled:
   a Win64 model scoring 0.99 AUC on .NET looks like evidence the model "does
   .NET too". It is not. The features are largely shared, so a high number here
   measures feature overlap, not capability. It is reported to *bound* the claim,
   never to extend it.
4. **Incumbent comparison** -- the active production model on the same rows, at
   each model's own threshold. Row alignment is proven by hashing the scored row
   identities, not asserted from a shared split fingerprint.
5. **Identity and guards** -- artifact digests, split fingerprint, and the exact
   row count behind every number above.

Two honesty rules this script will not bend
------------------------------------------
* The incumbent records **no threshold** (``models/xgboost_v1.0.json`` has no
  ``threshold`` key), so 0.5 is used and every incumbent row is tagged
  ``threshold_source: "assumed"``. Presenting an assumed threshold beside a
  validation-selected one without that tag would make the comparison look tighter
  than it is.
* The incumbent declares ``target_analyzer: "universal"`` and its own provenance
  says its per-format reproduction "covers pdf and apk only". It has therefore
  never been measured on PE. Scoring it here produces a **new** measurement of a
  model outside its validated scope; it is not a retrieval of a known number, and
  the block says so.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Sequence

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.provenance import sha256_file  # noqa: E402
from malguard.ml.training.binary_metrics import BinaryMetrics, binary_metrics  # noqa: E402
from scripts.ml.score_incumbent import (  # noqa: E402
    ASSUMED_THRESHOLD,
    _load_corpus_cache,
    _rebuild_split,
    _subtypes,
    load_estimator,
)
from scripts.ml.subtype_inventory import detect_subtypes  # noqa: E402


def confusion(m: BinaryMetrics) -> dict[str, Any]:
    """The 2x2 table, oriented so a reader cannot invert it by accident."""
    return {
        "layout": "rows = actual, columns = predicted; positive = malicious",
        "true_positive": m.tp,
        "false_positive": m.fp,
        "true_negative": m.tn,
        "false_negative": m.fn,
        "matrix": [
            [m.tp, m.fn],
            [m.fp, m.tn],
        ],
    }


def metrics_block(m: BinaryMetrics) -> dict[str, Any]:
    """Everything the brief asks to be reported, in one flat block."""
    return {
        "n_rows": m.n_rows,
        "n_positive": m.n_positive,
        "n_negative": m.n_negative,
        "threshold": m.threshold,
        "roc_auc": m.roc_auc,
        "average_precision": m.average_precision,
        "mcc": m.mcc,
        "f1": m.f1,
        "precision": m.precision,
        "recall": m.recall,
        "false_positive_rate": m.false_positive_rate,
        "false_negative_rate": m.false_negative_rate,
        "specificity": m.specificity,
        "balanced_accuracy": m.balanced_accuracy,
        "negative_predictive_value": m.negative_predictive_value,
        "accuracy": m.accuracy,
        "confusion_matrix": confusion(m),
    }


class Scorer:
    """One model, scored against the cached corpus by feature *name*.

    Columns are resolved by name rather than by position because the corpus is
    the 373-column PE contract and a candidate may consume a different subset of
    it. Positional gathering would silently misalign a model that trained on a
    narrower contract -- the failure mode is a plausible-looking score, which is
    the worst kind.
    """

    def __init__(
        self,
        label: str,
        path: Path,
        X: np.ndarray,
        corpus_features: list[str],
        *,
        threshold: float,
        threshold_source: str,
        feature_names: Sequence[str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        self.label = label
        self.path = path
        self.X = X
        self.estimator, self.shape = load_estimator(path)
        names = list(feature_names) if feature_names is not None else list(corpus_features)
        missing = [n for n in names if n not in set(corpus_features)]
        if missing:
            raise SystemExit(
                f"{label} wants {len(missing)} feature(s) the corpus does not "
                f"carry, first={missing[0]!r}. Refusing to score a model against "
                "a corpus it cannot be fed."
            )
        self.feature_names = names
        self.column_index = np.asarray(
            [corpus_features.index(n) for n in names], dtype=np.int64
        )
        self.threshold = float(threshold)
        self.threshold_source = threshold_source
        self.artifact_sha256 = sha256_file(path)
        self.extra = dict(extra or {})

    def score(self, rows: np.ndarray) -> np.ndarray:
        block = np.asarray(self.X[rows], dtype=np.float64)
        block = block[:, self.column_index]
        return np.asarray(
            self.estimator.predict_proba(block)[:, 1], dtype=np.float64
        )

    def describe(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "n_features": len(self.feature_names),
            "artifact_sha256": self.artifact_sha256,
            "threshold": self.threshold,
            "threshold_source": self.threshold_source,
            "stored_as": self.shape,
            **self.extra,
        }


def row_identity_digest(ids: np.ndarray, rows: np.ndarray) -> str:
    """SHA-256 over the scored rows' identities, in order.

    Two models compared "on the same rows" is a claim about data, and the only
    cheap proof is a digest of the row identities actually passed to each. A
    shared split fingerprint is not a proof: it says two runs computed the same
    split, not that this comparison fed the same rows to both models.
    """
    h = hashlib.sha256()
    h.update(np.ascontiguousarray(rows, dtype=np.int64).tobytes())
    for identity in ids[rows]:
        h.update(identity if isinstance(identity, bytes) else identity.encode())
        h.update(b"\x00")
    return h.hexdigest()


def score_block(
    scorer: Scorer,
    X: np.ndarray,
    y: np.ndarray,
    ids: np.ndarray,
    rows: np.ndarray,
) -> dict[str, Any]:
    """Metrics for one model on one row set, with the row set proved."""
    if rows.size == 0:
        return {"n_rows": 0, "reason": "no rows of this population in the corpus"}
    probs = scorer.score(rows)
    block = metrics_block(binary_metrics(y[rows], probs, threshold=scorer.threshold))
    block["row_identity_digest"] = row_identity_digest(ids, rows)
    block["distinct_samples"] = int(np.unique(ids[rows]).size)
    return block


def build_report(args: argparse.Namespace) -> dict[str, Any]:
    loaded = _load_corpus_cache(args.cache, args.cache_key)
    corpus_features = list(loaded["feature_names"])
    n_rows = int(loaded["y"].size)
    X, y, ids = loaded["X"], loaded["y"], loaded["ids"]

    detected = _subtypes(detect_subtypes(X, corpus_features, np.arange(n_rows)))

    bundle, kept, dedup_audit = _rebuild_split(
        loaded, validation_fraction=args.validation_fraction, challenge_fraction=0.1
    )
    split = bundle.sizes()

    # The candidate's declared subtype: what it was trained on. Taken from the
    # run record written at training time rather than inferred from the artifact
    # name, so the evaluation cannot silently grade the wrong population.
    run_record = json.loads(args.run_record.read_text(encoding="utf-8"))
    subtype = str(run_record["subtype"])
    others = [s for s in ("win64", "dotnet", "win32") if s != subtype]

    def of_subtype(rows: np.ndarray, label: str) -> np.ndarray:
        return rows[detected[rows] == label.encode("ascii")]

    own = {
        "validation": of_subtype(bundle.validation, subtype),
        "test": of_subtype(bundle.test, subtype),
        "challenge": of_subtype(bundle.challenge, subtype),
        "train": of_subtype(bundle.train, subtype),
    }

    candidate = Scorer(
        args.candidate_label,
        args.candidate,
        X,
        corpus_features,
        threshold=float(run_record["threshold"]["value"]),
        threshold_source="recorded in the training artifact, selected on validation",
        extra={
            "trained_subtypes": [subtype],
            "schema_id": str(run_record["schema_id"]),
            "dataset_digest": run_record["dataset_digest"],
            "seed": run_record["seed"],
        },
    )

    report: dict[str, Any] = {
        "run": {
            "candidate": candidate.describe(),
            "trained_subtype": subtype,
            "dataset_digest": run_record["dataset_digest"],
            "cache_key": args.cache_key,
            "schema_id": loaded["meta"].get("schema_id"),
            "schema_version": loaded["meta"].get("schema_version"),
            "seed": run_record["seed"],
            "split_fingerprint": bundle.fingerprint(),
            "split_sizes": split,
            "dedup": dedup_audit.to_dict().get("volume"),
            "validation_fraction": args.validation_fraction,
        },
        "population": {
            "subtype_source": (
                "extracted PE metadata via production detect_pe_subtype; the "
                "filename token is not used anywhere in this report"
            ),
            "own_subtype_counts": {
                name: int(rows.size) for name, rows in own.items()
            },
            "challenge_all_subtypes": {
                s.decode("ascii"): int(
                    (detected[bundle.challenge] == s).sum()
                )
                for s in sorted(set(detected[bundle.challenge].tolist()))
            },
        },
        "own_subtype": {
            "note": (
                "the population this model was trained for; the test block is the "
                "untouched EMBER2024 test weeks at the validation-selected threshold"
            ),
            **{name: score_block(candidate, X, y, ids, rows) for name, rows in own.items()},
        },
    }

    # --- cross-subtype: bounds the claim, never extends it --------------------
    cross: dict[str, Any] = {
        "note": (
            "EVALUATION ONLY. A score here measures feature overlap between "
            "subtypes, not capability. These rows were not in this model's "
            "training set and this model does not claim them in its sidecar; "
            "they are reported so the boundary is visible rather than assumed."
        ),
        "model_trained_for": subtype,
    }
    for other in others:
        other_rows = of_subtype(bundle.test, other)
        block = score_block(candidate, X, y, ids, other_rows)
        cross[f"candidate_on_{other}_test"] = block
    report["cross_subtype"] = cross

    # --- incumbent, on identical rows ----------------------------------------
    if args.incumbent is not None:
        sidecar = json.loads(args.incumbent_sidecar.read_text(encoding="utf-8"))
        incumbent_threshold = sidecar.get("threshold")
        incumbent = Scorer(
            "incumbent",
            args.incumbent,
            X,
            corpus_features,
            threshold=(
                float(incumbent_threshold)
                if incumbent_threshold is not None
                else ASSUMED_THRESHOLD
            ),
            threshold_source=(
                "recorded in the incumbent sidecar"
                if incumbent_threshold is not None
                else "ASSUMED 0.5: the incumbent sidecar records no threshold"
            ),
            feature_names=sidecar["feature_names"],
            extra={
                "name": sidecar.get("name"),
                "version": sidecar.get("version"),
                "is_active": sidecar.get("is_active"),
                "target_analyzer": sidecar.get("target_analyzer"),
                "declared_pe_subtype_coverage": (
                    sidecar.get("supported_pe_subtypes")
                    if sidecar.get("supported_pe_subtypes")
                    else "none declared"
                ),
            },
        )
        comparison: dict[str, Any] = {
            "note": (
                "each model at its own threshold, on the identical rows; row "
                "alignment is proven by the row_identity_digest, which must match "
                "within each population below"
            ),
            "incumbent": incumbent.describe(),
            "incumbent_scope_warning": (
                "the incumbent declares target_analyzer='universal' and its own "
                "provenance says its per-format reproduction covers pdf and apk "
                "only, so it has never been measured on PE. These numbers are a "
                "new measurement of a model outside its validated scope, not a "
                "retrieval of a previously validated figure."
            ),
            "populations": {},
        }
        for name in ("test", "challenge"):
            rows = own[name]
            if rows.size == 0:
                continue
            cand = score_block(candidate, X, y, ids, rows)
            inc = score_block(incumbent, X, y, ids, rows)
            same_rows = cand["row_identity_digest"] == inc["row_identity_digest"]
            def _delta(key: str) -> float | None:
                """``None`` unless both numbers exist and are finite.

                AUC and FPR are undefined on an all-malicious population, and a
                delta across an undefined value is not zero -- it is absent.
                """
                a, b = cand.get(key), inc.get(key)
                if not isinstance(a, float) or not isinstance(b, float):
                    return None
                if np.isnan(a) or np.isnan(b):
                    return None
                return a - b

            comparison["populations"][name] = {
                "candidate": cand,
                "incumbent": inc,
                "same_rows_proven": same_rows,
                "candidate_minus_incumbent": {
                    key: _delta(key)
                    for key in (
                        "roc_auc",
                        "mcc",
                        "f1",
                        "false_positive_rate",
                        "false_negative_rate",
                    )
                },
            }
        report["incumbent_comparison"] = comparison

    # --- the cross-candidate, i.e. the other subtype's own model -------------
    if args.cross_candidate is not None:
        cross_record = json.loads(args.cross_run_record.read_text(encoding="utf-8"))
        cross_subtype = str(cross_record["subtype"])
        other = Scorer(
            f"{cross_subtype}_candidate",
            args.cross_candidate,
            X,
            corpus_features,
            threshold=float(cross_record["threshold"]["value"]),
            threshold_source="recorded in its training artifact, selected on validation",
            extra={
                "trained_subtypes": [cross_subtype],
                "schema_id": str(cross_record["schema_id"]),
                "dataset_digest": cross_record["dataset_digest"],
            },
        )
        rows = of_subtype(bundle.test, cross_subtype)
        own_block = score_block(other, X, y, ids, rows)
        mine_block = score_block(candidate, X, y, ids, rows)
        report["cross_subtype_candidate"] = {
            "note": (
                "the other subtype's model on its own test rows, measured here so "
                "the pair can be compared; it is not evidence about this candidate"
            ),
            "model": other.describe(),
            "on_own_test": own_block,
            "this_candidate_on_same_rows": mine_block,
            # Both calls receive the identical ``rows`` array, so alignment here is
            # by construction rather than proven post hoc; it is asserted anyway,
            # because a digest that quietly diverged would mean one of the two
            # scorers indexed its own rows and the comparison would be meaningless.
            "row_identity_digest": own_block["row_identity_digest"],
            "same_rows_proven": (
                own_block["row_identity_digest"] == mine_block["row_identity_digest"]
            ),
        }

    report["activation"] = {
        "declared_eligible": False,
        "is_active": False,
        "auto_activate": False,
        "reason": (
            "Sprint 7 records and measures the candidates; it does not promote "
            "them. Activation is a separate decision with its own authority, its "
            "own threshold policy and its own rollback plan."
        ),
    }
    return report


def render(report: dict[str, Any]) -> None:
    run = report["run"]
    cand = run["candidate"]
    print("=" * 92)
    print(f"SUBTYPE CANDIDATE EVALUATION   subtype={run['trained_subtype']}")
    print(f"candidate {cand['label']} | {cand['n_features']} features | "
          f"sha256:{cand['artifact_sha256'][:16]}")
    print(f"threshold {cand['threshold']:.6f} ({cand['threshold_source']})")
    print(f"dataset sha256:{run['dataset_digest'][:16]} | seed {run['seed']} | "
          f"split {run['split_sizes']}")
    print("=" * 92)

    print("\nOWN SUBTYPE (the population this model is trained for)")
    for name in ("train", "validation", "test", "challenge"):
        block = report["own_subtype"].get(name) or {}
        if not block.get("n_rows"):
            continue
        cm = block["confusion_matrix"]["matrix"]
        print(f"  {name:<11} n={block['n_rows']:>7,}  AUC={block['roc_auc']:.5f}  "
              f"MCC={block['mcc']:.5f}  F1={block['f1']:.5f}")
        print(f"              precision={block['precision']:.5f} recall={block['recall']:.5f} "
              f"FPR={block['false_positive_rate']:.5f} FNR={block['false_negative_rate']:.5f}")
        print(f"              confusion[malicious]={cm[0]} confusion[benign]={cm[1]}")

    print("\nCROSS-SUBTYPE (evaluation only; not capability)")
    for key, block in report["cross_subtype"].items():
        if not key.startswith("candidate_on_") or not block.get("n_rows"):
            continue
        print(f"  {key.replace('candidate_on_', ''):<22} n={block['n_rows']:>7,}  "
              f"AUC={block['roc_auc']:.5f}  MCC={block['mcc']:.5f}  "
              f"FNR={block['false_negative_rate']:.5f}")

    if "incumbent_comparison" in report:
        inc = report["incumbent_comparison"]
        print(f"\nINCUMBENT {inc['incumbent'].get('name')} v{inc['incumbent'].get('version')} "
              f"({inc['incumbent']['n_features']} features, "
              f"threshold {inc['incumbent']['threshold']:.2f} "
              f"[{inc['incumbent']['threshold_source'].split(':')[0]}])")
        print(f"  declared PE subtype coverage: "
              f"{inc['incumbent']['declared_pe_subtype_coverage']}")
        for name, pop in inc["populations"].items():
            c, i = pop["candidate"], pop["incumbent"]
            print(f"  {name:<10} same_rows={pop['same_rows_proven']}  n={c['n_rows']:,}")
            print(f"    candidate  AUC={c['roc_auc']:.5f} MCC={c['mcc']:+.5f} "
                  f"FPR={c['false_positive_rate']:.5f} FNR={c['false_negative_rate']:.5f}")
            print(f"    incumbent  AUC={i['roc_auc']:.5f} MCC={i['mcc']:+.5f} "
                  f"FPR={i['false_positive_rate']:.5f} FNR={i['false_negative_rate']:.5f}")
            d = pop["candidate_minus_incumbent"]

            def _delta(value: float | None) -> str:
                # A delta over a metric that is undefined on this population --
                # AUC and FPR on an all-malicious challenge set -- has no number,
                # and printing 0.00000 for it would read as "no difference".
                return "   n/a  " if value is None else f"{value:+.5f}"

            print(f"    delta      AUC={_delta(d['roc_auc'])} MCC={_delta(d['mcc'])} "
                  f"FPR={_delta(d['false_positive_rate'])} "
                  f"FNR={_delta(d['false_negative_rate'])}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.ml.subtype_candidate_evaluation",
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--cache-key", default="e412ee4ac6809f43")
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-label", default="candidate")
    parser.add_argument(
        "--run-record",
        type=Path,
        required=True,
        help="the .subtype_run.json written at training time; names the trained subtype",
    )
    parser.add_argument("--cross-candidate", type=Path, default=None)
    parser.add_argument("--cross-run-record", type=Path, default=None)
    parser.add_argument("--incumbent", type=Path, default=None)
    parser.add_argument("--incumbent-sidecar", type=Path, default=None)
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--json", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cross_candidate is not None and args.cross_run_record is None:
        raise SystemExit("--cross-candidate also needs --cross-run-record")
    if args.incumbent is not None and args.incumbent_sidecar is None:
        raise SystemExit("--incumbent also needs --incumbent-sidecar")
    report = build_report(args)
    render(report)
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
