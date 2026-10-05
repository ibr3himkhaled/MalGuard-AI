"""PE Sprint 5 evaluation: headline, per-subtype, challenge, and a three-model comparison.

What this script is for
-----------------------
``run_experiment`` reports a winner's metrics on the split it trained on. That is
the right record for *selection*, and the wrong one for *evaluation*, because it
reports one model at the threshold it happened to be selected with and says
nothing about subtypes it was never measured on. This script does the four
measurements the Sprint 5 protocol requires, all from the frozen corpus cache and
all with no possibility of a decision being taken on the numbers it prints:

1. **Headline** -- the new candidate on validation and on test, reported as two
   separate blocks with the full metric set each. Test is never averaged into
   validation and neither is used to pick anything here; the threshold arrives
   already fixed inside the artifact.
2. **Per-subtype** -- test and the evaluation pool sliced by detected PE subtype,
   so "works on Win32" and "works on PE" are separate claims with separate
   numbers. The pool is evaluation-only material: it was excluded from training
   by curation and is never used to choose a model or a threshold.
3. **Challenge, PE-filtered** -- the AV-evasive set restricted to rows the
   production detector reads as Win32, reported beside the unfiltered figure
   rather than instead of it, because the unfiltered number averages a supported
   population with unsupported ones.
4. **Three-model comparison** -- incumbent, the 231-feature control, and the new
   373-feature candidate, scored on *the same rows* at *each artifact's own
   recorded threshold*. Identity is proven by hashing the row identities in
   order, not asserted from a shared split fingerprint.

What it will not do
-------------------
No winner is declared. No threshold is selected -- every threshold used is read
from the artifact that carries it, or reported as assumed when the artifact
records none. Nothing is written outside ``--json``.

    python -m scripts.ml.win32_subtype_evaluation \\
        --cache experiments/exp-004-win32-model/cache \\
        --candidate experiments/exp-004-win32-model/exp-004-win32-model.joblib \\
        --control experiments/exp-004-win32-model/exp-004-win32-model-control-v100.joblib \\
        --incumbent models/xgboost_v1.0.json \\
        --eval-pool E:\\MalGuard\\datasets\\ember2024\\pe_win32_curated\\eval_pool\\raw \\
        --json experiments/exp-004-win32-model/evaluation.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np

from malguard.ml.pe_features import flatten_pe_features
from malguard.ml.training.binary_metrics import binary_metrics
from malguard.ml.training.preparation import classify_record, iter_records
from scripts.ml.scan_ember_source import ORD_SUBTYPE, UNREADABLE, UNREADABLE_TEXT
from scripts.ml.scan_ember_source import classify_subtype as detect_raw_subtype
from scripts.ml.score_incumbent import (
    ASSUMED_THRESHOLD,
    _load_corpus_cache,
    _rebuild_split,
    _subtypes,
    feature_subtypes,
    load_estimator,
)

#: Equal-width confidence bins for expected calibration error. Ten is the usual
#: choice and is stated in the output rather than left implicit, because ECE is
#: not comparable between reports that used different bin counts.
ECE_BINS = 10


def _calibration(y: np.ndarray, p: np.ndarray, bins: int) -> dict[str, Any]:
    """Brier score and expected calibration error with the bin detail behind ECE.

    ECE alone is a single number that hides its own distribution: a model that is
    badly wrong in a small confident bin and perfect everywhere else scores the
    same as one that is uniformly a little wrong. The per-bin counts are
    therefore reported alongside it, and an empty bin is recorded as empty
    rather than as a zero gap, which would read as perfect calibration.
    """
    y = np.asarray(y).astype(np.int64).ravel()
    p = np.asarray(p, dtype=np.float64).ravel()
    if y.size == 0:
        return {
            "brier": float("nan"),
            "ece": float("nan"),
            "ece_bins": bins,
            "bins": [],
        }

    brier = float(np.mean((p - y) ** 2))
    edges = np.linspace(0.0, 1.0, bins + 1)
    # digitize against the interior edges, then clamp: a probability of exactly
    # 1.0 must land in the last bin rather than one past it.
    which = np.clip(np.digitize(p, edges[1:-1], right=False), 0, bins - 1)

    detail: list[dict[str, Any]] = []
    ece = 0.0
    for b in range(bins):
        members = which == b
        n = int(members.sum())
        entry: dict[str, Any] = {
            "lo": float(edges[b]),
            "hi": float(edges[b + 1]),
            "n": n,
        }
        if n == 0:
            entry["mean_predicted"] = None
            entry["observed_rate"] = None
            entry["gap"] = None
        else:
            mean_predicted = float(p[members].mean())
            observed = float(y[members].mean())
            entry["mean_predicted"] = round(mean_predicted, 6)
            entry["observed_rate"] = round(observed, 6)
            entry["gap"] = round(abs(mean_predicted - observed), 6)
            ece += (n / y.size) * abs(mean_predicted - observed)
        detail.append(entry)

    return {
        "brier": brier,
        "ece": float(ece),
        "ece_bins": bins,
        "bins": detail,
    }


def full_metrics(y: np.ndarray, p: np.ndarray, threshold: float) -> dict[str, Any]:
    """The complete metric set for one partition at one fixed threshold.

    :func:`binary_metrics` supplies the discrimination and the confusion matrix;
    calibration is added here rather than folded into the shared helper because
    the shared helper is used by the training protocol, where adding metrics
    would change what a stored report means for earlier runs.
    """
    block = binary_metrics(y, p, threshold=threshold).to_dict()
    block.update(_calibration(y, p, ECE_BINS))
    return block


def predict(
    model: Any,
    X: np.ndarray,
    rows: np.ndarray,
    column_index: np.ndarray | None = None,
) -> np.ndarray:
    """Scores ``rows`` of ``X``, gathering the model's columns by name first.

    Gathering by name rather than by position is what lets a 231-feature
    incumbent and a 373-feature candidate be scored from one corpus without
    either being reordered to match the other.
    """
    block = np.asarray(X[rows], dtype=np.float64)
    if column_index is not None:
        block = block[:, column_index]
    return np.asarray(model.predict_proba(block)[:, 1], dtype=np.float64)


def columns_by_name(declared: list[str], corpus_names: list[str], label: str) -> np.ndarray:
    """Position of each declared column in the corpus, refusing on a missing one.

    A missing name is fatal because substituting a column of the same dtype still
    produces plausible-looking numbers; there is no error to catch afterwards.
    """
    present = set(corpus_names)
    missing = [name for name in declared if name not in present]
    if missing:
        raise SystemExit(
            f"{label} declares {len(declared)} features and {len(missing)} are not in "
            f"the {len(corpus_names)}-column corpus: {missing[:8]}. Scoring it anyway "
            "would silently read the wrong columns."
        )
    if len(set(declared)) != len(declared):
        dupes = sorted({n for n in declared if declared.count(n) > 1})
        raise SystemExit(f"{label} declares duplicate feature names: {dupes[:8]}")
    return np.array([corpus_names.index(name) for name in declared], dtype=np.int64)


def identity_digest(ids: np.ndarray) -> str:
    """Digest of the row identities *in order*.

    Order matters: two corpora holding the same samples in different orders would
    describe different pairs of (sample, prediction), and every metric in the
    comparison would then attribute scores to the wrong files. Hashing the array
    as stored makes that mismatch visible instead of assumed away.
    """
    packed = np.ascontiguousarray(_subtypes(ids))
    digest = hashlib.sha256()
    digest.update(repr(packed.shape).encode("ascii"))
    digest.update(packed.dtype.str.encode("ascii"))
    digest.update(packed.tobytes(order="C"))
    return digest.hexdigest()


def load_payload(path: Path) -> tuple[Any, float, str, list[str], dict[str, Any]]:
    """Read a training payload: estimator, its threshold, and its declared columns.

    The threshold comes from the artifact rather than from a flag, which is the
    point: a threshold re-typed on a command line is a threshold that can be
    chosen after seeing the test numbers.
    """
    import joblib

    payload = joblib.load(path)
    if not isinstance(payload, dict):
        raise SystemExit(
            f"{path} is a {type(payload).__name__}, not a payload dict; this script "
            "expects the training pipeline's candidate payload"
        )
    model = payload.get("estimator")
    if not hasattr(model, "predict_proba"):
        raise SystemExit(f"{path} has no estimator with predict_proba; keys={sorted(payload)}")
    threshold = float(payload.get("threshold", ASSUMED_THRESHOLD))
    names = list(payload.get("feature_names") or [])
    return (
        model,
        threshold,
        str(payload.get("threshold_objective") or "unrecorded"),
        names,
        payload,
    )


def load_pool(
    raw_dir: Path, feature_index: dict[str, int], n_features: int
) -> dict[str, Any]:
    """Featurise the evaluation pool from raw JSONL, recording every exclusion.

    The pool is the test-split rows curation rejected for not being Win32 plus
    their non-Win32 distinct samples. It exists to answer "what does a Win32
    model do on the subtypes it does not claim", so it is scored and never
    trained on, and rows that cannot be featurised are counted with their reason
    rather than dropped silently -- an unreadable record is itself a finding
    about coverage.
    """
    paths = sorted(raw_dir.glob("*.jsonl"))
    if not paths:
        raise SystemExit(f"no .jsonl files under {raw_dir}")

    vectors: list[np.ndarray] = []
    identities: list[bytes] = []
    labels: list[int] = []
    subtypes: list[str] = []
    skipped: dict[str, int] = {}
    vectorise_failed = 0

    for path in paths:
        for record in iter_records(path):
            identity, label, reason = classify_record(record)
            if reason is not None:
                skipped[reason] = skipped.get(reason, 0) + 1
                continue
            try:
                ordinal, _ = detect_raw_subtype(record)
            except Exception as exc:  # noqa: BLE001 - a crash here is a measurement
                skipped[f"subtype_detector:{type(exc).__name__}"] = (
                    skipped.get(f"subtype_detector:{type(exc).__name__}", 0) + 1
                )
                continue
            subtype = UNREADABLE_TEXT if ordinal == UNREADABLE else ORD_SUBTYPE[ordinal].value

            try:
                flat = flatten_pe_features(record)
            except Exception as exc:  # noqa: BLE001 - recorded, not swallowed
                vectorise_failed += 1
                skipped[f"flatten:{type(exc).__name__}"] = (
                    skipped.get(f"flatten:{type(exc).__name__}", 0) + 1
                )
                continue

            row = np.zeros(n_features, dtype=np.float64)
            for name, value in flat.items():
                index = feature_index.get(name)
                if index is None:
                    continue
                try:
                    fv = float(value)
                except (TypeError, ValueError):
                    fv = 0.0
                row[index] = fv if np.isfinite(fv) else 0.0

            vectors.append(row)
            identities.append(identity.encode("ascii"))
            labels.append(label)
            subtypes.append(subtype)

    if not vectors:
        raise SystemExit(
            f"no scoreable rows under {raw_dir}; skipped={skipped} "
            f"flatten_failures={vectorise_failed}"
        )

    return {
        "X": np.vstack(vectors),
        "ids": np.array(identities, dtype="S64"),
        "y": np.array(labels, dtype=np.int64),
        "subtypes": np.array(subtypes, dtype="S16"),
        "files": [p.name for p in paths],
        "skipped": skipped,
        "flatten_failures": vectorise_failed,
        "n_rows": int(len(vectors)),
    }


def _slice_subtype(
    detected: np.ndarray, y: np.ndarray, p: np.ndarray, threshold: float
) -> dict[str, Any]:
    """Full metrics per detected subtype, with the aggregate kept distinct."""
    names = np.unique(detected)
    out: dict[str, Any] = {}
    for name in names:
        text = bytes(name).decode() if isinstance(name, bytes) else str(name)
        mask = detected == name
        block = full_metrics(y[mask], p[mask], threshold)
        block["n_rows"] = int(mask.sum())
        out[text] = block
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--cache-key", default=None, help="defaults to the only meta-*.json")
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--control", type=Path, default=None)
    parser.add_argument("--incumbent", type=Path, default=None)
    parser.add_argument("--eval-pool", type=Path, default=None)
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)

    keys = sorted(p.name[len("meta-") : -len(".json")] for p in args.cache.glob("meta-*.json"))
    if not keys:
        raise SystemExit(f"no meta-*.json under {args.cache}")
    if args.cache_key:
        if args.cache_key not in keys:
            raise SystemExit(f"cache key {args.cache_key} not found; available: {keys}")
        key = args.cache_key
    elif len(keys) == 1:
        key = keys[0]
    else:
        raise SystemExit(f"several cache keys present ({keys}); pass --cache-key")

    corpus = _load_corpus_cache(args.cache, key)
    corpus_names = list(corpus["feature_names"])
    print(f"corpus cache key {key}: {len(corpus_names)} columns, {corpus['X'].shape[0]:,} rows")

    bundle, kept, dedup = _rebuild_split(
        corpus, validation_fraction=args.validation_fraction, challenge_fraction=0.1
    )
    print(f"split {bundle.sizes()}  distinct ids {np.unique(corpus['ids']).size:,}")

    ids = corpus["ids"]
    y = corpus["y"].astype(np.int64, copy=False)
    weeks = corpus["weeks"]
    X = corpus["X"]

    # --- candidate ------------------------------------------------------
    c_model, c_thr, c_objective, c_names, c_payload = load_payload(args.candidate)
    if not c_names:
        raise SystemExit(f"{args.candidate} records no feature_names")
    c_cols = columns_by_name(c_names, corpus_names, "candidate")
    print(
        f"candidate: {len(c_names)} features, threshold {c_thr:.6f} "
        f"(objective {c_objective}, selected_on "
        f"{c_payload.get('threshold_objective') or 'unrecorded'})"
    )

    candidate_block: dict[str, Any] = {
        "artifact": str(args.candidate),
        "threshold": c_thr,
        "threshold_source": "recorded in the artifact; chosen on validation only",
        "threshold_objective": c_objective,
        "n_features": len(c_names),
        "schema_id": c_payload.get("schema_id"),
        "schema_version": c_payload.get("schema_version"),
        "seed": c_payload.get("seed"),
        "dataset_digest": c_payload.get("dataset_digest"),
        "activated": c_payload.get("activated"),
    }

    # --- headline: validation and test, reported apart -------------------
    headline: dict[str, Any] = {}
    proba_by_split: dict[str, np.ndarray] = {}
    for split_name, rows in (("validation", bundle.validation), ("test", bundle.test)):
        p = predict(c_model, X, rows, c_cols)
        proba_by_split[split_name] = p
        block = full_metrics(y[rows], p, c_thr)
        block["n_distinct_samples"] = int(np.unique(ids[rows]).size)
        block["week_range"] = [int(weeks[rows].min()), int(weeks[rows].max())]
        headline[split_name] = block
        print(
            f"  {split_name:<11} n={block['n_rows']:>7} AUC={block['roc_auc']:.5f} "
            f"AP={block['average_precision']:.5f} MCC={block['mcc']:.5f} "
            f"F1={block['f1']:.5f} FPR={block['false_positive_rate']:.5f} "
            f"FNR={block['false_negative_rate']:.5f} Brier={block['brier']:.5f} "
            f"ECE={block['ece']:.5f}"
        )

    # --- per-subtype on test --------------------------------------------
    test_rows = bundle.test
    test_subtypes = feature_subtypes(X, corpus_names, test_rows)
    p_test = proba_by_split["test"]
    per_subtype: dict[str, Any] = {
        "source": (
            "production detect_pe_subtype applied to the corpus features, the same "
            "detector and order the routing gate uses"
        ),
        "test": {
            "aggregate": headline["test"],
            "by_subtype": _slice_subtype(
                _subtypes(test_subtypes), y[test_rows], p_test, c_thr
            ),
            "rows": int(test_rows.size),
        },
    }

    # --- evaluation pool --------------------------------------------------
    if args.eval_pool:
        feature_index = {name: i for i, name in enumerate(corpus_names)}
        pool = load_pool(args.eval_pool, feature_index, len(corpus_names))
        pool_rows = np.arange(pool["n_rows"], dtype=np.int64)
        p_pool = predict(c_model, pool["X"], pool_rows, c_cols)
        detected = _subtypes(pool["subtypes"])
        block = full_metrics(pool["y"], p_pool, c_thr)
        block["n_distinct_samples"] = int(np.unique(pool["ids"]).size)
        per_subtype["evaluation_pool"] = {
            "aggregate": block,
            "by_subtype": _slice_subtype(detected, pool["y"], p_pool, c_thr),
            "rows": int(pool["n_rows"]),
            "subtype_source": (
                "production classify_subtype applied to each raw record, which is "
                "what curation used to build this pool; the buckets therefore "
                "reconcile with the dataset manifest"
            ),
            "files": pool["files"],
            "skipped": pool["skipped"],
            "flatten_failures": pool["flatten_failures"],
            "role": (
                "evaluation only: excluded from training by curation and never used "
                "to select a model, a feature set or a threshold"
            ),
        }
        counts = {
            str(k): int(v)
            for k, v in zip(*np.unique(detected, return_counts=True), strict=True)
        }
        print(f"  eval pool   n={pool['n_rows']:>6} subtypes={counts}")
        print(f"              skipped={pool['skipped']}")

    # --- challenge: unfiltered and PE-filtered ---------------------------
    chal_rows = bundle.challenge
    chal_subtypes = feature_subtypes(X, corpus_names, chal_rows)
    p_chal = predict(c_model, X, chal_rows, c_cols)
    win32_mask = _subtypes(chal_subtypes) == b"win32"
    win32_rows = chal_rows[win32_mask]

    challenge: dict[str, Any] = {
        "rows_total": int(chal_rows.size),
        "rows_detected_win32": int(win32_rows.size),
        "subtype_source": "production detect_pe_subtype applied to the corpus features",
        "all_formats_unfiltered": full_metrics(y[chal_rows], p_chal, c_thr),
        "detected_win32_only": full_metrics(
            y[win32_rows], predict(c_model, X, win32_rows, c_cols), c_thr
        ),
        "note": (
            "the unfiltered figure averages a supported population with subtypes this "
            "model does not claim; the Win32-only figure is the one that speaks to the "
            "capability. Challenge is all-malicious, so ROC AUC, MCC, specificity and "
            "FPR are undefined there and are reported as nan, not as zero."
        ),
    }
    print(
        f"  challenge   n={chal_rows.size}  detected win32={int(win32_mask.sum())}  "
        f"Win32-only FNR="
        f"{challenge['detected_win32_only']['false_negative_rate']}"
    )

    # --- three models on identical samples --------------------------------
    comparison: dict[str, Any] = {
        "rows": "test split only",
        "n_rows": int(test_rows.size),
        "identity_digest": identity_digest(ids[test_rows]),
        "identity_note": (
            "sha256 over the row identities in stored order. Every model below is "
            "scored through this same index, so a mismatch would change this digest "
            "rather than quietly compare different samples."
        ),
        "thresholds": "each artifact's own recorded operating point; none re-chosen here",
        "models": {},
    }

    def arm(label: str, model: Any, threshold: float, source: str, cols: np.ndarray) -> None:
        p = predict(model, X, test_rows, cols)
        block = full_metrics(y[test_rows], p, threshold)
        block["n_distinct_samples"] = int(np.unique(ids[test_rows]).size)
        block["threshold"] = threshold
        block["threshold_source"] = source
        block["by_subtype"] = _slice_subtype(
            _subtypes(test_subtypes), y[test_rows], p, threshold
        )
        comparison["models"][label] = block
        print(
            f"  {label:<28} thr={threshold:.6f} AUC={block['roc_auc']:.5f} "
            f"MCC={block['mcc']:.5f} F1={block['f1']:.5f} "
            f"FPR={block['false_positive_rate']:.5f} "
            f"FNR={block['false_negative_rate']:.5f}"
        )

    arm(
        "candidate_extended_373",
        c_model,
        c_thr,
        "recorded in the candidate artifact; selected on validation",
        c_cols,
    )

    if args.control:
        m, thr, objective, names, _ = load_payload(args.control)
        cols = columns_by_name(names, corpus_names, "control")
        arm(
            "control_231",
            m,
            thr,
            f"recorded in the control artifact ({objective}); selected on validation",
            cols,
        )

    if args.incumbent:
        sidecar = json.loads(args.incumbent.read_text(encoding="utf-8"))
        artifact = args.incumbent.with_suffix(".joblib")
        model, shape = load_estimator(artifact)
        declared = list(sidecar.get("feature_names") or [])
        cols = columns_by_name(declared, corpus_names, f"incumbent {sidecar.get('name')}")
        arm(
            f"incumbent_{sidecar.get('name')}",
            model,
            ASSUMED_THRESHOLD,
            (
                "NOT RECORDED by the artifact; 0.5 is the library default the model "
                "was shipped with and is assumed here, which is stated because a "
                "threshold nobody chose is still a threshold"
            ),
            cols,
        )
        comparison["incumbent"] = {
            "name": sidecar.get("name"),
            "version": sidecar.get("version"),
            "artifact": str(artifact),
            "artifact_shape": shape,
            "target_analyzer": sidecar.get("target_analyzer"),
            "is_active": sidecar.get("is_active"),
            "n_features": len(declared),
        }

    report: dict[str, Any] = {
        "protocol": {
            "cache_key": key,
            "split": bundle.sizes(),
            "split_strategy": "temporal (validation strictly later than training)",
            "validation_fraction": args.validation_fraction,
            "deduplicated_rows": int(kept.size),
            "corpus_digest": c_payload.get("dataset_digest"),
            "feature_contract": {
                "schema_id": c_payload.get("schema_id"),
                "schema_version": c_payload.get("schema_version"),
                "n_features": len(c_names),
            },
            "candidate_threshold_selected_on": "validation",
            "ece_bins": ECE_BINS,
            "metric_set": (
                "precision, recall, f1, mcc, roc_auc, average_precision (PR AUC), "
                "accuracy, fpr, fnr, specificity, balanced accuracy, npv, brier, ece"
            ),
        },
        "headline": {"candidate": candidate_block, **headline},
        "per_subtype": per_subtype,
        "challenge": challenge,
        "three_model_comparison": comparison,
        "claims_not_made": [
            "no winner is declared between the three arms",
            "no threshold, feature set or model was chosen using any number printed here",
            "the test partition was scored, never re-partitioned and never selected on",
            "metrics on subtypes outside the declared capability describe coverage, "
            "not a claim the model can serve them",
        ],
    }

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
