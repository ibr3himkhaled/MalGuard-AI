"""Train and evaluate one experimental APK candidate from the local APK corpus.

    python -m scripts.ml.train_apk_candidate \
        --run-name exp-007-apk-model \
        --output-root experiments \
        --seed 20261006

Why this entry point and not ``run_experiment``
-----------------------------------------------
:func:`malguard.ml.training.experiment.run_experiment` is the M12.1 protocol, but
it is bound to the PE contract: it indexes columns through ``pe_schema.FEATURE_NAMES``
and stamps ``PE_SCHEMA`` into the artifact. APK rows are the shipped 231-name
universal contract (``universal_schema``, schema id ``9e8169dd826762ec``), so
running them through that function would fit against one column list and declare
another. This script therefore re-implements the *orchestration* only. Every
protocol primitive it uses is the existing one, imported rather than rewritten:

===========================  ==================================================
:data:`DEFAULT_CANDIDATES`   the candidate grid actually used by the PE runs
:data:`build_model`          estimator construction, unknown names raise
:func:`deduplicate`          one row per sample ``sha256``, conflicts dropped
:func:`make_temporal_split`  week-granular time cut, no randomness
:func:`assert_temporal_ordering`
:func:`select_threshold`     Youden's J, validation labels only
:func:`binary_metrics`       the metric set
:func:`delong_auc`           paired AUC comparison on identical rows
:class:`SplitBundle`         test rows reachable only through the ledger
:func:`resolve_output_dir`   refuses the production model directory
===========================  ==================================================

Order of operations, and why it is this order
---------------------------------------------
1. **Extract once, cache.** ``prepare`` streams the 64 source files into a
   memmapped matrix and refuses to rebuild a cache whose schema or source
   digests changed, so a re-run cannot silently train on a stale corpus.
2. **De-duplicate before splitting.** Identity is a property of the bytes, so the
   surviving row for a sample must not depend on which split it lands in.
3. **Split.** The official EMBER2024 test weeks stay whole and are later in time
   than every train week; validation is carved out of the train weeks by a time
   cut, never a random draw.
4. **Fit every candidate on train, score every candidate on validation.** The
   threshold for each candidate is chosen on validation too, so no candidate is
   credited for a lucky default cutoff.
5. **Select on validation.** Validation MCC at the candidate's own
   validation-chosen threshold, with validation ROC AUC as the tie-break.
6. **Read test once**, for the winner and for the incumbent side by side.

What this script refuses to do
------------------------------
* It never activates a model. ``activated`` is written ``false`` into the
  artifact payload and ``is_active: false`` into the sidecar, and there is no
  code path here that calls the registry's activation route.
* It never writes inside ``models/``. Output goes through
  :func:`resolve_output_dir`, which refuses the production directory.
* It never reads test for selection. The single read goes through
  :meth:`SplitBundle.test_rows`, which requires a non-selecting purpose and
  appends to the ledger; :func:`assert_test_untouched` runs as a self-check.
* It never rewrites the source dataset. ``datasets/ember2024/apk`` is read-only;
  the cache and every artifact land under ``experiments/``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.provenance import sha256_file  # noqa: E402
from malguard.ml.training.binary_metrics import (  # noqa: E402
    binary_metrics,
    select_threshold,
)
from malguard.ml.training.comparison import delong_auc  # noqa: E402
from malguard.ml.training.experiment import (  # noqa: E402
    DEFAULT_CANDIDATES,
    PRODUCTION_MODEL_DIR,
    _feature_importance,
    _probabilities,
    build_model,
    model_payload_digest,
    wrote_production_model_dir,
)
from malguard.ml.training.preparation import (  # noqa: E402
    PreparationAudit,
    deduplicate,
    discover_sources,
    prepare,
)
from malguard.ml.training.selection import (  # noqa: E402
    SplitBundle,
    TestPurpose,
    assert_temporal_ordering,
    assert_test_untouched,
    make_temporal_split,
    make_validation_split,
)
from malguard.ml.training_entrypoint import resolve_output_dir  # noqa: E402
from malguard.ml.universal_schema import FEATURE_NAMES, UNIVERSAL_SCHEMA  # noqa: E402
from scripts.ml.train_pe_experiment import DATASET_SOURCE, dataset_digest  # noqa: E402

#: The candidate grid, drawn from the shared ``DEFAULT_CANDIDATES`` tuple so an
#: APK run cannot quietly drift to hyperparameters the PE runs never used. Three
#: configurations: two boosted stumps-and-trees variants and one different model
#: family. That is a comparison, not a search.
APK_GRID_NAMES: tuple[str, ...] = (
    "xgboost_d6_lr03",
    "xgboost_d3_lr10",
    "lightgbm_default",
)
APK_CANDIDATES: tuple[dict[str, Any], ...] = tuple(
    dict(c) for c in DEFAULT_CANDIDATES if c["name"] in APK_GRID_NAMES
)

#: APK Sprint 2 grid. Three configurations *including* the baseline: the exact
#: v0.1.0 configuration, one XGBoost alternative, one LightGBM alternative. A
#: comparison, not a search.
APK_V02_GRID_NAMES: tuple[str, ...] = (
    "xgboost_d6_lr03",
    "xgboost_lr005_es",
    "lightgbm_lr005_es",
)

#: The baseline entry is resolved from ``DEFAULT_CANDIDATES`` by name rather
#: than restated, so "the v0.1.0 configuration" cannot silently drift away from
#: the configuration that actually produced v0.1.0.
_V02_BY_NAME: dict[str, dict[str, Any]] = {
    str(c["name"]): dict(c) for c in DEFAULT_CANDIDATES
}

#: The two alternatives trade v0.1.0's aggressive 0.3 learning rate for a long,
#: heavily regularised, low-rate fit that stops itself on validation. Deep
#: capacity is kept (depth 6 / 63 leaves, as v0.1.0) because v0.1.0's own grid
#: already showed that shallower trees lose: ``xgboost_d3_lr10`` scored 0.777
#: validation MCC against 0.850. Early stopping is validation selection, which
#: is what validation is for -- it must never see test, and does not.
APK_V02_CANDIDATES: tuple[dict[str, Any], ...] = (
    {**_V02_BY_NAME["xgboost_d6_lr03"], "early_stopping": None},
    {
        "name": "xgboost_lr005_es",
        "model_type": "xgboost",
        "params": {
            "n_estimators": 4000,
            "max_depth": 6,
            "learning_rate": 0.05,
            "subsample": 0.8,
            "colsample_bytree": 0.8,
            "min_child_weight": 3,
            "reg_lambda": 1.0,
            "early_stopping_rounds": 200,
        },
        "early_stopping": 200,
    },
    {
        "name": "lightgbm_lr005_es",
        "model_type": "lightgbm",
        "params": {
            "n_estimators": 4000,
            "num_leaves": 63,
            "learning_rate": 0.05,
            "subsample": 0.8,
            "colsample_bytree": 0.8,
        },
        "early_stopping": 200,
    },
)

#: v0.1.0's split and dataset identity, as recorded in
#: ``experiments/apk_model_expansion.json``. v0.2 claims to improve on v0.1.0,
#: which is only a sentence if both were measured on the same rows; a mismatch
#: is a different experiment, and the cheapest moment to find that out is before
#: paying for a training run.
V01_SPLIT_FINGERPRINT = "d60b00b2d670f8adba01752f3d485551"
V01_SPLIT_SIZES: dict[str, int] = {
    "train": 176000,
    "validation": 32000,
    "test": 48000,
    "challenge": 0,
}
V01_DATASET_DIGEST = "2cfc3f7e02de36e2a0c322f9ed6e650a116462e505f275200d855eb19ca50a0a"

#: Selection metric and its documented tie-break. Stated as data because a
#: report that names the metric has to name it the same way this code does.
SELECTION_METRIC = "validation MCC at the candidate's own validation-chosen threshold"
SELECTION_TIE_BREAK = "validation ROC AUC"

#: Incumbent, and the evidence file its published APK numbers come from.
INCUMBENT_LABEL = "xgboost_v1.0 (incumbent, universal)"
CANDIDATE_LABEL = "apk_candidate v0.1.0"
INCUMBENT_EVIDENCE_RELATIVE = Path("docs/audit/evidence/m3/heldout_split_metrics.json")

#: Metrics compared side by side. ROC AUC is threshold-free; the rest are
#: operating-point metrics and are reported at each model's own threshold.
COMPARISON_METRICS: tuple[str, ...] = (
    "roc_auc",
    "mcc",
    "f1",
    "precision",
    "recall",
    "false_positive_rate",
    "false_negative_rate",
    "accuracy",
)

_TIMESTAMP_RE = re.compile(rb'"first_submission_date":\s*(\d{9,12})')


def _version_of(module_name: str) -> str | None:
    """Version of an optional dependency, or ``None`` if it is not installed.

    Recorded rather than assumed: a provenance block that names a library
    version it never read is worse than one that admits the gap.
    """
    try:
        module = __import__(module_name)
    except ImportError:  # pragma: no cover - depends on the local environment
        return None
    return str(getattr(module, "__version__", "unknown"))


# --------------------------------------------------------------------- helpers


def reconcile_rows(audit: PreparationAudit) -> dict[str, Any]:
    """Close the row accounting from physical rows down to training candidates.

    Without this the "duplicates removed" figure quietly absorbs two different
    exclusions: a duplicate row and a row dropped because its group carried two
    different labels. The two mean opposite things for data quality -- one is
    redundancy, the other is a labelling defect -- so they are reported apart and
    the identity is checked rather than asserted.
    """
    physical = int(audit.physical_rows)
    invalid = int(audit.invalid_rows)
    conflicts = int(audit.label_conflict_rows)
    duplicates = int(audit.duplicated_rows_removed)
    after = int(audit.rows_after_dedup)
    accounted = after + duplicates + conflicts + invalid
    return {
        "rows_before_deduplication": physical,
        "invalid_rows_excluded": invalid,
        "duplicates_removed": duplicates,
        "label_conflict_rows_excluded": conflicts,
        "rows_after_deduplication": after,
        "rows_accounted_for": accounted,
        "reconciles": accounted == physical,
    }


def rank_candidates(rows: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Rank candidates by validation MCC, tie-break on validation ROC AUC.

    Deterministic by construction: the key is a pair of floats, ``sorted`` is
    stable, and ties therefore keep input order. ``nan`` sorts as ``-inf`` so a
    degenerate validation partition cannot win by accident -- an undefined MCC
    means the statistic does not apply, not that the model is perfect.
    """
    def key(row: Mapping[str, Any]) -> tuple[float, float]:
        mcc = float(row["validation_mcc"])
        auc = float(row["validation_roc_auc"])
        return (
            mcc if np.isfinite(mcc) else float("-inf"),
            auc if np.isfinite(auc) else float("-inf"),
        )

    return sorted(rows, key=key, reverse=True)


def metric_deltas(
    candidate: Mapping[str, Any],
    incumbent: Mapping[str, Any],
    metrics: Sequence[str] = COMPARISON_METRICS,
) -> dict[str, dict[str, float | None]]:
    """Signed candidate-minus-incumbent delta for each comparable metric.

    ``favourable`` is direction-aware rather than sign-aware: a higher false
    positive rate is worse, so its favourable flag is ``delta < 0``. A reader
    should not have to know which way each metric runs to interpret the table.
    """
    higher_is_better = {
        "roc_auc", "mcc", "f1", "precision", "recall", "accuracy",
        "specificity", "balanced_accuracy", "average_precision",
    }
    out: dict[str, dict[str, float | None]] = {}
    for name in metrics:
        a, b = candidate.get(name), incumbent.get(name)
        if a is None or b is None:
            out[name] = {"candidate": a, "incumbent": b, "delta": None, "favourable": None}
            continue
        delta = float(a) - float(b)
        favourable = delta > 0 if name in higher_is_better else delta < 0
        out[name] = {
            "candidate": float(a),
            "incumbent": float(b),
            "delta": delta,
            "favourable": bool(favourable),
        }
    return out


def resolve_grid(grid: str) -> tuple[tuple[dict[str, Any], ...], tuple[str, ...]]:
    """Return ``(candidates, names)`` for a named candidate grid.

    An unknown name raises rather than falling back to the default: a typo
    quietly running the v0.1.0 grid would produce a record claiming to be the
    v0.2 experiment.
    """
    if grid == "v01":
        return APK_CANDIDATES, APK_GRID_NAMES
    if grid == "v02":
        return APK_V02_CANDIDATES, APK_V02_GRID_NAMES
    raise ValueError(f"unknown grid {grid!r}; expected 'v01' or 'v02'")


def split_identity_problems(
    *,
    fingerprint: str,
    sizes: Mapping[str, int],
    dataset_digest: str,
) -> list[str]:
    """Everything that would make a run incomparable to v0.1.0 (brief 4 and 23).

    Returns an empty list only when the dataset, the split fingerprint *and*
    every split size match v0.1.0's recorded values. The caller refuses to
    train when this is non-empty, because an "improvement" measured against a
    different population is not an improvement of anything.
    """
    problems: list[str] = []
    if dataset_digest != V01_DATASET_DIGEST:
        problems.append(
            f"dataset digest {dataset_digest} is not the v0.1.0 dataset "
            f"{V01_DATASET_DIGEST}"
        )
    if fingerprint != V01_SPLIT_FINGERPRINT:
        problems.append(
            f"split fingerprint {fingerprint} is not v0.1.0's "
            f"{V01_SPLIT_FINGERPRINT}"
        )
    for split in ("train", "validation", "test", "challenge"):
        expected = V01_SPLIT_SIZES[split]
        actual = int(sizes.get(split, -1))
        if actual != expected:
            problems.append(
                f"{split} split has {actual} rows, v0.1.0 had {expected}"
            )
    return problems


def reproduction_block(
    recomputed: Mapping[str, Any],
    recorded: Mapping[str, Any],
    *,
    source: str,
) -> dict[str, Any]:
    """Compare numbers recomputed from this run's rows against a stored record.

    ``all_match_within_1e-9`` is the proof that the population behind
    ``recorded`` is the population this run just scored. If it fails, the two
    models were not compared on the same rows and every delta between them is
    meaningless.
    """
    keys = (
        "accuracy",
        "roc_auc",
        "f1",
        "precision",
        "recall",
        "mcc",
        "false_positive_rate",
        "false_negative_rate",
    )
    block: dict[str, Any] = {
        key: {
            "recomputed": float(recomputed[key]),
            "recorded": float(recorded[key]),
            "abs_diff": abs(float(recomputed[key]) - float(recorded[key])),
        }
        for key in keys
        if key in recomputed
        and key in recorded
        and not isinstance(recorded[key], dict)
    }
    rows_match = int(recomputed.get("n_rows", -1)) == int(
        recorded.get("n_rows", -1)
    )
    block["all_match_within_1e-9"] = rows_match and all(
        entry["abs_diff"] <= 1e-9 for entry in block.values()
    )
    block["n_rows_recomputed"] = int(recomputed.get("n_rows", -1))
    block["n_rows_recorded"] = int(recorded.get("n_rows", -1))
    block["source"] = source
    return block


def week_iso(ordinal: int) -> str:
    """Proleptic Gregorian ordinal -> ISO date, for readable split reporting."""
    return date.fromordinal(int(ordinal)).isoformat()


def repo_relative(path: Path) -> str:
    """Path relative to the repository root, or absolute when it is elsewhere.

    A run whose output root is outside the repository is legitimate -- a scratch
    directory for a smoke test, say -- and crashing on ``relative_to`` after the
    model is already trained would discard a finished run over a cosmetic field.
    """
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def submission_date_range(source_root: Path, limit: int | None = None) -> dict[str, Any]:
    """Temporal range of the corpus, read from the per-record timestamps.

    The weekly filenames already carry a collection date, so this is a second,
    independent reading rather than the only one. It is a byte scan for one
    field rather than a JSON parse of 2.6 GB: the number is a range, and a range
    does not need the rest of the record to be valid.
    """
    lo: int | None = None
    hi: int | None = None
    seen = 0
    unmatched = 0
    for path in sorted(source_root.glob("*.jsonl")):
        with open(path, "rb") as handle:
            for index, line in enumerate(handle):
                if limit is not None and index >= limit:
                    break
                match = _TIMESTAMP_RE.search(line)
                if match is None:
                    unmatched += 1
                    continue
                value = int(match.group(1))
                seen += 1
                lo = value if lo is None else min(lo, value)
                hi = value if hi is None else max(hi, value)
    return {
        "records_with_first_submission_date": seen,
        "records_without_first_submission_date": unmatched,
        "first_submission_date_min": lo,
        "first_submission_date_max": hi,
        "first_submission_date_min_iso": (
            datetime.fromtimestamp(lo, tz=timezone.utc).date().isoformat()
            if lo
            else None
        ),
        "first_submission_date_max_iso": (
            datetime.fromtimestamp(hi, tz=timezone.utc).date().isoformat()
            if hi
            else None
        ),
        "scanned_rows_per_file": limit,
    }


def dataset_quality(
    audit: PreparationAudit,
    accounting: Mapping[str, Any],
    sources: Sequence[Any],
    timestamps: Mapping[str, Any],
) -> dict[str, Any]:
    """The FAST quality check: every required measurement, none inferred."""
    physical = int(audit.physical_rows)
    raw_labels = {str(k): int(v) for k, v in audit.class_distribution_raw.items()}
    dedup_labels = {str(k): int(v) for k, v in audit.class_distribution_dedup.items()}
    benign_raw = raw_labels.get("0", 0)
    malicious_raw = raw_labels.get("1", 0)
    benign_dedup = dedup_labels.get("0", 0)
    malicious_dedup = dedup_labels.get("1", 0)
    dedup_total = benign_dedup + malicious_dedup
    week_ordinals = sorted(
        int(s.week_id) for s in sources if s.week_id is not None
    )
    return {
        "total_rows": physical,
        "distinct_sample_identities": int(audit.distinct_samples),
        "exact_duplicates": int(audit.duplicated_rows_removed),
        "duplicate_groups": int(audit.duplicate_groups),
        "largest_duplicate_group": int(audit.largest_duplicate_group),
        "multiplicity_histogram": dict(audit.multiplicity_histogram),
        "benign_count_raw": benign_raw,
        "malicious_count_raw": malicious_raw,
        "class_ratio_raw": (
            round(malicious_raw / benign_raw, 6) if benign_raw else None
        ),
        "benign_count_deduplicated": benign_dedup,
        "malicious_count_deduplicated": malicious_dedup,
        "class_ratio_deduplicated": (
            round(malicious_dedup / benign_dedup, 6) if benign_dedup else None
        ),
        "malicious_share_deduplicated": (
            round(malicious_dedup / dedup_total, 6) if dedup_total else None
        ),
        "invalid_or_unparseable_records": int(audit.invalid_rows),
        "invalid_or_unparseable_rate": (
            round(int(audit.invalid_rows) / physical, 6) if physical else None
        ),
        "invalid_reasons": dict(audit.invalid_reasons),
        "missing_labels": int(audit.invalid_reasons.get("missing_label", 0)),
        "label_conflict_groups": int(audit.label_conflict_groups),
        "label_conflict_rows": int(audit.label_conflict_rows),
        "label_conflict_examples": list(audit.label_conflict_examples[:5]),
        "cross_split_duplicates": int(audit.cross_split_duplicates),
        "cross_split_duplicate_examples": list(
            audit.cross_split_duplicate_examples[:5]
        ),
        "timestamps_available": bool(
            timestamps.get("records_with_first_submission_date")
        ),
        "timestamp_field": "first_submission_date (unix seconds, per record)",
        "temporal_range": dict(timestamps),
        "collection_week_range": (
            {
                "first_week_start": week_iso(week_ordinals[0]),
                "last_week_start": week_iso(week_ordinals[-1]),
                "weeks": len(week_ordinals),
            }
            if week_ordinals
            else None
        ),
        "source_file_count": len(sources),
        "row_accounting": dict(accounting),
    }


def build_sidecar(payload: Mapping[str, Any], version: str = "0.1.0") -> dict[str, Any]:
    """The candidate sidecar required by the brief.

    Written from the artifact payload rather than assembled independently, so the
    threshold and schema the sidecar claims are the threshold and schema the
    bundle actually carries. ``is_active`` is not a parameter: a caller cannot
    ask this function for an active candidate. ``version`` defaults to 0.1.0 so
    the shipped v0.1.0 sidecar is reproduced exactly; a later candidate passes
    its own version rather than editing this function between runs.
    """
    return {
        "name": "apk_candidate",
        "version": version,
        "model_type": payload["model_type"],
        "model_params": dict(payload["params"]),
        "target_analyzer": "apk",
        "supported_format": "apk",
        "capability": "apk_malware_classification",
        "is_active": False,
        "experimental": True,
        "status": "experimental_candidate",
        "feature_names": list(payload["feature_names"]),
        "schema_id": payload["schema_id"],
        "schema_version": payload["schema_version"],
        "feature_count": len(payload["feature_names"]),
        "threshold": payload["threshold"],
        "threshold_objective": payload["threshold_objective"],
        "threshold_selected_on": "validation",
        "selection_metric": SELECTION_METRIC,
        "selection_tie_break": SELECTION_TIE_BREAK,
        "split_fingerprint": payload["provenance"]["split_fingerprint"],
        "validation_metrics": payload["validation_metrics"],
        "test_metrics": payload["test_metrics"],
        "activation": {
            "eligible": False,
            "is_active": False,
            "auto_activate": False,
            "reason": (
                "This sprint trains, evaluates and records a candidate. "
                "Activation is a separate decision with its own authority, its "
                "own threshold policy and its own rollback plan, and the brief "
                "withholds it here. The production APK path continues to serve "
                "xgboost_v1.0 unchanged."
            ),
        },
        "provenance": payload["provenance"],
    }


def smoke_predict(
    payload: Mapping[str, Any], rows: np.ndarray, artifact_path: Path
) -> dict[str, Any]:
    """Load-and-answer check on training rows, never on test rows.

    A candidate that unpickles but cannot score is a candidate that fails at
    first inference in someone else's process. This exercises the real path --
    estimator, feature order, threshold -- on rows the model was allowed to see.
    """
    estimator = payload["estimator"]
    names = list(payload["feature_names"])
    if not names:
        raise SystemExit("artifact carries no feature_names; refusing a smoke test")
    if rows.shape[1] != len(names):
        raise SystemExit(
            f"smoke rows carry {rows.shape[1]} columns but the artifact declares "
            f"{len(names)} feature names; the feature order and the matrix do not "
            "agree, which is exactly the failure a smoke test exists to catch"
        )
    scores = _probabilities(estimator, rows)
    threshold = float(payload["threshold"])
    predicted = (scores >= threshold).astype(np.int64)
    return {
        "rows": int(rows.shape[0]),
        "feature_count": int(rows.shape[1]),
        "feature_names_count": len(names),
        "scores_finite": bool(np.isfinite(scores).all()),
        "score_min": float(np.min(scores)),
        "score_max": float(np.max(scores)),
        "predicted_positive_rate": float(predicted.mean()),
        "threshold": threshold,
        "activated": bool(payload.get("activated", False)),
        "production_dir_hit": wrote_production_model_dir(artifact_path),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.ml.train_apk_candidate",
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--source-root",
        type=Path,
        default=REPO_ROOT / "datasets" / "ember2024" / "apk" / "raw",
        help="directory holding the EMBER2024 per-week APK JSONL (read-only)",
    )
    parser.add_argument("--run-name", default="exp-007-apk-model")
    parser.add_argument("--output-root", type=Path, default=REPO_ROOT / "experiments")
    parser.add_argument(
        "--cache",
        type=Path,
        default=None,
        help="feature cache directory (default: <output>/<run-name>/cache)",
    )
    parser.add_argument("--seed", type=int, default=20261006)
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument(
        "--split-strategy", choices=("temporal", "random"), default="temporal"
    )
    parser.add_argument(
        "--incumbent",
        type=Path,
        default=REPO_ROOT / "models" / "xgboost_v1.0.joblib",
    )
    parser.add_argument(
        "--incumbent-sidecar",
        type=Path,
        default=REPO_ROOT / "models" / "xgboost_v1.0.json",
    )
    parser.add_argument("--rebuild-cache", action="store_true")
    parser.add_argument(
        "--max-rows-per-source",
        type=int,
        default=None,
        help=(
            "read at most N rows per source file; a development smoke only. The "
            "value is part of the cache key, so a smoke cache can never satisfy "
            "a full run, and any record it writes is not a corpus result."
        ),
    )
    parser.add_argument(
        "--record",
        type=Path,
        default=REPO_ROOT / "experiments" / "apk_model_expansion.json",
        help="machine-readable experiment record",
    )
    parser.add_argument(
        "--grid",
        choices=("v01", "v02"),
        default="v01",
        help="candidate grid preset; v01 is the shipped v0.1.0 grid",
    )
    parser.add_argument("--label", default=CANDIDATE_LABEL, help="candidate label")
    parser.add_argument(
        "--candidate-version", default="0.1.0", help="version stamped on the sidecar"
    )
    parser.add_argument(
        "--experiment-id", default="apk-model-expansion-v0.1.0", help="experiment id"
    )
    parser.add_argument(
        "--previous-artifact",
        type=Path,
        default=None,
        help=(
            "prior candidate artifact to score on the same held-out rows and "
            "compare against; skipped when omitted"
        ),
    )
    parser.add_argument("--previous-label", default="apk_candidate v0.1.0")
    parser.add_argument("--quiet", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    started = time.time()

    def log(message: str) -> None:
        if not args.quiet:
            print(message, flush=True)

    import joblib

    # ---------------------------------------------------------------- output
    output_dir = resolve_output_dir(
        production_dir=PRODUCTION_MODEL_DIR,
        run_name=args.run_name,
        output_root=args.output_root,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = args.cache or (output_dir / "cache")
    cache_dir.mkdir(parents=True, exist_ok=True)
    log(f"output dir        : {output_dir}")
    log(f"cache dir         : {cache_dir}")
    log(f"production dir hit: {wrote_production_model_dir(output_dir / 'x')}")

    # ------------------------------------------------------------- sources
    sources = discover_sources(args.source_root)
    if not sources:
        raise SystemExit(f"no *.jsonl under {args.source_root}; nothing to train on")
    train_files = [s for s in sources if s.split == "train"]
    test_files = [s for s in sources if s.split == "test"]
    if not train_files or not test_files:
        raise SystemExit(
            f"expected both train and test sources, found "
            f"{len(train_files)} train and {len(test_files)} test"
        )
    log(
        f"sources           : {len(sources)} files "
        f"({len(train_files)} train, {len(test_files)} test)"
    )

    # ----------------------------------------------- extract once, then cache
    corpus = prepare(
        sources,
        cache_dir,
        schema_id=UNIVERSAL_SCHEMA.schema_id,
        max_rows_per_source=args.max_rows_per_source,
        rebuild=args.rebuild_cache,
        progress=lambda name, rows: log(f"  extracted {name} ({rows:,} rows)"),
    )
    names = list(corpus.feature_names)
    log(
        f"corpus            : {len(corpus):,} physical rows x {len(names)} "
        f"features (schema {corpus.schema_id} v{UNIVERSAL_SCHEMA.schema_version})"
    )
    if len(names) != 231:
        raise SystemExit(
            f"expected the shipped 231-name universal contract, got {len(names)}; "
            "an APK candidate built on a different column set could not be "
            "compared against the incumbent or served by the existing pipeline"
        )
    if args.max_rows_per_source is not None:
        log(
            "WARNING           : --max-rows-per-source is set; this is a "
            "development smoke, not a corpus result"
        )

    # ------------------------------------------------------- de-duplicate
    log("de-duplicating on sample sha256 (before any split)...")
    kept, audit = deduplicate(corpus)
    accounting = reconcile_rows(audit)
    if not accounting["reconciles"]:
        raise SystemExit(
            f"row accounting does not close: {accounting}; refusing to report a "
            "deduplication figure the corpus cannot support"
        )
    log(
        f"dedup             : {accounting['rows_before_deduplication']:,} -> "
        f"{accounting['rows_after_deduplication']:,} "
        f"({accounting['duplicates_removed']:,} duplicates, "
        f"{accounting['label_conflict_rows_excluded']:,} label-conflict rows, "
        f"{accounting['invalid_rows_excluded']:,} invalid rows)"
    )

    # -------------------------------------------------------------- split
    y_all = corpus.y.astype(np.int64)
    train_source = kept[corpus.split_codes[kept] == 0]
    test_source = kept[corpus.split_codes[kept] == 1]
    challenge_source = kept[corpus.split_codes[kept] == 2]
    if train_source.size == 0 or test_source.size == 0:
        raise SystemExit(
            f"split survived de-duplication as train={train_source.size} "
            f"test={test_source.size}; refusing to train without a held-out set"
        )

    if args.split_strategy == "temporal":
        train_fit, validation, split_report = make_temporal_split(
            train_source,
            corpus.week_ids,
            validation_fraction=args.validation_fraction,
        )
        assert_temporal_ordering(train_fit, validation, corpus.week_ids)
        description = (
            "TRAIN = de-duplicated EMBER2024 APK train weeks up to and including "
            f"week {week_iso(int(split_report['last_train_week']))}; VALIDATION = "
            "the later train weeks from "
            f"{week_iso(int(split_report['cut_week']))} onward, strictly later in "
            "time than every training week; TEST = the 12 EMBER2024 APK test "
            "weeks (later still), never repartitioned"
        )
    else:
        train_fit, validation = make_validation_split(
            train_source, y_all, fraction=args.validation_fraction, seed=args.seed
        )
        split_report = {
            "strategy": "random",
            "requested_validation_fraction": float(args.validation_fraction),
            "rows_train": int(train_fit.size),
            "rows_validation": int(validation.size),
        }
        description = (
            "TRAIN/VALIDATION = a stratified random carve-out of the de-duplicated "
            "train weeks; TEST = the EMBER2024 APK test weeks, never repartitioned"
        )

    bundle = SplitBundle(
        train=train_fit,
        validation=validation,
        test=test_source,
        challenge=challenge_source,
        description=description,
        extra=split_report,
    )
    bundle.assert_disjoint()
    bundle.ledger.record(
        decision="deduplication",
        split="train",
        detail=f"{int(kept.size)} of {len(corpus)} rows retained before splitting",
    )
    log(f"split             : {bundle.sizes()} | {split_report.get('strategy')}")
    log(
        f"positives         : {bundle.positives(y_all)}"
    )

    # --------------------------------------------- identity with v0.1.0 (brief 4,
    # 23). v0.2 claims to improve on v0.1.0, which is only a sentence if both
    # were measured on the same rows. Checked before a single tree is fitted.
    if args.grid == "v02" and args.max_rows_per_source is None:
        problems = split_identity_problems(
            fingerprint=bundle.fingerprint(),
            sizes=bundle.sizes(),
            dataset_digest=dataset_digest(sources),
        )
        if problems:
            raise SystemExit(
                "hard stop: this run does not share v0.1.0's dataset and split, "
                "so it could not be compared with v0.1.0 even if it trained:\n  - "
                + "\n  - ".join(problems)
            )
        log("identity check    : dataset digest + split match v0.1.0 exactly")

    def matrix(rows: np.ndarray) -> np.ndarray:
        return np.asarray(corpus.X[rows], dtype=np.float64)

    X_train = matrix(bundle.train)
    X_val = matrix(bundle.validation)
    y_train = y_all[bundle.train]
    y_val = y_all[bundle.validation]

    # ------------------------------------------------------------ candidates
    candidates, grid_names = resolve_grid(args.grid)
    fitted: dict[str, Any] = {}
    rows: list[dict[str, Any]] = []
    thresholds: dict[str, Any] = {}
    for candidate in candidates:
        name = str(candidate["name"])
        model_type = str(candidate["model_type"])
        params = dict(candidate.get("params") or {})
        model = build_model(model_type, params, seed=args.seed)
        fit_kwargs: dict[str, Any] = {}
        stopping = candidate.get("early_stopping")
        if model_type == "xgboost":
            # ``early_stopping_rounds`` arrives through params (3.x takes it in
            # the constructor); this eval_set is what it watches.
            fit_kwargs = {"eval_set": [(X_val, y_val)], "verbose": False}
        elif model_type == "lightgbm":
            fit_kwargs = {"eval_set": [(X_val, y_val)], "callbacks": []}
            if stopping:
                from lightgbm import early_stopping

                fit_kwargs["callbacks"] = [
                    early_stopping(
                        int(stopping), first_metric_only=True, verbose=False
                    )
                ]
        t0 = time.time()
        log(f"fitting {name} ...")
        model.fit(X_train, y_train, **fit_kwargs)
        elapsed = time.time() - t0

        proba_val = _probabilities(model, X_val)
        choice = select_threshold(y_val, proba_val)
        val_metrics = binary_metrics(y_val, proba_val, threshold=choice.value)
        bundle.ledger.record(
            decision="model_selection",
            split="validation",
            detail=f"scored candidate {name} on validation",
        )
        fitted[name] = model
        thresholds[name] = choice
        rows.append(
            {
                "name": name,
                "model_type": model_type,
                "params": params,
                "early_stopping": stopping,
                "train_seconds": round(elapsed, 3),
                "threshold": {
                    "value": choice.value,
                    "objective": choice.objective,
                    "selected_on": choice.selected_on,
                    "objective_value": choice.objective_value,
                    "candidates_considered": choice.candidates_considered,
                },
                "validation_mcc": val_metrics.mcc,
                "validation_roc_auc": val_metrics.roc_auc,
                "validation_metrics": val_metrics.to_dict(),
                "feature_importance": _feature_importance(model, names),
            }
        )

    ranked = rank_candidates(rows)
    for rank, row in enumerate(ranked, start=1):
        row["selection_rank"] = rank
    winner = dict(ranked[0])
    for row in rows:
        row["selected"] = row["name"] == winner["name"]
    bundle.ledger.record(
        decision="model_selection",
        split="validation",
        detail=(
            f"selected {winner['name']!r} on {SELECTION_METRIC} "
            f"(val MCC {winner['validation_mcc']:.6f}, val AUC "
            f"{winner['validation_roc_auc']:.6f}); runner-up "
            f"{ranked[1]['name'] if len(ranked) > 1 else 'n/a'}"
        ),
    )
    log(f"winner            : {winner['name']} ({winner['model_type']})")

    model = fitted[str(winner["name"])]
    choice = thresholds[str(winner["name"])]
    bundle.ledger.record(
        decision="threshold_selection",
        split="validation",
        detail=(
            f"threshold {choice.value:.6f} chosen on validation by "
            f"{choice.objective} (objective value {choice.objective_value:.6f}) "
            f"from {choice.candidates_considered} candidates"
        ),
    )
    train_metrics = binary_metrics(
        y_train, _probabilities(model, X_train), threshold=choice.value
    ).to_dict()
    validation_metrics = binary_metrics(
        y_val, _probabilities(model, X_val), threshold=choice.value
    ).to_dict()
    log(
        f"threshold         : {choice.value:.6f} "
        f"({choice.objective} on {choice.selected_on})"
    )
    log(
        f"validation        : n={validation_metrics['n_rows']:,} "
        f"AUC={validation_metrics['roc_auc']:.5f} "
        f"MCC={validation_metrics['mcc']:.5f} F1={validation_metrics['f1']:.5f} "
        f"FPR={validation_metrics['false_positive_rate']:.5f} "
        f"FNR={validation_metrics['false_negative_rate']:.5f}"
    )

    # ------------------------------------------------- the one and only test read
    X_test = matrix(bundle.test)
    y_test = y_all[bundle.test]
    # Name every model that will be scored here, at the moment the single read
    # is logged. Under-declaring what was read makes the ledger useless as a
    # record of what touched the held-out rows.
    scored = ["the selected candidate"]
    if args.previous_artifact is not None:
        scored.append("the previous candidate")
    scored.append("the incumbent")
    bundle.test_rows(
        purpose=TestPurpose.FINAL_EVALUATION,
        decision="final_evaluation",
        detail=(
            "single read of the held-out APK test weeks for "
            + " and ".join(scored)
            + " on the identical rows; no parameter, feature or threshold was "
            "selected here"
        ),
    )
    proba_test = _probabilities(model, X_test)
    test_metrics = binary_metrics(y_test, proba_test, threshold=choice.value).to_dict()
    test_metrics["at_threshold_0_5"] = binary_metrics(
        y_test, proba_test, threshold=0.5
    ).to_dict()
    log(
        f"test              : n={test_metrics['n_rows']:,} "
        f"AUC={test_metrics['roc_auc']:.5f} MCC={test_metrics['mcc']:.5f} "
        f"F1={test_metrics['f1']:.5f} FPR={test_metrics['false_positive_rate']:.5f} "
        f"FNR={test_metrics['false_negative_rate']:.5f}"
    )

    # --------------------------------------- prior candidate, in the same single
    # read. Three models, one pass over the held-out rows: the read count stays
    # at 1 and every delta is computed on identical labels.
    previous_block: dict[str, Any] | None = None
    previous_metrics: dict[str, Any] | None = None
    previous_auc: Any = None
    previous_reproduction: dict[str, Any] | None = None
    previous_deltas: dict[str, Any] | None = None
    if args.previous_artifact is not None:
        previous_payload = joblib.load(str(args.previous_artifact))
        if list(previous_payload["feature_names"]) != names:
            raise SystemExit(
                "the previous candidate declares a different feature order from "
                "this run's contract; the two would not be reading the same "
                "columns, so any delta between them would be a column-order "
                "artefact rather than a model difference"
            )
        proba_previous = _probabilities(previous_payload["estimator"], X_test)
        previous_threshold = float(previous_payload["threshold"])
        previous_metrics = binary_metrics(
            y_test, proba_previous, threshold=previous_threshold
        ).to_dict()
        previous_metrics["at_threshold_0_5"] = binary_metrics(
            y_test, proba_previous, threshold=0.5
        ).to_dict()
        # Proof of population identity: re-scoring the prior candidate on this
        # run's rows must reproduce the test metrics it was shipped with. If it
        # does not, v0.2 and v0.1.0 were not evaluated on the same population
        # and the comparison below would be a category error.
        previous_reproduction = reproduction_block(
            previous_metrics,
            previous_payload["test_metrics"],
            source=str(args.previous_artifact),
        )
        if not previous_reproduction["all_match_within_1e-9"] and (
            args.max_rows_per_source is None
        ):
            raise SystemExit(
                "hard stop: re-scoring the previous candidate on this run's test "
                "rows did not reproduce its recorded test metrics, so the test "
                "population is not the one it was evaluated on: "
                + json.dumps(previous_reproduction, default=str)
            )
        previous_deltas = metric_deltas(test_metrics, previous_metrics)
        previous_auc = delong_auc(
            y_test,
            proba_test,
            proba_previous,
            name_a=args.label,
            name_b=args.previous_label,
            same_corpus=True,
            same_split=True,
            same_protocol=True,
            notes=(
                "identical held-out APK test rows, identical labels, identical "
                "threshold-free metric definitions; the two candidates differ "
                "only in training configuration, and both were selected and "
                "thresholded on the same validation split"
            ),
        )
        previous_block = {
            "label": args.previous_label,
            "artifact": str(args.previous_artifact),
            "artifact_sha256": sha256_file(args.previous_artifact),
            "threshold": previous_threshold,
            "threshold_source": "recorded in the prior artifact, chosen on validation",
            "metrics": previous_metrics,
            "population_identity": previous_reproduction,
        }
        log(
            f"previous          : {args.previous_label} "
            f"AUC={previous_metrics['roc_auc']:.5f} "
            f"MCC={previous_metrics['mcc']:.5f} "
            f"(test population reproduced: "
            f"{previous_reproduction['all_match_within_1e-9']})"
        )

    # --------------------------------------------------------- incumbent comparison
    incumbent = joblib.load(str(args.incumbent))
    proba_incumbent = _probabilities(incumbent, X_test)
    incumbent_metrics = binary_metrics(
        y_test, proba_incumbent, threshold=0.5
    ).to_dict()
    deltas = metric_deltas(test_metrics, incumbent_metrics)
    auc_comparison = delong_auc(
        y_test,
        proba_test,
        proba_incumbent,
        name_a=args.label,
        name_b=INCUMBENT_LABEL,
        same_corpus=True,
        same_split=True,
        same_protocol=True,
        notes=(
            "identical held-out APK test rows, identical labels, identical "
            "threshold-free metric definitions; the two models differ in "
            "training data and selection protocol, which is the comparison "
            "rather than a comparability defect"
        ),
    )

    # Published incumbent numbers, and whether this run reproduces them. If the
    # reproduction does not land, the two models were not scored on the same
    # population and the comparison table would be a category error.
    evidence_path = REPO_ROOT / INCUMBENT_EVIDENCE_RELATIVE
    published = None
    reproduction: dict[str, Any] = {}
    if evidence_path.exists():
        published = json.loads(evidence_path.read_text(encoding="utf-8")).get("apk")
    if published:
        pairs = (
            ("accuracy", "accuracy"),
            ("roc_auc", "auc_roc"),
            ("f1", "f1"),
            ("precision", "precision"),
            ("recall", "recall"),
            ("mcc", "mcc"),
        )
        reproduction = {
            ours: {
                "reproduced": incumbent_metrics[ours],
                "published": published[theirs],
                "abs_diff": abs(float(incumbent_metrics[ours]) - float(published[theirs])),
                "published_rows": published.get("n"),
                "published_positives": published.get("positives"),
            }
            for ours, theirs in pairs
            if theirs in published
        }
        reproduction["all_match_within_1e-9"] = all(
            block["abs_diff"] <= 1e-9
            for key, block in reproduction.items()
            if isinstance(block, dict)
        )
    log(
        f"incumbent         : AUC={incumbent_metrics['roc_auc']:.5f} "
        f"MCC={incumbent_metrics['mcc']:.5f} at threshold 0.5 "
        f"(reproduced published apk metrics: "
        f"{reproduction.get('all_match_within_1e-9', 'n/a')})"
    )

    assert_test_untouched(bundle.ledger, allow=1)

    # --------------------------------------------------------------- artifact
    feature_importance = _feature_importance(model, names)
    provenance = {
        "experiment_id": args.experiment_id,
        "experiment_name": args.run_name,
        "dataset_name": "EMBER2024 APK (joyce8/EMBER2024)",
        "dataset_source": DATASET_SOURCE,
        "dataset_digest": dataset_digest(sources),
        "dataset_file_count": len(sources),
        "dataset_root": str(args.source_root),
        "max_rows_per_source": args.max_rows_per_source,
        "full_corpus": args.max_rows_per_source is None,
        "source_sha256_by_file": [s.sha256 for s in sources],
        "schema_id": corpus.schema_id,
        "schema_version": UNIVERSAL_SCHEMA.schema_version,
        "n_features": len(names),
        "split_strategy": args.split_strategy,
        "split_description": description,
        "split_report": split_report,
        "split_sizes": bundle.sizes(),
        "split_positives": bundle.positives(y_all),
        "split_fingerprint": bundle.fingerprint(),
        "random_seed": args.seed,
        "selection_metric": SELECTION_METRIC,
        "selection_tie_break": SELECTION_TIE_BREAK,
        "threshold": {
            "value": choice.value,
            "objective": choice.objective,
            "selected_on": choice.selected_on,
        },
        "row_accounting": accounting,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "activated": False,
        "production_dir_hit": wrote_production_model_dir(output_dir / "x"),
        "ledger": bundle.ledger.to_dict(),
        "feature_importance_top": dict(
            sorted(feature_importance.items(), key=lambda kv: -kv[1])[:25]
        ),
        "software": {
            "python": sys.version.split()[0],
            "numpy": np.__version__,
            "scikit_learn": _version_of("sklearn"),
            "xgboost": _version_of("xgboost"),
            "lightgbm": _version_of("lightgbm"),
        },
    }
    payload = {
        "estimator": model,
        "feature_names": names,
        "model_type": winner["model_type"],
        "params": dict(winner["params"]),
        "schema_id": corpus.schema_id,
        "schema_version": UNIVERSAL_SCHEMA.schema_version,
        "threshold": choice.value,
        "threshold_objective": choice.objective,
        "run_name": args.run_name,
        "seed": args.seed,
        "dataset_digest": provenance["dataset_digest"],
        "label_mapping": {"benign": 0, "malicious": 1},
        "trained_at": provenance["trained_at"],
        "activated": False,
    }
    # Digested before the metrics and provenance are folded in: those carry the
    # wall clock and the ledger, so including them would make a rerun of an
    # identical fit report a different model digest forever.
    payload["artifact_model_sha256"] = model_payload_digest(payload)
    payload["validation_metrics"] = validation_metrics
    payload["test_metrics"] = test_metrics
    payload["provenance"] = provenance
    artifact_path = output_dir / f"{args.run_name}.joblib"
    joblib.dump(payload, artifact_path)
    artifact_sha256 = sha256_file(artifact_path)
    provenance["artifact_sha256"] = artifact_sha256

    # ----------------------------------------------------------- smoke test
    smoke = smoke_predict(payload, X_train[:64], artifact_path)
    # A payload that scores in the process that built it proves nothing about
    # the file. Reload from disk and compare score for score: this is the check
    # that catches a feature-order or threshold mismatch before the first real
    # inference, where the failure would surface as a wrong answer rather than
    # an error.
    reloaded = joblib.load(str(artifact_path))
    round_trip = {
        "artifact_reloads": True,
        "feature_names_match": list(reloaded["feature_names"]) == names,
        "feature_names_match_contract": names == list(FEATURE_NAMES),
        "schema_id_match": reloaded["schema_id"] == corpus.schema_id,
        "threshold_match": float(reloaded["threshold"]) == float(choice.value),
        "scores_identical": bool(
            np.array_equal(
                _probabilities(reloaded["estimator"], X_train[:64]),
                _probabilities(model, X_train[:64]),
            )
        ),
        "max_abs_score_difference": float(
            np.max(
                np.abs(
                    _probabilities(reloaded["estimator"], X_train[:64])
                    - _probabilities(model, X_train[:64])
                )
            )
        ),
        "activated_flag": bool(reloaded.get("activated", False)),
    }
    smoke["reload_round_trip"] = round_trip
    if not (
        round_trip["feature_names_match"]
        and round_trip["feature_names_match_contract"]
        and round_trip["schema_id_match"]
        and round_trip["threshold_match"]
        and round_trip["scores_identical"]
        and not round_trip["activated_flag"]
    ):
        raise SystemExit(
            "artifact round-trip smoke test failed: "
            + json.dumps(round_trip, default=str)
        )

    # ------------------------------------------------------------------ writes
    sidecar = build_sidecar(payload, args.candidate_version)
    (output_dir / "apk_candidate.sidecar.json").write_text(
        json.dumps(sidecar, indent=2, default=str), encoding="utf-8"
    )

    metrics_block = {
        "selection": {
            "metric": SELECTION_METRIC,
            "tie_break": SELECTION_TIE_BREAK,
            "selected_on": "validation",
            "candidates": rows,
            "winner": winner["name"],
        },
        "train": train_metrics,
        "validation": validation_metrics,
        "test": test_metrics,
        "scope": (
            "validation is a temporal carve-out of the de-duplicated EMBER2024 APK "
            "train weeks; test is the 12 official APK test weeks, read once after "
            "selection and thresholding were complete"
        ),
    }
    (output_dir / "metrics.json").write_text(
        json.dumps(metrics_block, indent=2, default=str), encoding="utf-8"
    )

    evaluation = {
        "population": {
            "description": (
                "the 12 official EMBER2024 APK test weeks, de-duplicated on "
                "sample sha256; both models scored the identical rows"
            ),
            "rows": int(test_metrics["n_rows"]),
            "positives": int(test_metrics["n_positive"]),
            "negatives": int(test_metrics["n_negative"]),
            "distinct_samples": int(
                np.unique(corpus.identities[bundle.test]).size
            ),
            "source_files": [s.name for s in test_files],
        },
        "candidate": {
            "label": args.label,
            "threshold": choice.value,
            "threshold_objective": choice.objective,
            "threshold_selected_on": "validation",
            "metrics": test_metrics,
        },
        "incumbent": {
            "label": INCUMBENT_LABEL,
            "artifact": str(args.incumbent),
            "artifact_sha256": sha256_file(args.incumbent),
            "threshold": 0.5,
            "threshold_source": "library default, as recorded in the sidecar",
            "metrics": incumbent_metrics,
        },
        "deltas_candidate_minus_incumbent": deltas,
        "previous_candidate": previous_block,
        "deltas_candidate_minus_previous": previous_deltas,
        "same_threshold_0_5": {
            "candidate": test_metrics["at_threshold_0_5"],
            "incumbent": incumbent_metrics,
            "note": (
                "both models at 0.5, so the comparison cannot be an artefact of "
                "the candidate's validation-chosen operating point"
            ),
        },
        "auc_comparison": auc_comparison.to_dict(),
        "auc_comparison_previous": previous_auc.to_dict() if previous_auc else None,
        "incumbent_reproduction": reproduction,
        "incumbent_published_evidence": (
            str(INCUMBENT_EVIDENCE_RELATIVE) if published else None
        ),
        "protocol": {
            "held_out_test_read_count": len(bundle.ledger.test_accesses),
            "test_used_for_selection": False,
            "ledger": bundle.ledger.to_dict(),
        },
    }
    (output_dir / "evaluation.json").write_text(
        json.dumps(evaluation, indent=2, default=str), encoding="utf-8"
    )
    (output_dir / "provenance.json").write_text(
        json.dumps(provenance, indent=2, default=str), encoding="utf-8"
    )

    # ------------------------------------------------- the experiment record
    timestamps = submission_date_range(
        args.source_root, limit=args.max_rows_per_source
    )
    quality = dataset_quality(audit, accounting, sources, timestamps)
    record = {
        "experiment_id": args.experiment_id,
        "run_name": args.run_name,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "name": "EMBER2024 APK",
            "source": DATASET_SOURCE,
            "digest": provenance["dataset_digest"],
            "file_count": len(sources),
            "license": (
                "Apache-2.0 as recorded for joyce8/EMBER2024 in "
                "docs/ml/PE_SUBTYPE_COVERAGE.md (read from the Hub card); the "
                "local dataset manifest does not carry a license field"
            ),
            "label_column": "label",
            "label_source": (
                "EMBER2024's own binary label, carried verbatim; no label was "
                "created, edited or inferred by this sprint"
            ),
        },
        "dataset_quality": quality,
        "deduplication": {
            "method": "one row per sample sha256 (malguard.ml.training.preparation.deduplicate)",
            "identity_field": "sha256 (the file hash, not the feature payload)",
            "runs_before_split": True,
            "label_conflict_policy": "group excluded entirely, never majority-voted",
            **accounting,
        },
        "split": {
            "strategy": args.split_strategy,
            "seed": args.seed,
            "validation_fraction": args.validation_fraction,
            "sizes": bundle.sizes(),
            "positives": bundle.positives(y_all),
            "fingerprint": bundle.fingerprint(),
            "report": split_report,
            "description": description,
            "held_out_test_untouched": True,
            "test_access_count": len(bundle.ledger.test_accesses),
        },
        "features": {
            "schema_id": corpus.schema_id,
            "schema_version": UNIVERSAL_SCHEMA.schema_version,
            "feature_count": len(names),
            "extraction": "malguard.ml.universal_features.flatten_features (static, no execution)",
            "extractor": "malguard.ml.training.preparation.prepare",
            "cache_dir": str(cache_dir),
            "zero_filled_mean_per_row": audit.zero_filled_mean,
            "zero_filled_per_row_max": audit.zero_filled_per_row_max,
            "required_key_violations": audit.required_key_violations,
            "non_finite_cells": audit.non_finite_cells,
        },
        "training": {
            "candidates": rows,
            "grid": list(grid_names),
            "grid_preset": args.grid,
            "winner": {
                "name": winner["name"],
                "model_type": winner["model_type"],
                "params": winner["params"],
            },
            "seed": args.seed,
            "selection_metric": SELECTION_METRIC,
            "selection_tie_break": SELECTION_TIE_BREAK,
            "threshold": {
                "value": choice.value,
                "objective": choice.objective,
                "selected_on": choice.selected_on,
            },
        },
        "validation_metrics": validation_metrics,
        "test_metrics": test_metrics,
        "comparison": {
            "population": evaluation["population"],
            "candidate_label": args.label,
            "incumbent_label": INCUMBENT_LABEL,
            "previous_label": args.previous_label if previous_block else None,
            "deltas_candidate_minus_incumbent": deltas,
            "deltas_candidate_minus_previous": previous_deltas,
            "auc_comparison": auc_comparison.to_dict(),
            "auc_comparison_previous": (
                previous_auc.to_dict() if previous_auc else None
            ),
            "previous_candidate": previous_block,
            "incumbent_reproduction": reproduction,
            "same_threshold_0_5": evaluation["same_threshold_0_5"],
        },
        "candidate": {
            "name": "apk_candidate",
            "version": args.candidate_version,
            "model_version": args.candidate_version,
            "artifact": repo_relative(artifact_path),
            "artifact_sha256": artifact_sha256,
            "artifact_model_sha256": payload["artifact_model_sha256"],
            "sidecar": repo_relative(output_dir / "apk_candidate.sidecar.json"),
            "capability": "apk_malware_classification",
            "supported_format": "apk",
            "status": "experimental_candidate",
            "is_active": False,
            "production_apk_model_unchanged": "models/xgboost_v1.0.joblib",
            "routing_changed": False,
        },
        "smoke_test": smoke,
        "provenance": provenance,
    }
    args.record.write_text(
        json.dumps(record, indent=2, default=str), encoding="utf-8"
    )

    # ------------------------------------------------------------------ report
    log("")
    log(f"artifact          : {artifact_path}")
    log(f"artifact sha256   : {artifact_sha256}")
    log(f"sidecar           : {output_dir / 'apk_candidate.sidecar.json'}")
    log(f"record            : {args.record}")
    log(f"smoke test        : {smoke}")
    log(f"production dir hit: {wrote_production_model_dir(artifact_path)} | activated: False")
    log(f"elapsed           : {time.time() - started:.1f}s")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
