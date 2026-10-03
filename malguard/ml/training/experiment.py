"""The controlled training experiment (M12.1).

One function, :func:`run_experiment`, performs the whole protocol in the only
order that keeps a test metric meaningful:

1. take a corpus that has already been prepared and audited;
2. de-duplicate **before** splitting;
3. carve the validation set out of the train partition only, leaving EMBER2024's
   later-in-time test weeks whole;
4. fit every candidate on train, score every candidate on validation;
5. select the winner on validation AUC;
6. select the decision threshold on validation probabilities;
7. read the test split once, for final evaluation;
8. read the challenge set for a post-hoc false-negative probe;
9. write the artifact, the metrics and the provenance.

Steps 4-6 are the three decisions that contaminated the shipped models, and
each one goes through :class:`~malguard.ml.training.selection.SelectionLedger`,
which raises rather than returns test rows for a selection purpose.

Safety properties
-----------------
The output directory is resolved through
:func:`malguard.ml.training_entrypoint.resolve_output_dir`, which refuses the
production model directory. Nothing here activates a model: activation is a
separate, explicit registry call that this module does not make and has no code
path to make. A candidate can therefore be wrong without being able to replace
the model that is serving traffic.
"""

from __future__ import annotations

import json
import platform
import pickle
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import numpy as np
from numpy.typing import NDArray

from malguard.ml.pe_schema import (
    FEATURE_NAMES,
    NEW_FEATURE_NAMES,
    PE_SCHEMA,
    feature_group,
    group_feature_counts,
)
from malguard.ml.provenance import sha256_file
from malguard.ml.training.binary_metrics import (
    BinaryMetrics,
    ThresholdChoice,
    binary_metrics,
    select_threshold,
)
from malguard.ml.training.preparation import PreparedCorpus, PreparationAudit
from malguard.ml.training.selection import (
    SelectionLedger,
    SplitBundle,
    TestPurpose,
    assert_test_untouched,
    assert_temporal_ordering,
    make_temporal_split,
    make_validation_split,
)
from malguard.ml.training_entrypoint import resolve_output_dir

#: Directory holding the shipped production models. A training run passes this to
#: :func:`resolve_output_dir` so it can be refused, and compares its own output
#: against it so that refusal is reported rather than assumed.
PRODUCTION_MODEL_DIR = Path("models").resolve()


def wrote_production_model_dir(artifact_path: Path | None) -> bool:
    """Whether ``artifact_path`` lands inside the production model directory.

    Derived from the resolved path rather than asserted as ``False``. The two are
    equivalent for as long as :func:`resolve_output_dir` refuses that directory,
    and equivalent *only* for as long as that holds: if the refusal were ever
    relaxed, a hardcoded ``False`` would go on reporting "the production
    directory was not touched" in the very run that touched it. One comparison
    costs nothing and cannot go stale.
    """
    if artifact_path is None:
        return False
    try:
        candidate = artifact_path.resolve()
    except OSError:  # pragma: no cover - unresolvable path
        return False
    return (
        candidate == PRODUCTION_MODEL_DIR
        or PRODUCTION_MODEL_DIR in candidate.parents
    )

#: Candidate grid. Small on purpose: a controlled experiment measures the effect
#: of the feature set and the protocol, and a wide grid fitted to validation
#: would turn the validation split into a second test set by sheer search volume.
DEFAULT_CANDIDATES: tuple[dict[str, Any], ...] = (
    {
        "name": "xgboost_d6_lr03",
        "model_type": "xgboost",
        "params": {
            "n_estimators": 400,
            "max_depth": 6,
            "learning_rate": 0.3,
            "subsample": 0.9,
            "colsample_bytree": 0.9,
        },
    },
    {
        "name": "xgboost_d3_lr10",
        "model_type": "xgboost",
        "params": {
            "n_estimators": 600,
            "max_depth": 3,
            "learning_rate": 0.10,
            "subsample": 0.9,
            "colsample_bytree": 0.7,
        },
    },
    {
        "name": "xgboost_d10_lr05",
        "model_type": "xgboost",
        "params": {
            "n_estimators": 300,
            "max_depth": 10,
            "learning_rate": 0.05,
            "subsample": 1.0,
            "colsample_bytree": 1.0,
        },
    },
    {
        "name": "lightgbm_default",
        "model_type": "lightgbm",
        "params": {"n_estimators": 400, "num_leaves": 63, "learning_rate": 0.1},
    },
    {
        "name": "logistic_regression_baseline",
        "model_type": "logistic_regression",
        "params": {"max_iter": 2000, "C": 1.0},
    },
)

#: The reduced grid used by ``--smoke``. Enough to prove the pipeline end to end
#: in seconds; small enough to run in CI on a tiny corpus.
SMOKE_CANDIDATES: tuple[dict[str, Any], ...] = (
    {
        "name": "xgboost_smoke",
        "model_type": "xgboost",
        "params": {"n_estimators": 40, "max_depth": 4, "learning_rate": 0.3},
    },
    {
        "name": "logistic_regression_smoke",
        "model_type": "logistic_regression",
        "params": {"max_iter": 500},
    },
)


@dataclass(frozen=True)
class ExperimentSpec:
    """Everything a run needs, stated explicitly rather than inferred."""

    run_name: str
    dataset_name: str
    dataset_source: str
    dataset_digest: str
    dataset_file_count: int
    schema_id: str
    schema_version: str
    output_root: Path
    seed: int
    validation_fraction: float = 0.15
    label_mapping: Mapping[str, int] = field(
        default_factory=lambda: {"benign": 0, "malicious": 1}
    )
    candidates: Sequence[Mapping[str, Any]] = DEFAULT_CANDIDATES
    objective: str = "validation ROC AUC"
    notes: str = ""
    bootstrap_iterations: int = 2000
    #: How validation is separated from training within the train partition.
    #:
    #: ``"temporal"`` -- cut by collection week; training is the earlier weeks,
    #: validation the later ones. This is the default from PE Sprint 2 because the
    #: corpus has real temporal structure and the test split is defined by it, so
    #: validation should be defined the same way.
    #:
    #: ``"random"`` -- the stratified random carve-out used by ``exp-001``. Kept
    #: available for reproducing that run, and for the case where no week label
    #: survives. It is *not* equivalent: the two are not comparable, because
    #: selection under one is optimising extrapolation and under the other is
    #: optimising in-period fit. The strategy is recorded in the split fingerprint
    #: so a report cannot quietly compare across them.
    split_strategy: str = "temporal"

    def __post_init__(self) -> None:
        if self.split_strategy not in {"temporal", "random"}:
            raise ValueError(
                f"split_strategy must be 'temporal' or 'random', got "
                f"{self.split_strategy!r}"
            )
        if self.schema_id != PE_SCHEMA.schema_id:
            raise ValueError(
                f"spec declares schema id {self.schema_id!r} but the loaded "
                f"contract is {PE_SCHEMA.schema_id!r} "
                f"(v{PE_SCHEMA.schema_version}). Refusing to fit a model whose "
                "declared schema is not the schema in this process."
            )


@dataclass
class CandidateResult:
    """Per-candidate record. Test metrics are absent by construction."""

    name: str
    model_type: str
    params: dict[str, Any]
    train_seconds: float
    validation_metrics: dict[str, Any]
    selected: bool
    selection_rank: int | None = None
    feature_importance: dict[str, float] = field(default_factory=dict)
    notes: str = ""


@dataclass
class ExperimentResult:
    """Everything the run produced, in a form the report can quote directly."""

    spec: ExperimentSpec
    output_dir: Path
    split: SplitBundle
    audit: PreparationAudit
    candidates: list[CandidateResult]
    winner: CandidateResult
    threshold: ThresholdChoice
    train_metrics: dict[str, Any]
    validation_metrics: dict[str, Any]
    test_metrics: dict[str, Any] | None
    challenge_metrics: dict[str, Any] | None
    feature_importance: dict[str, float]
    group_importance: dict[str, dict[str, float]]
    artifact_path: Path | None
    artifact_sha256: str | None
    #: Digest of the payload with wall-clock fields removed. Unlike
    #: ``artifact_sha256`` this is comparable across reruns of the same
    #: experiment; the file digest embeds ``trained_at`` and never repeats.
    artifact_model_sha256: str | None
    provenance: dict[str, Any]
    elapsed_seconds: float
    #: Per-row test labels and predicted probabilities, in the order of
    #: ``split.test``. Retained so a v1.1.0-vs-v1.0.0 comparison can be *paired*:
    #: both models score the identical rows, so a paired bootstrap or DeLong's
    #: test can say whether the AUC gap exceeds split noise. Without these, the
    #: comparison would be two independent numbers and the only honest statement
    #: would be "higher", never "significantly higher".
    test_labels: NDArray[np.int64] | None = None
    test_scores: NDArray[np.float64] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run": {
                "run_name": self.spec.run_name,
                "dataset_name": self.spec.dataset_name,
                "dataset_source": self.spec.dataset_source,
                "dataset_digest": self.spec.dataset_digest,
                "dataset_file_count": self.spec.dataset_file_count,
                "schema_id": self.spec.schema_id,
                "schema_version": self.spec.schema_version,
                "seed": self.spec.seed,
                "validation_fraction": self.spec.validation_fraction,
                "objective": self.spec.objective,
                "label_mapping": dict(self.spec.label_mapping),
                "notes": self.spec.notes,
            },
            "split": self.split.to_dict(),
            "preparation_audit": self.audit.to_dict(),
            "candidates": [
                {
                    "name": c.name,
                    "model_type": c.model_type,
                    "params": c.params,
                    "train_seconds": c.train_seconds,
                    "validation": c.validation_metrics,
                    "selected": c.selected,
                    "selection_rank": c.selection_rank,
                    "notes": c.notes,
                }
                for c in self.candidates
            ],
            "winner": {
                "name": self.winner.name,
                "model_type": self.winner.model_type,
                "params": self.winner.params,
            },
            "threshold": {
                "value": self.threshold.value,
                "objective": self.threshold.objective,
                "selected_on": self.threshold.selected_on,
                "objective_value": self.threshold.objective_value,
                "candidates_considered": self.threshold.candidates_considered,
            },
            "metrics": {
                "train": self.train_metrics,
                "validation": self.validation_metrics,
                "test": self.test_metrics,
                "challenge": self.challenge_metrics,
            },
            "feature_importance": {
                "group": self.group_importance,
                "per_feature_top_50": dict(
                    sorted(
                        self.feature_importance.items(),
                        key=lambda kv: kv[1],
                        reverse=True,
                    )[:50]
                ),
                "group_feature_counts": group_feature_counts(),
                "new_feature_count": len(NEW_FEATURE_NAMES),
            },
            "artifact": {
                "path": str(self.artifact_path) if self.artifact_path else None,
                "sha256": self.artifact_sha256,
                "production_model_dir_written": wrote_production_model_dir(
                    self.artifact_path
                ),
                "model_activated": False,
            },
            "environment": self.provenance.get("environment"),
            "elapsed_seconds": self.elapsed_seconds,
        }


def build_model(
    model_type: str,
    params: Mapping[str, Any],
    seed: int,
) -> Any:
    """Instantiate a candidate estimator by name.

    Unknown names raise rather than falling back to a default. A silently
    substituted model type would make the candidate grid a lie.

    Defaults are applied *under* ``params``, so a caller can override any of
    them. In particular ``n_jobs`` must be overridable: the boosted estimators
    default to every core, and if concurrency ever turns out to make a fit
    irreproducible there has to be a way to pin it from the candidate spec
    instead of editing this function. Passing it through as a duplicate keyword
    raised ``TypeError: got multiple values for keyword argument 'n_jobs'``,
    which is a confusing way to learn that.
    """
    if model_type == "xgboost":
        from xgboost import XGBClassifier

        return XGBClassifier(
            **{"random_state": seed, "n_jobs": -1, "eval_metric": "logloss",
               "verbosity": 0, **dict(params)}
        )
    if model_type == "lightgbm":
        from lightgbm import LGBMClassifier

        return LGBMClassifier(
            **{"random_state": seed, "n_jobs": -1, "verbose": -1, **dict(params)}
        )
    if model_type == "logistic_regression":
        from sklearn.linear_model import LogisticRegression

        return LogisticRegression(
            **{"random_state": seed, **dict(params)}
        )
    if model_type == "random_forest":
        from sklearn.ensemble import RandomForestClassifier

        return RandomForestClassifier(
            **{"random_state": seed, "n_jobs": -1, **dict(params)}
        )
    raise ValueError(
        f"unknown model_type {model_type!r}; expected one of "
        "'xgboost', 'lightgbm', 'logistic_regression', 'random_forest'"
    )


def _probabilities(model: Any, X: NDArray[np.float64]) -> NDArray[np.float64]:
    if hasattr(model, "predict_proba"):
        return np.asarray(model.predict_proba(X)[:, 1], dtype=np.float64)
    if hasattr(model, "decision_function"):
        scores = np.asarray(model.decision_function(X), dtype=np.float64)
        # Map an unbounded margin through a logistic so the number stays a
        # probability and the AUC computation remains valid.
        return 1.0 / (1.0 + np.exp(-scores))
    raise TypeError(f"{type(model).__name__} exposes neither predict_proba nor decision_function")


def _feature_importance(model: Any, names: Sequence[str]) -> dict[str, float]:
    """Gain-based importance when available, else coefficient magnitude."""
    if hasattr(model, "feature_importances_"):
        values = np.asarray(model.feature_importances_, dtype=np.float64)
    elif hasattr(model, "coef_"):
        values = np.abs(np.asarray(model.coef_, dtype=np.float64)).ravel()
    else:
        return {}
    if values.size != len(names):
        return {}
    total = float(values.sum())
    if total <= 0:
        return {}
    return {name: float(v / total) for name, v in zip(names, values)}


def corpus_index(subset: NDArray[np.int64], universe: NDArray[np.int64]) -> NDArray[np.int64]:
    """Positions of ``subset`` within ``universe``, for slicing a scored block.

    ``proba_test`` is indexed by position in ``bundle.test`` (``0..n-1``), while
    every row selector in this module is a *corpus* index. Slicing one with the
    other silently takes the wrong rows as soon as the test split does not start
    at corpus index 0 -- which it never does once train and challenge rows come
    first. Computed by search rather than by arithmetic because ``universe`` is
    sorted but its offset is not something worth assuming twice.
    """
    return np.searchsorted(np.asarray(universe, dtype=np.int64),
                           np.asarray(subset, dtype=np.int64))


def run_experiment(
    corpus: PreparedCorpus,
    kept_rows: NDArray[np.int64],
    audit: PreparationAudit,
    spec: ExperimentSpec,
    *,
    feature_subset: Sequence[str] | None = None,
    artifact_name: str = "candidate.joblib",
    progress: Callable[[str], None] | None = None,
) -> ExperimentResult:
    """Run the full protocol and write the artifact plus provenance."""
    started = time.time()
    output_dir = resolve_output_dir(
        production_dir=PRODUCTION_MODEL_DIR,
        run_name=spec.run_name,
        output_root=spec.output_root,
    )
    output_dir.mkdir(parents=True, exist_ok=True)

    names = list(feature_subset) if feature_subset is not None else list(FEATURE_NAMES)
    column_index = np.asarray([FEATURE_NAMES.index(n) for n in names], dtype=np.int64)
    # When the run uses the whole contract the column gather is the identity, but
    # it still copies. On the full corpus that is 260k x 373 x 8 bytes = 776 MB
    # per split, four splits, for a selection that selects everything.
    all_columns = column_index.size == FEATURE_NAMES.__len__() and bool(
        np.array_equal(column_index, np.arange(FEATURE_NAMES.__len__()))
    )

    kept = np.asarray(kept_rows, dtype=np.int64)
    kept_codes = corpus.split_codes[kept]
    # Corpus-level labels. Every index in this function -- ``kept``, the split
    # arrays, the bundle -- is a position in the *prepared corpus*, not in the
    # de-duplicated subset, so the label array has to be indexed in the same
    # space. Slicing ``corpus.y`` down to the kept rows first looks equivalent
    # and is not: it mislabels every row whose position shifted because an
    # earlier duplicate was dropped, which is exactly what de-duplication does.
    y_all = corpus.y.astype(np.int64)

    train_source = kept[kept_codes == 0]
    test_source = kept[kept_codes == 1]
    challenge_source = kept[kept_codes == 2]

    if train_source.size == 0:
        raise ValueError("no training rows survived de-duplication")
    if test_source.size == 0:
        raise ValueError("no test rows survived de-duplication")

    if spec.split_strategy == "temporal":
        train_fit, validation, split_report = make_temporal_split(
            train_source,
            corpus.week_ids,
            validation_fraction=spec.validation_fraction,
        )
        assert_temporal_ordering(train_fit, validation, corpus.week_ids)
        description = (
            "TRAIN = de-duplicated EMBER2024 train weeks up to and including "
            f"week {split_report['last_train_week']}; VALIDATION = the later "
            f"train weeks from {split_report['cut_week']} onward, so validation "
            "is strictly later in time than every training week; TEST = the "
            "EMBER2024 test weeks (12 weeks still later), never repartitioned; "
            "CHALLENGE = the EMBER2024 AV-evasive challenge set, all malicious, "
            "used only for a post-hoc false-negative probe"
        )
    else:
        train_fit, validation = make_validation_split(
            train_source,
            y_all,
            fraction=spec.validation_fraction,
            seed=spec.seed,
        )
        split_report = {
            "strategy": "random",
            "requested_validation_fraction": float(spec.validation_fraction),
            "rows_train": int(train_fit.size),
            "rows_validation": int(validation.size),
        }
        description = (
            "TRAIN = de-duplicated EMBER2024 train weeks minus the validation "
            "slice; VALIDATION = a stratified random slice of those same train "
            "weeks, so train and validation cover the SAME period; TEST = the "
            "EMBER2024 test weeks (12 later weeks), never repartitioned; "
            "CHALLENGE = the EMBER2024 AV-evasive challenge set, all malicious, "
            "used only for a post-hoc false-negative probe"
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
        decision="feature_selection",
        split="train",
        detail=(
            f"{len(names)} features supplied explicitly by the caller; the "
            "contract's ordering was not modified"
        ),
    )
    bundle.ledger.record(
        decision="deduplication",
        split="train",
        detail=f"{int(kept.size)} of {len(corpus)} rows retained before splitting",
    )

    def matrix(rows: NDArray[np.int64]) -> NDArray[np.float64]:
        if all_columns:
            return np.asarray(corpus.X[rows], dtype=np.float64)
        return np.asarray(corpus.X[rows][:, column_index], dtype=np.float64)

    X_train = matrix(bundle.train)
    X_val = matrix(bundle.validation)
    y_train = y_all[bundle.train]
    y_val = y_all[bundle.validation]

    results: list[CandidateResult] = []
    fitted: dict[str, Any] = {}
    for candidate in spec.candidates:
        name = str(candidate["name"])
        model_type = str(candidate["model_type"])
        params = dict(candidate.get("params") or {})
        model = build_model(model_type, params, seed=spec.seed)
        t0 = time.time()
        if progress is not None:
            progress(f"fitting {name}")
        fit_kwargs: dict[str, Any] = {}
        # Early stopping on validation is legitimate: it is selection on the
        # validation split, which is what validation is for. It must never see
        # test.
        if model_type == "xgboost":
            fit_kwargs = {"eval_set": [(X_val, y_val)], "verbose": False}
        elif model_type == "lightgbm":
            fit_kwargs = {"eval_set": [(X_val, y_val)], "callbacks": []}
        model.fit(X_train, y_train, **fit_kwargs)
        elapsed = time.time() - t0

        proba_val = _probabilities(model, X_val)
        # Candidate ranking uses validation AUC at the default threshold of 0.5
        # plus validation MCC, so no candidate is credited for a lucky cutoff.
        m_half = binary_metrics(y_val, proba_val, threshold=0.5)
        bundle.ledger.record(
            decision="model_selection",
            split="validation",
            detail=f"scored candidate {name}",
        )
        results.append(
            CandidateResult(
                name=name,
                model_type=model_type,
                params=params,
                train_seconds=elapsed,
                validation_metrics=m_half.to_dict(),
                selected=False,
                feature_importance=_feature_importance(model, names),
            )
        )
        fitted[name] = model

    ranked = sorted(
        results,
        key=lambda c: (
            c.validation_metrics["roc_auc"],
            c.validation_metrics["mcc"],
        ),
        reverse=True,
    )
    for rank, candidate in enumerate(ranked, start=1):
        candidate.selection_rank = rank
    winner = ranked[0]
    winner.selected = True
    bundle.ledger.record(
        decision="model_selection",
        split="validation",
        detail=(
            f"selected {winner.name!r} on {spec.objective} "
            f"(val AUC {winner.validation_metrics['roc_auc']:.6f}); "
            f"runner-up {ranked[1].name if len(ranked) > 1 else 'n/a'}"
        ),
    )

    model = fitted[winner.name]

    # ---- threshold, chosen on validation only ------------------------------
    proba_train = _probabilities(model, X_train)
    proba_val = _probabilities(model, X_val)
    threshold = select_threshold(y_val, proba_val)
    bundle.ledger.record(
        decision="threshold_selection",
        split="validation",
        detail=(
            f"threshold {threshold.value:.6f} chosen on validation by "
            f"{threshold.objective} (objective value {threshold.objective_value:.6f}) "
            f"from {threshold.candidates_considered} candidates"
        ),
    )

    train_metrics = binary_metrics(
        y_train, proba_train, threshold=threshold.value
    ).to_dict()
    validation_metrics = binary_metrics(
        y_val, proba_val, threshold=threshold.value
    ).to_dict()

    # ---- the one and only test read ---------------------------------------
    test_metrics: dict[str, Any] | None = None
    if bundle.test.size:
        X_test = matrix(bundle.test)
        proba_test = _probabilities(model, X_test)
        y_test = y_all[bundle.test]
        bundle.test_rows(
            purpose=TestPurpose.FINAL_EVALUATION,
            decision="final_evaluation",
            detail=(
                "single read of the held-out test weeks at the already-chosen "
                "threshold; no parameter, feature or threshold was selected here"
            ),
        )
        test_metrics = binary_metrics(
            y_test, proba_test, threshold=threshold.value
        ).to_dict()
        # Per-subtype slices of the *same* test rows. Slicing after the single
        # read is deliberate: the alternative -- a separate read per subtype --
        # would be three reads of the test split for three reports of one result,
        # and the ledger's read count exists precisely to make that visible.
        #
        # A single aggregate over mixed sub-corpora is not reported on its own.
        # The sub-corpora differ in composition rather than in difficulty, so an
        # aggregate is a weighted mean of numbers that are not comparable, and
        # quoting it invites reading it as a per-subtype result.
        test_by_subtype: dict[str, Any] = {}
        for subtype, count in sorted(corpus.subtype_counts(bundle.test).items()):
            sub_rows = corpus.rows_for_subtype(bundle.test, subtype)
            sub_y = y_all[sub_rows]
            sub_block = binary_metrics(
                sub_y, proba_test[corpus_index(sub_rows, bundle.test)],
                threshold=threshold.value,
            ).to_dict()
            sub_block["n_rows"] = int(sub_rows.size)
            sub_block["n_distinct_samples"] = int(
                np.unique(corpus.identities[sub_rows]).size
            )
            test_by_subtype[subtype] = sub_block
        test_metrics["by_subtype"] = test_by_subtype
        test_metrics["subtype_note"] = (
            "per-subtype slices of this same test read; the aggregate above spans "
            "sub-corpora of different composition and should not be read as "
            "performance on any one of them"
        )
        # Retained for the paired comparison below, not serialised into the
        # metrics block twice.
        test_scores = proba_test
    else:
        test_scores = None

    challenge_metrics: dict[str, Any] | None = None
    if bundle.challenge.size:
        X_challenge = matrix(bundle.challenge)
        proba_challenge = _probabilities(model, X_challenge)
        y_challenge = y_all[bundle.challenge]
        bundle.guarded_rows(
            "challenge",
            purpose=TestPurpose.POST_HOC_REPORTING,
            decision="challenge_probe",
            detail=(
                "AV-evasive challenge set, all malicious: measures the "
                "false-negative rate on samples ~70 antivirus products missed"
            ),
        )
        challenge_metrics = binary_metrics(
            y_challenge, proba_challenge, threshold=threshold.value
        ).to_dict()
        challenge_metrics["interpretation"] = (
            "every row is malicious, so precision is 1.0 by construction and "
            "ROC AUC is undefined (a single class); the number that matters is "
            "false_negative_rate, measured against samples ~70 antivirus "
            "products already failed to flag"
        )
        # Sliced by subtype for the same reason the test split is. An aggregate
        # FNR over a challenge set mixes sub-corpora with different compositions,
        # and the mixture can hide a model that is fine on one subtype and poor
        # on another. This set is all-malicious by construction, so each slice
        # inherits the same caveat -- which is why the note is repeated rather
        # than left implicit.
        challenge_by_subtype: dict[str, Any] = {}
        for subtype in sorted(corpus.subtype_counts(bundle.challenge)):
            sub_rows = corpus.rows_for_subtype(bundle.challenge, subtype)
            sub_block = binary_metrics(
                y_all[sub_rows],
                proba_challenge[corpus_index(sub_rows, bundle.challenge)],
                threshold=threshold.value,
            ).to_dict()
            sub_block["n_rows"] = int(sub_rows.size)
            sub_block["n_distinct_samples"] = int(
                np.unique(corpus.identities[sub_rows]).size
            )
            challenge_by_subtype[subtype] = sub_block
        challenge_metrics["by_subtype"] = challenge_by_subtype
        challenge_metrics["subtype_note"] = (
            "per-subtype slices of this same challenge read. As above, every "
            "slice is single-class, so only the false-negative rate and the row "
            "counts carry information; ROC AUC and false-positive rate are "
            "undefined within each slice."
        )

    assert_test_untouched(bundle.ledger, allow=2)

    # ---- artifacts ---------------------------------------------------------
    artifact_path = output_dir / artifact_name
    artifact_sha256: str | None = None
    artifact_model_sha256: str | None = None
    if test_scores is not None or True:
        import joblib

        payload = {
            "estimator": model,
            "feature_names": names,
            "schema_id": PE_SCHEMA.schema_id,
            "schema_version": PE_SCHEMA.schema_version,
            "threshold": threshold.value,
            "threshold_objective": threshold.objective,
            "run_name": spec.run_name,
            "seed": spec.seed,
            "dataset_digest": spec.dataset_digest,
            "label_mapping": dict(spec.label_mapping),
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "activated": False,
        }
        # Computed before the write so the recorded digest provably describes the
        # payload that was written rather than one re-read from disk.
        artifact_model_sha256 = model_payload_digest(payload)
        joblib.dump(payload, artifact_path)
        artifact_sha256 = sha256_file(artifact_path)

    importance = winner.feature_importance
    group_importance = _group_importance(importance)

    provenance = build_provenance(
        spec=spec,
        bundle=bundle,
        audit=audit,
        candidates=results,
        winner=winner,
        threshold=threshold,
        feature_names=names,
        artifact_path=artifact_path,
        artifact_sha256=artifact_sha256,
        artifact_model_sha256=artifact_model_sha256,
        elapsed=time.time() - started,
    )

    result = ExperimentResult(
        spec=spec,
        output_dir=output_dir,
        split=bundle,
        audit=audit,
        candidates=results,
        winner=winner,
        threshold=threshold,
        train_metrics=train_metrics,
        validation_metrics=validation_metrics,
        test_metrics=test_metrics,
        challenge_metrics=challenge_metrics,
        feature_importance=importance,
        group_importance=group_importance,
        artifact_path=artifact_path,
        artifact_sha256=artifact_sha256,
        artifact_model_sha256=artifact_model_sha256,
        provenance=provenance,
        elapsed_seconds=time.time() - started,
        test_labels=y_test.astype(np.int64, copy=False) if test_metrics else None,
        test_scores=(
            np.asarray(test_scores, dtype=np.float64) if test_scores is not None else None
        ),
    )

    (output_dir / "provenance.json").write_text(
        json.dumps(provenance, indent=2, default=str), encoding="utf-8"
    )
    (output_dir / "metrics.json").write_text(
        json.dumps(result.to_dict(), indent=2, default=str), encoding="utf-8"
    )
    return result


def _group_importance(importance: Mapping[str, float]) -> dict[str, dict[str, float]]:
    totals: dict[str, float] = {}
    counts: dict[str, int] = group_feature_counts()
    for name, value in importance.items():
        group = feature_group(name)
        totals[group] = totals.get(group, 0.0) + float(value)
    grand_total = sum(totals.values()) or 1.0
    out: dict[str, dict[str, float]] = {}
    for group in sorted(totals, key=lambda g: -totals[g]):
        out[group] = {
            "importance_share": totals[group] / grand_total,
            "features": counts.get(group, 0),
            "share_per_feature": (
                totals[group] / grand_total / max(1, counts.get(group, 0))
            ),
        }
    return out


#: Payload keys that are a property of *when* the run happened rather than of
#: what it produced. Excluded from :func:`model_payload_digest` so that digest
#: describes the model, not the clock. Anything added to the payload that is
#: genuinely non-deterministic belongs here, and nothing else does.
NONDETERMINISTIC_PAYLOAD_KEYS = frozenset({"trained_at"})


def model_payload_digest(payload: Mapping[str, Any]) -> str:
    """SHA-256 over the payload's reproducible subset.

    The artifact *file* cannot hash to the same bytes twice, and for a reason
    that has nothing to do with training: the payload records ``trained_at``, a
    wall-clock timestamp. That is correct provenance and it is deliberately kept,
    but it means ``artifact.sha256`` is a digest of a file, not of a model, and
    using it to ask "did this rerun reproduce that run?" answers no forever.

    This digest answers the model question instead: same input, same seed, same
    estimator state, same digest. A mismatch means training genuinely differed;
    a match means only the clock moved.
    """
    import hashlib

    reproducible = {
        key: value
        for key, value in payload.items()
        if key not in NONDETERMINISTIC_PAYLOAD_KEYS
    }
    # ``estimator`` is an arbitrary object graph, so it is digested through
    # pickle rather than JSON. The same concern that makes it unsuitable for the
    # envelope digest applies here: if pickle is not stable for this estimator,
    # the digest will not be either, and ``run_experiment`` records
    # ``artifact.model_sha256_excludes_pickle`` so a reader knows the difference.
    for key, value in reproducible.items():
        reproducible[key] = (
            hashlib.sha256(pickle.dumps(value, protocol=5)).hexdigest()
            if key == "estimator"
            else value
        )
    canonical = json.dumps(reproducible, sort_keys=True, default=repr)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_provenance(
    *,
    spec: ExperimentSpec,
    bundle: SplitBundle,
    audit: PreparationAudit,
    candidates: Sequence[CandidateResult],
    winner: CandidateResult,
    threshold: ThresholdChoice,
    feature_names: Sequence[str],
    artifact_path: Path | None,
    artifact_sha256: str | None,
    artifact_model_sha256: str | None = None,
    elapsed: float,
) -> dict[str, Any]:
    """The record that answers "where did this model come from"."""
    import joblib
    import lightgbm
    import sklearn
    import xgboost

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "run_name": spec.run_name,
        "elapsed_seconds": elapsed,
        "dataset": {
            "name": spec.dataset_name,
            "source": spec.dataset_source,
            "digest": spec.dataset_digest,
            "digest_kind": "sha256 over sorted per-file sha256 of every source JSONL",
            "file_count": spec.dataset_file_count,
        },
        "feature_schema": {
            "id": PE_SCHEMA.schema_id,
            "version": PE_SCHEMA.schema_version,
            "label": PE_SCHEMA.label,
            "n_features": len(feature_names),
            "dtype": PE_SCHEMA.dtype,
            "extractor": PE_SCHEMA.extractor,
            "extractor_version": PE_SCHEMA.extractor_version,
            "preprocessing": PE_SCHEMA.preprocessing,
            "missing_value_policy": PE_SCHEMA.missing_value_policy,
            "required_keys": len(PE_SCHEMA.required_keys),
            "optional_keys": len(PE_SCHEMA.optional_keys),
        },
        "random_seed": spec.seed,
        "label_mapping": dict(spec.label_mapping),
        "split": bundle.to_dict(),
        "preparation_audit": audit.to_dict(),
        "model_selection": {
            "objective": spec.objective,
            "candidate_grid": [
                {"name": c.name, "model_type": c.model_type, "params": c.params}
                for c in candidates
            ],
            "candidates": [
                {
                    "name": c.name,
                    "validation_auc": c.validation_metrics.get("roc_auc"),
                    "validation_mcc": c.validation_metrics.get("mcc"),
                    "validation_f1": c.validation_metrics.get("f1"),
                    "selected": c.selected,
                    "rank": c.selection_rank,
                    "train_seconds": c.train_seconds,
                }
                for c in candidates
            ],
            "winner": winner.name,
        },
        "threshold": {
            "value": threshold.value,
            "objective": threshold.objective,
            "selected_on": threshold.selected_on,
            "candidates_considered": threshold.candidates_considered,
        },
        "preprocessing_steps": [
            "raw thrember JSONL record",
            "malguard.ml.pe_features.flatten_pe_features()",
            "zero-fill of documented optional keys",
            "float64 matrix in PE_FEATURE_NAMES order",
            "no scaling: the selected candidates are tree ensembles and a linear "
            "model on unscaled tree-derived features",
        ],
        "artifact": {
            "path": str(artifact_path) if artifact_path else None,
            "sha256": artifact_sha256,
            # The file digest above includes ``trained_at`` and so is unique per
            # run by construction. The model digest below excludes it and is the
            # one to compare across reruns. Both are recorded because dropping the
            # file digest would lose the ability to verify the file on disk, and
            # keeping only the model digest would hide that the file is unique.
            "model_sha256": artifact_model_sha256,
            "model_sha256_excludes": sorted(NONDETERMINISTIC_PAYLOAD_KEYS),
            "model_sha256_note": (
                "digest of the artifact payload with wall-clock fields removed. "
                "artifact.sha256 is the file on disk and includes trained_at, so "
                "it differs on every run even when training is identical."
            ),
            "format": "joblib (estimator + feature order + schema id + threshold)",
            "activated": False,
            "production_model_dir_written": wrote_production_model_dir(
                artifact_path
            ),
            "production_model_dir": str(PRODUCTION_MODEL_DIR),
        },
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor() or "unknown",
            "packages": {
                "numpy": np.__version__,
                "scikit-learn": sklearn.__version__,
                "xgboost": xgboost.__version__,
                "lightgbm": lightgbm.__version__,
                "joblib": joblib.__version__,
            },
        },
    }


__all__ = [
    "DEFAULT_CANDIDATES",
    "NONDETERMINISTIC_PAYLOAD_KEYS",
    "SMOKE_CANDIDATES",
    "CandidateResult",
    "ExperimentResult",
    "ExperimentSpec",
    "build_model",
    "build_provenance",
    "model_payload_digest",
    "run_experiment",
]