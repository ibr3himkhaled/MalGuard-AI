"""Controlled ablation over PE feature sets (PE Sprint 2, item 5).

The confound this exists to remove
----------------------------------
``exp-001-dotnet-pe`` compared the 373-feature PE contract against a 231-feature
control and reported **dAUC +0.000310, DeLong p=1.13e-07**. That number is
sound as a *paired measurement* and meaningless as an *attribution*, because the
two arms differed in two ways at once:

1. five inherited columns changed value (``timestamp``, ``vc_0_size``,
   ``vc_1_size``, ``size_of_headers``, ``size_of_image`` -- all ``0.0`` for every
   PE under v1.0.0), and two more changed encoding under schema 1.2.0
   (``machine``, ``subsystem``), and
2. 142 PE features were added.

A single two-arm comparison cannot say how much of +0.000310 came from (1) and
how much from (2). The three-arm design here does:

===============  =====  ==========================================================
Arm              n      What it is
===============  =====  ==========================================================
``v1_0_0``       231    The shipped contract, byte-for-byte, including its bugs.
                        Establishes the floor.
``control``      231    The **same 231 names** through the PE extractor, so the
                        five repairs and the two re-encodings are applied.
                        Isolates effect (1).
``extended``     373    All 373 names. Isolates (1) + (2) together.
===============  =====  ==========================================================

``control`` is the arm that resolves the confound: ``extended - control`` is the
142 features alone, and ``control - v1_0_0`` is the repairs alone.

Why both ablation arms use the PE extractor
-------------------------------------------
The tempting shortcut is to score the control with
:mod:`malguard.ml.universal_features`, since it *is* the 231-feature contract.
That reintroduces a second confound: two extractors means two code paths, and any
difference in how they read the raw record is attributed to the feature set. Both
ablation arms therefore go through :func:`flatten_pe_features`, and the arms
differ **only** in which columns are gathered. The ``v1_0_0`` arm is kept for the
floor, and is explicitly labelled as a two-code-path measurement.

On declaring a winner
---------------------
:func:`run_ablation` does not pick a winner, and
:func:`ablation_verdict` will refuse to emit one from test AUC alone. The reason
is specific rather than general: the arms share a test split, so the one number a
reader would quote is the one number the comparison cannot make a claim about.
Selection happens on validation; the test delta is reported with an interval so it
can be read as evidence or as noise, and the decision is left to the caller with
the full table in front of them.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import numpy as np
from numpy.typing import NDArray

from malguard.ml.pe_schema import FEATURE_NAMES, PE_SCHEMA
from malguard.ml.training.experiment import (
    ExperimentResult,
    ExperimentSpec,
    run_experiment,
)
from malguard.ml.training.preparation import PreparationAudit, PreparedCorpus
from malguard.ml.universal_schema import FEATURE_NAMES as V100_FEATURE_NAMES
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

__all__ = [
    "ABLATION_ARMS",
    "AblationArm",
    "AblationComparison",
    "AblationRun",
    "ablation_verdict",
    "arm_feature_names",
    "assert_floor_rows_aligned",
    "run_ablation",
    "write_ablation_report",
]


@dataclass(frozen=True)
class AblationArm:
    """One column selection to fit, with the claim it is entitled to make."""

    key: str
    description: str
    #: What ``extended - this arm`` measures.
    isolates: str
    #: True when the arm goes through the PE extractor. Recorded because the
    #: ``v1_0_0`` arm does not, and comparing across extractor paths is a
    #: different kind of claim.
    pe_extractor: bool = True


#: The three arms. Ordered from floor to full so a report can read top to bottom.
ABLATION_ARMS: tuple[AblationArm, ...] = (
    AblationArm(
        key="v1_0_0",
        description=(
            "the shipped v1.0.0 universal contract, byte-for-byte: the 231 names "
            "as the three production models were fitted, including the five "
            "columns that are 0.0 for every PE"
        ),
        isolates="nothing (this is the floor)",
        pe_extractor=False,
    ),
    AblationArm(
        key="control",
        description=(
            "the same 231 names, gathered from the PE extractor, so the five "
            "field repairs and the two enum re-encodings are applied"
        ),
        isolates="extractor repairs and enum re-encoding (no new features)",
    ),
    AblationArm(
        key="extended",
        description="all 373 PE contract features",
        isolates="repairs plus the 142 new PE features",
    ),
)


def arm_feature_names(key: str) -> list[str]:
    """Column order for one arm, drawn from the live contract.

    The 231 names are taken as the **prefix** of the PE contract rather than as
    :data:`V100_FEATURE_NAMES`. The two are verified equal by
    ``tests/unit/test_ml/test_pe_ablation.py``, so this is the same set -- but
    taking the prefix means the control arm's column indices are a prefix of the
    extended arm's, which is what makes the comparison paired rather than merely
    similarly sized.
    """
    if key == "extended":
        return list(FEATURE_NAMES)
    if key == "control":
        names = list(FEATURE_NAMES[: len(V100_FEATURE_NAMES)])
        missing = [n for n in V100_FEATURE_NAMES if n not in set(names)]
        if missing:
            raise ValueError(
                "the PE contract's first "
                f"{len(V100_FEATURE_NAMES)} names do not contain the whole v1.0.0 "
                f"contract; missing {missing[:5]}. The control arm cannot be "
                "defined as a prefix."
            )
        return names
    if key == "v1_0_0":
        return list(V100_FEATURE_NAMES)
    raise ValueError(f"unknown ablation arm {key!r}; expected one of {[a.key for a in ABLATION_ARMS]}")


@dataclass
class AblationRun:
    """One arm's result, flattened for the comparison table."""

    arm: AblationArm
    result: ExperimentResult
    feature_count: int
    schema_id: str
    schema_version: str
    #: Schema id the arm's columns are *drawn from*. Equal to ``schema_id`` for
    #: the PE-extractor arms; ``UNIVERSAL_SCHEMA.schema_id`` for ``v1_0_0``.
    source_contract_id: str
    seed: int
    dataset_digest: str
    split_fingerprint: str
    artifact_sha256: str | None
    validation_auc: float
    test_metrics: dict[str, Any] | None
    challenge_metrics: dict[str, Any] | None
    threshold: float
    elapsed_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "arm": self.arm.key,
            "description": self.arm.description,
            "isolates": self.arm.isolates,
            "pe_extractor": self.arm.pe_extractor,
            "n_features": self.feature_count,
            "schema_id": self.schema_id,
            "schema_version": self.schema_version,
            "source_contract_id": self.source_contract_id,
            "seed": self.seed,
            "dataset_digest": self.dataset_digest,
            "split_fingerprint": self.split_fingerprint,
            "artifact_sha256": self.artifact_sha256,
            "threshold": self.threshold,
            "validation": self.result.validation_metrics,
            "test": self.test_metrics,
            "challenge": self.challenge_metrics,
            "winner_candidate": self.result.winner.name,
            "elapsed_seconds": self.elapsed_seconds,
            "output_dir": str(self.result.output_dir),
        }


@dataclass
class AblationComparison:
    """The arms plus the deltas that are actually attributable."""

    runs: list[AblationRun]
    comparison: dict[str, Any] = field(default_factory=dict)
    elapsed_seconds: float = 0.0

    def arm(self, key: str) -> AblationRun:
        for run in self.runs:
            if run.arm.key == key:
                return run
        raise KeyError(f"no ablation arm {key!r} in this comparison")

    def to_dict(self) -> dict[str, Any]:
        return {
            "arms": [r.to_dict() for r in self.runs],
            "deltas": self.comparison,
            "elapsed_seconds": self.elapsed_seconds,
            "invariant": self.invariants(),
        }

    def invariants(self) -> dict[str, Any]:
        """Everything that must be equal for the comparison to mean anything.

        Reported rather than assumed. If the three arms did not share a split, a
        seed and a corpus, the delta table below is a comparison of three
        different experiments and every number in it is uninterpretable.
        """
        return {
            "split_fingerprints": sorted({r.split_fingerprint for r in self.runs}),
            "dataset_digests": sorted({r.dataset_digest for r in self.runs}),
            "seeds": sorted({r.seed for r in self.runs}),
            "pe_extractor_arms": [r.arm.key for r in self.runs if r.arm.pe_extractor],
            "shared": len({r.split_fingerprint for r in self.runs}) == 1
            and len({r.dataset_digest for r in self.runs}) == 1
            and len({r.seed for r in self.runs}) == 1,
        }


def _metric(run: AblationRun, block: str, name: str) -> float:
    source = {"validation": run.result.validation_metrics,
              "test": run.test_metrics,
              "challenge": run.challenge_metrics}[block]
    if not source:
        return float("nan")
    value = source.get(name)
    return float(value) if isinstance(value, (int, float)) else float("nan")


def _delta(a: AblationRun, b: AblationRun, block: str, name: str) -> dict[str, Any]:
    """``b - a`` for one metric, with both sides named.

    Signs are stated as ``b`` minus ``a`` because "which arm is better" depends on
    the metric and on the reader's cost model; the arithmetic should not depend on
    either.
    """
    av, bv = _metric(a, block, name), _metric(b, block, name)
    return {
        "metric": f"{block}.{name}",
        "from": a.arm.key,
        "to": b.arm.key,
        "from_value": av,
        "to_value": bv,
        "delta": bv - av,
        "meaningful": bool(np.isfinite(av) and np.isfinite(bv)),
    }


def run_ablation(
    corpus: PreparedCorpus,
    kept_rows: NDArray[np.int64],
    audit: PreparationAudit,
    spec: ExperimentSpec,
    *,
    floor_corpus: PreparedCorpus | None = None,
    floor_kept_rows: NDArray[np.int64] | None = None,
    arms: Sequence[AblationArm] = ABLATION_ARMS,
    progress: Callable[[str], None] | None = None,
) -> AblationComparison:
    """Fit every arm under one corpus, one split, one seed and one grid.

    ``spec.candidates``, ``spec.seed`` and the corpus are shared by construction.
    The output directories differ by arm (``<run_name>-<arm>``) so the artifacts
    coexist and can be re-scored later; :func:`resolve_output_dir` refuses any
    path under the production model directory.

    ``floor_corpus`` / ``floor_kept_rows`` are the **v1.0.0-extracted** matrix and
    its surviving rows, and are required whenever the ``v1_0_0`` arm is in play.
    They cannot be derived from ``corpus``: the two corpora hold *different values*
    under the same column names, which is the entire point of the arm. Passing
    ``corpus`` here while naming the arm ``v1_0_0`` produces exactly the trap
    this function exists to avoid -- two arms, one extraction, and a
    floor-to-extended delta that is really only the 142 new features.

    Row identity is what the two corpora must agree on, and it is checked rather
    than assumed: :func:`assert_floor_rows_aligned` verifies the surviving row
    indices, sample identities and labels are identical, because a floor arm
    scoring a different row set would make every delta in the table
    uninterpretable.
    """
    started = time.time()
    runs: list[AblationRun] = []

    if any(not arm.pe_extractor for arm in arms) and floor_corpus is None:
        raise ValueError(
            "the ablation includes an arm that is not extracted by the PE "
            "contract (the v1_0_0 floor), but no floor_corpus was supplied. "
            "Prepare one with prepare(..., schema_id=UNIVERSAL_SCHEMA.schema_id). "
            "Refusing rather than silently reusing the PE-extracted matrix, which "
            "would report the floor arm as a second copy of the control arm."
        )
    if floor_corpus is not None and floor_kept_rows is not None:
        assert_floor_rows_aligned(corpus, kept_rows, floor_corpus, floor_kept_rows)

    for arm in arms:
        names = arm_feature_names(arm.key)
        arm_corpus = corpus if arm.pe_extractor else floor_corpus
        arm_kept = kept_rows if arm.pe_extractor else floor_kept_rows
        assert arm_corpus is not None and arm_kept is not None
        arm_spec = ExperimentSpec(
            run_name=f"{spec.run_name}-{arm.key}",
            dataset_name=spec.dataset_name,
            dataset_source=spec.dataset_source,
            dataset_digest=spec.dataset_digest,
            dataset_file_count=spec.dataset_file_count,
            schema_id=spec.schema_id,
            schema_version=spec.schema_version,
            output_root=spec.output_root,
            seed=spec.seed,
            validation_fraction=spec.validation_fraction,
            label_mapping=spec.label_mapping,
            candidates=spec.candidates,
            objective=spec.objective,
            notes=(
                f"PE Sprint 2 ablation arm '{arm.key}': {arm.description}. "
                f"Isolates: {arm.isolates}."
            ),
            bootstrap_iterations=spec.bootstrap_iterations,
            split_strategy=spec.split_strategy,
        )
        if progress is not None:
            progress(
                f"arm {arm.key}: {len(names)} features via "
                f"{'PE' if arm.pe_extractor else 'v1.0.0'} extraction"
            )
        arm_started = time.time()
        result = run_experiment(
            arm_corpus,
            arm_kept,
            audit,
            arm_spec,
            feature_subset=names,
            artifact_name=f"candidate-{arm.key}.joblib",
            progress=progress,
        )
        runs.append(
            AblationRun(
                arm=arm,
                result=result,
                feature_count=len(names),
                schema_id=str(result.provenance["feature_schema"]["id"]),
                schema_version=str(result.provenance["feature_schema"]["version"]),
                source_contract_id=arm_corpus.schema_id,
                seed=spec.seed,
                dataset_digest=spec.dataset_digest,
                split_fingerprint=result.split.fingerprint(),
                artifact_sha256=result.artifact_sha256,
                validation_auc=float(
                    result.validation_metrics.get("roc_auc", float("nan"))
                ),
                test_metrics=result.test_metrics,
                challenge_metrics=result.challenge_metrics,
                threshold=float(result.threshold.value),
                elapsed_seconds=time.time() - arm_started,
            )
        )

    return AblationComparison(
        runs=runs,
        comparison=_deltas(runs),
        elapsed_seconds=time.time() - started,
    )


def assert_floor_rows_aligned(
    corpus: PreparedCorpus,
    kept_rows: NDArray[np.int64],
    floor_corpus: PreparedCorpus,
    floor_kept_rows: NDArray[np.int64],
) -> None:
    """Require the two extractions to describe the same rows, in the same order.

    Both corpora are built from the same source files in the same order, so they
    *should* agree row for row. They are checked rather than trusted because the
    failure is silent: if the two matrices disagreed about which physical row was
    row 4,127, the floor arm's AUC would be computed over a different sample than
    the control's and the resulting delta would read as a finding. Checks run
    cheapest-first -- row count, then surviving indices, then the sample identity
    and label at those indices.
    """
    if corpus.y.size != floor_corpus.y.size:
        raise ValueError(
            f"the two extractions produced different row counts: "
            f"{corpus.y.size} (PE {corpus.schema_id}) vs "
            f"{floor_corpus.y.size} (v1.0.0 {floor_corpus.schema_id}). They read "
            "the same source files, so one of them lost rows."
        )
    if kept_rows.shape != floor_kept_rows.shape or not np.array_equal(
        kept_rows, floor_kept_rows
    ):
        raise ValueError(
            "the surviving row indices differ between the two extractions. "
            "De-duplication is a function of the identities and labels, which "
            "both corpora share, so a difference here means one was prepared "
            "from different inputs than its cache key claims."
        )
    mismatched = corpus.identities[kept_rows] != floor_corpus.identities[floor_kept_rows]
    if mismatched.any():
        first = int(np.flatnonzero(mismatched)[0])
        raise ValueError(
            f"row identity mismatch at surviving row {int(kept_rows[first])}: "
            f"PE extraction has {corpus.identities[kept_rows[first]]!r}, v1.0.0 "
            f"extraction has {floor_corpus.identities[floor_kept_rows[first]]!r}. "
            "The two arms would be scoring different files."
        )
    labels_differ = corpus.y[kept_rows] != floor_corpus.y[floor_kept_rows]
    if labels_differ.any():
        first = int(np.flatnonzero(labels_differ)[0])
        raise ValueError(
            f"label mismatch at surviving row {int(kept_rows[first])}: "
            f"{int(corpus.y[kept_rows[first]])} vs "
            f"{int(floor_corpus.y[floor_kept_rows[first]])}. Labels come from the "
            "raw record, which both extractors see identically, so this cannot "
            "happen unless the two corpora were built from different files."
        )


def _deltas(runs: Sequence[AblationRun]) -> dict[str, Any]:
    """The attributable differences, given the arms actually present."""
    by_key = {r.arm.key: r for r in runs}
    metrics = (
        ("validation", "roc_auc"),
        ("test", "roc_auc"),
        ("test", "mcc"),
        ("test", "f1"),
        ("test", "precision"),
        ("test", "recall"),
        ("test", "false_positive_rate"),
        ("test", "false_negative_rate"),
        ("challenge", "false_negative_rate"),
    )
    pairs: list[tuple[str, str, str]] = []
    if "control" in by_key and "v1_0_0" in by_key:
        pairs.append(("v1_0_0", "control", "extractor repairs and enum re-encoding alone"))
    if "extended" in by_key and "control" in by_key:
        pairs.append(("control", "extended", "the 142 new PE features alone"))
    if "extended" in by_key and "v1_0_0" in by_key:
        pairs.append(("v1_0_0", "extended", "repairs and new features together"))

    out: dict[str, Any] = {"effects": []}
    for a_key, b_key, label in pairs:
        out["effects"].append(
            {
                "effect": label,
                "from": a_key,
                "to": b_key,
                "from_n_features": by_key[a_key].feature_count,
                "to_n_features": by_key[b_key].feature_count,
                "metrics": [
                    _delta(by_key[a_key], by_key[b_key], block, name)
                    for block, name in metrics
                ],
            }
        )
    return out


def ablation_verdict(
    comparison: AblationComparison,
    *,
    paired_test: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """State what the ablation supports, and refuse to overstate it.

    ``paired_test`` is the DeLong / bootstrap result comparing the two arms'
    test AUC on identical rows. It is the only part of the output that can support
    "the gap is not split noise", so it is required before any significance
    wording appears.
    """
    inv = comparison.invariants()
    control = comparison.arm("control") if any(r.arm.key == "control" for r in comparison.runs) else None
    extended = comparison.arm("extended") if any(r.arm.key == "extended" for r in comparison.runs) else None

    caveats: list[str] = []
    if not inv["shared"]:
        caveats.append(
            "the arms did NOT share a corpus, split and seed, so the deltas are "
            "not attributable to the feature set"
        )
    if control is not None and extended is not None:
        if control.result.split.fingerprint() != extended.result.split.fingerprint():
            caveats.append("control and extended scored different rows")
    if paired_test is None:
        caveats.append(
            "no paired test was supplied, so the test deltas below are point "
            "estimates with no interval and cannot be called significant"
        )

    return {
        "invariants": inv,
        "attributable_effects": comparison.comparison.get("effects", []),
        "paired_test_on_test_auc": dict(paired_test) if paired_test else None,
        "selection_was_on": "validation ROC AUC only",
        "caveats": caveats,
        "winner_declared": False,
        "policy": (
            "No arm is declared the winner. Activation is a separate, explicit "
            "decision that needs the validation-selected candidate reviewed "
            "against these numbers; it is not an output of this function."
        ),
    }


def write_ablation_report(
    comparison: AblationComparison,
    output_dir: Path,
    *,
    paired_test: Mapping[str, Any] | None = None,
) -> Path:
    """Write ``ablation.json`` next to the arms' artifacts."""
    output_dir.mkdir(parents=True, exist_ok=True)
    payload = comparison.to_dict()
    payload["verdict"] = ablation_verdict(comparison, paired_test=paired_test)
    payload["pe_contract"] = {
        "schema_id": PE_SCHEMA.schema_id,
        "schema_version": PE_SCHEMA.schema_version,
        "n_features": len(FEATURE_NAMES),
    }
    payload["v1_0_0_contract"] = {
        "schema_id": UNIVERSAL_SCHEMA.schema_id,
        "schema_version": UNIVERSAL_SCHEMA.schema_version,
        "n_features": len(V100_FEATURE_NAMES),
    }
    path = output_dir / "ablation.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return path
