"""Focused tests for the v0.2 addition to the APK training script (APK Sprint 2, sections 4, 6, 23).

Synthetic fixtures only: no dataset is read and no model is fitted, so this
runs fast enough to be worth running.

What is pinned, and why each claim could otherwise be silently false:

* **The grid is three configurations including the baseline.** A fourth entry,
  or a baseline that quietly became a different configuration, turns "we tried
  three reasonable alternatives" into a claim nobody can check afterwards.
* **The baseline is resolved, not restated.** Copying the parameters by hand is
  how "the exact v0.1.0 configuration" drifts away from the configuration that
  actually produced v0.1.0 while still looking like it.
* **An unknown grid name raises.** A typo falling back to the default grid would
  train one experiment while writing a record naming another.
* **Split identity is checked before training, and names what drifted.** An
  "improvement" measured on a different population is not an improvement of
  anything, and a guard that only says "mismatch" would not tell anyone which
  of the dataset, the fingerprint or the split sizes moved.
* **Population identity is recomputed, not asserted.** Reproducing the prior
  candidate's stored test metrics from this run's rows is the only thing that
  makes a delta between two candidates meaningful.
"""

from __future__ import annotations

import pytest

from scripts.ml.train_apk_candidate import (
    APK_V02_GRID_NAMES,
    V01_DATASET_DIGEST,
    V01_SPLIT_FINGERPRINT,
    V01_SPLIT_SIZES,
    reproduction_block,
    resolve_grid,
    split_identity_problems,
)

V01_METRICS = {
    "n_rows": 48000,
    "n_positive": 24000,
    "n_negative": 24000,
    "accuracy": 0.91,
    "roc_auc": 0.97,
    "f1": 0.90,
    "precision": 0.93,
    "recall": 0.88,
    "mcc": 0.82,
    "false_positive_rate": 0.06,
    "false_negative_rate": 0.11,
    "confusion_matrix": {"tp": 1, "fp": 2, "tn": 3, "fn": 4},
}


def test_v02_grid_is_three_configs_including_the_v01_baseline() -> None:
    """Brief 6: maximum three configurations, baseline counted among them."""
    candidates, names = resolve_grid("v02")
    assert names == APK_V02_GRID_NAMES
    assert len(candidates) == 3
    assert tuple(str(c["name"]) for c in candidates) == names
    assert names[0] == "xgboost_d6_lr03"
    # two model families, so the comparison is not three settings of one learner
    assert {str(c["model_type"]) for c in candidates} == {"xgboost", "lightgbm"}


def test_v02_baseline_is_the_v01_configuration_not_a_restatement() -> None:
    """The baseline must be v0.1.0's configuration byte for byte.

    If this ever fails, the sprint would be reporting "improvement over v0.1.0"
    while actually having trained a different baseline.
    """
    baseline, names = resolve_grid("v02")
    from malguard.ml.training.experiment import DEFAULT_CANDIDATES

    v01 = next(c for c in DEFAULT_CANDIDATES if c["name"] == "xgboost_d6_lr03")
    entry = next(c for c in baseline if c["name"] == names[0])
    assert dict(entry["params"]) == dict(v01["params"])
    assert entry["model_type"] == v01["model_type"]
    # no early stopping on the baseline: it has to stay the shipped v0.1.0 fit
    assert entry["early_stopping"] is None
    # the alternatives, and only the alternatives, stop on validation
    assert all(c.get("early_stopping") for c in baseline[1:])


def test_unknown_grid_name_raises_rather_than_defaulting() -> None:
    """A typo must not quietly train the v0.1.0 grid under a v0.2 record."""
    with pytest.raises(ValueError, match="unknown grid 'v3'"):
        resolve_grid("v3")


def test_split_identity_guard_accepts_v01_and_names_what_drifted() -> None:
    """Brief 4 and 23: same dataset, same fingerprint, same split sizes."""
    assert (
        split_identity_problems(
            fingerprint=V01_SPLIT_FINGERPRINT,
            sizes=V01_SPLIT_SIZES,
            dataset_digest=V01_DATASET_DIGEST,
        )
        == []
    )

    drifted = split_identity_problems(
        fingerprint="0" * 32,
        sizes={**V01_SPLIT_SIZES, "test": 47999},
        dataset_digest="deadbeef",
    )
    # every drift is named, not just reported as "mismatch"
    assert len(drifted) == 3
    assert any("dataset digest" in p for p in drifted)
    assert any("split fingerprint" in p for p in drifted)
    assert any("test split has 47999 rows" in p for p in drifted)


def test_reproduction_block_is_a_population_identity_check() -> None:
    """Reproducing the stored metrics is what makes a delta meaningful."""
    same = reproduction_block(V01_METRICS, V01_METRICS, source="prior artifact")
    assert same["all_match_within_1e-9"] is True
    assert same["n_rows_recomputed"] == same["n_rows_recorded"] == 48000
    # the nested block is skipped rather than compared as a number
    assert "confusion_matrix" not in same

    drifted = dict(V01_METRICS, mcc=0.821)
    assert (
        reproduction_block(drifted, V01_METRICS, source="prior artifact")[
            "all_match_within_1e-9"
        ]
        is False
    )

    resized = dict(V01_METRICS, n_rows=47999)
    assert (
        reproduction_block(resized, V01_METRICS, source="prior artifact")[
            "all_match_within_1e-9"
        ]
        is False
    )
