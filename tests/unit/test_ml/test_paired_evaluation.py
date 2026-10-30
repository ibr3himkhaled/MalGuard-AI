"""Paired evaluation helpers: the arithmetic a promotion decision rests on.

The interesting failures here are not exceptions, they are plausible numbers:

* a "equal-FPR" threshold derived with the wrong quantile convention silently
  spends more false positives than the budget it claims;
* a McNemar test that treats agreement as evidence reports ``p = 1`` for two
  models that never disagree, which is the opposite of "no difference proven";
* a bootstrap that resamples each model independently widens the interval of a
  paired difference and can hide a real regression;
* an undefined metric that serialises as ``0.0`` reads as a perfect score.

Each test pins one of those.
"""

from __future__ import annotations

import numpy as np
import pytest

from malguard.ml.provenance import jsonable
from scripts.training.paired_evaluation import (
    _mcc,
    mcnemar_exact,
    paired_bootstrap,
    threshold_at_fpr,
)


def test_threshold_at_fpr_respects_the_budget_on_validation() -> None:
    rng = np.random.default_rng(0)
    y = np.array([0] * 400 + [1] * 400)
    p = np.concatenate([rng.uniform(0, 1, 400), rng.uniform(0.2, 1.0, 400)])
    for target in (0.0, 0.01, 0.05, 0.25, 0.5, 1.0):
        threshold = threshold_at_fpr(y, p, target)
        realised = float(np.mean(p[y == 0] >= threshold))
        assert realised <= target + 1e-12


def test_threshold_at_fpr_is_monotone_in_the_budget() -> None:
    y = np.array([0] * 100 + [1] * 100)
    p = np.linspace(0, 1, 200)
    thresholds = [threshold_at_fpr(y, p, f) for f in (0.01, 0.05, 0.2, 0.5)]
    assert thresholds == sorted(thresholds, reverse=True)


def test_threshold_at_fpr_refuses_without_negatives() -> None:
    with pytest.raises(ValueError, match="no negatives"):
        threshold_at_fpr(np.ones(5, dtype=np.int64), np.linspace(0, 1, 5), 0.1)


def test_mcc_matches_the_known_confusion_matrix() -> None:
    # tp=50, fp=10, tn=30, fn=10 -> (1500-100)/sqrt(60*60*40*40) = 0.5833...
    assert _mcc(50, 10, 30, 10) == pytest.approx(1400 / 2400)


def test_mcc_is_undefined_when_a_row_or_column_is_empty() -> None:
    assert np.isnan(_mcc(10, 0, 0, 10))


def test_mcnemar_reports_undefined_when_models_never_disagree() -> None:
    correct = np.array([True, True, False, False])
    result = mcnemar_exact(correct, correct.copy())
    assert result["discordant"] == 0
    assert result["p_value"] is None
    assert "undefined" in result["note"]


def test_mcnemar_counts_each_direction_separately() -> None:
    baseline = np.array([True, True, True, False, False])
    candidate = np.array([True, False, False, True, False])
    result = mcnemar_exact(baseline, candidate)
    assert result["baseline_only_correct"] == 2
    assert result["candidate_only_correct"] == 1
    assert result["discordant"] == 3
    # 1 of 3 discordant rows favouring the candidate is not evidence either way.
    assert result["p_value"] == pytest.approx(1.0)


def test_mcnemar_detects_a_lopsided_disagreement() -> None:
    baseline = np.array([True] * 20 + [False] * 5)
    candidate = np.array([False] * 20 + [True] * 5)
    result = mcnemar_exact(baseline, candidate)
    assert result["baseline_only_correct"] == 20
    assert result["candidate_only_correct"] == 5
    assert result["p_value"] < 0.01


def test_paired_bootstrap_is_zero_width_for_identical_models() -> None:
    rng = np.random.default_rng(1)
    y = np.array([0, 1] * 200)
    p = rng.uniform(0, 1, y.size)
    result = paired_bootstrap(y, p, p, 0.5, 0.5, iterations=50, seed=7)
    for block in result["metrics"].values():
        assert block["difference"] == 0.0
        assert block["ci_low"] == 0.0
        assert block["ci_high"] == 0.0


def test_paired_bootstrap_finds_a_planted_regression() -> None:
    rng = np.random.default_rng(2)
    y = np.array([0] * 500 + [1] * 500)
    # Baseline separates perfectly; the candidate's scores are noise.
    baseline = np.concatenate([rng.uniform(0, 0.4, 500), rng.uniform(0.6, 1.0, 500)])
    candidate = rng.uniform(0, 1, 1000)
    result = paired_bootstrap(y, baseline, candidate, 0.5, 0.5, iterations=200, seed=3)
    fpr = result["metrics"]["false_positive_rate"]
    assert fpr["difference"] > 0
    assert fpr["ci_low"] > 0  # the regression is not explained by resampling noise


def test_paired_bootstrap_uses_one_resample_for_both_models() -> None:
    # With identical models the paired difference must be exactly zero at every
    # resample. Resampling independently would break that, so the zero-width
    # interval in the test above is also the proof this one asserts.
    result = paired_bootstrap(
        np.array([0, 1, 0, 1]),
        np.array([0.1, 0.9, 0.2, 0.8]),
        np.array([0.1, 0.9, 0.2, 0.8]),
        0.5,
        0.5,
        iterations=10,
        seed=0,
    )
    assert result["iterations"] == 10
    assert result["resampling"].startswith("rows, paired")


def test_undefined_metrics_serialise_to_null_not_zero() -> None:
    payload = jsonable(
        {
            "false_positive_rate": float("nan"),
            "roc_auc": float("nan"),
            "mcc": 0.0,
            "n": np.int64(12),
            "ratio": np.float64("inf"),
        }
    )
    assert payload["false_positive_rate"] is None
    assert payload["roc_auc"] is None
    assert payload["mcc"] == 0.0
    assert payload["n"] == 12
    assert payload["ratio"] is None


def test_jsonable_output_is_strict_json() -> None:
    import json

    text = json.dumps(jsonable({"a": float("nan"), "b": [float("inf"), 1.0]}), allow_nan=False)
    assert "NaN" not in text
    assert json.loads(text) == {"a": None, "b": [None, 1.0]}
