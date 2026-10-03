"""Statistical comparison of two models on one evaluation set (M12.1).

A metric difference on a single test split is not a result. On 60,000 PE samples
a 0.002 AUC gap is comfortably inside sampling noise, and reporting it as an
improvement would be the same mistake the shipped models made -- picking the
largest test number and calling it the winner.

Two things are provided:

* :func:`paired_bootstrap_auc` resamples the evaluation rows with replacement
  and recomputes both models' AUC on each resample, giving a distribution of the
  *difference*. Resampling is paired -- the same rows go to both models -- so the
  comparison isolates the model and not the luck of the draw.
* :func:`delong_auc` computes DeLong's asymptotic covariance for the AUC, which
  is the standard test for two AUCs on the same sample and does not assume the
  bootstrap distribution shape.

Neither of these can make two *methodologically different* experiments
comparable. If two models were fitted on different corpora, or one of them was
selected on the data it is being scored on, the honest statement is that the
numbers are not comparable and no test should be applied to them at all. The
:func:`comparability` helper exists to force that judgement to be recorded.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
from numpy.typing import NDArray


@dataclass(frozen=True)
class AUCComparison:
    """The result of comparing two models' ROC AUC on one evaluation set."""

    model_a: str
    model_b: str
    auc_a: float
    auc_b: float
    difference: float
    method: str
    paired: bool
    p_value: float | None
    confidence_interval: tuple[float, float] | None
    n_rows: int
    n_positive: int
    comparable: bool
    comparability_reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_a": self.model_a,
            "model_b": self.model_b,
            "auc_a": self.auc_a,
            "auc_b": self.auc_b,
            "difference": self.difference,
            "method": self.method,
            "paired": self.paired,
            "p_value": self.p_value,
            "confidence_interval": (
                list(self.confidence_interval)
                if self.confidence_interval is not None
                else None
            ),
            "n_rows": self.n_rows,
            "n_positive": self.n_positive,
            "comparable": self.comparable,
            "comparability_reason": self.comparability_reason,
        }


def comparability(*, same_corpus: bool, same_split: bool, same_protocol: bool, notes: str = "") -> tuple[bool, str]:
    """Decide whether two models' numbers may be compared with a significance test.

    All three conditions are required. Returning ``False`` is not a failure of
    the comparison -- it is the finding, and suppressing it would be the same
    error as over-claiming.
    """
    missing = []
    if not same_corpus:
        missing.append("different training corpora")
    if not same_split:
        missing.append("different evaluation splits")
    if not same_protocol:
        missing.append("different selection protocols (at least one was not selected on held-out data)")
    if missing:
        reason = (
            "not statistically comparable: "
            + "; ".join(missing)
            + (f". {notes}" if notes else "")
        )
        return False, reason
    return True, (
        "comparable: same corpus, same evaluation split, same selection protocol"
        + (f". {notes}" if notes else "")
    )


def roc_auc(y_true: NDArray[np.int64], scores: NDArray[np.float64]) -> float:
    from sklearn.metrics import roc_auc_score

    y_true = np.asarray(y_true).ravel()
    if np.unique(y_true).size < 2:
        return float("nan")
    return float(roc_auc_score(y_true, np.asarray(scores, dtype=np.float64).ravel()))


def paired_bootstrap_auc(
    y_true: NDArray[np.int64],
    scores_a: NDArray[np.float64],
    scores_b: NDArray[np.float64],
    *,
    name_a: str,
    name_b: str,
    iterations: int = 2000,
    seed: int = 0,
    alpha: float = 0.05,
    same_corpus: bool = True,
    same_split: bool = True,
    same_protocol: bool = True,
    notes: str = "",
) -> AUCComparison:
    """Distribution of ``AUC(a) - AUC(b)`` over paired bootstrap resamples."""
    from sklearn.metrics import roc_auc_score

    y_true = np.asarray(y_true).ravel()
    scores_a = np.asarray(scores_a, dtype=np.float64).ravel()
    scores_b = np.asarray(scores_b, dtype=np.float64).ravel()
    n = y_true.size
    auc_a = roc_auc(y_true, scores_a)
    auc_b = roc_auc(y_true, scores_b)

    comparable, reason = comparability(
        same_corpus=same_corpus,
        same_split=same_split,
        same_protocol=same_protocol,
        notes=notes,
    )

    # A bootstrap over a single class is undefined, not merely noisy.
    if np.unique(y_true).size < 2:
        return AUCComparison(
            model_a=name_a,
            model_b=name_b,
            auc_a=auc_a,
            auc_b=auc_b,
            difference=float("nan"),
            method="paired_bootstrap_auc",
            paired=True,
            p_value=None,
            confidence_interval=None,
            n_rows=int(n),
            n_positive=int(np.sum(y_true == 1)),
            comparable=False,
            comparability_reason=(
                f"evaluation set contains a single class ({reason})"
            ),
        )

    rng = np.random.default_rng(seed)
    labels = y_true.astype(np.int64)
    differences = np.empty(iterations, dtype=np.float64)
    for i in range(iterations):
        idx = rng.integers(0, n, size=n)
        sample_y = labels[idx]
        if np.unique(sample_y).size < 2:
            differences[i] = np.nan
            continue
        differences[i] = roc_auc_score(sample_y, scores_a[idx]) - roc_auc_score(
            sample_y, scores_b[idx]
        )

    valid = differences[np.isfinite(differences)]
    if valid.size == 0:
        return AUCComparison(
            model_a=name_a,
            model_b=name_b,
            auc_a=auc_a,
            auc_b=auc_b,
            difference=auc_a - auc_b,
            method="paired_bootstrap_auc",
            paired=True,
            p_value=None,
            confidence_interval=None,
            n_rows=int(n),
            n_positive=int(np.sum(labels == 1)),
            comparable=comparable,
            comparability_reason=f"{reason}; every bootstrap resample was single-class",
        )

    observed = auc_a - auc_b
    # Two-sided bootstrap p-value: how often the resampled difference lands on
    # the other side of zero from the observed one.
    crossings = int(np.sum(np.sign(valid) != np.sign(observed)))
    p_value = (crossings + 1) / (valid.size + 1)
    lower = float(np.quantile(valid, alpha / 2))
    upper = float(np.quantile(valid, 1 - alpha / 2))

    return AUCComparison(
        model_a=name_a,
        model_b=name_b,
        auc_a=auc_a,
        auc_b=auc_b,
        difference=float(observed),
        method=f"paired bootstrap AUC, {iterations} resamples, seed {seed}",
        paired=True,
        p_value=float(p_value),
        confidence_interval=(lower, upper),
        n_rows=int(n),
        n_positive=int(np.sum(labels == 1)),
        comparable=comparable,
        comparability_reason=reason,
    )


def _midranks(scores: NDArray[np.float64]) -> NDArray[np.float64]:
    """Ranks of ``scores``, ties averaged. Positions are 1-based."""
    n = scores.size
    order = scores.argsort(kind="stable")
    ranks = np.empty(n, dtype=np.float64)
    ranks[order] = np.arange(1, n + 1, dtype=np.float64)
    ordered = scores[order]
    i = 0
    while i < n:
        j = i
        while j + 1 < n and ordered[j + 1] == ordered[i]:
            j += 1
        if j > i:
            ranks[order[i : j + 1]] = (i + 1 + j + 1) / 2.0
        i = j + 1
    return ranks


def _placement_values(
    pos_scores: NDArray[np.float64], neg_scores: NDArray[np.float64]
) -> tuple[NDArray[np.float64], NDArray[np.float64]]:
    """Hanley & McNeil placement values ``V10`` (per positive) and ``V01`` (per negative).

    ``V10_j`` is the proportion of negatives that sample ``j`` outranks, and
    ``V01_i`` the proportion of positives that outrank negative ``i``. Their
    means are both the AUC, which is what makes them the right objects to take a
    variance of.

    The textbook shortcut ``(pooled_midrank - position) / n`` silently assumes no
    ties *within* a class. Tied positives get consecutive positions while their
    pooled midrank is shared, so the per-sample values come out wrong even though
    their mean -- the AUC -- stays exactly right. A mean-only check therefore
    cannot detect this; it needs a per-sample comparison against a brute-force
    count, which is what the test does. Subtracting each sample's midrank within
    its own class removes the tie dependence.

    Computed in O((m + n) log(m + n)) from three rank vectors. The pairwise
    formulation the literature usually prints needs an m-by-n matrix, which at
    m = n = 30000 is 900 million entries.
    """
    m = pos_scores.size
    n = neg_scores.size
    within_pos = _midranks(pos_scores)
    within_neg = _midranks(neg_scores)
    pooled = _midranks(np.concatenate([pos_scores, neg_scores]))

    v10 = (pooled[:m] - within_pos) / n
    v01 = 1.0 - (pooled[m:] - within_neg) / m
    return v10, v01


def delong_auc(
    y_true: NDArray[np.int64],
    scores_a: NDArray[np.float64],
    scores_b: NDArray[np.float64],
    *,
    name_a: str,
    name_b: str,
    same_corpus: bool = True,
    same_split: bool = True,
    same_protocol: bool = True,
    notes: str = "",
) -> AUCComparison:
    """DeLong's test for two AUCs measured on the same sample.

    Sun & Xu's fast two-ARC formulation, implemented directly rather than via a
    dependency: the covariance estimate is short enough that vendoring it is
    clearer than trusting an unpinned transitive import in a provenance chain.

    ``Var(AUC_a - AUC_b) = S11 - 2*S12 + S22`` with

    ``S11 = Var(V10_a)/m + Var(V10_b)/m``
    ``S22 = Var(V01_a)/n + Var(V01_b)/n``
    ``S12 = Cov(V10_a, V10_b)/m + Cov(V01_a, V01_b)/n``

    The cross-model term ``S12`` is a covariance, not a product of standard
    deviations. Substituting the product assumes the two models' placement values
    are perfectly correlated, which both inflates the variance and collapses the
    matrix to rank one.
    """
    from sklearn.metrics import roc_auc_score

    y_true = np.asarray(y_true).ravel()
    scores_a = np.asarray(scores_a, dtype=np.float64).ravel()
    scores_b = np.asarray(scores_b, dtype=np.float64).ravel()
    comparable, reason = comparability(
        same_corpus=same_corpus,
        same_split=same_split,
        same_protocol=same_protocol,
        notes=notes,
    )
    auc_a = roc_auc(y_true, scores_a)
    auc_b = roc_auc(y_true, scores_b)

    pos = scores_a[y_true == 1]
    neg = scores_a[y_true == 0]
    if pos.size == 0 or neg.size == 0:
        return AUCComparison(
            model_a=name_a,
            model_b=name_b,
            auc_a=auc_a,
            auc_b=auc_b,
            difference=float("nan"),
            method="delong",
            paired=True,
            p_value=None,
            confidence_interval=None,
            n_rows=int(y_true.size),
            n_positive=int(pos.size),
            comparable=False,
            comparability_reason="evaluation set contains a single class",
        )

    m, n = int(pos.size), int(neg.size)
    if m < 2 or n < 2:
        return AUCComparison(
            model_a=name_a,
            model_b=name_b,
            auc_a=auc_a,
            auc_b=auc_b,
            difference=float(auc_a - auc_b),
            method="delong",
            paired=True,
            p_value=None,
            confidence_interval=None,
            n_rows=int(y_true.size),
            n_positive=m,
            comparable=False,
            comparability_reason=(
                "too few samples in one class to estimate the covariance "
                f"(m={m}, n={n}; need at least 2 of each)"
            ),
        )

    v10_a, v01_a = _placement_values(pos, neg)
    v10_b, v01_b = _placement_values(scores_b[y_true == 1], scores_b[y_true == 0])

    s11 = float(np.var(v10_a, ddof=1)) / m + float(np.var(v10_b, ddof=1)) / m
    s22 = float(np.var(v01_a, ddof=1)) / n + float(np.var(v01_b, ddof=1)) / n
    s12 = float(np.cov(v10_a, v10_b, ddof=1)[0, 1]) / m + float(
        np.cov(v01_a, v01_b, ddof=1)[0, 1]
    ) / n

    difference = float(auc_a - auc_b)
    variance = s11 - 2.0 * s12 + s22

    if not np.isfinite(variance) or variance <= 0:
        # A non-positive variance means the two AUCs are numerically identical
        # on this sample: there is no difference to test, and a z-score built on
        # it would be division by noise.
        return AUCComparison(
            model_a=name_a,
            model_b=name_b,
            auc_a=auc_a,
            auc_b=auc_b,
            difference=difference,
            method="delong",
            paired=True,
            p_value=None,
            confidence_interval=None,
            n_rows=int(y_true.size),
            n_positive=m,
            comparable=comparable,
            comparability_reason=(
                f"{reason}; the estimated variance of the difference is "
                f"{variance!r}, so no test statistic is defined"
            ),
        )

    from scipy.stats import norm

    z = difference / np.sqrt(variance)
    p_value = float(2.0 * norm.sf(abs(z)))
    half_width = float(1.959963984540054 * np.sqrt(variance))

    return AUCComparison(
        model_a=name_a,
        model_b=name_b,
        auc_a=auc_a,
        auc_b=auc_b,
        difference=difference,
        method="DeLong (Sun & Xu fast two-AUC covariance)",
        paired=True,
        p_value=p_value,
        confidence_interval=(difference - half_width, difference + half_width),
        n_rows=int(y_true.size),
        n_positive=m,
        comparable=comparable,
        comparability_reason=reason,
    )


__all__ = [
    "AUCComparison",
    "comparability",
    "delong_auc",
    "paired_bootstrap_auc",
    "roc_auc",
]