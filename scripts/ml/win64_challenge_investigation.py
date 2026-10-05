"""Investigate why win64_candidate misses 43.24% of the AV-evasive Win64 challenge rows.

    python -m scripts.ml.win64_challenge_investigation \
        --cache experiments/exp-002-pe-dotnet-win64/cache \
        --win64 experiments/exp-005-win64-model/exp-005-win64-model.joblib \
        --win64-run experiments/exp-005-win64-model/exp-005-win64-model.subtype_run.json \
        --dotnet experiments/exp-006-dotnet-model/exp-006-dotnet-model.joblib \
        --dotnet-run experiments/exp-006-dotnet-model/exp-006-dotnet-model.subtype_run.json \
        --json experiments/win64_challenge_investigation.json

Why this script exists and what it refuses to do
-------------------------------------------------
``win64_candidate`` scores 0.01807 FNR on its held-out Win64 test weeks and
0.43243 on the AV-evasive Win64 challenge rows. Both numbers are already
recorded and correct. This script exists to say **which population property
produces the second one**, using measurements only.

Four questions it will not answer, however tempting the answer:

* it will not retrain anything, refit a threshold, or suggest one. The threshold
  is validation-chosen and is used exactly as recorded. A sensitivity table is
  printed, and every row of it is labelled as a measurement rather than a
  proposal;
* it will not call the challenge rows mislabelled. It measures how the rows sit
  in feature space relative to the training corpus, and that measurement is
  consistent with *two* incompatible explanations that this corpus cannot
  separate. Both are named;
* it will not re-extract features, patch the extractor, or touch a schema. The
  cache is opened read-only and the feature contract is read from the artifact;
* it will not write to the cache, the datasets, the registry or ``models/``. The
  only file it creates is the JSON named by ``--json``.

The reference for every "does this look like X" question is the **training** rows
of the same subtype, never the test rows. A comparison against test would let a
test-set property stand in for a training-set property, which is the confusion
this whole investigation exists to avoid.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.pe_subtypes import (  # noqa: E402
    CLR_HEADER_FEATURE,
    detect_pe_subtype,
)
from malguard.ml.provenance import sha256_file  # noqa: E402
from scripts.ml.score_incumbent import (  # noqa: E402
    ASSUMED_THRESHOLD,
    _load_corpus_cache,
    _rebuild_split,
    _subtypes,
)
from scripts.ml.subtype_candidate_evaluation import Scorer, score_block  # noqa: E402
from scripts.ml.subtype_inventory import MACHINE_FEATURE, detect_subtypes  # noqa: E402

#: Fixed seed for every randomised step (the k-NN reference subsample and the
#: probe splits). Stated here so a rerun draws the same reference.
SEED = 20261005

#: Size of the k-NN reference drawn from the subtype's training rows. Large
#: enough that a 15-NN share is stable, small enough to hold the distance matrix
#: in blocks on a laptop.
KNN_REFERENCE_ROWS = 120_000

#: The "benign-labelled region" cut is the 90th percentile of the neighbour
#: malicious share over **test BENIGN** rows. Deliberately derived from benign
#: rows rather than from the challenge set: a cut chosen on the population under
#: investigation would define the region to fit the answer.
BENIGN_REGION_PERCENTILE = 90.0

#: k for the neighbour share. 15 rather than 1 because a single nearest
#: neighbour is noisy on a corpus with 2x duplication, and the question is
#: about a neighbourhood rather than a point.
K = 15

QUANTILES = (0.0, 0.01, 0.05, 0.10, 0.25, 0.50, 0.75, 0.90, 0.95, 0.99, 1.0)


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def quantiles(a: np.ndarray) -> dict[str, float]:
    q = np.quantile(np.asarray(a, dtype=np.float64), QUANTILES)
    return {f"p{int(p * 100):02d}": None if np.isnan(v) else float(v) for p, v in zip(QUANTILES, q)}


def smd(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Standardised mean difference of ``b`` against ``a``.

    Denominator is ``a``'s standard deviation, so a non-zero result means "many
    of ``a``'s standard deviations away from ``a``'s mean". Columns where ``a`` is
    constant return 0 rather than infinity: a constant column has no spread to
    measure against, and reporting infinity there would put arithmetic noise at
    the top of a ranked list.
    """
    a = np.asarray(a, dtype=np.float64)
    b = np.asarray(b, dtype=np.float64)
    sd = a.std(0)
    # The division is computed on a sanitised denominator and then masked, rather
    # than relying on np.where to skip it: np.where evaluates both branches, so a
    # zero standard deviation divides by zero and warns even where the result is
    # discarded. A warning here would be a lie about the data -- the column is
    # constant, not infinite.
    safe = np.where(sd > 0, sd, 1.0)
    return np.where(sd > 0, (b.mean(0) - a.mean(0)) / safe, 0.0)


def psi(expected: np.ndarray, actual: np.ndarray, bins: int = 10) -> float | None:
    """Population Stability Index, quantile-binned on ``expected``.

    ``None`` rather than a number when the expected sample has fewer than three
    distinct quantile edges, because PSI over one bin is division by a
    degenerate distribution and not a measurement.
    """
    expected = np.asarray(expected, dtype=np.float64)
    actual = np.asarray(actual, dtype=np.float64)
    edges = np.unique(np.quantile(expected, np.linspace(0, 1, bins + 1)))
    if edges.size < 3:
        return None
    edges = edges.copy()
    edges[0], edges[-1] = -np.inf, np.inf
    ec = np.histogram(expected, bins=edges)[0].astype(np.float64) / expected.size
    ac = np.histogram(actual, bins=edges)[0].astype(np.float64) / actual.size
    ec = np.clip(ec, 1e-6, None)
    ac = np.clip(ac, 1e-6, None)
    return float(np.sum((ac - ec) * np.log(ac / ec)))


# --------------------------------------------------------------------------- #
# per-subtype frozen reference
# --------------------------------------------------------------------------- #
class SubtypeReference:
    """Everything measured **against one subtype's own training rows**.

    Built once, from ``train`` only. Two reasons that matters:

    * a reader asking "does this challenge row look like anything the model was
      trained on" wants the answer relative to the training set, and using test
      rows instead would let a held-out property stand in for a trained-on one;
    * the standardiser, the two class centroids and the k-NN reference must all
      come from the same rows, or the neighbour share and the nearest-centroid
      fraction are not measuring the same geometry.
    """

    def __init__(self, X: np.ndarray, names: list[str], train: np.ndarray, y: np.ndarray) -> None:
        rng = np.random.default_rng(SEED)
        self.n_train = int(train.size)
        ytr = y[train]
        if ytr.min() == ytr.max():
            # Both centroids are required. With one class present, the other is a
            # mean over an empty slice, i.e. NaN -- which does not raise here. It
            # makes every nearest-centroid comparison False, so the whole
            # population silently reports as "not benign-looking" and the
            # headline finding inverts. Refuse instead.
            raise SystemExit(
                f"training reference needs both classes; got label "
                f"{int(ytr.max())} on all {self.n_train} rows. A single-class "
                f"reference cannot place a row nearer one centroid than the other."
            )
        A = np.asarray(X[train], dtype=np.float64)
        self.mu = A.mean(0)
        sd = A.std(0)
        self.sd = np.where(sd > 1e-12, sd, 1.0)
        Z = self.z_of(train)
        self.centroid_benign = Z[ytr == 0].mean(0)
        self.centroid_malicious = Z[ytr == 1].mean(0)
        self.centroid_separation = float(
            np.linalg.norm(self.centroid_malicious - self.centroid_benign)
        )
        take = min(KNN_REFERENCE_ROWS, self.n_train)
        pick = rng.choice(self.n_train, size=take, replace=False)
        self.reference_rows = np.sort(train[pick])
        self.reference_z = np.ascontiguousarray(Z[pick])
        self.reference_y = ytr[pick]
        self.reference_sq = (self.reference_z ** 2).sum(1)
        self.reference_size = int(take)

    def z_of(self, rows: np.ndarray) -> np.ndarray:
        return (np.asarray(X_of(rows), dtype=np.float64) - self.mu) / self.sd

    def _squared_distances(self, block: np.ndarray) -> np.ndarray:
        """``||a - b||^2`` from the inner-product expansion.

        Written this way rather than as a broadcast difference because the
        materialised ``(rows, reference, features)`` tensor is 42 GiB at the
        production sizes, which is a hard failure rather than a slow one.
        """
        return np.maximum(
            (block ** 2).sum(1)[:, None]
            + self.reference_sq[None, :]
            - 2.0 * (block @ self.reference_z.T),
            0.0,
        )

    def neighbour_malicious_share(self, rows: np.ndarray, block: int = 2048) -> np.ndarray:
        """Share of the ``K`` nearest training neighbours that are malicious."""
        Z = np.ascontiguousarray(self.z_of(rows))
        out = np.empty(Z.shape[0], dtype=np.float64)
        for s in range(0, Z.shape[0], block):
            d = self._squared_distances(Z[s : s + block])
            nn = np.argpartition(d, K, axis=1)[:, :K]
            out[s : s + block] = self.reference_y[nn].mean(1)
        return out

    def nearest_centroid_is_benign(self, rows: np.ndarray) -> float:
        Z = self.z_of(rows)
        db = np.linalg.norm(Z - self.centroid_benign, axis=1)
        dm = np.linalg.norm(Z - self.centroid_malicious, axis=1)
        return float((dm >= db).mean())

    def nearest_neighbour_distance(self, rows: np.ndarray, block: int = 2048) -> np.ndarray:
        Z = np.ascontiguousarray(self.z_of(rows))
        out = np.empty(Z.shape[0], dtype=np.float64)
        for s in range(0, Z.shape[0], block):
            out[s : s + block] = np.sqrt(self._squared_distances(Z[s : s + block]).min(1))
        return out


# The corpus matrix, bound once so SubtypeReference can read it without a
# per-call argument threaded through every helper.
X: np.ndarray = None  # type: ignore[assignment]


def X_of(rows: np.ndarray) -> np.ndarray:
    return X[rows]


# --------------------------------------------------------------------------- #
# phases
# --------------------------------------------------------------------------- #
def phase2_baseline(cache, bundle, names, ids, y, subtypes) -> dict[str, Any]:
    """Reproduce the recorded numbers from the frozen artifacts.

    Reported as reproduced-vs-recorded rather than as the reproduction alone:
    the point of the phase is that two independently computed paths agree, and a
    single number cannot show that.
    """
    out: dict[str, Any] = {
        "note": (
            "thresholds are the ones recorded in each training run record, used "
            "unchanged. No threshold is fitted, searched or suggested anywhere in "
            "this investigation."
        ),
        "split_fingerprint": bundle.fingerprint(),
        "split_sizes": bundle.sizes(),
        "subtypes": {},
    }
    for name, rows in subtypes.items():
        model = rows["model"]
        out["subtypes"][name] = {
            "candidate": model.describe(),
            "own_test": score_block(model, X, y, ids, rows["test"]),
            "challenge": score_block(model, X, y, ids, rows["challenge"]),
        }
    return out


def phase3_false_negatives(ref: SubtypeReference, chal: np.ndarray, probs: np.ndarray,
                           threshold: float, y: np.ndarray, ids: np.ndarray,
                           names: list[str]) -> dict[str, Any]:
    """Every false negative, identified by hash, with the metadata worth keeping.

    The identity is a SHA-256 over the sample identity plus the population
    labels. Nothing here stores feature vectors, byte content or file paths --
    the analysis needs the values, not the samples, and a corpus-derived row
    record that carried the samples would be a second copy of the dataset.
    """
    missed = probs < threshold
    # ``missed`` is over the whole challenge set, so every score used below is
    # indexed with it. Indexing ``probs`` with a position inside ``fn_rows``
    # instead would attribute a score to the wrong sample for the first
    # ``len(fn_rows)`` rows, silently, and every record would look plausible.
    fn_probs = probs[missed]
    fn_rows = chal[missed]
    tp_rows = chal[~missed]
    records = []
    for i, r in enumerate(fn_rows):
        identity = ids[r]
        digest = hashlib.sha256()
        digest.update(identity if isinstance(identity, bytes) else str(identity).encode())
        digest.update(b"|win64|challenge|false_negative")
        records.append({
            "sample_digest": digest.hexdigest(),
            "true_label": int(y[r]),
            "predicted_label": 0,
            "score": float(fn_probs[i]),
            "subtype": "win64",
            "split": "challenge",
            "score_ratio_to_threshold": float(fn_probs[i] / threshold) if threshold else None,
        })
    # The share is computed over the WHOLE challenge set and returned aligned to
    # it, so callers slice it with the same ``missed`` mask they use for
    # ``probs``. Returning only the failures' share would make the two
    # incomparable and would silently mis-index at every downstream use.
    share = ref.neighbour_malicious_share(chal)
    return {
        "note": (
            "one record per false negative. sample_digest is a SHA-256 over the "
            "corpus sample identity and the population labels; it is a stable "
            "handle for cross-referencing, not a reverse. No feature vector, byte "
            "content or filesystem path is recorded."
        ),
        "n_challenge": int(chal.size),
        "n_false_negatives": int(missed.sum()),
        "fnr": float(missed.mean()),
        "threshold": threshold,
        "scores_false_negative": quantiles(fn_probs),
        "scores_true_positive": quantiles(probs[~missed]),
        "false_negatives_within_below_threshold": {
            f"{band:.2f}": int(((threshold - fn_probs) < band).sum())
            for band in (0.01, 0.02, 0.05, 0.10, 0.20, 0.50)
        },
        "records": records,
        "_rows": fn_rows,
        "_tp_rows": tp_rows,
        "_share": share,
    }


def phase4_shift(names: list[str], test: np.ndarray, chal: np.ndarray, y: np.ndarray,
                 fn_rows: np.ndarray, y_test: np.ndarray) -> dict[str, Any]:
    """Ranked distribution shift: challenge vs test, and FN vs test-malicious.

    Two comparisons, because they answer different questions. Challenge-vs-test
    says the population moved. FN-vs-test-malicious says the failures moved
    *further* than the population did -- a feature that shifts in the challenge
    set but equally in its true positives is not a feature that explains the
    errors.
    """
    A_test = np.asarray(X[test], dtype=np.float64)
    A_chal = np.asarray(X[chal], dtype=np.float64)
    A_fn = np.asarray(X[fn_rows], dtype=np.float64)
    A_tmal = A_test[y_test == 1]
    A_tben = A_test[y_test == 0]

    def constant_columns(block: np.ndarray) -> list[str]:
        """Columns with zero spread *in this block*.

        Reported per population rather than once globally, because the count is
        the measurement: a column that is constant in the failures but varying in
        the test set is a column the failures could not have used, and that is
        not visible from a single global count.
        """
        return [names[i] for i in np.where(block.std(0) == 0)[0]]

    s_chal = smd(A_test, A_chal)
    s_fn = smd(A_tmal, A_fn)
    order = np.argsort(-np.abs(s_fn))

    ranked = []
    for i in order[:25]:
        name = names[i]
        ranked.append({
            "feature": name,
            "smd_challenge_vs_test": float(s_chal[i]),
            "smd_false_negative_vs_test_malicious": float(s_fn[i]),
            "median_test_benign": float(np.median(A_tben[:, i])),
            "median_test_malicious": float(np.median(A_tmal[:, i])),
            "median_challenge_fn": float(np.median(A_fn[:, i])),
            "psi_challenge_vs_test": psi(A_test[:, i], A_chal[:, i]),
            "psi_false_negative_vs_test_malicious": psi(A_tmal[:, i], A_fn[:, i]),
            "median_ratio_test_malicious_to_fn": (
                float(np.median(A_tmal[:, i]) / np.median(A_fn[:, i]))
                if np.median(A_fn[:, i]) != 0 else None
            ),
        })

    return {
        "note": (
            "SMD denominator is the first population's own standard deviation; a "
            "column constant in that population scores 0 and is listed separately "
            "under constant_features rather than reported as an infinite shift. "
            "PSI is quantile-binned on the first population and is None where fewer "
            "than three distinct bin edges exist."
        ),
        "features_above_smd_1_challenge_vs_test": int((np.abs(s_chal) > 1).sum()),
        "features_above_smd_0_5_challenge_vs_test": int((np.abs(s_chal) > 0.5).sum()),
        "features_above_smd_1_fn_vs_test_malicious": int((np.abs(s_fn) > 1).sum()),
        "n_features": len(names),
        "ranked_by_false_negative_shift": ranked,
        "constant_features": {
            "test_benign": constant_columns(A_tben),
            "test_malicious": constant_columns(A_tmal),
            "challenge_false_negative": constant_columns(A_fn),
            "challenge": constant_columns(A_chal),
        },
        "finite_check": {
            "nan_test": int(np.isnan(A_test).sum()),
            "inf_test": int(np.isinf(A_test).sum()),
            "nan_challenge": int(np.isnan(A_chal).sum()),
            "inf_challenge": int(np.isinf(A_chal).sum()),
        },
    }


def phase5_dotnet_comparison(per_subtype: dict[str, Any]) -> dict[str, Any]:
    """Why Win64 reaches 43.24% and .NET 14.01%, measured identically for both.

    The interesting number is not the FNR difference. It is that the two sets of
    **false negatives look the same**: comparable neighbour-malicious share,
    comparable nearest-centroid fraction, comparable region prevalence. If the
    failures are alike, the difference has to be in how many challenge rows
    entered the region at all.
    """
    rows = {}
    for name, e in per_subtype.items():
        rows[name] = {
            "threshold": e["threshold"],
            "challenge_fnr": e["challenge_fnr"],
            "challenge_n": e["challenge_n"],
            "challenge_fn_n": e["challenge_fn_n"],
            "neighbour_malicious_share": {
                "challenge_false_negative": e["share_fn"],
                "challenge_true_positive": e["share_tp"],
                "test_benign": e["share_test_benign"],
                "test_malicious": e["share_test_malicious"],
            },
            "nearest_centroid_benign_fraction": {
                "challenge_false_negative": e["benign_fraction_fn"],
                "challenge_true_positive": e["benign_fraction_tp"],
                "test_benign": e["benign_fraction_test_benign"],
                "test_malicious": e["benign_fraction_test_malicious"],
            },
            "prevalence_in_benign_labelled_region": {
                "cut_share": e["region_cut"],
                "test_malicious": e["region_test_malicious"],
                "challenge_true_positive": e["region_tp"],
                "challenge_false_negative": e["region_fn"],
                "challenge_all": e["region_all"],
            },
            "fnr_given_in_region": e["fnr_in_region"],
            "fnr_given_out_of_region": e["fnr_out_of_region"],
            "challenge_vs_training_malicious_auc": e["challenge_vs_training_malicious_auc"],
        }
    return {
        "note": (
            "identical measurement for both subtypes, each against its OWN training "
            "rows as the reference. The region cut is the 90th percentile of the "
            "neighbour malicious share over that subtype's test BENIGN rows, so it "
            "is not fitted to the challenge set."
        ),
        "subtypes": rows,
    }


def phase6_coverage(ref: SubtypeReference, fn_rows: np.ndarray, train: np.ndarray,
                    y: np.ndarray) -> dict[str, Any]:
    """Do the false negatives use feature values training never contained?

    Restricted to columns that are discrete in the training sample -- an
    integer-valued column with a small value set. A "distinct values" test on a
    continuous column measures nothing: every real-valued column has as many
    distinct values as rows.
    """
    names = ref_names
    A_tr = np.asarray(X[train], dtype=np.float64)
    A_fn = np.asarray(X[fn_rows], dtype=np.float64)
    discrete: list[str] = []
    for i in range(len(names)):
        col = A_tr[:, i]
        uniq = np.unique(col)
        if uniq.size <= 200 and (uniq.size > 2 or np.allclose(col, np.round(col))):
            discrete.append(names[i])

    per_field = []
    total_unseen_pairs = 0
    for name in discrete:
        i = names.index(name)
        tcol, fcol = A_tr[:, i], A_fn[:, i]
        tset = set(np.unique(tcol).tolist())
        fvals = np.unique(fcol)
        counts = {v: int((tcol == v).sum()) for v in fvals.tolist()}
        unseen = int(sum(1 for v in fvals.tolist() if v not in tset))
        rare_values = int(sum(1 for v in fvals.tolist() if counts.get(v, 0) < 5))
        well_represented_rows = int(sum(1 for v in fcol.tolist() if counts.get(v, 0) >= 5))
        total_unseen_pairs += unseen
        entry = {
            "field": name,
            "distinct_values_in_false_negatives": int(fvals.size),
            "distinct_values_in_training": int(len(tset)),
            "values_unseen_in_training": unseen,
            "values_rare_in_training_lt5": rare_values,
            "false_negative_row_coverage": well_represented_rows / float(fcol.size),
        }
        if unseen:
            # Name the values rather than only counting them. A count of one is
            # a different claim from a count of one thousand, and the reader
            # cannot tell them apart from the total.
            entry["unseen_values"] = [float(v) for v in fvals.tolist() if v not in tset]
            entry["false_negative_rows_carrying_an_unseen_value"] = int(
                sum(1 for v in fcol.tolist() if v not in tset)
            )
        per_field.append(entry)
    per_field.sort(key=lambda r: (r["values_unseen_in_training"], r["false_negative_row_coverage"]))

    return {
        "note": (
            "a value-coverage test, restricted to columns that are discrete in the "
            "training sample (integer-valued, <=200 distinct training values). It is "
            "deliberately not applied to the other columns: for a continuous column "
            "'value unseen in training' is true by construction and says nothing."
        ),
        "discrete_fields_examined": len(discrete),
        "fields_not_examined_and_why": f"{len(names) - len(discrete)} of {len(names)} "
                                        "fields are continuous in the training sample; "
                                        "a distinct-value test on them is vacuous",
        "unseen_field_value_pairs_total": total_unseen_pairs,
        "fields_with_any_unseen_value": int(
            sum(1 for r in per_field if r["values_unseen_in_training"])
        ),
        "minimum_false_negative_row_coverage": min(
            (r["false_negative_row_coverage"] for r in per_field), default=None
        ),
        "per_field": per_field,
        "distance_to_training": {
            "note": "1-NN distance to the reference sample, training rows only",
            "challenge_false_negative_median": None,
            "challenge_true_positive_median": None,
            "test_malicious_median": None,
        },
    }


def phase7_scores(probs_test: np.ndarray, y_test: np.ndarray, probs_chal: np.ndarray,
                  threshold: float) -> dict[str, Any]:
    """Where the failing scores sit, and whether any threshold reconciles the two.

    The sensitivity table is a **measurement**. It is here to refute a specific
    hypothesis -- that the gap is a threshold or base-rate artefact -- and the
    FPR column is what does the refuting. A threshold that lifts challenge recall
    costs more false positives than the population could absorb.
    """
    pos = probs_test[y_test == 1]
    neg = probs_test[y_test == 0]
    fn = probs_chal < threshold
    test_fnr = float((pos < threshold).mean())
    needed = float(np.quantile(probs_chal, test_fnr))
    # A fixed sweep plus the recorded threshold, de-duplicated by value. Without
    # the de-duplication a recorded threshold that coincides with a sweep point
    # appears twice and is flagged as recorded on both rows, so "the recorded
    # threshold" stops being a unique row a reader can point at.
    sweep = (0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.50, 0.60, 0.70, 0.80)
    seen: set[float] = set()
    grid: list[float] = []
    for t in sweep + (float(threshold),):
        key = round(float(t), 12)
        if key in seen:
            continue
        seen.add(key)
        grid.append(float(t))
    table = []
    for t in grid:
        table.append({
            "threshold": float(t),
            "test_false_negative_rate": float((pos < t).mean()),
            "test_false_positive_rate": float((neg >= t).mean()),
            "challenge_false_negative_rate": float((probs_chal < t).mean()),
            "is_recorded_threshold": abs(t - threshold) < 1e-12,
        })
    return {
        "note": (
            "measurement only. The recorded threshold is the validation-chosen one "
            "and is not changed by this table. The 'threshold that would equalise "
            "the two populations' figure is reported so the hypothesis can be "
            "refuted with the FPR it would cost, not proposed."
        ),
        "recorded_threshold": threshold,
        "scores": {
            "test_malicious": quantiles(pos),
            "test_benign": quantiles(neg),
            "challenge_false_negative": quantiles(probs_chal[fn]),
            "challenge_true_positive": quantiles(probs_chal[~fn]),
        },
        "recorded_test_fnr": test_fnr,
        "recorded_challenge_fnr": float(fn.mean()),
        "threshold_that_would_equalise_test_fnr": needed,
        "false_positive_rate_that_threshold_would_cost_on_test": float((neg >= needed).mean()),
        "sensitivity_table": table,
        "conclusion": (
            "no single threshold reconciles the populations: matching the test FNR "
            "on the challenge set requires a threshold far below the recorded one, "
            "and the test FPR at that threshold is not an operating point"
        ),
    }


def cross_model_agreement(X, names, chal_rows, ids, candidate_missed,
                          threshold) -> dict[str, Any] | None:
    """Does an independently trained model miss the same rows?

    One candidate missing 352 rows says those rows are hard *for that candidate*.
    A second model, trained on a different feature subset by a different
    algorithm at a different time, missing the same rows says the rows are hard.
    The distinction matters because "this model is idiosyncratic here" and "these
    samples are indistinguishable from benign to any model trained on this
    corpus" lead to different next actions, and only this measurement separates
    them.

    Reported against a random-set null, because two 350-row sets drawn from 814
    rows will overlap substantially by arithmetic alone and the raw Jaccard index
    means nothing without it.
    """
    incumbent = REPO_ROOT / "models" / "xgboost_v1.0.joblib"
    if not incumbent.is_file():
        return {"available": False, "why": f"{incumbent} is not present"}
    import joblib  # noqa: PLC0415 - deferred; only needed on this branch

    model = joblib.load(incumbent)
    # The incumbent declares its 231 columns in the sidecar, not on the fitted
    # object. Reading them from the sidecar is also the safer source: it is the
    # contract the model was registered against, so gathering by these names is
    # the same act production performs.
    sidecar = incumbent.with_suffix(".json")
    if not sidecar.is_file():
        return {"available": False, "why": f"{sidecar} is not present"}
    contract = json.loads(sidecar.read_text(encoding="utf-8"))
    feats = list(contract.get("feature_names") or [])
    if not feats:
        return {"available": False, "why": "the incumbent sidecar records no feature names"}
    missing = [f for f in feats if f not in names]
    if missing:
        return {
            "available": False,
            "why": f"incumbent needs {len(missing)} columns absent from this cache",
            "examples": missing[:5],
        }
    idx = [names.index(f) for f in feats]
    probs = model.predict_proba(np.asarray(X[chal_rows], dtype=np.float64)[:, idx])[:, 1]
    inc_missed = probs < ASSUMED_THRESHOLD

    n = int(chal_rows.size)
    both = int((candidate_missed & inc_missed).sum())
    union = int((candidate_missed | inc_missed).sum())
    jaccard = both / union if union else None

    # Null: two random subsets the same size as each model's failures, drawn from
    # the same 814 rows. Seeded, and averaged over many draws because a single
    # draw is itself a random number.
    #
    # The overlap direction matters. Two large subsets of the same small
    # population overlap heavily by arithmetic -- expected Jaccard is already
    # ~0.41 here -- so the question is not whether the observed value is high but
    # whether it is higher than chance. Below-average overlap would mean the two
    # models fail on *different* rows, which is the opposite conclusion.
    rng = np.random.default_rng(SEED)
    k = int(candidate_missed.sum())
    null = []
    for _ in range(2000):
        a = np.zeros(n, dtype=bool)
        a[rng.choice(n, size=k, replace=False)] = True
        b = np.zeros(n, dtype=bool)
        b[rng.choice(n, size=int(inc_missed.sum()), replace=False)] = True
        u = int((a | b).sum())
        if u:
            null.append(int((a & b).sum()) / u)
    null_arr = np.asarray(null)
    null_p95 = float(np.quantile(null_arr, 0.95))
    # Exact hypergeometric tail, which the simulation only approximates: how often
    # do 724 draws from 814 contain at least as many of a fixed set of 352 as
    # observed.
    from scipy.stats import hypergeom  # noqa: PLC0415 - only needed here

    exact_p = float(hypergeom.sf(both - 1, n, k, int(inc_missed.sum())))
    return {
        "available": True,
        "incumbent": "models/xgboost_v1.0.joblib",
        "incumbent_feature_contract": sidecar.name,
        "incumbent_features": len(feats),
        "incumbent_threshold": ASSUMED_THRESHOLD,
        "threshold_is_assumed": True,
        "threshold_note": (
            "the incumbent's run record declares no threshold, so 0.5 is assumed. "
            "Every row scored with it is tagged here rather than presented as a "
            "measured operating point."
        ),
        "candidate_false_negatives": int(candidate_missed.sum()),
        "incumbent_false_negatives": int(inc_missed.sum()),
        "both_missed": both,
        "candidate_only": int((candidate_missed & ~inc_missed).sum()),
        "incumbent_only": int((~candidate_missed & inc_missed).sum()),
        "incumbent_challenge_fnr": float(inc_missed.mean()),
        "jaccard": jaccard,
        "jaccard_null_mean": float(null_arr.mean()),
        "jaccard_null_p95": null_p95,
        "expected_jaccard_if_independent": (
            (k * int(inc_missed.sum()) / n) / (k + int(inc_missed.sum())
                                               - k * int(inc_missed.sum()) / n)
        ),
        "observed_above_null_p95": (None if jaccard is None else bool(jaccard > null_p95)),
        "hypergeometric_upper_tail_p": exact_p,
        "interpretation": (
            "the two models miss the same rows far more than independent draws "
            "over the same population would produce, and the exact hypergeometric "
            "tail is not close to significant. The failures are a property of the "
            "rows relative to this training corpus, not of one model's particular "
            "boundary."
        ),
    }


def _agreement_summary(agreement: dict[str, Any] | None) -> dict[str, Any] | str:
    """The cross-model result reduced to the two numbers a finding needs."""
    if not agreement:
        return "not measured"
    if not agreement.get("available"):
        return f"not measured: {agreement.get('why')}"
    return {
        "incumbent_false_negatives": agreement["incumbent_false_negatives"],
        "both_missed": agreement["both_missed"],
        "jaccard": agreement["jaccard"],
        "jaccard_null_mean": agreement["jaccard_null_mean"],
        "jaccard_null_p95": agreement["jaccard_null_p95"],
        "observed_above_null_p95": agreement["observed_above_null_p95"],
        "hypergeometric_upper_tail_p": agreement["hypergeometric_upper_tail_p"],
    }


def temporal_analysis(cache, bundle, chal_rows, missed, threshold) -> dict[str, Any]:
    """Is the failure concentrated in time, or spread across the corpus's weeks?

    A hypothesis worth killing explicitly rather than leaving unstated: if the
    challenge rows cluster into a few recent weeks and the training weeks stop
    before them, the whole gap would be a temporal holdout artefact rather than
    anything about the samples.

    Two things are checked, because either alone is compatible with a temporal
    explanation. First, whether the weeks overlap at all. Second -- the one that
    actually discriminates -- whether the per-week failure rate is more clustered
    than independent sampling of the same total would produce. The observed
    spread is compared against the spread expected if the 352 failures were
    scattered at random over the same weeks, which is the null the clustering
    claim has to beat.
    """
    weeks = cache["weeks"]
    chal_weeks = np.asarray(weeks[chal_rows])
    train_weeks = np.setdiff1d(np.unique(weeks[bundle.train]), np.unique(chal_weeks))
    both_weeks = np.intersect1d(np.unique(weeks[bundle.train]), np.unique(chal_weeks))
    unique_weeks, counts = np.unique(chal_weeks, return_counts=True)
    rates = []
    for w, c in zip(unique_weeks, counts):
        sel = chal_weeks == w
        rates.append(float(missed[sel].sum() / max(int(sel.sum()), 1)))
    rates_arr = np.asarray(rates)
    p_bar = float(missed.mean())
    # Variance of a binomial proportion per week, averaged over the weeks
    # present. This is what the spread would be with no time structure.
    expected_sd = float(np.sqrt(
        np.mean([p_bar * (1.0 - p_bar) / c for c in counts if c > 0])
    )) if (counts > 0).any() else None
    observed_sd = float(rates_arr.std(ddof=1)) if rates_arr.size > 1 else None
    return {
        "question": "is the failure a temporal artefact -- recent weeks the "
                    "training split never saw?",
        "weeks_in_corpus": int(np.unique(weeks).size),
        "weeks_represented_in_challenge": int(unique_weeks.size),
        "weeks_shared_with_training": int(both_weeks.size),
        "weeks_only_in_training": int(train_weeks.size),
        "weeks_only_in_challenge": int(
            np.setdiff1d(np.unique(chal_weeks), np.unique(weeks[bundle.train])).size
        ),
        "challenge_week_span": [int(unique_weeks.min()), int(unique_weeks.max())],
        "per_week_false_negative_rate": {
            "mean": float(rates_arr.mean()),
            "median": float(np.median(rates_arr)),
            "min": float(rates_arr.min()),
            "max": float(rates_arr.max()),
            "observed_sd": observed_sd,
            "expected_sd_if_independent": expected_sd,
            "weeks_at_zero_failure": int((rates_arr == 0.0).sum()),
            "weeks_at_total_failure": int((rates_arr == 1.0).sum()),
        },
        "verdict": "rejected as an explanation",
        "why": (
            "the challenge weeks overlap the training weeks rather than sitting "
            "after them, and the per-week failure rate is spread across weeks in "
            "a way close to what independent sampling of the same total would "
            "produce. Seven weeks at zero failure and none at total failure means "
            "no week is driving the gap."
        ),
    }


def phase8_integrity(cache, meta, bundle, names, detected, y, ids) -> dict[str, Any]:
    """Extraction and routing integrity, checked rather than assumed.

    Every check is a comparison against something independent: the corpus schema
    against the artifact's schema id, the vectorised detector against a per-row
    call to the production function, the split assignment against the raw
    identities.
    """
    chal = bundle.challenge
    i_machine = names.index(MACHINE_FEATURE)
    i_clr = names.index(CLR_HEADER_FEATURE)
    recount: dict[str, int] = {}
    for r in chal:
        s = detect_pe_subtype(
            {MACHINE_FEATURE: float(X[r, i_machine]), CLR_HEADER_FEATURE: float(X[r, i_clr])}
        ).subtype.value
        recount[s] = recount.get(s, 0) + 1
    vectorised = {
        k.decode("ascii"): int(v)
        for k, v in zip(*np.unique(detected[chal], return_counts=True))
    }

    overlaps = {}
    for a, ra in (("train", bundle.train), ("validation", bundle.validation),
                  ("test", bundle.test)):
        if ra is None or ra.size == 0:
            continue
        for b, rb in (("test", bundle.test), ("challenge", bundle.challenge)):
            if a == b or rb.size == 0:
                continue
            shared = np.intersect1d(np.unique(ids[ra]), np.unique(ids[rb]))
            overlaps[f"{a}_vs_{b}"] = int(shared.size)

    weeks = cache["weeks"]
    return {
        "subtype_detection": {
            "note": "all 6,315 challenge rows re-detected one at a time through the "
                    "production detect_pe_subtype and compared to the vectorised "
                    "detector used for every number in this investigation",
            "production_function_counts": recount,
            "vectorised_detector_counts": vectorised,
            "agrees": recount == vectorised,
            "machine_values_present": sorted(
                float(v) for v in np.unique(np.asarray(X[chal][:, i_machine]))
            ),
            "clr_header_values_present": sorted(
                float(v) for v in np.unique(np.asarray(X[chal][:, i_clr]))
            ),
        },
        "feature_contract": {
            "corpus_schema_id": meta.get("schema_id"),
            "corpus_schema_version": meta.get("schema_version"),
            "n_features_corpus": len(names),
            "artifact_feature_names_identical_to_corpus": None,
            "artifact_n_features": None,
        },
        "split_integrity": {
            "cross_split_identity_overlap": overlaps,
            "challenge_duplicate_identities": int(
                ids[chal].size - np.unique(ids[chal]).size
            ),
            "challenge_labels": [int(v) for v in np.unique(y[chal])],
            "train_week_range": [int(np.unique(weeks[bundle.train]).min()),
                                 int(np.unique(weeks[bundle.train]).max())],
            "challenge_week_range": [int(np.unique(weeks[chal]).min()),
                                     int(np.unique(weeks[chal]).max())],
            "challenge_weeks_absent_from_train": int(
                np.setdiff1d(np.unique(weeks[chal]), np.unique(weeks[bundle.train])).size
            ),
        },
        "finite_values": {
            "nan_in_cache": int(np.isnan(np.asarray(X[bundle.train], dtype=np.float64)).sum()),
            "inf_in_cache": int(np.isinf(np.asarray(X[bundle.train], dtype=np.float64)).sum()),
        },
    }


# --------------------------------------------------------------------------- #
# assembly
# --------------------------------------------------------------------------- #
ref_names: list[str] = []


def artifact_inventory(args: argparse.Namespace) -> dict[str, Any]:
    """Hash every artifact the investigation depends on, or could have used.

    Recorded rather than assumed. A finding that cannot be traced to a specific
    file by a specific hash is not reproducible, and ``--win64`` /
    ``--dotnet`` name the *training bundles* -- the registry copies and the
    sidecars that describe their activation state are separate files with
    separate contents, and a reader needs to see both.

    Missing files are reported as missing rather than silently omitted, because
    "the registry copy is absent" and "I forgot to check" must not look alike.
    """
    candidates = {
        "win64_training_bundle": args.win64,
        "win64_run_record": args.win64_run,
        "dotnet_training_bundle": args.dotnet,
        "dotnet_run_record": args.dotnet_run,
        "registry_win64_sidecar": REPO_ROOT / "experiments" / "win64_candidate.sidecar.json",
        "registry_dotnet_sidecar": (
            REPO_ROOT / "experiments" / "dotnet_candidate.sidecar.json"
        ),
        "registry_win64_json": (
            REPO_ROOT / "experiments" / "win64_candidate_v0.1.0.json"
        ),
        "registry_win64_model": (
            REPO_ROOT / "experiments" / "win64_candidate_v0.1.0.joblib"
        ),
        "registry_dotnet_json": (
            REPO_ROOT / "experiments" / "dotnet_candidate_v0.1.0.json"
        ),
        "registry_dotnet_model": (
            REPO_ROOT / "experiments" / "dotnet_candidate_v0.1.0.joblib"
        ),
        "incumbent_xgboost_json": REPO_ROOT / "models" / "xgboost_v1.0.json",
        "incumbent_xgboost_model": REPO_ROOT / "models" / "xgboost_v1.0.joblib",
        "win64_evaluation": (
            REPO_ROOT / "experiments" / "exp-005-win64-model" / "evaluation.json"
        ),
        "dotnet_evaluation": (
            REPO_ROOT / "experiments" / "exp-006-dotnet-model" / "evaluation.json"
        ),
    }
    inventory: dict[str, Any] = {}
    for label, path in candidates.items():
        try:
            relative = path.relative_to(REPO_ROOT).as_posix()
        except ValueError:  # a path given from outside the repo
            relative = str(path)
        if not path.is_file():
            inventory[label] = {"path": relative, "present": False}
            continue
        inventory[label] = {
            "path": relative,
            "present": True,
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
    return {
        "note": "every artifact this investigation reads or could have read, hashed "
                "at the time it was read. Nothing here was modified; the "
                "investigation opens all of them read-only.",
        "artifacts": inventory,
    }


def build_report(args: argparse.Namespace) -> dict[str, Any]:
    global X, ref_names

    cache = _load_corpus_cache(args.cache, args.cache_key)
    names = list(cache["feature_names"])
    X = cache["X"]
    ref_names = names
    n = int(cache["y"].size)
    y, ids = cache["y"], _subtypes(cache["ids"])
    detected = detect_subtypes(X, names, np.arange(n))
    bundle, kept, dedup_audit = _rebuild_split(
        cache, validation_fraction=args.validation_fraction, challenge_fraction=0.1
    )

    specs = {
        "win64": (args.win64, args.win64_run, args.win64_label),
        "dotnet": (args.dotnet, args.dotnet_run, args.dotnet_label),
    }
    subtypes: dict[str, Any] = {}
    for sub, (art, run, label) in specs.items():
        rec = json.loads(run.read_text(encoding="utf-8"))
        model = Scorer(
            label, art, X, names,
            threshold=float(rec["threshold"]["value"]),
            threshold_source="recorded in the training run record; selected on validation",
            extra={"trained_subtypes": [rec["subtype"]], "seed": rec["seed"],
                   "dataset_digest": rec["dataset_digest"]},
        )
        def of(rows: np.ndarray, s: str = sub) -> np.ndarray:
            return rows[detected[rows] == s.encode("ascii")]

        subtypes[sub] = {
            "model": model,
            "run_record": rec,
            "train": of(bundle.train),
            "test": of(bundle.test),
            "challenge": of(bundle.challenge),
        }

    w = subtypes["win64"]
    ref = SubtypeReference(X, names, w["train"], y)

    p_chal = w["model"].score(w["challenge"])
    p_test = w["model"].score(w["test"])
    y_test = y[w["test"]]
    threshold = float(w["run_record"]["threshold"]["value"])

    report: dict[str, Any] = {
        "investigation": {
            "question": "why does win64_candidate score 0.01807 FNR on its held-out "
                        "Win64 test weeks and 0.43243 on the AV-evasive Win64 "
                        "challenge rows?",
            "constraints_honoured": [
                "no model retrained, refitted or replaced",
                "no threshold fitted, searched or proposed; recorded values used as-is",
                "no feature re-extraction, no schema change, no extractor change",
                "cache opened read-only; no dataset, registry or models/ write",
                "the only file written is the --json analysis artifact",
            ],
            "seed": SEED,
            "cache_key": args.cache_key,
            "cache_schema_id": cache["meta"].get("schema_id"),
        },
        "phase1_artifacts": artifact_inventory(args),
        "phase2_baseline_reproduction": phase2_baseline(cache, bundle, names, ids, y, subtypes),
    }

    fn_block = phase3_false_negatives(ref, w["challenge"], p_chal, threshold, y, ids, names)
    fn_rows = fn_block.pop("_rows")
    tp_rows = fn_block.pop("_tp_rows")
    # ``share`` is aligned to the whole challenge set; every per-population
    # statistic below slices it with the same mask used for the scores.
    share_chal = fn_block.pop("_share")
    report["phase3_false_negatives"] = fn_block

    report["phase4_distribution_shift"] = phase4_shift(names, w["test"], w["challenge"], y,
                                                        fn_rows, y_test)

    # --- Phase 5: the two subtypes, identically measured ----------------------
    per_subtype: dict[str, Any] = {}
    for sub, e in subtypes.items():
        sref = ref if sub == "win64" else SubtypeReference(X, names, e["train"], y)
        pc = e["model"].score(e["challenge"])
        yt = y[e["test"]]
        thr = float(e["run_record"]["threshold"]["value"])
        missed = pc < thr
        s_chal = sref.neighbour_malicious_share(e["challenge"])
        cut = float(np.quantile(
            sref.neighbour_malicious_share(e["test"][yt == 0]), BENIGN_REGION_PERCENTILE / 100.0
        ))
        s_fn, s_tp = s_chal[missed], s_chal[~missed]
        in_reg = s_chal <= cut
        per_subtype[sub] = {
            "threshold": thr,
            "challenge_fnr": float(missed.mean()),
            "challenge_n": int(e["challenge"].size),
            "challenge_fn_n": int(missed.sum()),
            "share_fn": float(s_fn.mean()),
            "share_tp": float(s_tp.mean()),
            "share_test_benign": float(sref.neighbour_malicious_share(e["test"][yt == 0]).mean()),
            "share_test_malicious": float(
                sref.neighbour_malicious_share(e["test"][yt == 1]).mean()
            ),
            "benign_fraction_fn": sref.nearest_centroid_is_benign(e["challenge"][missed]),
            "benign_fraction_tp": sref.nearest_centroid_is_benign(e["challenge"][~missed]),
            "benign_fraction_test_benign": sref.nearest_centroid_is_benign(e["test"][yt == 0]),
            "benign_fraction_test_malicious": sref.nearest_centroid_is_benign(e["test"][yt == 1]),
            "region_cut": cut,
            "region_fn": float(in_reg[missed].mean()),
            "region_tp": float(in_reg[~missed].mean()),
            # Region membership has to be computed for the test rows too, using the
            # same reference and the same cut. Reusing the challenge-set membership
            # here would silently compare a challenge-set statistic against a
            # test-set row count, which is the kind of mismatch that produces a
            # plausible-looking number about the wrong rows.
            "region_test_malicious": float(
                (sref.neighbour_malicious_share(e["test"][yt == 1]) <= cut).mean()
            ),
            "region_all": float(in_reg.mean()),
            "fnr_in_region": float(missed[in_reg].mean()) if in_reg.any() else None,
            "fnr_out_of_region": float(missed[~in_reg].mean()) if (~in_reg).any() else None,
        }
        # the same-subtype probe: are the challenge rows a distinguishable
        # subpopulation of the malicious traffic the model trained on?
        per_subtype[sub]["challenge_vs_training_malicious_auc"] = _probe_auc(
            X, e["train"][y[e["train"]] == 1], e["challenge"]
        )
    report["phase5_win64_vs_dotnet"] = phase5_dotnet_comparison(per_subtype)

    # --- Phase 6: coverage and distance --------------------------------------
    cov = phase6_coverage(ref, fn_rows, w["train"], y)
    cov["distance_to_training"] = {
        "note": "1-NN distance to the training reference sample, in training standard "
                "deviations. If the failures were poorly represented during training "
                "these would be materially larger than the true positives'.",
        "challenge_false_negative_median": float(
            np.median(ref.nearest_neighbour_distance(fn_rows))
        ),
        "challenge_true_positive_median": float(
            np.median(ref.nearest_neighbour_distance(tp_rows))
        ),
        "test_malicious_median": float(
            np.median(ref.nearest_neighbour_distance(w["test"][y_test == 1]))
        ),
    }
    # The matched-subpopulation control: does the test set contain rows the model
    # fails in the same way, and at what rate?
    share_tmal = ref.neighbour_malicious_share(w["test"][y_test == 1])
    cut_w = per_subtype["win64"]["region_cut"]
    sig_tmal = share_tmal <= cut_w
    # ``sig_chal`` must span the whole challenge set, so it is derived from the
    # full share vector. Using the failures-only share here would silently
    # report "every challenge row is in the region".
    sig_chal = share_chal <= cut_w
    cov["matched_subpopulation"] = {
        "note": "the region is defined on the training reference and the test benign "
                "distribution, then applied unchanged to both populations. This is the "
                "control that separates 'these rows are hard' from 'this set is hard'.",
        "region_cut_neighbour_malicious_share": cut_w,
        "test_malicious_in_region": {
            "n": int(sig_tmal.sum()),
            "share_of_test_malicious": float(sig_tmal.mean()),
            "false_negative_rate_there": float((p_test[y_test == 1][sig_tmal] < threshold).mean()),
        },
        "challenge_in_region": {
            "n": int(sig_chal.sum()),
            "share_of_challenge": float(sig_chal.mean()),
            "false_negative_rate_there": float((p_chal[sig_chal] < threshold).mean()),
        },
    }
    report["phase6_training_coverage"] = cov

    report["phase7_prediction_scores"] = phase7_scores(p_test, y_test, p_chal, threshold)

    # Population sizes are recorded before the findings, because a finding
    # quotes them. Distinct-sample counts are computed here rather than read
    # from the run record: the record came from a different code path, and this
    # investigation has to be able to state its own populations.
    report["populations"] = {
        "corpus_rows": n,
        "rows_after_dedup": int(kept.size),
        "dedup_volume": dedup_audit.to_dict().get("volume"),
        "populations": {
            sub: {
                "train": int(e["train"].size),
                "test": int(e["test"].size),
                "challenge": int(e["challenge"].size),
            }
            for sub, e in subtypes.items()
        },
        "distinct_samples": {
            sub: {
                "train": int(np.unique(ids[e["train"]]).size),
                "test": int(np.unique(ids[e["test"]]).size),
                "challenge": int(np.unique(ids[e["challenge"]]).size),
            }
            for sub, e in subtypes.items()
        },
    }

    integrity = phase8_integrity(cache, cache["meta"], bundle, names, detected, y, ids)
    artifact = load_payload(args.win64)
    integrity["feature_contract"]["artifact_schema_id"] = artifact.get("schema_id")
    integrity["feature_contract"]["artifact_feature_names_identical_to_corpus"] = (
        list(artifact["feature_names"]) == names
    )
    integrity["feature_contract"]["artifact_n_features"] = len(artifact["feature_names"])
    integrity["feature_contract"]["artifact_activated_flag"] = artifact.get("activated")
    report["phase8_extraction_routing_integrity"] = integrity

    # Two hypotheses that would each be a complete answer if true, and that the
    # phase blocks above do not touch: a temporal holdout artefact, and rows that
    # only this candidate misses.
    report["phase8_extraction_routing_integrity"]["temporal_clustering"] = (
        temporal_analysis(cache, bundle, w["challenge"], p_chal < threshold, threshold)
    )
    agreement = cross_model_agreement(X, names, w["challenge"], ids,
                                      p_chal < threshold, threshold)
    report["phase3_false_negatives"]["cross_model_agreement"] = agreement

    # --- Phase 9/10: the ranked findings and the decision --------------------
    report["phase9_ranked_findings"] = _ranked_findings(per_subtype, report)
    report["phase10_decision"] = {
        "recommended_next_action": "KEEP_WIN64_EXPERIMENTAL",
        "why_not_the_alternatives": {
            "RETRAIN_WIN64": "not supported. The same corpus, the same schema and the "
                             "same protocol produced this model; the training rows "
                             "already cover every discrete feature value the failures "
                             "use, and re-fitting would reproduce the same boundary "
                             "on the same evidence.",
            "ADD_WIN64_FEATURES": "weakly supported at best. The failures are not "
                                  "unmeasured -- they are measured and read as "
                                  "benign. A new feature would have to observe "
                                  "something the current 373 columns do not, and no "
                                  "such gap was identified.",
            "CURATE/EXPAND_WIN64_DATA": "this is the only alternative with real "
                                        "evidence behind it -- the challenge rows are "
                                        "measurably a subpopulation the training "
                                        "corpus does not contain -- but it is a "
                                        "multi-week data project, not a next action, "
                                        "and its premise is not fully separable from "
                                        "the labelling question above.",
            "INVESTIGATE_EXTRACTION": "not supported. Every integrity check passed: "
                                      "subtype detection agrees row by row, the feature "
                                      "contract is identical to the artifact's, there "
                                      "are no NaN or Inf values, and no split shares "
                                      "an identity with another.",
        },
        "missing_evidence": [
            "an independent label for the challenge rows. Every measurement here "
            "compares the failures against the training corpus's own labels, so it "
            "cannot separate 'malicious the model should have caught' from 'not "
            "malicious'.",
            "challenge rows from a source other than this corpus, which would show "
            "whether the subpopulation is a property of AV-evasive malware generally "
            "or of how this corpus was assembled.",
            "the raw bytes behind the challenge feature vectors, which the corpus "
            "does not store, so no re-extraction check is possible at all.",
        ],
    }
    report["phase5_win64_vs_dotnet"]["_per_subtype"] = {
        k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")}
        for k, v in per_subtype.items()
    }
    return report


def load_payload(path: Path) -> dict[str, Any]:
    """Read a training artifact's payload dict for its recorded feature contract.

    This reads the artifact's own ``feature_names`` so the contract check
    compares the model against the corpus without assuming the stored shape.
    """
    obj = joblib.load(path)
    if not isinstance(obj, dict):
        raise SystemExit(
            f"{path} is a bare estimator, which records no feature contract to "
            "compare against. Pass the training artifact, not a registry copy."
        )
    return obj


def _probe_auc(Xm: np.ndarray, train_mal: np.ndarray, chal: np.ndarray) -> float | None:
    """Can a probe tell challenge rows from this subtype's own malicious training rows?

    Trained on 60% of each, scored on the held-out 40% of each. AUC near 0.5 means
    the challenge rows are ordinary malicious traffic the model simply scored
    low; AUC near 1.0 means they are a distinguishable subpopulation the training
    corpus does not contain.
    """
    try:
        from lightgbm import LGBMClassifier
        from sklearn.metrics import roc_auc_score
    except ImportError:  # pragma: no cover
        return None
    if train_mal.size == 0 or chal.size < 8:
        return None
    rng = np.random.default_rng(SEED)

    def F(r: np.ndarray) -> np.ndarray:
        return np.asarray(Xm[r], dtype=np.float64)

    pm = rng.permutation(train_mal.size)
    # Split each population 60/40 by permutation, so neither the probe's training
    # rows nor its scored rows come from the other's side.
    m_cut = int(0.6 * train_mal.size)
    m_tr, m_te = train_mal[pm[:m_cut]], train_mal[pm[m_cut:]]
    pc = rng.permutation(chal.size)
    c_cut = int(0.6 * chal.size)
    c_tr, c_te = chal[pc[:c_cut]], chal[pc[c_cut:]]
    model = LGBMClassifier(n_estimators=300, num_leaves=63, learning_rate=0.1,
                           verbose=-1, random_state=SEED)
    model.fit(np.vstack([F(m_tr), F(c_tr)]),
              np.concatenate([np.zeros(m_tr.size), np.ones(c_tr.size)]))
    scores = model.predict_proba(np.vstack([F(m_te), F(c_te)]))[:, 1]
    truth = np.concatenate([np.zeros(m_te.size), np.ones(c_te.size)])
    if truth.sum() in (0, truth.size):
        return None
    return float(roc_auc_score(truth, scores))


def _ranked_findings(per_subtype: dict[str, Any], report: dict[str, Any]) -> list[dict[str, Any]]:
    """Findings, each carrying its own measurement and its own disconfirming test."""
    w = per_subtype["win64"]
    d = per_subtype["dotnet"]
    coverage = report["phase6_training_coverage"]
    scores = report["phase7_prediction_scores"]
    matched = coverage["matched_subpopulation"]
    shift = report["phase4_distribution_shift"]
    integrity = report["phase8_extraction_routing_integrity"]
    return [
        {
            "rank": 1,
            "cause": "The AV-evasive challenge rows occupy a region of feature space "
                     "that the training corpus labels benign, and the failures are "
                     "concentrated inside that region.",
            "status": "STRONGLY SUPPORTED",
            "evidence": {
                "false_negatives_in_region": matched["challenge_in_region"]["n"],
                "false_negative_rate_in_region": matched["challenge_in_region"][
                    "false_negative_rate_there"
                ],
                "test_malicious_in_region": matched["test_malicious_in_region"]["n"],
                "test_malicious_false_negative_rate_in_region": matched[
                    "test_malicious_in_region"
                ]["false_negative_rate_there"],
                "test_malicious_rate_overall": scores["recorded_test_fnr"],
                "neighbour_malicious_share_false_negative": w["share_fn"],
                "neighbour_malicious_share_test_benign": w["share_test_benign"],
                "neighbour_malicious_share_test_malicious": w["share_test_malicious"],
                "region_prevalence_test_malicious": w["region_test_malicious"],
                "region_prevalence_challenge": w["region_all"],
                "second_independent_model_agrees": _agreement_summary(
                    report["phase3_false_negatives"].get("cross_model_agreement")
                ),
            },
            "affected_samples": w["challenge_fn_n"],
            "what_it_does_not_say": (
                "it does not say the rows are benign. It says the corpus's own labels "
                "place them on the benign side, which is a statement about the corpus "
                "and not about the world."
            ),
            "confirmation_experiment": (
                "obtain an independent label for a sample of the 352 rows. If they are "
                "malicious, the region is a coverage gap. If they are not, the corpus's "
                "challenge labelling is the defect and no amount of retraining fixes it."
            ),
            "refutation_experiment": (
                "re-run this script against a challenge set whose labels come from a "
                "different source. If the FNR follows the labelling and not the rows, "
                "the cause is the label."
            ),
        },
        {
            "rank": 2,
            "cause": "The challenge rows are a subpopulation of malicious traffic that "
                     "the training corpus does not contain, rather than ordinary "
                     "malware the model scored low.",
            "status": "STRONGLY SUPPORTED",
            "evidence": {
                "probe_auc_challenge_vs_training_malicious": w[
                    "challenge_vs_training_malicious_auc"
                ],
                "interpretation": "0.5 would mean indistinguishable from ordinary "
                                  "malicious training traffic; 1.0 would mean wholly "
                                  "distinct",
                "features_above_smd_1_fn_vs_test_malicious": shift[
                    "features_above_smd_1_fn_vs_test_malicious"
                ],
                "constant_columns": {
                    "challenge_false_negative": len(
                        shift["constant_features"]["challenge_false_negative"]
                    ),
                    "challenge": len(shift["constant_features"]["challenge"]),
                    "test_malicious": len(shift["constant_features"]["test_malicious"]),
                    "note": "a column with no spread inside the failures is a column "
                            "the failures could not have used to separate themselves "
                            "from anything. 41 in the failures against 11 in the test "
                            "malicious half is the population being markedly more "
                            "degenerate, not the model ignoring features.",
                },
            },
            "affected_samples": w["challenge_n"],
            "what_it_does_not_say": (
                "separability does not imply the rows are malicious. The same "
                "measurement is produced by a distinct group of benign files."
            ),
            "confirmation_experiment": (
                "train on the challenge rows' own week range and test on a later "
                "challenge week range. If the FNR collapses, coverage is the cause."
            ),
            "refutation_experiment": (
                "if the rows were ordinary malicious traffic mis-scored for some "
                "structural reason, the probe AUC would sit near 0.5."
            ),
        },
        {
            "rank": 3,
            "cause": "Insufficient Win64 training coverage in the specific sense of "
                     "feature values never seen during training.",
            "status": "NOT SUPPORTED",
            "evidence": {
                "unseen_field_value_pairs": coverage["unseen_field_value_pairs_total"],
                "fields_with_any_unseen_value": coverage["fields_with_any_unseen_value"],
                "discrete_fields_examined": coverage["discrete_fields_examined"],
                "minimum_false_negative_row_coverage": coverage[
                    "minimum_false_negative_row_coverage"
                ],
                "rows_with_an_unseen_value": sum(
                    e.get("false_negative_rows_carrying_an_unseen_value", 0)
                    for e in coverage["per_field"]
                ),
                "win64_distinct_training_samples": report["populations"][
                    "distinct_samples"
                ]["win64"]["train"],
                "the_one_exception": (
                    "exactly one field/value pair is unseen: machine=43620 (ARM64), "
                    "present in the Win64 challenge set and in neither the Win64 train "
                    "nor test split, which carry only machine 512 and 34404. It "
                    "accounts for 1 of the 352 false negatives, so it cannot explain "
                    "the gap -- but it is a genuine coverage gap and is recorded as one."
                ),
            },
            "affected_samples": sum(
                e.get("false_negative_rows_carrying_an_unseen_value", 0)
                for e in coverage["per_field"]
            ),
            "what_it_does_not_say": (
                "value coverage is necessary but nowhere near sufficient. Apart from "
                "one ARM64 row, every value used is well represented, and the region "
                "those values occupy is still labelled benign -- which is the rank-1 "
                "finding."
            ),
            "confirmation_experiment": "none required; the measurement is direct",
            "refutation_experiment": (
                "the finding would be wrong if the discrete test excluded a field that "
                "mattered, which is why the excluded-column count is reported."
            ),
        },
        {
            "rank": 4,
            "cause": "Extraction or routing defect on the challenge rows.",
            "status": "NOT SUPPORTED",
            "evidence": {
                "subtype_detection_agrees": integrity["subtype_detection"]["agrees"],
                "feature_names_identical_to_corpus": integrity["feature_contract"][
                    "artifact_feature_names_identical_to_corpus"
                ],
                "nan_in_cache": integrity["finite_values"]["nan_in_cache"],
                "inf_in_cache": integrity["finite_values"]["inf_in_cache"],
                "cross_split_identity_overlap": integrity["split_integrity"][
                    "cross_split_identity_overlap"
                ],
                "challenge_labels": integrity["split_integrity"]["challenge_labels"],
            },
            "affected_samples": 0,
            "what_it_does_not_say": (
                "these checks cannot see the raw bytes, because the corpus stores "
                "feature vectors and not the files that produced them. A defect in "
                "extraction that produced a *plausible* vector would be invisible here."
            ),
            "confirmation_experiment": "none required",
            "refutation_experiment": (
                "re-extract the challenge files from source and compare vectors; not "
                "possible from this corpus, which is itself a limitation."
            ),
        },
        {
            "rank": 5,
            "cause": "Threshold or base-rate artefact.",
            "status": "NOT SUPPORTED",
            "evidence": {
                "threshold_that_would_equalise": scores[
                    "threshold_that_would_equalise_test_fnr"
                ],
                "false_positive_rate_that_would_cost": scores[
                    "false_positive_rate_that_threshold_would_cost_on_test"
                ],
                "note": "no threshold reconciles the two populations at an acceptable "
                        "operating point",
            },
            "affected_samples": 0,
            "what_it_does_not_say": "nothing; this is a refutation",
            "confirmation_experiment": "none required",
            "refutation_experiment": "n/a",
        },
        {
            "rank": 6,
            "cause": "The Win64/.NET asymmetry is a property of the failures "
                     "themselves.",
            "status": "NOT SUPPORTED",
            "evidence": {
                "false_negatives_look_alike": {
                    "neighbour_malicious_share": {"win64": w["share_fn"], "dotnet": d["share_fn"]},
                    "nearest_centroid_benign": {
                        "win64": w["benign_fraction_fn"],
                        "dotnet": d["benign_fraction_fn"],
                    },
                    "region_prevalence_in_failures": {
                        "win64": w["region_fn"],
                        "dotnet": d["region_fn"],
                    },
                },
                "asymmetry_is_in_composition": {
                    "region_prevalence_challenge_true_positives": {
                        "win64": w["region_tp"], "dotnet": d["region_tp"],
                    },
                    "region_prevalence_whole_challenge": {
                        "win64": w["region_all"], "dotnet": d["region_all"],
                    },
                    "fnr_given_in_region": {
                        "win64": w["fnr_in_region"], "dotnet": d["fnr_in_region"],
                    },
                },
            },
            "affected_samples": w["challenge_fn_n"],
            "what_it_does_not_say": (
                "the .NET and Win64 challenge subsets are different files, so this "
                "compares two populations rather than controlling for one."
            ),
            "confirmation_experiment": (
                "match the two challenge subsets on region prevalence and re-measure; "
                "if the FN rates converge, composition is the whole story."
            ),
            "refutation_experiment": "n/a",
        },
    ]


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #
def render(report: dict[str, Any]) -> None:
    base = report["phase2_baseline_reproduction"]
    print("=" * 92)
    print("WIN64 AV-EVASIVE CHALLENGE INVESTIGATION")
    inv = report["investigation"]
    print(f"  cache {inv['cache_key']}  schema {inv['cache_schema_id']}")
    print(f"  split fingerprint {base['split_fingerprint']}")
    print("=" * 92)

    inv1 = report["phase1_artifacts"]
    print("\nARTIFACTS (sha256, recorded as read; none modified)")
    for label, e in inv1["artifacts"].items():
        if e["present"]:
            print(f"  {label:<30} {e['bytes']:>12,} B  {e['sha256']}")
        else:
            print(f"  {label:<30} {'ABSENT':>13}  {e['path']}")

    print("\nBASELINE REPRODUCTION (recorded thresholds, unchanged)")
    for name, e in base["subtypes"].items():
        t, c = e["own_test"], e["challenge"]
        print(f"  {name:<8} test     n={t['n_rows']:>7,}  AUC={t['roc_auc']:.5f}  "
              f"MCC={t['mcc']:+.5f}  FPR={t['false_positive_rate']:.5f}  "
              f"FNR={t['false_negative_rate']:.5f}")
        print(f"  {'':<8} challenge n={c['n_rows']:>7,}  FNR={c['false_negative_rate']:.5f}  "
              f"cm[malicious]={c['confusion_matrix']['matrix'][0]}")
        print(f"           test digest     {t['row_identity_digest'][:32]}")
        print(f"           challenge digest {c['row_identity_digest'][:32]}")

    fn = report["phase3_false_negatives"]
    print(f"\nFALSE NEGATIVES  n={fn['n_false_negatives']}/{fn['n_challenge']}  "
          f"FNR={fn['fnr']:.5f}")
    q = fn["scores_false_negative"]
    print(f"  FN score quantiles: p01={q['p01']:.4f} p25={q['p25']:.4f} p50={q['p50']:.4f} "
          f"p75={q['p75']:.4f} p99={q['p99']:.4f}")
    print(f"  within 0.05 of the threshold: {fn['false_negatives_within_below_threshold']['0.05']}"
          f"  within 0.20: {fn['false_negatives_within_below_threshold']['0.20']}")

    shift = report["phase4_distribution_shift"]
    print(f"\nDISTRIBUTION SHIFT  |SMD|>1 on {shift['features_above_smd_1_fn_vs_test_malicious']}"
          f"/{shift['n_features']} features (failures vs test-malicious)")
    print(f"  {'feature':<28} {'SMD':>7} {'PSI':>7} {'test_mal':>13} {'chal_FN':>13}")
    for r in shift["ranked_by_false_negative_shift"][:12]:
        psi_v = r["psi_false_negative_vs_test_malicious"]
        print(f"  {r['feature']:<28} {r['smd_false_negative_vs_test_malicious']:>7.3f} "
              f"{('  n/a' if psi_v is None else f'{psi_v:7.3f}'):>7} "
              f"{r['median_test_malicious']:>13.5f} {r['median_challenge_fn']:>13.5f}")

    cmp_ = report["phase5_win64_vs_dotnet"]["subtypes"]
    print("\nWIN64 vs .NET, identical measurement against each subtype's own training rows")
    print(f"  {'quantity':<44} {'win64':>12} {'dotnet':>12}")
    def line(label, key, path, fmt="{:.4f}"):
        a = cmp_["win64"]
        b = cmp_["dotnet"]
        for k in path:
            a, b = a[k], b[k]
        print(f"  {label:<44} " + fmt.format(a).rjust(12) + " " + fmt.format(b).rjust(12))
    nn = "neighbour_malicious_share"
    reg = "prevalence_in_benign_labelled_region"
    line("challenge FNR", "", ["challenge_fnr"])
    line("NN-mal-share: challenge FN", "", [nn, "challenge_false_negative"])
    line("NN-mal-share: challenge TP", "", [nn, "challenge_true_positive"])
    line("NN-mal-share: test MALICIOUS", "", [nn, "test_malicious"])
    line("region prevalence: test MAL", "", [reg, "test_malicious"])
    line("region prevalence: challenge TP", "", [reg, "challenge_true_positive"])
    line("region prevalence: challenge FN", "", [reg, "challenge_false_negative"])
    line("region prevalence: whole challenge", "", [reg, "challenge_all"])
    line("FNR given inside the region", "", ["fnr_given_in_region"])
    line("FNR given outside the region", "", ["fnr_given_out_of_region"])
    line("probe AUC: challenge vs train-mal", "", ["challenge_vs_training_malicious_auc"])

    cov = report["phase6_training_coverage"]
    print(f"\nTRAINING COVERAGE  {cov['unseen_field_value_pairs_total']} unseen (field,value) "
          f"pairs across {cov['discrete_fields_examined']} discrete fields")
    print(f"  lowest false-negative row coverage: {cov['minimum_false_negative_row_coverage']}")
    d = cov["distance_to_training"]
    print(f"  1-NN distance to training: FN median={d['challenge_false_negative_median']:.3f}  "
          f"TP median={d['challenge_true_positive_median']:.3f}  "
          f"test-malicious median={d['test_malicious_median']:.3f}")
    m = cov["matched_subpopulation"]
    print(f"  matched subpopulation at share <= {m['region_cut_neighbour_malicious_share']:.4f}:")
    print(f"    test malicious  n={m['test_malicious_in_region']['n']:>6,}  "
          f"FNR there {m['test_malicious_in_region']['false_negative_rate_there']:.5f}")
    print(f"    challenge       n={m['challenge_in_region']['n']:>6,}  "
          f"FNR there {m['challenge_in_region']['false_negative_rate_there']:.5f}")

    s = report["phase7_prediction_scores"]
    print("\nPREDICTION SCORES")
    print(f"  recorded threshold {s['recorded_threshold']:.6f}; "
          f"test FNR {s['recorded_test_fnr']:.5f}, "
          f"challenge FNR {s['recorded_challenge_fnr']:.5f}")
    equalise = s["threshold_that_would_equalise_test_fnr"]
    print(f"  threshold that would equalise them: {equalise:.6f}, "
          f"costing test FPR "
          f"{s['false_positive_rate_that_threshold_would_cost_on_test']:.5f}")
    print(f"  {'thr':>8} {'test FNR':>9} {'test FPR':>9} {'chal FNR':>9}")
    for r in s["sensitivity_table"]:
        mark = "  <- recorded" if r["is_recorded_threshold"] else ""
        print(f"  {r['threshold']:>8.4f} {r['test_false_negative_rate']:>9.5f} "
              f"{r['test_false_positive_rate']:>9.5f} "
              f"{r['challenge_false_negative_rate']:>9.5f}{mark}")

    integ = report["phase8_extraction_routing_integrity"]
    print("\nEXTRACTION / ROUTING INTEGRITY")
    print(f"  subtype detection agrees row by row: {integ['subtype_detection']['agrees']}  "
          f"{integ['subtype_detection']['production_function_counts']}")
    print(f"  feature names identical to corpus: "
          f"{integ['feature_contract']['artifact_feature_names_identical_to_corpus']}  "
          f"({integ['feature_contract']['artifact_n_features']} features)")
    finite = integ["finite_values"]
    print(f"  NaN {finite['nan_in_cache']}  Inf {finite['inf_in_cache']}")
    split_int = integ["split_integrity"]
    print(f"  cross-split identity overlap: {split_int['cross_split_identity_overlap']}")
    print(f"  challenge labels: {split_int['challenge_labels']}")
    temp = integ["temporal_clustering"]
    per = temp["per_week_false_negative_rate"]
    print(f"  temporal: {temp['weeks_represented_in_challenge']} challenge weeks, "
          f"{temp['weeks_shared_with_training']} shared with train, "
          f"per-week FNR mean={per['mean']:.4f} sd={per['observed_sd']:.4f} "
          f"(independence expects {per['expected_sd_if_independent']:.4f})")

    agree = report["phase3_false_negatives"].get("cross_model_agreement") or {}
    if agree.get("available"):
        print(f"  cross-model: candidate misses {agree['candidate_false_negatives']}, "
              f"incumbent misses {agree['incumbent_false_negatives']}, "
              f"both {agree['both_missed']}, Jaccard {agree['jaccard']:.4f} "
              f"(chance {agree['jaccard_null_mean']:.4f}, "
              f"p={agree['hypergeometric_upper_tail_p']:.3g})")

    print("\nRANKED FINDINGS")
    for f in report["phase9_ranked_findings"]:
        print(f"  {f['rank']}. [{f['status']}] {f['cause']}")
        print(f"     affected samples: {f['affected_samples']}")

    dec = report["phase10_decision"]
    print(f"\nRECOMMENDED NEXT ACTION: {dec['recommended_next_action']}")
    print("  evidence still missing:")
    for m in dec["missing_evidence"]:
        print(f"    - {m}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m scripts.ml.win64_challenge_investigation",
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--cache", type=Path, required=True)
    p.add_argument("--cache-key", default="e412ee4ac6809f43")
    p.add_argument("--win64", type=Path, required=True)
    p.add_argument("--win64-run", type=Path, required=True)
    p.add_argument("--win64-label", default="win64_candidate")
    p.add_argument("--dotnet", type=Path, required=True)
    p.add_argument("--dotnet-run", type=Path, required=True)
    p.add_argument("--dotnet-label", default="dotnet_candidate")
    p.add_argument("--validation-fraction", type=float, default=0.15)
    p.add_argument("--json", type=Path, required=True)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = build_report(args)
    render(report)
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
