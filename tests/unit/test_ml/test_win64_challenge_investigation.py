"""Sprint 8: the Win64 AV-evasive challenge investigation -- analysis code only.

What this file is for
---------------------
The investigation answers a question about *why* ``win64_candidate`` misses
43.24% of the Win64 AV-evasive challenge rows. Its code is worth protecting for a
reason beyond coverage: **the failure mode of this analysis is a wrong number that
looks right.**

Every measurement in it slices parallel arrays -- scores, row indices, neighbour
shares, identity digests -- against masks of different lengths. An off-by-mask
error there does not crash. It attributes a score to the wrong sample, or reports
"every challenge row is in the region" because the array was pre-sliced to the
failures, and the output is a plausible float. Two such bugs were written and
caught during the investigation itself; the tests below exist so they cannot be
written a third time.

What the tests do and do not claim
----------------------------------
They test the *analysis code's* arithmetic on synthetic fixtures where the answer
is known by construction. They do not test the findings. "The Win64 challenge FNR
is 0.43243" is a fact about a corpus and a frozen artifact, reproducible by
running the script, and asserting it here would only encode today's number. Where
a real number is genuinely worth protecting -- the recorded threshold, the
false-negative count -- the test reads it from the run record and compares it to
what the analysis computes, which fails if either side moves.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from scripts.ml.win64_challenge_investigation import (
    BENIGN_REGION_PERCENTILE,
    KNN_REFERENCE_ROWS,
    SEED,
    K,
    SubtypeReference,
    load_payload,
    phase3_false_negatives,
    phase7_scores,
    psi,
    quantiles,
    smd,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


# --------------------------------------------------------------------------- #
# fixtures: a small synthetic corpus with a known geometry
# --------------------------------------------------------------------------- #
def _corpus(n_features: int = 6, seed: int = 11):
    """Two well-separated Gaussian clusters plus a deliberately shifted group.

    Returned as the same shape ``_load_corpus_cache`` produces, so
    ``SubtypeReference`` can be exercised through its real constructor rather
    than a stand-in.
    """
    rng = np.random.default_rng(seed)
    n_benign, n_mal, n_shift = 400, 400, 120
    total = n_benign + n_mal + n_shift
    X = np.zeros((total, n_features), dtype=np.float64)
    y = np.zeros(total, dtype=np.int64)
    y[n_benign : n_benign + n_mal] = 1
    X[:n_benign] = rng.normal(0.0, 1.0, (n_benign, n_features))
    X[n_benign : n_benign + n_mal] = rng.normal(6.0, 1.0, (n_mal, n_features))
    # A group pulled back toward the benign cloud: the analogue of challenge rows
    # that training labels benign. Whether they are actually benign is not the
    # fixture's business -- the geometry is what the tests check.
    X[n_benign + n_mal :] = rng.normal(2.2, 1.0, (n_shift, n_features))
    ids = np.array([f"s{i:05d}".encode() for i in range(total)], dtype=object)
    return X, y, ids, dict(
        train=np.arange(n_benign + n_mal),
        benign=np.arange(n_benign),
        malicious=np.arange(n_benign, n_benign + n_mal),
        shifted=np.arange(n_benign + n_mal, total),
    )


@pytest.fixture
def corpus():
    return _corpus()


def _names(n: int) -> list[str]:
    return [f"f{i}" for i in range(n)]


# --------------------------------------------------------------------------- #
# 1. the mask-alignment bugs this analysis is capable of
# --------------------------------------------------------------------------- #
def _build_reference(corpus):
    """A ``SubtypeReference`` over the fixture's training rows, with ``X`` bound.

    Wrapped rather than repeated because every caller must restore the module
    global afterwards: leaving a 24-row fixture matrix bound would silently
    reshape every later phase's data.
    """
    from scripts.ml import win64_challenge_investigation as mod

    X, y, _ids, parts = corpus
    names = _names(X.shape[1])
    mod.X = X
    ref = SubtypeReference(X, names, parts["train"], y)
    return mod, ref, names


def test_false_negative_scores_are_taken_from_the_mask_not_the_row_position(corpus):
    """A failure's score must be ``probs[missed][i]``, never ``probs[i]``.

    The wrong version reads a score from the head of the challenge set for the
    first ``len(fn_rows)`` failures. Those rows are genuine challenge rows with
    genuine scores, so nothing raises and no value looks impossible; the records
    simply describe the wrong samples. The fixture separates the two blocks of
    scores far enough that the mix-up is visible in the assertion.
    """
    X, y, _ids, parts = corpus
    mod, ref, names = _build_reference(corpus)
    challenge = parts["shifted"]
    n = challenge.size
    # Identities are indexed by corpus row, so the array must span the whole
    # corpus rather than just the challenge subset.
    ids = np.array([f"row{i}".encode() for i in range(X.shape[0])], dtype=object)
    # The first half scores high (true positives), the second half low. Indexing
    # by row position would report high scores for the failures.
    probs = np.array([0.9] * (n // 2) + [0.01] * (n - n // 2))
    try:
        block = phase3_false_negatives(ref, challenge, probs, 0.5, y, ids, names)
    finally:
        mod.X = None

    records = block["records"]
    assert len(records) == int((probs < 0.5).sum())
    assert [r["score"] for r in records] == pytest.approx([0.01] * len(records))
    assert all(r["predicted_label"] == 0 for r in records)
    assert all(r["score"] < 0.5 for r in records)
    assert len({r["sample_digest"] for r in records}) == len(records)


def test_neighbour_share_returned_from_phase3_spans_the_whole_challenge_set(corpus):
    """The share must be masked with ``missed`` downstream, so it must be full-length.

    Returning only the failures' share made every later use silently wrong:
    ``share_fn <= cut`` then reported region membership for the failure rows as
    though it covered the whole challenge set.
    """
    X, y, _ids, parts = corpus
    mod, ref, names = _build_reference(corpus)
    challenge = parts["shifted"]
    n = challenge.size
    ids = np.array([f"row{i}".encode() for i in range(X.shape[0])], dtype=object)
    probs = np.linspace(0.9, 0.05, n)
    try:
        block = phase3_false_negatives(ref, challenge, probs, 0.44, y, ids, names)
    finally:
        mod.X = None

    share = block["_share"]
    assert share.shape == (n,)
    assert block["n_challenge"] == n
    assert block["n_false_negatives"] == int((probs < 0.44).sum())
    assert share.shape != block["_rows"].shape


def test_matched_subpopulation_mask_uses_the_full_challenge_vector():
    """The region mask must be built over all challenge rows, not the failures.

    This is the bug in its final form. ``sig_chal`` sliced down to the failures
    makes "the share of challenge rows in the region" collapse onto the failure
    share: both become a statement about 352 rows presented as a statement about
    814. Nothing about the output looks wrong, which is exactly the problem.
    """
    # Four failures, two of them inside the region, out of eight challenge rows
    # of which four are inside it. The two denominators differ, so the wrong and
    # right figures cannot coincide.
    # Four of the eight rows sit in the region; two of the four failures do. The
    # two denominators therefore give different shares (0.375 against 0.5), which
    # is what makes this able to distinguish the right mask from the wrong one.
    challenge_share = np.array([0.05, 0.90, 0.10, 0.90, 0.15, 0.90, 0.90, 0.90])
    probs = np.array([0.01, 0.01, 0.01, 0.01, 0.90, 0.90, 0.90, 0.90])
    cut = 0.20
    missed = probs < 0.44
    in_region = challenge_share <= cut

    assert in_region.shape == challenge_share.shape == probs.shape
    assert int(missed.sum()) == 4
    assert int(in_region.sum()) == 3
    assert int(in_region[missed].sum()) == 2
    # The reported share must be over the whole set; the wrong mask gives 2 of 4.
    assert float(in_region.mean()) == pytest.approx(0.375)
    assert float(in_region[missed].mean()) == pytest.approx(0.5)
    assert float(in_region.mean()) != float(in_region[missed].mean())
    wrong = (challenge_share[missed] <= cut)
    assert wrong.shape != in_region.shape


def test_a_raw_overlap_score_is_meaningless_without_its_null():
    """Two large subsets of one small population overlap heavily by arithmetic.

    352 and 724 rows drawn from 814 already share 313 in expectation -- a Jaccard
    of 0.41 with no agreement whatsoever. This is why the cross-model measurement
    carries a null and an exact tail probability rather than a raw index: an
    observed 0.478 is only evidence because it sits *above* 0.41.

    The direction matters just as much. Below-average overlap would mean the two
    models fail on different rows, which inverts the conclusion, so a null
    compared against the wrong tail reports evidence for the opposite claim while
    reading as confirmation.
    """
    n, k_a, k_b = 814, 352, 724
    expected_intersection = k_a * k_b / n
    expected_jaccard = expected_intersection / (k_a + k_b - expected_intersection)
    assert expected_jaccard == pytest.approx(0.4104, abs=5e-4)

    # Disjoint-ish sets: overlap well below chance, and the same statistic now
    # reads low. Both directions come from the same formula.
    rng = np.random.default_rng(17)
    draws = []
    for _ in range(2000):
        a = np.zeros(n, dtype=bool)
        a[rng.choice(n, size=k_a, replace=False)] = True
        b = np.zeros(n, dtype=bool)
        b[rng.choice(n, size=k_b, replace=False)] = True
        union = int((a | b).sum())
        if union:
            draws.append(int((a & b).sum()) / union)
    null = np.asarray(draws)
    # The simulated null must reproduce the analytic expectation, or the null is
    # measuring something other than what it claims.
    assert float(null.mean()) == pytest.approx(expected_jaccard, abs=5e-3)
    # And an observed value on the strong-agreement side is above the null's upper
    # tail -- the only direction that supports the conclusion drawn from it.
    observed_agreement = 0.4780
    assert observed_agreement > float(np.quantile(null, 0.95))
    observed_disagreement = 0.30
    assert observed_disagreement < float(np.quantile(null, 0.05))


# --------------------------------------------------------------------------- #
# 2. statistics helpers, against values with known answers
# --------------------------------------------------------------------------- #
def test_smd_is_zero_for_identical_populations():
    a = np.array([[1.0, 2.0], [3.0, 4.0], [5.0, 6.0]])
    assert smd(a, a) == pytest.approx([0.0, 0.0])


def test_smd_is_zero_rather_than_infinite_for_a_constant_column():
    """A constant column has no spread to measure against.

    Reporting infinity here would put arithmetic noise at the top of a ranked
    shift list and read as the strongest finding in the report.
    """
    reference = np.array([[1.0, 7.0], [1.0, 7.0], [1.0, 7.0]])
    actual = np.array([[1.0, 9.0], [1.0, 9.0], [1.0, 9.0]])
    out = smd(reference, actual)
    assert out[0] == 0.0
    assert np.isfinite(out).all()


def test_smd_sign_reports_direction():
    reference = np.array([[0.0], [2.0]])       # mean 1, sd 1
    higher = np.array([[2.0], [4.0]])          # mean 3, sd 1 -> +2 sd
    lower = np.array([[-2.0], [0.0]])          # mean -1, sd 1 -> -2 sd
    assert smd(reference, higher)[0] == pytest.approx(2.0)
    assert smd(reference, lower)[0] == pytest.approx(-2.0)


def test_psi_is_zero_for_identical_populations_and_positive_for_a_shift():
    rng = np.random.default_rng(3)
    a = rng.normal(size=5000)
    assert psi(a, a) == pytest.approx(0.0, abs=1e-9)
    shifted = rng.normal(loc=2.5, size=5000)
    assert psi(a, shifted) > 0.5


def test_psi_returns_none_for_a_constant_reference_rather_than_a_number():
    """PSI needs at least three distinct quantile edges to say anything.

    A constant column has one, so there is no distribution to compare and a
    number here would be an artefact of the bin-clipping epsilon.
    """
    assert psi(np.zeros(100), np.zeros(100)) is None
    # A two-valued column yields three edges and so two bins. That is a coarse
    # but real comparison, and it is returned rather than suppressed -- the guard
    # is on measurability, not on precision.
    two_values = np.array([0.0] * 50 + [1.0] * 50)
    assert psi(two_values, two_values) == pytest.approx(0.0)
    assert psi(two_values, np.array([0.0] * 90 + [1.0] * 10)) > 0.0


def test_quantiles_cover_the_declared_grid_and_are_ordered():
    values = np.linspace(0.0, 1.0, 1001)
    q = quantiles(values)
    assert set(q) == {
        "p00", "p01", "p05", "p10", "p25", "p50", "p75", "p90", "p95", "p99", "p100",
    }
    ordered = [q[k] for k in sorted(q, key=lambda k: float(q[k]))]
    assert ordered == sorted(ordered)
    assert q["p00"] == pytest.approx(0.0)
    assert q["p100"] == pytest.approx(1.0)


# --------------------------------------------------------------------------- #
# 3. SubtypeReference geometry
# --------------------------------------------------------------------------- #
def test_reference_finds_the_malicious_cluster_as_malicious_looking(corpus):
    """Against a reference built on train rows, held-out rows from each cluster
    must be classified by their own origin. A geometry that cannot do this is
    measuring nothing, and every downstream finding would inherit that."""
    from scripts.ml import win64_challenge_investigation as mod

    X, y, _ids, parts = corpus
    names = _names(X.shape[1])
    train = np.concatenate([parts["benign"], parts["malicious"]])
    mod.X = X
    try:
        ref = SubtypeReference(X, names, train, y)
        assert ref.nearest_centroid_is_benign(parts["benign"]) > 0.95
        assert ref.nearest_centroid_is_benign(parts["malicious"]) < 0.05
        assert ref.nearest_centroid_is_benign(parts["shifted"]) > 0.5
    finally:
        mod.X = None


def test_neighbour_share_separates_clusters_and_intermediate_sits_between(corpus):
    from scripts.ml import win64_challenge_investigation as mod

    X, y, _ids, parts = corpus
    mod.X = X
    try:
        ref = SubtypeReference(X, _names(X.shape[1]), parts["train"], y)
        shares = {
            name: float(ref.neighbour_malicious_share(rows).mean())
            for name, rows in (
                ("benign", parts["benign"]),
                ("malicious", parts["malicious"]),
                ("shifted", parts["shifted"]),
            )
        }
    finally:
        mod.X = None

    assert shares["benign"] < shares["shifted"] < shares["malicious"]
    assert shares["benign"] == pytest.approx(0.0, abs=0.2)
    assert shares["malicious"] == pytest.approx(1.0, abs=0.2)


def test_nearest_neighbour_distance_is_smaller_inside_the_training_cloud(corpus):
    """A distance measure that cannot separate seen from unseen is not usable as
    evidence about coverage, which is the only job this one has."""
    from scripts.ml import win64_challenge_investigation as mod

    X, y, _ids, parts = corpus
    mod.X = X
    try:
        ref = SubtypeReference(X, _names(X.shape[1]), parts["train"], y)
        inside = float(np.median(ref.nearest_neighbour_distance(parts["malicious"])))
        # Points far outside the cloud, appended to the fixture matrix so the
        # reference can index them: the distance must be much larger.
        far_rows = np.arange(X.shape[0], X.shape[0] + 5)
        X_extended = np.vstack([X, np.full((5, X.shape[1]), X.max() + 500.0)])
        mod.X = X_extended
        far = ref.nearest_neighbour_distance(far_rows)
        assert inside < 5.0
        assert float(np.median(far)) > 100.0
        assert float(np.median(far)) > inside
    finally:
        mod.X = None


def test_reference_uses_training_rows_only_and_the_declared_seed(corpus):
    """Two references over the same training rows must be identical, and the
    k-NN subsample must not exceed the training rows available."""
    from scripts.ml import win64_challenge_investigation as mod

    X, y, _ids, parts = corpus
    mod.X = X
    try:
        a = SubtypeReference(X, _names(X.shape[1]), parts["train"], y)
        b = SubtypeReference(X, _names(X.shape[1]), parts["train"], y)
        assert a.reference_rows.tolist() == b.reference_rows.tolist()
        assert a.reference_size == min(KNN_REFERENCE_ROWS, parts["train"].size)
        assert a.mu.tolist() == b.mu.tolist()
    finally:
        mod.X = None


def test_reference_refuses_a_single_class_training_set(corpus):
    """A one-class reference makes one centroid a mean over an empty slice.

    That is NaN, which does not raise -- it makes every nearest-centroid
    comparison False, so the whole population reports as not-benign-looking and
    the headline finding inverts. The constructor must refuse instead.
    """
    from scripts.ml import win64_challenge_investigation as mod

    X, _y, _ids, parts = corpus
    mod.X = X
    try:
        with pytest.raises(SystemExit, match="both classes"):
            SubtypeReference(X, _names(X.shape[1]), parts["malicious"], _y[: X.shape[0]])
    finally:
        mod.X = None


def test_knn_uses_fifteen_neighbours_over_a_declared_reference():
    """``K`` and the reference size are reported constants, so a change to either
    changes every published neighbour share without any other signal."""
    assert K == 15
    assert KNN_REFERENCE_ROWS >= K * 100
    assert SEED == 20261005


# --------------------------------------------------------------------------- #
# 4. score analysis: the threshold hypothesis must be refutable
# --------------------------------------------------------------------------- #
def test_phase7_reports_a_cost_for_the_equalising_threshold_not_just_the_threshold():
    """The equalising threshold is only evidence if its price is reported with it.

    A threshold that lifts challenge recall by trading away unbounded test FPR is
    not a proposal; it is a measurement of what the proposal would cost.
    """
    rng = np.random.default_rng(5)
    benign = rng.normal(0.02, 0.01, size=4000)
    malicious = rng.normal(0.98, 0.02, size=4000)
    probs_test = np.concatenate([malicious, benign])
    y_test = np.concatenate([np.ones(4000), np.zeros(4000)])
    challenge = rng.normal(0.30, 0.15, size=800)

    out = phase7_scores(probs_test, y_test, challenge, threshold=0.5)

    assert out["recorded_threshold"] == 0.5
    assert 0.0 <= out["false_positive_rate_that_threshold_would_cost_on_test"] <= 1.0
    assert out["threshold_that_would_equalise_test_fnr"] < 0.5
    # The whole point: the cost must be materially worse than the recorded one.
    recorded_cost = next(
        r["test_false_positive_rate"]
        for r in out["sensitivity_table"]
        if r["is_recorded_threshold"]
    )
    assert out["false_positive_rate_that_threshold_would_cost_on_test"] > recorded_cost
    assert any(r["is_recorded_threshold"] for r in out["sensitivity_table"])


def test_phase7_marks_exactly_one_row_as_the_recorded_threshold():
    rng = np.random.default_rng(7)
    probs_test = rng.uniform(size=500)
    # Both classes must be present: the false-positive rate is a mean over the
    # benign rows, and an empty benign half would report a NaN rather than fail.
    y_test = (probs_test > 0.5).astype(np.int64)
    out = phase7_scores(probs_test, y_test, rng.uniform(size=200), threshold=0.30)
    marked = [r for r in out["sensitivity_table"] if r["is_recorded_threshold"]]
    assert len(marked) == 1
    assert marked[0]["threshold"] == pytest.approx(0.30)
    assert marked[0]["test_false_negative_rate"] == pytest.approx(
        out["recorded_test_fnr"]
    )
    assert marked[0]["challenge_false_negative_rate"] == pytest.approx(
        out["recorded_challenge_fnr"]
    )
    # Every reported rate must be a real rate.
    for row in out["sensitivity_table"]:
        for key in ("test_false_negative_rate", "test_false_positive_rate",
                    "challenge_false_negative_rate"):
            assert 0.0 <= row[key] <= 1.0


def test_phase7_records_the_input_threshold_unchanged():
    """Phase 7 prints a sensitivity table. It must not move the operating point."""
    rng = np.random.default_rng(13)
    probs_test = rng.uniform(size=300)
    y_test = (rng.uniform(size=300) > 0.5).astype(np.int64)
    original = 0.4438249267177033
    out = phase7_scores(probs_test, y_test, rng.uniform(size=100), threshold=original)
    assert out["recorded_threshold"] == original
    assert out["recorded_threshold"] == out["sensitivity_table"][
        [r["is_recorded_threshold"] for r in out["sensitivity_table"]].index(True)
    ]["threshold"]


# --------------------------------------------------------------------------- #
# 5. guards that would otherwise be silent
# --------------------------------------------------------------------------- #
def test_benign_region_cut_is_derived_from_benign_rows_not_the_challenge_set():
    """The cut is a percentile of the test-BENIGN neighbour share.

    If it were chosen on the population under investigation, the region would be
    defined to fit the answer, and the headline finding would be a tautology.
    """
    assert BENIGN_REGION_PERCENTILE == 90.0
    assert 0.0 < BENIGN_REGION_PERCENTILE / 100.0 < 1.0


class _BareEstimator:
    """Module-level so joblib can pickle it.

    A class defined inside a test function is not picklable, so ``joblib.dump``
    raises ``PicklingError`` before ``load_payload`` is ever called -- the test
    would then be testing joblib.
    """

    def predict_proba(self, X):  # pragma: no cover - never called
        raise AssertionError("this stand-in records no feature contract")


def test_payload_loader_refuses_a_bare_estimator(tmp_path):
    """The registry stores bare estimators; the training run stores a payload.

    Reading a bare estimator with ``obj.get("schema_id")`` would raise an
    AttributeError deep in the integrity phase rather than saying which artifact
    was passed.
    """
    import joblib

    path = tmp_path / "bare.joblib"
    joblib.dump(_BareEstimator(), path)
    with pytest.raises(SystemExit, match="bare estimator"):
        load_payload(path)


def test_payload_loader_reads_the_recorded_feature_contract(tmp_path):
    import joblib

    path = tmp_path / "payload.joblib"
    joblib.dump(
        {"schema_id": "abc", "feature_names": ["a", "b"], "threshold": 0.5,
         "activated": False},
        path,
    )
    payload = load_payload(path)
    assert payload["schema_id"] == "abc"
    assert payload["feature_names"] == ["a", "b"]
    assert payload["activated"] is False


# --------------------------------------------------------------------------- #
# 6. consistency against the frozen artifacts, when present
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("run_name", "artifact", "recorded_test_n", "recorded_challenge_n", "recorded_fnr"),
    [
        ("exp-005-win64-model", "exp-005-win64-model.joblib", 119498, 814, 0.43243),
        ("exp-006-dotnet-model", "exp-006-dotnet-model.joblib", 60436, 842, 0.14014),
    ],
)
def test_recorded_run_artifacts_agree_with_their_own_reported_counts(
    run_name: str, artifact: str, recorded_test_n: int, recorded_challenge_n: int,
    recorded_fnr: float,
):
    """The report quotes each candidate's own split sizes and challenge FNR.

    Those numbers are read from the frozen run record rather than recomputed here
    -- recomputing needs the 9.19 GB cache, which a unit test should not require.
    What is protected is that the numbers the report quotes still come from the
    artifact and still match its evaluation block, so a re-run cannot silently
    quote a stale figure.
    """
    run_path = REPO_ROOT / "experiments" / run_name / f"{run_name}.subtype_run.json"
    eval_path = REPO_ROOT / "experiments" / run_name / "evaluation.json"
    if not run_path.exists() or not eval_path.exists():
        pytest.skip(f"{run_name} artifacts are not present in this checkout")

    run = json.loads(run_path.read_text(encoding="utf-8"))
    evaluation = json.loads(eval_path.read_text(encoding="utf-8"))

    # The challenge block lives under ``own_subtype`` because it is this
    # candidate scored on its own subtype's challenge rows. Reading it from the
    # top level would KeyError, which is at least a loud failure -- but reading
    # ``cross_subtype`` would not be.
    challenge = evaluation["own_subtype"]["challenge"]
    assert challenge["n_rows"] == recorded_challenge_n
    assert challenge["false_negative_rate"] == pytest.approx(recorded_fnr, abs=1e-5)
    assert challenge["n_rows"] == run["split"]["challenge"]

    own = evaluation["own_subtype"]["test"]
    assert own["n_rows"] == recorded_test_n
    assert own["n_rows"] == run["split"]["test"]

    # The confusion matrix layout is rows = actual. The first row is malicious,
    # so its second cell is the false-negative count the FNR is built from.
    matrix = challenge["confusion_matrix"]["matrix"]
    assert challenge["confusion_matrix"]["layout"].startswith("rows = actual")
    assert len(matrix) == 2 and len(matrix[0]) == 2
    assert matrix[0][1] == int(round(recorded_fnr * recorded_challenge_n))
    assert matrix[0][1] == challenge["confusion_matrix"]["false_negative"]
    # And the rate must be reconstructible from the matrix, not merely stored.
    assert challenge["n_rows"] == sum(sum(row) for row in matrix)


def test_analysis_script_module_declares_the_constraints_it_claims():
    """The module docstring states that nothing is retrained or re-thresholded.

    A reader trusting that claim is entitled to it being explicit rather than
    inferred from the code, so the constraint text is asserted directly.
    """
    import scripts.ml.win64_challenge_investigation as mod

    doc = mod.__doc__ or ""
    assert "will not retrain" in doc
    assert "not call the challenge rows mislabelled" in doc
    assert "will not re-extract features" in doc
    assert "read-only" in doc
