"""Tests for the Sprint 3 analysis protocol: threshold selection, per-subtype
metrics, and challenge-set grouping.

The invariants, each stated once:

1. **Selection sees validation; evaluation sees test and challenge.** These are
   two separate functions in :mod:`scripts.ml.threshold_analysis`, and a frozen
   threshold does not move when the data around it changes.
2. **An operating point's objective is actually honoured on the data it was
   chosen from.** A ``max_fpr`` point that breaches its constraint is a bug, not
   a trade-off.
3. **A missing denominator is reported as missing.** A slice with no benign rows
   has an *undefined* FPR, never ``0.0`` -- the difference between "no false
   alarms happened" and "there was nothing to be falsely alarm-y about".
4. **Challenge grouping is feature-derived, and every challenge slice is
   all-malicious**, which is what makes (3) unavoidable rather than incidental.

Deliberately absent: assertions about any particular AUC, FNR, MCC or per-subtype
figure. Those come from real corpora and are reported in ``docs/ml/``. What is
tested here is the machinery -- which split chose a threshold, whether a reported
denominator is applicable, and whether rows group by extracted metadata.
"""

from __future__ import annotations

import inspect

import numpy as np
import pytest

from scripts.ml.challenge_attribution import _slice_metrics
from scripts.ml.subtype_inventory import detect_subtypes
from scripts.ml.threshold_analysis import (
    evaluate_frozen,
    make_objective,
    select_operating_points,
)

from malguard.ml.pe_subtypes import CLR_HEADER_FEATURE, PESubtype
from scripts.ml.subtype_inventory import MACHINE_FEATURE
import scripts.ml.threshold_analysis as ta

I386 = 332.0
AMD64 = 34404.0
ARM64 = 43620.0


# ---------------------------------------------------------------------------
# A synthetic, perfectly separable population plus a noisy one, so the
# objectives have something real to trade off.
# ---------------------------------------------------------------------------


@pytest.fixture
def separable() -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(20261004)
    n = 4_000
    y = np.concatenate([np.zeros(n // 2), np.ones(n // 2)]).astype(np.int8)
    # Shifted Gaussians: enough overlap that FPR and FNR genuinely trade off.
    scores = np.clip(rng.normal(0.35, 0.22, n) + y * 0.30, 0.0, 1.0)
    return y, scores


# ---------------------------------------------------------------------------
# 1. Phase separation: selection never touches test or challenge
# ---------------------------------------------------------------------------


class TestSelectionUsesValidationOnly:
    def test_selection_takes_exactly_two_validation_arrays(self):
        params = list(inspect.signature(select_operating_points).parameters)
        assert params == ["y_validation", "scores"]

    def test_every_point_is_labelled_as_validation_selected(self, separable):
        points = select_operating_points(*separable)
        assert points
        assert all(p["selected_on"] == "validation" for p in points)

    def test_selection_reports_no_test_or_challenge_metrics(self, separable):
        """The ledger must not contain a held-out result before evaluation."""
        for p in select_operating_points(*separable):
            assert "test" not in p
            assert "challenge" not in p

    def test_evaluation_is_a_separate_function_that_cannot_reselect(self, separable):
        params = inspect.signature(evaluate_frozen).parameters
        assert "threshold" in params
        assert not any(
            "select" in n or "objective" in n for n in params
        ), "evaluate_frozen must not be able to choose a threshold"

    def test_frozen_threshold_survives_changed_data(self, separable):
        """A frozen point is a number, not a recipe.

        Selecting on one population and evaluating on another is the whole point,
        so the evaluation must consume the threshold as data. Re-running selection
        against different arrays has to move the threshold for this test to fail --
        and if it did, every reported operating point would silently be tuned on
        the set it is reported against.
        """
        y_val, s_val = separable
        points = select_operating_points(y_val, s_val)
        frozen = [p["threshold"] for p in points]

        rng = np.random.default_rng(1)
        other_y = rng.integers(0, 2, 500).astype(np.int8)
        other_s = rng.random(500)
        # Re-selecting on the new data gives different thresholds ...
        assert [p["threshold"] for p in select_operating_points(other_y, other_s)] != frozen

        # ... but evaluating at the frozen ones is unaffected by anything else.
        before = evaluate_frozen(other_y, other_s, frozen[0], np.arange(500))
        _ = evaluate_frozen(other_y, rng.random(500), frozen[1], np.arange(500))
        assert evaluate_frozen(other_y, other_s, frozen[0], np.arange(500)) == before

    def test_objectives_cannot_reach_outside_validation(self):
        """The objectives read module-level validation arrays and nothing else.

        Checked against the compiled code object rather than the source, because
        the source includes the docstring -- and a docstring that explains that
        test and challenge are excluded necessarily mentions them. A closure over
        the objective's *own* tuning parameter is fine; a closure over a held-out
        array is the failure this guards against.
        """
        allowed_globals = {
            "_Y", "_P", "binary_metrics", "recall", "false_positive_rate",
            "false_negative_rate",
        }
        allowed_freevars = {"parameter", "cost_fn", "cost_fp"}
        for kind, parameter in (
            ("youden", None), ("cost_ratio", 10.0), ("max_fpr", 0.02),
            ("min_recall", 0.99),
        ):
            objective, _ = make_objective(kind, parameter)
            code = objective.__code__
            stray = set(code.co_names) - allowed_globals
            assert not stray, f"{kind}: objective references {sorted(stray)}"
            stray_free = set(code.co_freevars) - allowed_freevars
            assert not stray_free, (
                f"{kind}: objective closes over {sorted(stray_free)}, which must be "
                "its own tuning parameter and not a data array"
            )

    def test_global_handles_are_not_shared_between_runs(self, separable):
        """A second run must not be scored against the first run's arrays."""
        first = select_operating_points(*separable)
        y2 = np.tile(np.array([0, 1], dtype=np.int8), 500)
        s2 = np.linspace(0.0, 1.0, 1000)
        second = select_operating_points(y2, s2)
        assert ta._Y is y2 and ta._P is s2
        assert first != second


# ---------------------------------------------------------------------------
# 2. Each objective is honoured on the data it was chosen from
# ---------------------------------------------------------------------------


class TestObjectivesAreHonoured:
    def test_max_fpr_constraint_is_respected_on_validation(self, separable):
        points = {p["family"]: p for p in select_operating_points(*separable)}
        for name, limit in (("max_fpr:0.01", 0.01), ("max_fpr:0.02", 0.02),
                            ("max_fpr:0.05", 0.05)):
            assert points[name]["validation"]["false_positive_rate"] <= limit + 1e-12, name

    def test_min_recall_constraint_is_respected_on_validation(self, separable):
        y, s = separable
        points = {p["family"]: p for p in select_operating_points(y, s)}
        for name, floor in (("min_recall:0.99", 0.99), ("min_recall:0.995", 0.995)):
            assert points[name]["validation"]["recall"] >= floor - 1e-12, name

    def test_higher_cost_ratio_lowers_the_threshold(self, separable):
        """Crying wolf harder must buy recall and cost specificity -- monotonically."""
        y, s = separable
        points = {p["family"]: p for p in select_operating_points(y, s)}
        order = ["cost_ratio:1", "cost_ratio:10", "cost_ratio:50"]
        thresholds = [points[n]["threshold"] for n in order]
        assert thresholds == sorted(thresholds, reverse=True), thresholds

        recalls = [points[n]["validation"]["recall"] for n in order]
        fprs = [points[n]["validation"]["false_positive_rate"] for n in order]
        assert recalls == sorted(recalls), recalls
        assert fprs == sorted(fprs), fprs

    def test_youden_matches_brute_force_on_validation(self, separable):
        """The optimiser must find the argmax, not merely a good-looking point."""
        from malguard.ml.training.binary_metrics import binary_metrics

        y, s = separable
        youden = {p["family"]: p for p in select_operating_points(y, s)}["youden"]
        grid = np.linspace(0.0, 1.0, 501)
        best = max(
            grid,
            key=lambda t: (
                binary_metrics(y, s, threshold=float(t)).recall
                - binary_metrics(y, s, threshold=float(t)).false_positive_rate
            ),
        )
        chosen = youden["threshold"]
        at_chosen = (
            binary_metrics(y, s, threshold=chosen).recall
            - binary_metrics(y, s, threshold=chosen).false_positive_rate
        )
        at_best = (
            binary_metrics(y, s, threshold=float(best)).recall
            - binary_metrics(y, s, threshold=float(best)).false_positive_rate
        )
        assert at_chosen >= at_best - 1e-9

    def test_every_family_is_present_and_documented(self, separable):
        points = select_operating_points(*separable)
        names = {p["family"] for p in points}
        assert names == {
            "library_default", "youden", "cost_ratio:1", "cost_ratio:10", "cost_ratio:50",
            "max_fpr:0.01", "max_fpr:0.02", "max_fpr:0.05", "min_recall:0.99",
            "min_recall:0.995",
        }
        assert all(p["objective"] for p in points)

    def test_library_default_is_not_tuned(self, separable):
        points = {p["family"]: p for p in select_operating_points(*separable)}
        assert points["library_default"]["threshold"] == 0.5
        assert "not tuned" in points["library_default"]["objective"]

    def test_unknown_objective_is_rejected(self):
        with pytest.raises(ValueError, match="unknown objective"):
            make_objective("pick_the_best_one", None)


# ---------------------------------------------------------------------------
# 3. Absent denominators are reported absent
# ---------------------------------------------------------------------------


class TestSliceMetricsReportMissingDenominators:
    def test_all_malicious_slice_has_undefined_fpr_not_zero(self):
        """The challenge set's defining property.

        Reporting FPR = 0.0 for a set with no benign rows would put a real number
        where there is none, and a reader comparing 0.0 against another model's
        0.02 would conclude this model is twenty times more precise.
        """
        y = np.ones(50, dtype=np.int8)
        s = np.linspace(0.0, 1.0, 50)
        m = _slice_metrics(y, s, threshold=0.5, ids=np.arange(50))
        assert m["fpr_applicable"] is False
        assert np.isnan(float(m["false_positive_rate"]))
        assert "undefined" in m["false_positive_rate_note"]
        assert m["auc_applicable"] is False
        assert np.isnan(float(m["roc_auc"]))

    def test_all_benign_slice_has_undefined_fnr_and_recall(self):
        y = np.zeros(30, dtype=np.int8)
        s = np.linspace(0.0, 1.0, 30)
        m = _slice_metrics(y, s, threshold=0.5, ids=np.arange(30))
        assert m["fpr_applicable"] is True
        assert np.isnan(float(m["false_negative_rate"]))
        assert np.isnan(float(m["recall"]))
        assert m["auc_applicable"] is False

    def test_mixed_slice_has_both_applicable(self):
        y = np.array([0, 0, 1, 1], dtype=np.int8)
        s = np.array([0.1, 0.9, 0.2, 0.8])
        m = _slice_metrics(y, s, threshold=0.5, ids=np.arange(4))
        assert m["fpr_applicable"] and m["auc_applicable"]
        assert not np.isnan(float(m["false_positive_rate"]))

    def test_distinct_samples_is_reported_separately_from_rows(self):
        """Duplicate rows inflate a row count; the distinct count is the real n."""
        y = np.array([1, 1, 1, 1], dtype=np.int8)
        s = np.array([0.9, 0.9, 0.9, 0.1])
        m = _slice_metrics(y, s, threshold=0.5, ids=np.array([7, 7, 7, 8]))
        assert m["n_rows"] == 4
        assert m["n_distinct_samples"] == 2

    def test_confusion_matrix_sums_to_the_row_count(self):
        rng = np.random.default_rng(3)
        y = rng.integers(0, 2, 200).astype(np.int8)
        s = rng.random(200)
        cm = _slice_metrics(y, s, threshold=0.4, ids=np.arange(200))["confusion_matrix"]
        assert sum(cm.values()) == 200
        assert cm["tp"] + cm["fn"] == int((y == 1).sum())
        assert cm["fp"] + cm["tn"] == int((y == 0).sum())

    def test_empty_slice_does_not_raise(self):
        m = _slice_metrics(np.empty(0, np.int8), np.empty(0), threshold=0.5,
                           ids=np.empty(0))
        assert m["n_rows"] == 0
        assert m["fpr_applicable"] is False


# ---------------------------------------------------------------------------
# 4. Challenge grouping is feature-derived
# ---------------------------------------------------------------------------


class TestSubtypeGroupingIsFeatureDerived:
    @staticmethod
    def _matrix(rows: list[tuple[float, float]]) -> tuple[np.ndarray, list[str]]:
        names = [MACHINE_FEATURE, CLR_HEADER_FEATURE, "size_of_image"]
        X = np.array([[m, clr, 1.0] for m, clr in rows], dtype=np.float64)
        return X, names

    def test_rows_group_by_extracted_metadata(self):
        X, names = self._matrix([
            (AMD64, 72.0),    # dotnet
            (AMD64, 0.0),     # win64
            (I386, 0.0),      # win32
            (ARM64, 0.0),     # win64
        ])
        labels = detect_subtypes(X, names, np.arange(4))
        assert labels.tolist() == [b"dotnet", b"win64", b"win32", b"win64"]

    def test_clr_header_beats_machine_width(self):
        """AnyCPU .NET is AMD64; CLR presence is what makes it .NET."""
        X, names = self._matrix([(AMD64, 208.0), (AMD64, 72.0)])
        assert detect_subtypes(X, names, np.arange(2)).tolist() == [b"dotnet", b"dotnet"]

    def test_unrecognised_machine_becomes_unknown(self):
        X, names = self._matrix([(12345.0, 0.0), (99999.0, 0.0)])
        assert detect_subtypes(X, names, np.arange(2)).tolist() == [b"unknown", b"unknown"]

    @pytest.mark.parametrize("machine", [np.nan, np.inf, -1.0, 0.0])
    def test_degenerate_machine_values_do_not_crash_or_claim_a_subtype(
        self, machine: float
    ):
        """Malformed input yields ``unknown``, never an exception and never a guess."""
        X, names = self._matrix([(machine, 0.0)])
        labels = detect_subtypes(X, names, np.arange(1))
        assert labels.tolist() == [b"unknown"]

    def test_row_selection_is_respected(self):
        X, names = self._matrix([(AMD64, 0.0), (I386, 0.0), (AMD64, 72.0)])
        assert detect_subtypes(X, names, np.array([2, 0])).tolist() == [b"dotnet", b"win64"]

    def test_missing_column_is_refused_rather_than_guessed(self):
        X = np.zeros((2, 2))
        with pytest.raises(SystemExit, match=MACHINE_FEATURE):
            detect_subtypes(X, ["a", "b"], np.arange(2))

    def test_grouping_is_deterministic_and_row_order_preserving(self):
        rng = np.random.default_rng(11)
        rows = [(float(rng.choice([I386, AMD64, ARM64])), 0.0) for _ in range(50)]
        X, names = self._matrix(rows)
        idx = rng.permutation(50)
        a = detect_subtypes(X, names, idx)
        b = detect_subtypes(X, names, idx)
        assert a.tolist() == b.tolist()
        assert a.size == idx.size

    def test_every_detected_label_is_a_known_subtype_or_unknown(self):
        rng = np.random.default_rng(5)
        rows = [
            (float(rng.choice([I386, AMD64, ARM64, 9999])), float(rng.choice([0.0, 72.0])))
            for _ in range(40)
        ]
        X, names = self._matrix(rows)
        labels = set(detect_subtypes(X, names, np.arange(40)).tolist())
        assert labels <= {s.value.encode() for s in PESubtype}


# ---------------------------------------------------------------------------
# 5. Static analysis is untouched by ML capability
# ---------------------------------------------------------------------------


class TestStaticAnalysisSurvivesMLAbstention:
    def test_static_analysis_of_a_pe_produces_no_ml_result(self, sample_pe_bytes, tmp_path):
        """``BaseAnalyzer.analyze`` is static-only by construction.

        This is the guarantee that makes ML abstention harmless: a file the ML
        router refuses still gets its full static record.
        """
        from malguard.analyzers.pe.analyzer import PEAnalyzer

        path = tmp_path / "sample.exe"
        path.write_bytes(sample_pe_bytes)
        result = PEAnalyzer().analyze(path)

        assert result.ml_result is None
        assert result.features and len(result.features) > 0
        assert result.risk_result is not None
        assert result.explanation is not None

    def test_ml_abstention_does_not_make_the_file_look_benign(self, sample_pe_bytes, tmp_path):
        from malguard.analyzers.pe.analyzer import PEAnalyzer

        path = tmp_path / "sample.exe"
        path.write_bytes(sample_pe_bytes)
        result = PEAnalyzer().analyze(path)
        assert result.is_malicious is None, (
            "no ML verdict exists, so the record must not assert one either way"
        )

    def test_router_abstains_on_the_same_file_without_erasing_features(
        self, sample_pe_bytes, tmp_path
    ):
        from malguard.analyzers.pe.analyzer import PEAnalyzer
        from malguard.ml.capability import EvaluationProvenance, ModelCapability
        from malguard.ml.pe_routing import RoutingOutcome, route_pe

        path = tmp_path / "sample.exe"
        path.write_bytes(sample_pe_bytes)
        features = PEAnalyzer().extract_features(path)
        before = dict(features)

        cap = ModelCapability.for_pe_model(
            supported_subtypes=["dotnet"], training_datasets=("unit-test",),
            evaluation_subtypes=["dotnet"],
            evaluation_provenance=EvaluationProvenance(evidence_class="A"),
        )
        decision = route_pe(features, [("dotnet-only", cap)])

        # Whatever the router says, the static record is intact and unchanged.
        assert decision.may_predict is False
        assert decision.outcome in {
            RoutingOutcome.UNSUPPORTED_SUBTYPE, RoutingOutcome.INCONCLUSIVE_SUBTYPE
        }
        assert features == before
        assert len(features) > 0