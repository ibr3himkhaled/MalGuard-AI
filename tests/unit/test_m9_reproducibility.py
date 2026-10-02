"""M9 unit tests: split integrity, evaluation contract, reproducibility contract.

These pin the behaviour that M9 discovered, using miniature fixtures so they
run in CI without the 10 GB corpus. The finding they encode at corpus scale -
that every EMBER2024 row appears exactly twice - is verified against the real
data in ``tests/integration/test_m9_split_integrity.py``.
"""

from __future__ import annotations

import json

import numpy as np
import pytest

from malguard.ml.evaluation import (
    EvalReport,
    UndefinedMetric,
    compare_to_recorded,
    compute_metrics,
)
from malguard.ml.reproducibility import (
    ContractError,
    LabelMapping,
    PreprocessingConfig,
    SplitIdentity,
    TrainingConfig,
    canonical_json,
    digest_of,
)
from malguard.ml.splits import (
    LeakageError,
    audit_splits,
    sample_digest,
    selection_is_clean,
    stratified_split_indices,
)


def _rec(label: int, **extra: object) -> dict[str, object]:
    return {"label": label, "a": 1.0, "b": "x", **extra}


# --------------------------------------------------------------- identity

class TestSampleDigest:
    def test_label_is_excluded(self):
        """A flipped label must not change identity, or conflicts hide."""
        assert sample_digest(_rec(0)) == sample_digest(_rec(1))

    def test_features_are_included(self):
        assert sample_digest(_rec(0, a=2.0)) != sample_digest(_rec(0, a=3.0))

    def test_key_order_does_not_matter(self):
        assert sample_digest({"a": 1, "b": 2}) == sample_digest({"b": 2, "a": 1})

    def test_digest_is_stable_across_calls(self):
        assert sample_digest(_rec(1)) == sample_digest(_rec(1))


# --------------------------------------------------------------- splitting

class TestStratifiedSplit:
    def test_is_a_partition(self):
        y = [0, 1] * 100
        parts = stratified_split_indices(y, fractions={"train": 0.8, "test": 0.2},
                                        seed=42)
        allidx = np.concatenate(list(parts.values()))
        assert len(np.unique(allidx)) == len(y)

    def test_is_deterministic_for_a_seed(self):
        y = [0, 1] * 100
        a = stratified_split_indices(y, fractions={"train": 0.8, "test": 0.2},
                                     seed=42)
        b = stratified_split_indices(y, fractions={"train": 0.8, "test": 0.2},
                                     seed=42)
        for k in a:
            assert np.array_equal(a[k], b[k])

    def test_seed_changes_the_assignment(self):
        y = [0, 1] * 100
        a = stratified_split_indices(y, fractions={"train": 0.8, "test": 0.2},
                                     seed=1)
        b = stratified_split_indices(y, fractions={"train": 0.8, "test": 0.2},
                                     seed=2)
        assert not np.array_equal(a["test"], b["test"])

    def test_preserves_class_ratio(self):
        y = [0] * 90 + [1] * 10
        parts = stratified_split_indices(y, fractions={"train": 0.8, "test": 0.2},
                                         seed=7)
        yv = np.asarray(y)
        for name in ("train", "test"):
            frac = yv[parts[name]].mean()
            assert abs(frac - 0.1) < 0.02

    def test_rejects_fractions_that_do_not_sum_to_one(self):
        with pytest.raises(LeakageError):
            stratified_split_indices([0, 1], fractions={"a": 0.5, "b": 0.2},
                                     seed=1)

    def test_three_way_split_is_a_partition(self):
        y = [0, 1] * 50
        parts = stratified_split_indices(
            y, fractions={"train": 0.6, "val": 0.2, "test": 0.2}, seed=3)
        allidx = np.concatenate(list(parts.values()))
        assert len(np.unique(allidx)) == len(y)


# ------------------------------------------------------------------- audit

class TestAuditSplits:
    def test_clean_splits_pass(self):
        a = audit_splits({"train": [_rec(0, i=i) for i in range(10)],
                          "test": [_rec(1, i=i) for i in range(10, 20)]})
        assert a.passed
        assert a.duplicate_pairs == []

    def test_detects_cross_split_duplicate(self):
        shared = _rec(1, i=0)
        a = audit_splits({"train": [shared], "test": [shared]})
        assert not a.passed
        assert a.duplicate_pairs[0][2] == 1

    def test_detects_within_split_duplicate(self):
        a = audit_splits({"train": [_rec(1, i=0)] * 3})
        assert a.within_split_duplicates["train"] == 2
        assert not a.passed

    def test_same_sample_different_label_is_a_conflict(self):
        a = audit_splits({"train": [_rec(0, i=0)], "test": [_rec(1, i=0)]})
        assert a.label_conflicts
        assert a.label_conflicts[0]["digest"]

    def test_allow_duplicate_reports_but_does_not_fail(self):
        shared = _rec(1, i=0)
        a = audit_splits({"train": [shared], "test": [shared]},
                         allow_duplicate_samples=True)
        assert a.duplicate_pairs  # still measured
        assert "no sample appears in more than one split" not in [
            c["check"] for c in a.checks]

    def test_detects_shared_source_file(self):
        a = audit_splits(
            {"train": [_rec(0, i=0)], "test": [_rec(1, i=1)]},
            file_paths={"train": ["a.jsonl"], "test": ["a.jsonl"]},
        )
        assert a.file_overlap == [("train", "test", "a.jsonl")]
        assert not a.passed

    def test_serialises_to_json(self):
        a = audit_splits({"train": [_rec(0, i=0)], "test": [_rec(1, i=1)]})
        assert json.loads(json.dumps(a.to_dict()))["passed"] is True


class TestSelectionLeakage:
    @pytest.mark.parametrize("name", ["test", "TEST", " test_split ", "testset",
                                      "holdout_test"])
    def test_detects_test_selection(self, name):
        assert selection_is_clean(name) is False

    @pytest.mark.parametrize("name", ["train", "val", "validation", "cv_fold_0"])
    def test_allows_non_test_selection(self, name):
        assert selection_is_clean(name) is True

    def test_unrecorded_is_not_clean(self):
        """Absence of a record is not evidence of a clean run."""
        assert selection_is_clean(None) is False


# ----------------------------------------------------------------- metrics

class TestComputeMetrics:
    def test_perfect_prediction(self):
        m, cm, _ = compute_metrics([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9])
        assert m["accuracy"] == 1.0
        assert m["f1"] == 1.0
        assert m["tp"] == 2 and m["tn"] == 2 and m["fp"] == 0 and m["fn"] == 0

    def test_confusion_matrix_orientation(self):
        m, cm, _ = compute_metrics([0, 0, 1, 1], [0.9, 0.1, 0.2, 0.8])
        assert cm["matrix"] == [[1, 1], [1, 1]]
        assert (cm["matrix"][0][0], cm["matrix"][0][1]) == (1, 1)

    def test_auc_undefined_with_one_class(self):
        m, _, undefined = compute_metrics([1, 1, 1], [0.2, 0.5, 0.9])
        assert isinstance(m["auc_roc"], UndefinedMetric)
        assert "auc_roc" in undefined
        assert "one class" in undefined["auc_roc"]

    def test_mcc_undefined_with_one_class(self):
        m, _, undefined = compute_metrics([0, 0, 0], [0.1, 0.2, 0.3])
        assert isinstance(m["mcc"], UndefinedMetric)
        assert "mcc" in undefined

    def test_no_predicted_positives_gives_null_not_zero(self):
        """The M8 failure mode: zero_division=0 makes this read as 0.0."""
        m, _, undefined = compute_metrics([0, 1, 1], [0.1, 0.2, 0.3])
        assert isinstance(m["precision"], UndefinedMetric)
        assert isinstance(m["f1"], UndefinedMetric)
        assert "precision is undefined" in undefined["precision"]

    def test_rates_are_consistent_with_the_matrix(self):
        # y=[0,0,0,1] proba=[0.9,0.1,0.2,0.8] -> pred=[1,0,0,1]
        # tp=1 tn=2 fp=1 fn=0
        m, _, _ = compute_metrics([0, 0, 0, 1], [0.9, 0.1, 0.2, 0.8])
        assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (1, 1, 2, 0)
        assert m["false_positive_rate"] == pytest.approx(1 / 3)
        assert m["true_negative_rate"] == pytest.approx(2 / 3)
        assert m["false_negative_rate"] == pytest.approx(0.0)
        assert m["true_positive_rate"] == pytest.approx(1.0)

    def test_rates_are_complementary(self):
        """TPR+FNR and TNR+FPR must each be exactly 1, or a rate is mislabelled."""
        rng = np.random.default_rng(11)
        for _ in range(25):
            n = int(rng.integers(20, 200))
            y = rng.integers(0, 2, n).tolist()
            if len(set(y)) < 2:
                continue
            p = rng.random(n).tolist()
            m, _, undefined = compute_metrics(y, p)
            if not undefined:
                assert m["true_positive_rate"] + m["false_negative_rate"] == \
                    pytest.approx(1.0)
                assert m["true_negative_rate"] + m["false_positive_rate"] == \
                    pytest.approx(1.0)

    def test_threshold_is_honoured(self):
        m, _, _ = compute_metrics([0, 1], [0.4, 0.6], threshold=0.5)
        assert m["tp"] == 1 and m["fn"] == 0
        m2, _, _ = compute_metrics([0, 1], [0.4, 0.6], threshold=0.7)
        assert m2["tp"] == 0 and m2["fn"] == 1

    def test_cells_sum_to_n(self):
        m, _, _ = compute_metrics([0, 1, 1, 0, 1], [0.1, 0.9, 0.3, 0.7, 0.8])
        assert m["tp"] + m["fp"] + m["tn"] + m["fn"] == m["n"] == 5


# --------------------------------------------------------------- comparison

def _report(**metrics: object) -> EvalReport:
    return EvalReport(
        model_name="m", model_version="1.0", model_artifact_sha256="a" * 64,
        feature_schema_id="s", n_features=231, split_name="s",
        metrics=dict(metrics),
    )


class TestCompareToRecorded:
    def test_exact_match(self):
        r = _report(accuracy=0.9)
        c = compare_to_recorded(r, {"accuracy": 0.9})
        assert c["all_within_tolerance"]
        assert c["matched"] == 1

    def test_mismatch_is_reported(self):
        c = compare_to_recorded(_report(accuracy=0.9), {"accuracy": 0.5})
        assert not c["all_within_tolerance"]
        assert c["mismatched"][0]["delta"] == pytest.approx(0.4)

    def test_counts_use_zero_tolerance(self):
        c = compare_to_recorded(_report(n=10), {"n": 11})
        assert c["mismatched"][0]["tolerance"] == 0.0

    def test_undefined_locally_is_not_a_pass(self):
        c = compare_to_recorded(_report(auc_roc=UndefinedMetric("x")),
                                {"auc_roc": 0.99})
        assert c["undefined_locally"]
        assert c["undefined_locally"][0]["reproduced"] is None

    def test_rate_tolerance_override(self):
        c = compare_to_recorded(_report(accuracy=0.9001), {"accuracy": 0.9},
                                rate_tolerance=1e-3)
        assert c["all_within_tolerance"]

    def test_tolerances_are_reported(self):
        c = compare_to_recorded(_report(accuracy=0.9), {"accuracy": 0.9})
        assert c["tolerances"]["accuracy"] == 1e-6
        assert c["tolerances"]["n"] == 0.0


# ---------------------------------------------------------- reproducibility

class TestCanonicalDigest:
    def test_key_order_independent(self):
        assert digest_of({"a": 1, "b": 2}) == digest_of({"b": 2, "a": 1})

    def test_value_change_changes_digest(self):
        assert digest_of({"a": 1}) != digest_of({"a": 2})

    def test_canonical_json_has_no_incidental_whitespace(self):
        assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'


class TestTrainingConfig:
    def test_digest_does_not_recurse(self):
        assert len(TrainingConfig(run_id="r").config_digest) == 64

    def test_digest_excludes_notes(self):
        """A comment must not change the identity of an artifact."""
        a = TrainingConfig(run_id="r")
        b = TrainingConfig(run_id="r", notes=("hello",), fully_reproducible=True)
        assert a.config_digest == b.config_digest

    def test_digest_tracks_hyperparameters(self):
        a = TrainingConfig(run_id="r", hyperparameters={"depth": 3})
        b = TrainingConfig(run_id="r", hyperparameters={"depth": 4})
        assert a.config_digest != b.config_digest

    def test_to_dict_carries_digest(self):
        assert TrainingConfig(run_id="r").to_dict()["config_digest"]

    def test_missing_facts_are_none_not_defaults(self):
        """A contract that invents random_state=42 is worse than no contract."""
        c = TrainingConfig(run_id="r")
        assert c.seed is None
        assert c.algorithm is None
        assert c.label_mapping.positive_label is None
        assert c.preprocessing.flattener == "unrecorded"

    def test_gaps_lists_missing_seed(self):
        assert any("seed" in g for g in TrainingConfig(run_id="r").gaps())

    def test_gaps_flags_test_selection(self):
        c = TrainingConfig(run_id="r", selection_split="test")
        assert any("selected on" in g for g in c.gaps())

    def test_cannot_claim_full_reproducibility_while_incomplete(self):
        with pytest.raises(ContractError, match="fully_reproducible"):
            TrainingConfig(run_id="r", fully_reproducible=True).validate()

    def test_rejects_shared_split_path(self):
        s = SplitIdentity(name="s", file_digests={"a.jsonl": "aa"})
        c = TrainingConfig(run_id="r", train_split=s, test_split=s)
        with pytest.raises(ContractError, match="share"):
            c.validate()

    def test_rejects_identical_content_under_different_names(self):
        t = SplitIdentity(name="t", file_digests={"x": "deadbeef"})
        s = SplitIdentity(name="s", file_digests={"y": "deadbeef"})
        with pytest.raises(ContractError, match="identical file"):
            TrainingConfig(run_id="r", train_split=t, test_split=s).validate()

    def test_accepts_disjoint_splits(self):
        t = SplitIdentity(name="t", file_digests={"x": "aa"}, derivation="provider_split")
        s = SplitIdentity(name="s", file_digests={"y": "bb"}, derivation="provider_split")
        TrainingConfig(run_id="r", train_split=t, test_split=s).validate()

    def test_rejects_unknown_feature_order(self):
        with pytest.raises(ContractError, match="feature_order"):
            PreprocessingConfig(flattener="f", feature_order="by_hand").validate()

    def test_rejects_identical_label_mapping(self):
        with pytest.raises(ContractError):
            LabelMapping(positive_label=1, negative_label=1).validate()
