"""Focused tests for the APK expansion sprint's own logic (APK Sprint sections 12-14, 20, 24).

Everything here runs on synthetic fixtures: no dataset is read, no model is
fitted, so the file stays fast enough to run on every change.

What is pinned, and why each claim could otherwise be silently false:

* **Row accounting closes.** ``rows_before == after + duplicates + label
  conflicts + invalid``. Without the identity, a dedup figure quietly grows to
  absorb findings that mean three different things about data quality, and the
  run publishes a row count nobody can source.
* **Candidate ranking follows the documented metric and tie-break.** Selection
  is claimed to be "on validation"; a ranking that ignored the stated
  tie-break, or that read anything but the validation numbers, would make that
  claim unverifiable.
* **Metric deltas are direction-aware.** A lower false positive rate is the
  *better* outcome, so a sign-only table would label the worse model favourable
  and a reader would have to know each metric's direction to catch it.
* **The sidecar cannot be written as active.** ``is_active`` is a fact about
  what this sprint is allowed to do, not a parameter; a caller asking for an
  active candidate must fail rather than succeed.
* **The split refuses test-as-decision-input.** Structural, not procedural:
  reaching for the test rows with a selecting purpose raises instead of
  returning rows, and the permitted access is written to the ledger.
* **The temporal split is a pure function of the week ids**, disjoint, strictly
  ordered, and refused outright when the cut would leave nothing to train on --
  a "temporal" cut that overlaps would leak the future into training while
  still reporting itself as temporal.

The candidate grid size (at most three configurations), the sidecar's required
declarations and the artifact payload shape are pinned alongside them.
"""

from __future__ import annotations

import inspect

import numpy as np
import pytest

from malguard.ml.training.selection import (
    SplitBundle,
    TestPurpose,
    TestSetContaminationError,
    assert_temporal_ordering,
    make_temporal_split,
)
from scripts.ml.train_apk_candidate import (
    APK_CANDIDATES,
    APK_GRID_NAMES,
    SELECTION_METRIC,
    SELECTION_TIE_BREAK,
    build_sidecar,
    metric_deltas,
    rank_candidates,
    reconcile_rows,
)

# ------------------------------------------------------------------ fixtures


def audit_fixture(**overrides: object):
    """A preparation audit whose rows close exactly: 480 + 500 + 20 + 0."""
    from malguard.ml.training.preparation import PreparationAudit

    base: dict[str, object] = {
        "physical_rows": 1000,
        "rows_after_dedup": 480,
        "duplicated_rows_removed": 500,
        "label_conflict_rows": 20,
        "invalid_rows": 0,
    }
    base.update(overrides)
    return PreparationAudit(**base)  # type: ignore[arg-type]


def payload_fixture(**overrides: object) -> dict[str, object]:
    """The minimum an artifact payload must carry before it may be described."""
    payload: dict[str, object] = {
        "model_type": "xgboost",
        "params": {"n_estimators": 400, "max_depth": 6, "learning_rate": 0.3},
        "feature_names": [f"f{i}" for i in range(231)],
        "schema_id": "9e8169dd826762ec",
        "schema_version": "1.0.0",
        "threshold": 0.42,
        "threshold_objective": "youden_j",
        "validation_metrics": {"mcc": 0.71, "roc_auc": 0.95},
        "test_metrics": {"mcc": 0.73, "roc_auc": 0.96},
        "provenance": {
            "dataset_digest": "abc123",
            "random_seed": 20261006,
            "trained_at": "2026-10-06T00:00:00+00:00",
            "dataset_name": "EMBER2024 APK",
            "split_fingerprint": "d60b00b2d670f8adba01752f3d485551",
        },
    }
    payload.update(overrides)
    return payload


def bundle_fixture() -> SplitBundle:
    """A four-way split over 40 positional rows, all disjoint."""
    return SplitBundle(
        train=np.arange(0, 20, dtype=np.int64),
        validation=np.arange(20, 30, dtype=np.int64),
        test=np.arange(30, 40, dtype=np.int64),
        challenge=np.array([], dtype=np.int64),
        description="synthetic",
    )


# ------------------------------------------------------- row accounting (sec 12)


def test_row_accounting_closes_for_a_clean_corpus() -> None:
    block = reconcile_rows(audit_fixture())
    assert block["reconciles"] is True
    assert block["rows_accounted_for"] == block["rows_before_deduplication"] == 1000


def test_row_accounting_exposes_a_leak_in_the_dedup_figure() -> None:
    """A dedup count that does not close must be refused, not rounded off.

    This is the shape of the M9-LEAK-001 defect: a corpus reported as
    "256,000 rows" when 512,000 were read. The reconciliation has to fail
    loudly so the run stops instead of publishing a number nobody can source.
    """
    block = reconcile_rows(audit_fixture(rows_after_dedup=600))
    assert block["reconciles"] is False
    assert block["rows_accounted_for"] == 1120


def test_rank_candidates_orders_by_mcc_then_tie_breaks_on_auc() -> None:
    rows = [
        {"name": "low", "validation_mcc": 0.70, "validation_roc_auc": 0.99},
        {"name": "high", "validation_mcc": 0.90, "validation_roc_auc": 0.90},
        {"name": "tied_low_auc", "validation_mcc": 0.70, "validation_roc_auc": 0.95},
    ]
    assert [r["name"] for r in rank_candidates(rows)] == ["high", "low", "tied_low_auc"]
    assert SELECTION_METRIC.startswith("validation")
    assert SELECTION_TIE_BREAK == "validation ROC AUC"


def test_candidate_grid_is_a_small_documented_comparison() -> None:
    """Max 2-3 configurations, drawn from the shared grid, never a sweep."""
    assert 1 <= len(APK_CANDIDATES) <= 3
    assert tuple(str(c["name"]) for c in APK_CANDIDATES) == APK_GRID_NAMES
    assert len({c["model_type"] for c in APK_CANDIDATES}) >= 1


# ------------------------------------------------------------ metric deltas (sec 17)


def test_metric_deltas_are_direction_aware_not_sign_aware() -> None:
    candidate = {"roc_auc": 0.97, "false_positive_rate": 0.04, "mcc": 0.80}
    incumbent = {"roc_auc": 0.95, "false_positive_rate": 0.03, "mcc": 0.80}
    deltas = metric_deltas(candidate, incumbent)

    assert deltas["roc_auc"]["delta"] == pytest.approx(0.02)
    assert deltas["roc_auc"]["favourable"] is True

    # a *higher* false positive rate is the worse outcome: same positive sign,
    # opposite verdict
    assert deltas["false_positive_rate"]["delta"] == pytest.approx(0.01)
    assert deltas["false_positive_rate"]["favourable"] is False

    # a tie is not an improvement
    assert deltas["mcc"]["delta"] == pytest.approx(0.0)
    assert deltas["mcc"]["favourable"] is False


def test_sidecar_is_not_able_to_be_written_as_active() -> None:
    """``is_active`` is a restriction on this sprint, so it is not a parameter.

    A keyword would make "the candidate was accidentally activated" a matter of
    call-site discipline. There is no keyword, so it cannot happen here.
    """
    assert "is_active" not in inspect.signature(build_sidecar).parameters
    sidecar = build_sidecar(payload_fixture(is_active=True, activated=True))
    assert sidecar["is_active"] is False
    assert sidecar["activation"]["eligible"] is False
    assert sidecar["activation"]["auto_activate"] is False
    assert sidecar["activation"]["is_active"] is False


def test_sidecar_carries_every_required_declaration() -> None:
    sidecar = build_sidecar(payload_fixture())

    assert sidecar["name"] == "apk_candidate"
    assert sidecar["version"] == "0.1.0"
    assert sidecar["model_params"]["max_depth"] == 6
    assert sidecar["split_fingerprint"] == "d60b00b2d670f8adba01752f3d485551"
    assert sidecar["supported_format"] == "apk"
    assert sidecar["target_analyzer"] == "apk"
    assert sidecar["capability"] == "apk_malware_classification"
    assert sidecar["status"] == "experimental_candidate"

    provenance = sidecar["provenance"]
    assert sidecar["schema_id"] == "9e8169dd826762ec"
    assert sidecar["schema_version"] == "1.0.0"
    assert provenance["dataset_digest"] == "abc123"
    assert provenance["random_seed"] == 20261006
    assert provenance["trained_at"]
    assert sidecar["threshold"] == 0.42
    assert sidecar["threshold_objective"] == "youden_j"
    assert sidecar["threshold_selected_on"] == "validation"
    assert sidecar["validation_metrics"] == {"mcc": 0.71, "roc_auc": 0.95}
    assert sidecar["test_metrics"] == {"mcc": 0.73, "roc_auc": 0.96}

    assert len(sidecar["feature_names"]) == sidecar["feature_count"] == 231


# ------------------------------------------------------------ leakage guard (sec 14)


def test_test_rows_require_a_non_selecting_purpose_and_are_recorded() -> None:
    bundle = bundle_fixture()
    with pytest.raises(TestSetContaminationError):
        bundle.test_rows(
            purpose=TestPurpose.FINAL_EVALUATION, decision="threshold_selection"
        )
    assert bundle.ledger.test_accesses == []

    rows = bundle.test_rows(
        purpose=TestPurpose.FINAL_EVALUATION,
        decision="final_evaluation",
        detail="one read, both models",
    )
    assert list(rows) == list(range(30, 40))
    assert len(bundle.ledger.test_accesses) == 1


def test_temporal_split_is_ordered_disjoint_and_reproducible() -> None:
    """A time cut that overlaps would leak the future while still saying so."""
    week_ids = np.repeat(np.arange(1, 53), 10).astype(np.int64)
    rows = np.arange(week_ids.size, dtype=np.int64)

    train_a, val_a, report = make_temporal_split(
        rows, week_ids, validation_fraction=0.15
    )
    train_b, val_b, _ = make_temporal_split(
        rows, week_ids, validation_fraction=0.15
    )

    assert report["strategy"] == "temporal"
    assert np.array_equal(train_a, train_b)
    assert np.array_equal(val_a, val_b)
    assert set(train_a).isdisjoint(val_a)
    assert set(train_a) | set(val_a) == set(rows)
    assert_temporal_ordering(train_a, val_a, week_ids)
    # the whole point: every training week is strictly earlier
    assert int(week_ids[train_a].max()) < int(week_ids[val_a].min())


def test_temporal_split_refuses_a_cut_that_would_empty_the_training_side() -> None:
    """A "split" with zero training weeks is a bug wearing a temporal label.

    With a single observed week, ``max(1, round(1 * 0.5))`` selects that one
    week for validation and leaves none for training -- while the report would
    still say ``strategy: temporal``. Refusing is the only honest answer, and
    what this pins is the refusal: a later change that silently clamped the
    fraction would reintroduce an unusable split under a correct-sounding label.
    """
    single_week = np.array([1, 1, 1, 1], dtype=np.int64)
    rows = np.arange(4, dtype=np.int64)

    with pytest.raises(ValueError, match="0 for train"):
        make_temporal_split(rows, single_week, validation_fraction=0.5)

    # the same rule under a legal fraction still partitions every row exactly
    # once, and never puts a later week in the training side
    weeks = np.repeat(np.arange(10, 14), 3).astype(np.int64)
    rows = np.arange(weeks.size, dtype=np.int64)
    train, validation, report = make_temporal_split(
        rows, weeks, validation_fraction=0.25
    )
    assert report["strategy"] == "temporal"
    assert set(train).isdisjoint(validation)
    assert set(train) | set(validation) == set(rows)
    assert int(weeks[train].max()) < int(weeks[validation].min())


# ----------------------------------------------------------------- path helpers


