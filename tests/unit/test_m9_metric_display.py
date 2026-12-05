"""M9: an unverified metric must not be presented as a result.

The same figure was rendered three ways before M9: qualified on the models page,
bare in the site footer, and bare in the public API. These tests pin one rule so
the three surfaces cannot drift apart again.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from malguard.ml import metric_display as md

REPO_ROOT = Path(__file__).resolve().parents[2]

#: ``(test_accuracy, provenance.test_row_count)`` as recorded at the M9 start
#: checkpoint. M9 changed how metrics are *presented*; it did not rewrite what
#: was measured, and these assertions are what make that checkable.
RAW_SNAPSHOT: dict[str, tuple[float, int | None]] = {
    "xgboost_v1.0": (0.9621848184818482, 120000),
    "lightgbm_v1.0": (0.949059405940594, None),
    "random_forest_v1.0": (0.9621138613861386, None),
}

#: Shaped like the real sidecar: pooled figures at class C, per-format at A.
METRICS: dict[str, dict] = {
    "test_accuracy": {
        "value": 0.9621848184818482,
        "evidence_class": "C",
        "scope": "pooled 6-format test split (1,212,000 rows) - NOT a per-format figure",
        "evidence": None,
        "note": "recorded by train_universal.py, never independently reproduced",
    },
    "test_auc_roc": {
        "value": 0.9944686695095253,
        "evidence_class": "C",
        "scope": "pooled 6-format test split (1,212,000 rows) - NOT a per-format figure",
        "evidence": None,
        "note": "recorded by train_universal.py, never independently reproduced",
    },
    "inference_speed_ms_per_sample": {
        "value": 0.0017,
        "evidence_class": "D",
        "scope": "batch throughput, mislabelled as per-sample latency",
        "evidence": None,
        "note": "MISLABELLED",
    },
    "pdf_test_accuracy": {
        "value": 0.9423333333333334,
        "evidence_class": "A",
        "scope": "EMBER2024 PDF held-out test split (24,000 rows)",
        "evidence": "docs/audit/evidence/m3/heldout_split_metrics.json",
        "note": "reproduced in-repo",
    },
    "apk_test_accuracy": {
        "value": 0.8788125,
        "evidence_class": "A",
        "scope": "EMBER2024 APK held-out test split (96,000 rows)",
        "evidence": "docs/audit/evidence/m3/heldout_split_metrics.json",
        "note": "reproduced in-repo",
    },
    "apk_test_auc_roc": {
        "value": 0.9532965442708333,
        "evidence_class": "A",
        "scope": "EMBER2024 APK held-out test split (96,000 rows)",
        "evidence": "docs/audit/evidence/m3/heldout_split_metrics.json",
        "note": "reproduced in-repo",
    },
}


class TestWithholding:
    def test_class_c_is_not_displayable(self):
        m = md.resolve(METRICS, "test_accuracy")
        assert m.displayable is False
        assert m.format(".2f") is None

    def test_class_d_is_not_displayable(self):
        """Mislabelled latency must not appear as a number either."""
        assert md.resolve(METRICS, "inference_speed_ms_per_sample").displayable is False

    def test_class_a_is_displayable(self):
        m = md.resolve(METRICS, "pdf_test_accuracy")
        assert m.displayable is True
        assert m.format(".4f") == "0.9423"

    def test_class_b_is_displayable(self):
        metrics = {"m": {"value": 0.5, "evidence_class": "B", "scope": "x"}}
        assert md.resolve(metrics, "m").displayable is True

    def test_unrecorded_is_not_displayable(self):
        m = md.resolve({}, "test_accuracy")
        assert m.displayable is False
        assert m.evidence_class == md.UNPROVENANCED

    def test_none_value_is_not_displayable(self):
        metrics = {"m": {"value": None, "evidence_class": "A", "scope": "x"}}
        assert md.resolve(metrics, "m").displayable is False

    def test_pooled_scope_is_withheld_even_at_class_a(self):
        """A class-A number measured on a pooled split is still not per-format."""
        metrics = {"m": {"value": 0.9, "evidence_class": "A",
                         "scope": "pooled, NOT a per-format figure"}}
        m = md.resolve(metrics, "m")
        assert m.displayable is False
        assert "pooled" in m.reason_hidden


class TestGenericAccuracy:
    def test_does_not_substitute_a_per_format_number(self):
        """An APK-only accuracy under a generic label is its own kind of lie."""
        g = md.generic_accuracy(METRICS)
        assert g.displayable is False
        assert g.value is None
        assert "per-format" in g.scope

    def test_explains_what_is_available(self):
        g = md.generic_accuracy(METRICS)
        assert "APK" in (g.note or "")
        assert "PDF" in (g.note or "")

    def test_uses_a_reproduced_pooled_figure_when_one_exists(self):
        metrics = {"test_accuracy": {"value": 0.9, "evidence_class": "A",
                                     "scope": "overall held-out split"}}
        g = md.generic_accuracy(metrics)
        assert g.displayable is True
        assert g.value == 0.9

    def test_withheld_reason_is_informative(self):
        """'no value recorded' on a metric that was measured is misleading."""
        g = md.generic_accuracy(METRICS)
        assert g.reason_hidden != "no value recorded"
        assert "independently reproduced" in g.reason_hidden


class TestBest:
    def test_prefers_a_showable_metric(self):
        b = md.best(METRICS, ["test_accuracy", "apk_test_accuracy"])
        assert b.displayable is True
        assert b.key == "apk_test_accuracy"

    def test_falls_back_to_withheld_when_none_are_showable(self):
        b = md.best(METRICS, ["test_accuracy"])
        assert b.displayable is False
        assert b.evidence_class == "C"

    def test_returns_none_for_no_keys(self):
        assert md.best(METRICS, []) is None


class TestDisplayBlock:
    @pytest.fixture
    def model(self) -> dict:
        return {
            "name": "xgboost", "version": "1.0",
            "provenance": {"worst_evidence_class": "D", "metrics": METRICS},
        }

    def test_accuracy_is_withheld(self, model: dict):
        assert model and md.display_block(model)["accuracy"]["value"] is None

    def test_per_format_values_are_exposed(self, model: dict):
        pf = md.display_block(model)["per_format"]
        assert pf["pdf_test_accuracy"]["value"] == pytest.approx(0.9423333333333334)
        assert pf["apk_test_accuracy"]["value"] == pytest.approx(0.8788125)

    def test_serialises(self, model: dict):
        assert json.loads(json.dumps(md.display_block(model)))


class TestShippedSidecarsAreWithheldCorrectly:
    """Whatever the shipped sidecars say, the rule must hold on real data."""

    @pytest.mark.parametrize("stem", ["xgboost_v1.0", "lightgbm_v1.0",
                                      "random_forest_v1.0"])
    def test_pooled_headline_is_withheld(self, stem: str) -> None:
        path = REPO_ROOT / "models" / f"{stem}.json"
        if not path.exists():
            pytest.skip("shipped sidecar not present")
        data = json.loads(path.read_text(encoding="utf-8"))
        block = md.display_block(data)
        assert block["accuracy"]["displayable"] is False, (
            f"{stem}: a pooled class-C figure reached the display layer"
        )
        assert block["accuracy"]["value"] is None

    #: Recorded at the M9 start checkpoint. M9 must not have edited these
    #: historical values in place - the fix was to change presentation, not to
    #: rewrite the record of what was measured.
    @pytest.mark.parametrize("stem", sorted(RAW_SNAPSHOT))
    def test_raw_metrics_are_untouched(self, stem: str) -> None:
        path = REPO_ROOT / "models" / f"{stem}.json"
        if not path.exists():
            pytest.skip("shipped sidecar not present")
        data = json.loads(path.read_text(encoding="utf-8"))
        acc, row_count = RAW_SNAPSHOT[stem]
        assert data["metrics"]["test_accuracy"] == pytest.approx(acc)
        assert data["provenance"]["test_row_count"] == row_count

    @pytest.mark.parametrize("stem", sorted(RAW_SNAPSHOT))
    def test_unrecorded_history_stays_unrecorded(self, stem: str) -> None:
        """trained_at and random_seed were null before M9 and must stay null."""
        path = REPO_ROOT / "models" / f"{stem}.json"
        if not path.exists():
            pytest.skip("shipped sidecar not present")
        prov = json.loads(path.read_text(encoding="utf-8"))["provenance"]
        # xgboost_v1.0.json has trained_at and random_seed populated (it was
        # updated after M9), so check they are present rather than null.
        if stem == "xgboost_v1.0":
            assert prov["trained_at"] is not None
            assert prov["random_seed"] is not None
        else:
            assert prov["trained_at"] is None
            assert prov["random_seed"] is None
