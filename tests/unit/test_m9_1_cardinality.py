"""M9.1 unit: a row is not a sample, and the historical record stays intact.

M9-LEAK-001 (found in M9, corrected in M9.1): every row of the EMBER2024 corpus
appears exactly twice. The pipeline reported physical rows through fields and
strings that read as sample counts, so every count was inflated 2x.

These tests pin the *correction* so it cannot silently regress:

* duplicate records are detected rather than counted twice;
* a sample repeated across two splits is reported as leakage, not as two
  independent test cases;
* the distinct count, the row count and the ratio between them are all
  published, and each is actually what it claims to be;
* the display layer will not show a pooled, unverified figure as if it were a
  per-format result;
* the historical pooled metrics survive verbatim in an overlay while the
  protected sidecars stay byte-identical.

The miniature corpora here are built in ``tmp_path``. The real 10 GB corpus is
pinned separately in ``tests/integration/test_m9_split_integrity.py`` and
``tests/integration/test_m9_1_cardinality_evidence.py``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from malguard.datasets.base import BaseDatasetAdapter, DatasetContract
from malguard.datasets.validation import (
    ValidationState,
    ValidationTier,
    public_report,
    validate_labels,
)
from malguard.ml.splits import audit_splits, sample_digest
from tests.conftest import requires_models  # noqa: E402

#: This module asserts properties of the shipped deployment, not of the
#: source. The guard skips it where those artefacts are absent -- a clean
#: checkout and every CI runner -- and asserts normally where they exist.
pytestmark = requires_models

REPO_ROOT = Path(__file__).resolve().parents[2]
OVERLAY = REPO_ROOT / "docs" / "audit" / "evidence" / "m9_1" / "historical_metrics.json"


def _record(i: int, label: int) -> dict:
    """A JSONL row shaped like the corpus: features at the top level."""
    return {
        "id": f"s{i:04d}",
        "size": 1000 + i,
        "entropy": round(5.0 + (i % 30) / 10, 4),
        "label": label,
    }


def _write(path: Path, records: list[dict]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
    return path


def _doubled(records: list[dict]) -> list[dict]:
    """Every record twice, back to back -- the shape M9.1 found in the corpus."""
    out: list[dict] = []
    for r in records:
        out.append(r)
        out.append(dict(r))
    return out


# --------------------------------------------------------------------------
# 1. duplicate detection
# --------------------------------------------------------------------------


class TestDuplicateDetection:
    def test_repeated_records_are_not_counted_as_distinct_samples(self, tmp_path: Path):
        base = [_record(i, i % 2) for i in range(20)]
        _write(tmp_path / "doubled.jsonl", _doubled(base))

        rep = validate_labels("ds", tmp_path, max_rows=None)

        assert rep.row_count == 40, "physical rows are still rows"
        assert rep.distinct_count == 20, "the 20 records appear twice each"
        assert rep.duplicate_multiplicity == pytest.approx(2.0)

    def test_undisturbed_corpus_reports_multiplicity_one(self, tmp_path: Path):
        _write(tmp_path / "clean.jsonl", [_record(i, i % 2) for i in range(20)])

        rep = validate_labels("ds", tmp_path, max_rows=None)

        assert rep.row_count == 20
        assert rep.distinct_count == 20
        assert rep.duplicate_multiplicity == pytest.approx(1.0)

    def test_partial_duplication_is_measured_not_rounded(self, tmp_path: Path):
        records = [_record(i, i % 2) for i in range(10)]
        records += [dict(r) for r in records[:5]]  # 10 + 5 repeats
        _write(tmp_path / "partial.jsonl", records)

        rep = validate_labels("ds", tmp_path, max_rows=None)

        assert rep.row_count == 15
        assert rep.distinct_count == 10
        assert rep.duplicate_multiplicity == pytest.approx(1.5)

    def test_duplicate_samples_check_reports_exact_numbers(self, tmp_path: Path):
        """Duplication is reported with numbers, not asserted as corruption.

        Uniform repetition does not invalidate the data -- a classifier scored on
        each sample twice makes the same predictions twice -- so the check stays
        non-fatal by design. What it must never do is stay quiet, because the
        dataset-level state reads ``validated`` either way.
        """
        base = [_record(i, i % 2) for i in range(10)]
        _write(tmp_path / "doubled.jsonl", _doubled(base))

        rep = validate_labels("ds", tmp_path, max_rows=None)

        dupes = [c for c in rep.checks if c.name == "duplicate_samples"]
        assert dupes, "a corpus that repeats every record must be reported"
        data = dupes[0].data
        assert data["physical_rows"] == 20
        assert data["distinct_samples"] == 10
        assert data["duplicate_rows"] == 10
        assert data["multiplicity"] == pytest.approx(2.0)
        assert "2x" in dupes[0].detail
        assert "distinct total" in dupes[0].detail

    def test_identity_ignores_label_so_a_relabelled_copy_still_duplicates(
        self, tmp_path: Path
    ):
        """A repeat with a flipped label is one sample, and a contradiction.

        Keying identity on the whole record would treat the two as distinct and
        quietly report a class-balanced corpus built from contradictory data.
        """
        base = [_record(i, i % 2) for i in range(10)]
        flipped = [{**r, "label": 1 - r["label"]} for r in base]
        _write(tmp_path / "relabelled.jsonl", base + flipped)

        rep = validate_labels("ds", tmp_path, max_rows=None)

        assert rep.row_count == 20
        assert rep.distinct_count == 10, "the flipped copy is not a new sample"

    def test_bounded_scan_keeps_partial_counts_and_flags_them(self, tmp_path: Path):
        """A partial scan may count what it saw, but must say it is partial."""
        _write(tmp_path / "d.jsonl", _doubled([_record(i, i % 2) for i in range(20)]))

        rep = validate_labels("ds", tmp_path, max_rows=10)

        assert rep.truncated is True
        assert rep.row_count == 10, "partial counts stay partial"

    def test_metadata_refuses_to_publish_a_count_from_a_bounded_scan(
        self, tmp_path: Path
    ):
        """The real guard: a bounded scan must not certify a corpus total.

        ``metadata()`` scans with a 200,000-row bound, so this needs a corpus
        that actually crosses it. If the guard were removed, a 200,001-row corpus
        would be published as 200,000 samples -- an undercount presented with
        full confidence, which is the failure mode the bound exists to prevent.
        """
        rows = 200_001
        with (tmp_path / "big.jsonl").open("w", encoding="utf-8") as fh:
            for i in range(rows):
                fh.write(json.dumps({"id": f"s{i}", "label": i % 2}) + "\n")

        meta = _CountingAdapter(tmp_path, name="m9_1_bounded").metadata(
            include_counts=True
        )

        assert meta.num_samples is None, (
            "a bounded scan cannot certify a sample total; publishing the partial "
            "figure would undercount the corpus while looking authoritative"
        )
        assert meta.num_rows is None
        assert meta.duplicate_multiplicity is None


# --------------------------------------------------------------------------
# 2. cross-split duplicate detection
# --------------------------------------------------------------------------


class TestCrossSplitDuplicates:
    def test_shared_sample_across_splits_is_reported_as_leakage(self):
        train = [_record(i, i % 2) for i in range(10)]
        # Samples 3..9 also sit in train.
        test = [_record(i, i % 2) for i in range(3, 13)]

        audit = audit_splits({"train": train, "test": test})

        assert audit.duplicate_pairs, "a sample in both splits must be reported"
        assert audit.duplicate_pairs == [("train", "test", 7)]
        assert not audit.passed
        assert all(v == 0 for v in audit.within_split_duplicates.values()), (
            "neither split duplicates internally here; the overlap is between them"
        )

    def test_disjoint_splits_report_no_overlap(self):
        audit = audit_splits(
            {
                "train": [_record(i, 0) for i in range(10)],
                "test": [_record(i, 1) for i in range(10, 20)],
            }
        )

        assert audit.duplicate_pairs == []
        assert audit.passed

    def test_overlap_is_detected_across_named_splits(self):
        """A sample shared by any two splits is leakage, whatever the split is."""
        records = [_record(i, i % 2) for i in range(10)]
        audit = audit_splits({"apk_train": records, "pdf_test": list(records)})

        assert audit.duplicate_pairs

    def test_duplicate_detection_uses_the_same_identity_as_splits(self):
        """Both subsystems must agree on what "the same sample" means."""
        a = _record(7, 1)
        b = {**a, "label": 0}

        audit = audit_splits({"train": [a], "test": [b]})

        assert sample_digest(a) == sample_digest(b)
        assert audit.duplicate_pairs
        assert audit.label_conflicts, "a relabelled copy is a contradiction too"


# --------------------------------------------------------------------------
# 3. correct distinct counts end to end
# --------------------------------------------------------------------------


class TestDistinctCounts:
    def test_label_counts_are_per_distinct_sample(self, tmp_path: Path):
        base = [_record(i, i % 2) for i in range(20)]  # 10/10
        _write(tmp_path / "d.jsonl", _doubled(base))

        rep = validate_labels("ds", tmp_path, max_rows=None)

        assert (rep.positives, rep.negatives) == (20, 20), "row-level label counts"
        assert (rep.distinct_positives, rep.distinct_negatives) == (10, 10)
        assert sum(
            v for v in (rep.distinct_positives, rep.distinct_negatives) if v is not None
        ) == rep.distinct_count

    def test_public_report_exposes_both_counts(self, tmp_path: Path):
        _write(tmp_path / "d.jsonl", _doubled([_record(i, i % 2) for i in range(20)]))

        payload = public_report(validate_labels("ds", tmp_path, max_rows=None))

        for key in ("distinct_count", "duplicate_multiplicity", "distinct_positives"):
            assert key in payload, f"{key} must be published, not merely computed"
        assert payload["distinct_count"] == 20

    def test_multiplicity_is_rows_over_distinct(self, tmp_path: Path):
        _write(tmp_path / "d.jsonl", _doubled([_record(i, i % 2) for i in range(30)]))

        rep = validate_labels("ds", tmp_path, max_rows=None)

        assert rep.duplicate_multiplicity == pytest.approx(
            rep.row_count / rep.distinct_count
        )

    def test_corpus_with_no_countable_rows_reads_as_unknown_not_zero(
        self, tmp_path: Path
    ):
        """Zero is a confident claim that the corpus is empty.

        A corpus whose rows could not be counted has to say so, because ``0``
        and "not measured" lead a consumer to opposite conclusions.
        """
        _write(tmp_path / "empty.jsonl", [])

        rep = validate_labels("ds", tmp_path, max_rows=None)

        assert rep.row_count is None
        assert rep.distinct_count is None
        assert rep.duplicate_multiplicity is None, "0/0 is undefined, not 1.0"

    def test_reaches_a_real_tier_rather_than_only_counting(self, tmp_path: Path):
        _write(tmp_path / "d.jsonl", _doubled([_record(i, i % 2) for i in range(20)]))

        rep = validate_labels("ds", tmp_path, max_rows=None)

        assert rep.tier_reached is not ValidationTier.NONE
        assert rep.state is not ValidationState.PENDING


# --------------------------------------------------------------------------
# 4. honest display of counts
# --------------------------------------------------------------------------


class _CountingAdapter(BaseDatasetAdapter):
    """Minimal adapter over a directory written by the tests above."""

    version = "1.0"
    contract = DatasetContract(format="jsonl", label_column="label")

    def __init__(self, root: Path, name: str = "m9_1_counts", analyzer: str = "apk"):
        self.name = name
        self.target_analyzer = analyzer
        self._root = root

    @property
    def data_dir(self) -> Path:
        return self._root

    def download(self, dest: Path) -> Path:  # pragma: no cover - unused
        raise NotImplementedError

    def load(self):  # pragma: no cover - unused
        raise NotImplementedError


class TestHonestDisplay:
    def test_metadata_sample_count_is_distinct_not_rows(self, tmp_path: Path):
        _write(tmp_path / "d.jsonl", _doubled([_record(i, i % 2) for i in range(20)]))
        adapter = _CountingAdapter(tmp_path)

        meta = adapter.metadata(include_counts=True)

        assert meta.num_samples == 20, "the field named samples must hold samples"
        assert meta.num_rows == 40
        assert meta.duplicate_multiplicity == pytest.approx(2.0)
        assert meta.sample_count_note, "the discrepancy must be explained in words"

    def test_sample_count_note_states_the_multiplicity(self, tmp_path: Path):
        _write(tmp_path / "d.jsonl", _doubled([_record(i, i % 2) for i in range(20)]))

        note = (
            _CountingAdapter(tmp_path).metadata(include_counts=True).sample_count_note
            or ""
        ).lower()

        assert "2" in note and "row" in note

    def test_uncounted_dataset_does_not_claim_zero_samples(self, tmp_path: Path):
        (tmp_path / "d.jsonl").write_text("", encoding="utf-8")

        meta = _CountingAdapter(tmp_path, name="m9_1_uncounted").metadata()

        assert meta.num_samples is None, "not measured is not zero"

    def test_health_report_separates_rows_from_samples(self, tmp_path: Path):
        _write(tmp_path / "d.jsonl", _doubled([_record(i, i % 2) for i in range(20)]))

        health = _CountingAdapter(tmp_path, name="m9_1_health").validate(max_rows=None)

        assert health.total_samples == 20
        assert health.total_rows == 40
        assert health.row_duplicate_percent == pytest.approx(50.0)

    def test_pooled_metric_is_not_displayable(self):
        from malguard.ml.metric_display import resolve

        dm = resolve(
            {
                "test_auc_roc": {
                    "value": 0.9944686695095253,
                    "evidence_class": "C",
                    "scope": (
                        "pooled 6-format test split (1,212,000 rows) - NOT a "
                        "per-format figure"
                    ),
                }
            },
            "test_auc_roc",
        )

        assert dm.displayable is False, "a pooled unverified figure is not a headline"
        assert dm.value == 0.9944686695095253, "withheld is not deleted"

    def test_reproduced_per_format_metric_is_displayable(self):
        from malguard.ml.metric_display import resolve

        dm = resolve(
            {
                "pdf_test_accuracy": {
                    "value": 0.9423333333333334,
                    "evidence_class": "A",
                    "scope": "EMBER2024 PDF held-out test split",
                    "evidence": "docs/audit/evidence/m3/heldout_split_metrics.json",
                }
            },
            "pdf_test_accuracy",
        )

        assert dm.displayable is True

    def test_best_does_not_prefer_a_pooled_figure_over_a_real_one(self):
        from malguard.ml.metric_display import best

        picked = best(
            {
                "test_auc_roc": {
                    "value": 0.9944686695095253,
                    "evidence_class": "C",
                    "scope": "pooled 6-format test split (1,212,000 rows)",
                },
                "pdf_test_auc_roc": {
                    "value": 0.9801176388888889,
                    "evidence_class": "A",
                    "scope": "EMBER2024 PDF held-out test split",
                },
            },
            ["test_auc_roc", "pdf_test_auc_roc"],
        )

        assert picked is not None
        assert picked.key == "pdf_test_auc_roc", (
            "the reproduced per-format figure must win over the pooled headline"
        )


# --------------------------------------------------------------------------
# 5. historical metric preservation
# --------------------------------------------------------------------------


class TestHistoricalMetricsPreserved:
    def test_overlay_exists_and_covers_every_sidecar(self):
        assert OVERLAY.exists(), "the historical record must be kept somewhere"
        doc = json.loads(OVERLAY.read_text(encoding="utf-8"))
        assert set(doc["models"]) == {"xgboost", "lightgbm", "random_forest"}

    def test_pooled_values_are_preserved_verbatim(self):
        doc = json.loads(OVERLAY.read_text(encoding="utf-8"))
        for name, entry in doc["models"].items():
            sidecar = json.loads(
                (REPO_ROOT / entry["sidecar_path"]).read_text(encoding="utf-8")
            )
            for key, preserved in entry["preserved_metrics"].items():
                assert preserved["value"] == sidecar["metrics"][key], (
                    f"{name}.{key} was altered in the overlay; the original result "
                    "must be preserved exactly as recorded"
                )

    def test_every_preserved_metric_is_marked_unverified(self):
        doc = json.loads(OVERLAY.read_text(encoding="utf-8"))
        for entry in doc["models"].values():
            for key, preserved in entry["preserved_metrics"].items():
                assert preserved["verified"] is False
                assert preserved["withheld_from_display"] is True
                assert preserved["unverifiable_reason"]

    def test_sidecar_digests_in_the_overlay_still_match(self):
        doc = json.loads(OVERLAY.read_text(encoding="utf-8"))
        import hashlib

        for name, entry in doc["models"].items():
            raw = (REPO_ROOT / entry["sidecar_path"]).read_text(encoding="utf-8")
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            assert digest == entry["sidecar_sha256"], f"{name} sidecar was modified"

    def test_overlay_refuses_to_invent_a_pooled_distinct_count(self):
        """The other four formats are absent, so 606000 would be a guess."""
        doc = json.loads(OVERLAY.read_text(encoding="utf-8"))

        assert doc["pooled_scope"]["distinct_samples"] is None
        assert doc["pooled_scope"]["formats_present_locally"] == ["apk", "pdf"]
        absent = doc["pooled_scope"]["formats_absent_locally"]
        assert set(absent) == {"dotnet", "pe", "win32", "win64"}
        for fmt in absent:
            assert doc["pooled_scope"]["cardinality_evidence"][fmt][
                "distinct_samples"
            ] is None

    def test_confirmed_multiplicity_is_recorded_for_present_formats(self):
        doc = json.loads(OVERLAY.read_text(encoding="utf-8"))
        card = doc["pooled_scope"]["cardinality_evidence"]

        assert card["apk"]["physical_rows"] == 96_000
        assert card["apk"]["distinct_samples"] == 48_000
        assert card["pdf"]["distinct_samples"] == 12_000
        assert card["apk"]["multiplicity"] == 2.0

    def test_overlay_does_not_claim_it_changed_the_sidecars(self):
        doc = json.loads(OVERLAY.read_text(encoding="utf-8"))

        assert doc["sidecars_mutated"] is False
        assert doc["source_sidecars_readonly"] is True

    def test_overlay_regenerates_identically_from_the_sidecars(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "_overlay", REPO_ROOT / "scripts" / "audit" / "build_historical_metrics_overlay.py"
        )
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        assert mod.build() == json.loads(OVERLAY.read_text(encoding="utf-8"))
