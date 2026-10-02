"""Tests for the nullable scan budgets in dataset validation.

Every budget in :mod:`malguard.datasets.validation` is ``int | None`` for the
same reason: an unbounded scan is allowed, but only when the caller can afford
it. A bound that silently behaves like ``0``, or a ``None`` that raises, would
turn an expensive request into a wrong answer. These tests pin both directions
for the two budgets that are cheap to exercise synthetically:

* ``max_rows=None`` counts every row and reports ``truncated=False``;
* ``max_rows=N`` stops at the bound, reports ``truncated=True``, and downgrades
  the state so a partial count is never mistaken for a complete one;
* ``max_bytes=None`` hashes every file, while a small ``max_bytes`` bounds the
  work and is announced in the warnings;
* severe class imbalance is reported as ``validated`` plus a warning, and only a
  genuinely single-class corpus is ``validation_failed``.

Nothing here reads the real collection; all fixtures are synthetic under
``tmp_path``.
"""

from __future__ import annotations

import json
from pathlib import Path

from malguard.datasets.validation import (
    ValidationState,
    ValidationTier,
    validate_full,
    validate_integrity,
    validate_labels,
)

FEATURES = ("a", "b")


def _interleave(rows: int, positives: int) -> list[int]:
    """Spread the positives evenly through the row order.

    Order matters for the bounded-scan tests: a corpus that writes all its
    positives first would make any prefix single-class, so the truncation tests
    would be measuring the wrong thing.
    """
    negatives = rows - positives
    pairs = min(positives, negatives)
    seq: list[int] = []
    for _ in range(pairs):
        seq += [1, 0]
    seq += [1] * (positives - pairs)
    seq += [0] * (negatives - pairs)
    assert len(seq) == rows
    return seq


def _corpus(
    root: Path,
    *,
    rows: int,
    positives: int,
    files: int = 1,
) -> Path:
    """Write a binary-labelled JSONL corpus with flat feature keys."""
    root.mkdir(parents=True, exist_ok=True)
    labels = _interleave(rows, positives)
    for index in range(files):
        chunk = labels[index::files]
        target = root / ("rows.jsonl" if files == 1 else f"part-{index}.jsonl")
        with target.open("w", encoding="utf-8") as handle:
            for label in chunk:
                handle.write(
                    json.dumps({"a": 1.0, "b": 2.0, "label": label}) + "\n"
                )
    return root


class TestNullableRowBudget:
    def test_none_counts_every_row(self, tmp_path: Path) -> None:
        root = _corpus(tmp_path / "ds", rows=500, positives=250)

        report = validate_labels("ds", root, max_rows=None)

        assert report.truncated is False
        assert report.state is ValidationState.VALIDATED
        label = report.check("label_column")
        assert label is not None
        assert label.data["total"] == 500
        assert label.data["positives"] == 250
        assert label.data["negatives"] == 250

    def test_bound_truncates_and_downgrades_the_state(self, tmp_path: Path) -> None:
        root = _corpus(tmp_path / "ds", rows=500, positives=250)

        report = validate_labels("ds", root, max_rows=100)

        assert report.truncated is True
        assert any("max_rows=100" in w for w in report.warnings)
        # A partial count is not evidence that the whole corpus is usable, so
        # the state must not stay VALIDATED.
        assert report.state is not ValidationState.VALIDATED

    def test_bound_reports_at_most_the_bound(self, tmp_path: Path) -> None:
        root = _corpus(tmp_path / "ds", rows=500, positives=250)

        report = validate_labels("ds", root, max_rows=100)

        label = report.check("label_column")
        assert label is not None
        assert label.data["total"] <= 100
        assert "500 labelled row(s)" not in label.detail

    def test_unbounded_scan_across_several_files_is_exact(self, tmp_path: Path) -> None:
        root = _corpus(tmp_path / "ds", rows=2_000, positives=1_000, files=4)

        report = validate_labels("ds", root, max_rows=None)

        assert report.truncated is False
        label = report.check("label_column")
        assert label is not None
        assert label.data["total"] == 2_000


class TestClassImbalance:
    def test_severe_imbalance_is_validated_with_a_warning(self, tmp_path: Path) -> None:
        """Skew is a property of the corpus, not a defect in it. Failing here
        would both misdescribe the data and, through the training gate, refuse a
        perfectly usable dataset."""
        root = _corpus(tmp_path / "ds", rows=1_000, positives=10)

        report = validate_labels("ds", root, max_rows=None)

        assert report.state is ValidationState.VALIDATED
        assert any("imbalance" in w for w in report.warnings)
        label = report.check("label_column")
        assert label is not None
        assert "rebalancing required" in label.detail

    def test_single_class_corpus_is_a_failure(self, tmp_path: Path) -> None:
        """A binary classifier cannot be fitted at all, so this is a real defect."""
        root = _corpus(tmp_path / "ds", rows=200, positives=200)

        report = validate_labels("ds", root, max_rows=None)

        assert report.state is ValidationState.FAILED
        label = report.check("label_column")
        assert label is not None
        assert "single-class" in label.detail

    def test_mild_imbalance_is_validated_without_a_warning(self, tmp_path: Path) -> None:
        root = _corpus(tmp_path / "ds", rows=1_000, positives=400)

        report = validate_labels("ds", root, max_rows=None)

        assert report.state is ValidationState.VALIDATED
        assert not any("imbalance" in w for w in report.warnings)


class TestNullableByteBudget:
    def test_none_hashes_every_file(self, tmp_path: Path) -> None:
        root = _corpus(tmp_path / "ds", rows=20, positives=10, files=3)

        report = validate_integrity("ds", root, max_bytes=None)

        assert report.truncated is False
        integrity = report.check("integrity")
        assert integrity is not None
        assert integrity.data["hashed_files"] == 3
        assert integrity.data["bounded_out"] is False

    def test_byte_budget_bounds_the_work_and_warns(self, tmp_path: Path) -> None:
        root = _corpus(tmp_path / "ds", rows=20, positives=10, files=3)
        # One byte is not enough for even the first file.
        report = validate_integrity("ds", root, max_bytes=1)

        assert report.truncated is True
        assert any("max_bytes=1" in w for w in report.warnings)
        assert report.state is not ValidationState.VALIDATED

    def test_duplicate_detection_works_without_a_budget(self, tmp_path: Path) -> None:
        root = tmp_path / "ds"
        root.mkdir(parents=True)
        payload = b'{"a": 1.0, "label": 0}\n'
        for name in ("one.jsonl", "two.jsonl", "three.jsonl"):
            (root / name).write_bytes(payload)

        report = validate_integrity("ds", root, max_bytes=None)

        integrity = report.check("integrity")
        assert integrity is not None
        assert integrity.data["hashed_files"] == 3
        assert integrity.data["unique_contents"] == 1
        # Two redundant copies beyond the first.
        assert integrity.data["duplicate_files"] == 2
        assert integrity.data["duplicate_bytes"] == 2 * len(payload)

    def test_duplicate_free_corpus_reports_no_redundancy(self, tmp_path: Path) -> None:
        root = _corpus(tmp_path / "ds", rows=10, positives=5, files=2)

        report = validate_integrity("ds", root, max_bytes=None)

        integrity = report.check("integrity")
        assert integrity is not None
        assert integrity.data["duplicate_files"] == 0
        assert integrity.data["duplicate_bytes"] == 0


class TestValidateFullAcceptsNullableBounds:
    def test_unbounded_full_scan_is_complete_and_exact(self, tmp_path: Path) -> None:
        root = _corpus(tmp_path / "ds", rows=300, positives=150, files=2)

        report = validate_full(
            "ds",
            root,
            expected_features=list(FEATURES),
            required_features=list(FEATURES),
            max_rows=None,
            max_bytes=None,
        )

        assert report.truncated is False
        assert report.tier_reached is ValidationTier.FULL
        assert report.state is ValidationState.VALIDATED

    def test_bounded_full_scan_is_pending_not_validated(self, tmp_path: Path) -> None:
        root = _corpus(tmp_path / "ds", rows=300, positives=150, files=2)

        report = validate_full(
            "ds",
            root,
            expected_features=list(FEATURES),
            required_features=list(FEATURES),
            max_rows=50,
            max_bytes=None,
        )

        assert report.truncated is True
        assert report.state is not ValidationState.VALIDATED

    def test_explicit_none_is_not_treated_as_zero(self, tmp_path: Path) -> None:
        """A ``None`` mishandled as ``0`` would hash nothing and report an empty
        but apparently successful scan."""
        root = _corpus(tmp_path / "ds", rows=50, positives=25)

        report = validate_full(
            "ds",
            root,
            expected_features=list(FEATURES),
            required_features=list(FEATURES),
            max_rows=None,
            max_bytes=None,
        )

        integrity = report.check("integrity")
        assert integrity is not None
        assert integrity.data["hashed_files"] == 1
        label = report.check("label_column")
        assert label is not None
        assert label.data["total"] == 50
