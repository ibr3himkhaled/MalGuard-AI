from __future__ import annotations

from pathlib import Path

from malguard.datasets.validation import validate_labels


def test_validate_labels_measures_missing_feature_cells(tmp_path: Path) -> None:
    dataset = tmp_path / "dataset"
    dataset.mkdir()
    (dataset / "samples.csv").write_text(
        "feature_a,feature_b,label\n"
        "1,2,1\n"
        ",4,0\n"
        "3,,1\n"
        "5,6,0\n",
        encoding="utf-8",
    )

    report = validate_labels(
        "tiny",
        dataset,
        expected_features=["feature_a", "feature_b"],
        max_rows=None,
    )

    assert report.missing_values_pct == 25.0
    check = report.check("missing_values")
    assert check is not None
    assert check.data["missing_values"] == 2
    assert check.data["feature_values"] == 8


def test_validate_labels_counts_nan_and_null_from_flat_jsonl(tmp_path: Path) -> None:
    dataset = tmp_path / "dataset"
    dataset.mkdir()
    (dataset / "samples.jsonl").write_text(
        '{"feature_a": 1.0, "feature_b": null, "label": 1}\n'
        '{"feature_a": NaN, "feature_b": 3.0, "label": 0}\n',
        encoding="utf-8",
    )

    report = validate_labels(
        "tiny",
        dataset,
        expected_features=["feature_a", "feature_b"],
        max_rows=None,
    )

    assert report.missing_values_pct == 50.0
    check = report.check("missing_values")
    assert check is not None
    assert check.data["missing_values"] == 2
    assert check.data["feature_values"] == 4
