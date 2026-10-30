"""Corpus-scale split manifest: the properties a split claim depends on.

Each test targets a way a manifest could *look* like evidence while proving
nothing:

* a digest that changes when row order changes would make reproduction
  impossible for reasons unrelated to the data;
* a digest that ignores labels would let a relabelled corpus pass as the same
  split, which is exactly the failure the M49 manifest exists to catch;
* a duplicate/label-conflict counter that silently resolves conflicts would
  report a clean corpus it never verified;
* a verifier that trusts its own recorded digest would accept a hand-edited
  file.

The module is exercised on small synthetic arrays so a failure names the
property, not a 1.86M-row corpus.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from malguard.ml.split_manifest import (
    SCHEMA,
    CorpusSplitManifest,
    SplitSummary,
    build_manifest,
    compare_manifests,
    cross_split_overlap,
    duplicate_accounting,
    identity_digest,
    load_manifest,
    members_digest,
    save_manifest,
)

IDS = np.array([f"{i:064x}" for i in range(12)], dtype="S64")


def _manifest(
    *,
    split_rows: dict[str, np.ndarray] | None = None,
    labels: np.ndarray | None = None,
    weeks: np.ndarray | None = None,
    subtypes: np.ndarray | None = None,
    **overrides: object,
) -> CorpusSplitManifest:
    labels = (
        np.array([0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1], dtype=np.int8)
        if labels is None
        else labels
    )
    weeks = (
        np.array([10, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12, 12], dtype=np.int32)
        if weeks is None
        else weeks
    )
    subtypes = (
        np.array([b"win32"] * 12, dtype="S16") if subtypes is None else subtypes
    )
    split_rows = (
        {
            "train": np.array([0, 1, 2, 3]),
            "validation": np.array([4, 5]),
            "test": np.array([6, 7, 8, 9]),
            "challenge": np.array([10, 11]),
        }
        if split_rows is None
        else split_rows
    )
    kwargs: dict[str, object] = dict(
        identities=IDS,
        labels=labels,
        weeks=weeks,
        subtypes=subtypes,
        split_rows=split_rows,
        dataset_name="synthetic",
        dataset_version="1",
        dataset_digest="0" * 64,
        dataset_file_count=2,
        source_files=[{"name": "a.jsonl", "sha256": "a" * 64}],
        feature_schema_id="schema",
        feature_schema_version="1.0.0",
        feature_names=["f0", "f1", "f2"],
        split_algorithm={"strategy": "temporal"},
        salt="",
        created_by="test",
    )
    kwargs.update(overrides)
    return build_manifest(**kwargs)  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# Digest properties
# --------------------------------------------------------------------------


def test_members_digest_is_order_independent() -> None:
    labels = np.array([0, 1, 1, 0], dtype=np.int8)
    a = members_digest(IDS[:4], labels)
    order = np.array([3, 0, 2, 1])
    b = members_digest(IDS[order], labels[order])
    assert a == b


def test_members_digest_changes_when_a_label_changes() -> None:
    labels = np.array([0, 1, 1, 0], dtype=np.int8)
    flipped = labels.copy()
    flipped[1] = 0
    assert members_digest(IDS[:4], labels) != members_digest(IDS[:4], flipped)


def test_members_digest_changes_when_membership_changes() -> None:
    labels = np.array([0, 1, 1, 0], dtype=np.int8)
    assert members_digest(IDS[:4], labels) != members_digest(IDS[1:5], labels)


def test_identity_digest_ignores_labels_by_construction() -> None:
    # Stated as a test, not a comment: the *pair* digest is the safety property,
    # and this documents the weaker one it is deliberately not.
    assert identity_digest(IDS[:4]) == identity_digest(IDS[:4])


def test_members_digest_records_identity_width() -> None:
    labels = np.zeros(4, dtype=np.int8)
    narrow = members_digest(IDS[:4], labels)
    wide = members_digest(
        np.array([f"{i:0128x}" for i in range(4)], dtype="S128"), labels
    )
    assert narrow != wide


def test_digest_is_deterministic_across_calls() -> None:
    first = _manifest()
    second = _manifest()
    assert first.canonical_digest == second.canonical_digest
    assert first.splits == second.splits
    # created_utc differs by construction and is deliberately outside the
    # digest; the evidence it binds is identical.
    assert first.to_dict(include_digest=False)["created_utc"] != ""


# --------------------------------------------------------------------------
# Duplicate and label-conflict accounting
# --------------------------------------------------------------------------


def test_duplicate_accounting_counts_groups_and_removed_rows() -> None:
    ids = np.array([IDS[0], IDS[0], IDS[0], IDS[1], IDS[2]], dtype="S64")
    labels = np.array([1, 1, 1, 0, 0], dtype=np.int8)
    report = duplicate_accounting(ids, labels)
    assert report["rows"] == 5
    assert report["distinct_identities"] == 3
    assert report["duplicate_groups"] == 1
    assert report["duplicated_rows_removed"] == 2
    assert report["largest_group"] == 3
    assert report["label_conflict_groups"] == 0
    assert report["multiplicity_histogram"] == {"1": 2, "3": 1}


def test_duplicate_accounting_reports_label_conflicts_rather_than_resolving() -> None:
    ids = np.array([IDS[0], IDS[0], IDS[1]], dtype="S64")
    labels = np.array([0, 1, 0], dtype=np.int8)
    report = duplicate_accounting(ids, labels)
    assert report["label_conflict_groups"] == 1
    assert report["label_conflict_rows"] == 2
    assert report["duplicate_groups"] == 1


def test_duplicate_accounting_on_empty_input_is_zeroed() -> None:
    report = duplicate_accounting(np.array([], dtype="S64"), np.array([], dtype=np.int8))
    assert report["rows"] == 0
    assert report["distinct_identities"] == 0
    assert report["label_conflict_groups"] == 0


# --------------------------------------------------------------------------
# Cross-split overlap
# --------------------------------------------------------------------------


def test_cross_split_overlap_counts_distinct_shared_identities() -> None:
    overlap = cross_split_overlap(
        {
            "train": np.array([IDS[0], IDS[1], IDS[1]], dtype="S64"),
            "validation": np.array([IDS[1], IDS[2]], dtype="S64"),
            "test": np.array([IDS[3]], dtype="S64"),
        }
    )
    assert overlap == {
        "train__validation": 1,
        "test__train": 0,
        "test__validation": 0,
    }


# --------------------------------------------------------------------------
# Structural validation
# --------------------------------------------------------------------------


def test_build_rejects_a_row_assigned_to_two_splits() -> None:
    with pytest.raises(ValueError, match="both"):
        _manifest(
            split_rows={
                "train": np.array([0, 1]),
                "validation": np.array([1, 2]),
                "test": np.array([3]),
                "challenge": np.array([]),
            }
        )


def test_build_rejects_unknown_split_names() -> None:
    with pytest.raises(ValueError, match="unknown split names"):
        _manifest(
            split_rows={
                "train": np.array([0]),
                "holdout": np.array([1]),
            }
        )


def test_build_rejects_identity_label_length_mismatch() -> None:
    with pytest.raises(ValueError, match="length mismatch"):
        build_manifest(
            identities=IDS[:4],
            labels=np.array([0, 1], dtype=np.int8),
            weeks=None,
            subtypes=None,
            split_rows={"train": np.array([0, 1])},
            dataset_name="synthetic",
            dataset_version="1",
            dataset_digest="0" * 64,
            dataset_file_count=1,
            source_files=[],
            feature_schema_id="schema",
            feature_schema_version="1.0.0",
            feature_names=["f0"],
            split_algorithm={},
        )


def test_build_rejects_non_string_identities() -> None:
    with pytest.raises(TypeError, match="byte or unicode"):
        members_digest(np.array([1, 2, 3]), np.array([0, 1, 0]))


# --------------------------------------------------------------------------
# Recorded facts
# --------------------------------------------------------------------------


def test_manifest_records_what_the_reader_needs_to_check() -> None:
    manifest = _manifest()
    assert manifest.schema == SCHEMA
    assert manifest.rows_total == 12
    assert manifest.identity_width == 64
    assert manifest.feature_count == 3
    assert set(manifest.splits) == {"train", "validation", "test", "challenge"}
    assert manifest.splits["train"].rows == 4
    assert manifest.splits["train"].label_counts == {"0": 2, "1": 2}
    assert manifest.splits["train"].week_min == 10
    assert manifest.splits["train"].week_max == 11
    assert manifest.splits["challenge"].subtype_counts == {"win32": 2}
    assert manifest.cross_split_overlap == {
        "challenge__test": 0,
        "challenge__train": 0,
        "challenge__validation": 0,
        "test__train": 0,
        "test__validation": 0,
        "train__validation": 0,
    }
    assert manifest.duplicate_accounting["distinct_identities"] == 12


def test_manifest_digest_covers_the_split_contents_not_just_the_counts() -> None:
    base = _manifest()
    moved = _manifest(
        split_rows={
            "train": np.array([0, 1, 2]),
            "validation": np.array([3, 4, 5]),
            "test": np.array([6, 7, 8, 9]),
            "challenge": np.array([10, 11]),
        }
    )
    # Both have 12 rows and 4/2/4/2-ish proportions; only the membership differs.
    assert base.rows_total == moved.rows_total
    assert base.canonical_digest != moved.canonical_digest


# --------------------------------------------------------------------------
# Self-verification and tamper detection
# --------------------------------------------------------------------------


def test_fresh_manifest_verifies_against_its_source_arrays() -> None:
    manifest = _manifest()
    ok, issues = manifest.verify_against(
        IDS,
        np.array([0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1], dtype=np.int8),
        {
            "train": np.array([0, 1, 2, 3]),
            "validation": np.array([4, 5]),
            "test": np.array([6, 7, 8, 9]),
            "challenge": np.array([10, 11]),
        },
        weeks=np.array([10, 10, 11, 11, 12, 12, 12, 12, 12, 12, 12, 12], dtype=np.int32),
        subtypes=np.array([b"win32"] * 12, dtype="S16"),
    )
    assert ok, issues
    assert manifest.verify_digest() == (True, [])


def test_verify_against_detects_a_relabelled_split() -> None:
    manifest = _manifest()
    labels = np.array([0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1], dtype=np.int8)
    labels[0] = 1  # train row 0 is benign in the manifest
    ok, issues = manifest.verify_against(
        IDS,
        labels,
        {
            "train": np.array([0, 1, 2, 3]),
            "validation": np.array([4, 5]),
            "test": np.array([6, 7, 8, 9]),
            "challenge": np.array([10, 11]),
        },
    )
    assert not ok
    assert any("members_digest" in issue for issue in issues)


def test_verify_against_detects_a_swapped_row() -> None:
    manifest = _manifest()
    labels = np.array([0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1], dtype=np.int8)
    ok, issues = manifest.verify_against(
        IDS,
        labels,
        {
            "train": np.array([0, 1, 2, 4]),  # 4 belongs to validation
            "validation": np.array([3, 5]),
            "test": np.array([6, 7, 8, 9]),
            "challenge": np.array([10, 11]),
        },
    )
    assert not ok
    assert any("members_digest" in issue for issue in issues)


def test_verify_against_detects_cross_split_contamination() -> None:
    manifest = _manifest()
    ok, issues = manifest.verify_against(
        IDS,
        np.array([0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1], dtype=np.int8),
        {
            "train": np.array([0, 1, 2, 3, 6]),
            "validation": np.array([4, 5]),
            "test": np.array([6, 7, 8, 9]),
            "challenge": np.array([10, 11]),
        },
    )
    assert not ok
    assert any("overlap" in issue for issue in issues)


def test_verify_digest_detects_a_hand_edited_manifest() -> None:
    manifest = _manifest()
    payload = manifest.to_dict()
    payload["splits"]["train"]["rows"] = 5
    edited = CorpusSplitManifest(
        **{
            **payload,
            "splits": {
                name: SplitSummary.from_dict(summary)
                for name, summary in payload["splits"].items()
            },
        }
    )
    ok, issues = edited.verify_digest()
    assert not ok
    assert any("canonical_digest mismatch" in issue for issue in issues)


def test_verify_digest_detects_a_missing_digest() -> None:
    manifest = _manifest()
    payload = manifest.to_dict()
    payload["canonical_digest"] = ""
    stripped = CorpusSplitManifest(
        **{
            **payload,
            "splits": {
                name: SplitSummary.from_dict(summary)
                for name, summary in payload["splits"].items()
            },
        }
    )
    ok, issues = stripped.verify_digest()
    assert not ok
    assert any("empty" in issue for issue in issues)


# --------------------------------------------------------------------------
# Persistence and comparison
# --------------------------------------------------------------------------


def test_save_and_load_round_trip(tmp_path: Path) -> None:
    manifest = _manifest()
    path = tmp_path / "split_manifest.json"
    digest = save_manifest(manifest, path)
    assert digest == manifest.canonical_digest
    loaded = load_manifest(path)
    assert loaded == manifest
    assert loaded.verify_digest() == (True, [])


def test_saved_file_is_plain_json_with_the_schema_name(tmp_path: Path) -> None:
    path = tmp_path / "split_manifest.json"
    save_manifest(_manifest(), path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["schema"] == SCHEMA
    assert payload["canonical_digest"]
    # A manifest must not silently serialise NaN: a strict reader would reject it.
    assert "NaN" not in path.read_text(encoding="utf-8")


def test_compare_manifests_reports_a_match() -> None:
    comparison = compare_manifests(_manifest(), _manifest())
    assert comparison["match"] is True
    assert all(row["match"] for row in comparison["splits"].values())


def test_compare_manifests_reports_the_split_that_moved() -> None:
    recorded = _manifest()
    observed = _manifest(
        split_rows={
            "train": np.array([0, 1, 2]),
            "validation": np.array([3, 4, 5]),
            "test": np.array([6, 7, 8, 9]),
            "challenge": np.array([10, 11]),
        }
    )
    comparison = compare_manifests(recorded, observed)
    assert comparison["match"] is False
    assert comparison["splits"]["train"]["match"] is False
    assert comparison["splits"]["test"]["match"] is True


def test_week_range_ignores_unknown_weeks() -> None:
    manifest = _manifest(
        weeks=np.array([-1, 10, 10, 11, 11, -1, 12, 12, 12, 12, 12, 12], dtype=np.int32)
    )
    assert manifest.splits["train"].week_min == 10
    assert manifest.splits["train"].week_max == 11
    assert manifest.splits["validation"].week_min == 11
    assert manifest.splits["validation"].week_max == 11
