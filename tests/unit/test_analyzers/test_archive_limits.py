"""Milestone M4: archive inspection must be bounded on every axis.

Archives are the classic decompression-bomb vector. These tests pin the
limits that ``settings`` exposes: entry count, total uncompressed size,
decompression ratio, inspection depth and wall-clock budget, plus the refusal
to follow a member name that escapes the inspection directory.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from config.settings import settings
from malguard.analyzers.archive.features import INSPECTION_DEPTH, extract_archive_features
from malguard.security.limits import (
    ArchiveBudget,
    is_safe_archive_member_name,
    is_within_archive_depth,
)


def _zip(tmp_path: Path, name: str, members: list[tuple[str, bytes]]) -> Path:
    path = tmp_path / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for member_name, payload in members:
            zf.writestr(member_name, payload)
    return path


class TestConfiguredLimitsExist:
    def test_defaults_are_present_and_bounded(self) -> None:
        assert settings.max_archive_entries > 0
        assert settings.max_total_extracted_mb > 0
        assert settings.archive_time_budget_seconds > 0
        assert settings.max_archive_depth >= 1

    def test_inspection_depth_is_checked_not_assumed(self) -> None:
        assert is_within_archive_depth(INSPECTION_DEPTH)


class TestEntryBudget:
    def test_entry_count_truncates_the_scan(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr(settings, "max_archive_entries", 2)
        path = _zip(
            tmp_path,
            "many.zip",
            [(f"file{i}.txt", b"x") for i in range(10)],
        )

        features = extract_archive_features(path)

        assert features["limits_truncated"] is True
        assert features["truncated_reason"] == "max_archive_entries"
        # The central directory itself exceeds the bound, so the preflight
        # refuses to enumerate any member names or allocate ZipInfo records.
        assert features["num_files"] == 0

    def test_untruncated_archive_reports_no_reason(self, tmp_path: Path) -> None:
        path = _zip(tmp_path, "small.zip", [("a.txt", b"hello"), ("b.txt", b"world")])

        features = extract_archive_features(path)

        assert features["limits_truncated"] is False
        assert features["truncated_reason"] is None
        assert features["num_files"] == 2
        assert features["num_extensions_unique"] == 1


class TestTotalExtractedBudget:
    def test_total_uncompressed_size_truncates(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr(settings, "max_total_extracted_mb", 0)
        path = _zip(tmp_path, "big.zip", [("payload.bin", b"A" * 4096)])

        features = extract_archive_features(path)

        assert features["limits_truncated"] is True
        assert features["truncated_reason"] == "max_total_extracted_mb"
        assert features["total_uncompressed_size"] == 4096

    def test_decompression_ratio_truncates(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr(settings, "max_decompression_ratio", 1)
        path = _zip(tmp_path, "ratio.zip", [("large.txt", b"A" * 20000)])

        features = extract_archive_features(path)

        assert features["limits_truncated"] is True
        assert features["truncated_reason"] == "max_decompression_ratio"


class TestTimeBudget:
    def test_exhausted_budget_stops_before_reading_members(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        monkeypatch.setattr(settings, "archive_time_budget_seconds", -1.0)
        path = _zip(tmp_path, "slow.zip", [("a.txt", b"x"), ("b.txt", b"y")])

        features = extract_archive_features(path)

        assert features["limits_truncated"] is True
        assert features["truncated_reason"] == "archive_time_budget_seconds"
        assert features["num_files"] == 0


class TestDepthBudget:
    def test_depth_limit_is_enforced(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr(settings, "max_archive_depth", 0)
        path = _zip(tmp_path, "depth.zip", [("a.txt", b"x")])

        features = extract_archive_features(path)

        assert features["limits_truncated"] is True
        assert features["truncated_reason"] == "max_archive_depth"
        assert features["num_files"] == 0

    def test_nested_archives_are_counted_but_never_expanded(
        self, tmp_path: Path
    ) -> None:
        inner = _zip(tmp_path, "inner.zip", [("secret.txt", b"inner payload")])
        outer = _zip(
            tmp_path,
            "outer.zip",
            [
                ("inner.zip", inner.read_bytes()),
                ("deeper.zip", inner.read_bytes()),
                ("readme.txt", b"plain"),
            ],
        )

        features = extract_archive_features(outer)

        assert features["num_files"] == 3
        assert features["nested_archive_depth"] == 2
        assert features["limits_truncated"] is False
        # only the outer archive was opened; nothing was unpacked
        assert not (tmp_path / "secret.txt").exists()


class TestUnsafeMemberNames:
    @pytest.mark.parametrize(
        ("name", "safe"),
        [
            ("docs/readme.txt", True),
            ("a/b/c.bin", True),
            ("../evil.txt", False),
            ("a/../../evil.txt", False),
            ("..\\evil.txt", False),
            ("/etc/passwd", False),
            ("C:\\windows\\system32\\evil.dll", False),
            ("", False),
        ],
    )
    def test_member_name_screening(self, name: str, safe: bool) -> None:
        assert is_safe_archive_member_name(name) is safe

    def test_unsafe_member_is_counted_but_never_trusted(self, tmp_path: Path) -> None:
        path = _zip(tmp_path, "traversal.zip", [("../evil.txt", b"payload")])

        features = extract_archive_features(path)

        assert features["unsafe_path_count"] == 1
        assert features["num_files"] == 1
        assert features["total_uncompressed_size"] == 0
        assert not (tmp_path.parent / "evil.txt").exists()

    def test_budget_never_charges_an_unsafe_member_a_size(self) -> None:
        budget = ArchiveBudget(raw_size=10)

        assert budget.count_entry("../evil.bin", 9999) is True
        assert budget.unsafe_paths == 1
        assert budget.entries == 1
        assert budget.total_uncompressed == 0
