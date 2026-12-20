"""RAR5 callback contract: container headers are not members.

``rarfile`` invokes ``info_callback`` for the RAR5 main and end-of-archive
headers, whose ``filename`` is ``None``. Passing that into the member walk used
to raise and leave an all-policy vector; counting it inflated the entry count.
These tests pin the guard in both extractors with a fake parser.
"""

from __future__ import annotations

from pathlib import Path

import rarfile

from malguard.analyzers.archive.features import extract_archive_features
from malguard.ml.archive_rar_features import extract_rar_features_with_status


class _Info:
    def __init__(self, name: str | None, size: int = 0, *, is_dir: bool = False) -> None:
        self.filename = name
        self.file_size = size
        self.compress_size = max(size // 2, 0)
        self._is_dir = is_dir
        self.encrypted = False

    def is_dir(self) -> bool:
        return self._is_dir

    def is_file(self) -> bool:
        return not self._is_dir


_ENTRIES = [
    _Info(None),  # Rar5MainInfo
    _Info("folder/", is_dir=True),
    _Info("folder/tool.exe", 100),
    _Info(None),  # Rar5EndArcInfo
]


class _FakeRarFile:
    entries = _ENTRIES
    solid = False
    encrypted = False
    recovery_record = False

    def __init__(self, path, info_callback=None) -> None:
        for entry in self.entries:
            if info_callback is not None:
                info_callback(entry)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def close(self) -> None:
        pass


def _patch(monkeypatch, path: Path) -> None:
    path.write_bytes(b"Rar!\x1a\x07\x01\x00")
    monkeypatch.setattr(rarfile, "RarFile", _FakeRarFile)


def test_universal_extractor_survives_container_headers(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "sample.rar"
    _patch(monkeypatch, path)
    defaults: set[str] = set()
    not_applicable: set[str] = set()

    features = extract_archive_features(
        path, defaults_out=defaults, not_applicable_out=not_applicable
    )

    assert features["num_files"] == 1
    assert features["num_dirs"] == 1
    assert features["has_executable"] is True
    # Every member-derived name is measured, so nothing is a policy fill.
    # ``max_nested_depth`` is the documented dormant reserve (no archive scan
    # ever descends), so it is not applicable rather than unmeasured: a fully
    # walked archive is not missing a measurement it never had.
    assert defaults == set()
    assert not_applicable == {"max_nested_depth"}
    assert features["max_nested_depth"] == 0


def test_dedicated_extractor_does_not_count_container_headers(
    tmp_path: Path, monkeypatch
) -> None:
    path = tmp_path / "sample.rar"
    _patch(monkeypatch, path)

    features, status = extract_rar_features_with_status(path)

    assert status.readable is True
    assert status.truncated is False
    assert features["rar_archive_readable"] == 1.0
    # Two members: one directory, one file. The main/end headers are records.
    assert features["rar_entry_count"] == 2.0
    assert features["rar_file_count"] == 1.0
    assert features["rar_directory_count"] == 1.0
    assert features["rar_has_executable"] == 1.0