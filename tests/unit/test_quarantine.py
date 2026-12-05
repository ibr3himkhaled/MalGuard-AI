"""Behavioural tests for :class:`QuarantineManager` (SEC-20).

Quarantine is opt-in (``MALGUARD_QUARANTINE_MALICIOUS``) and copy-only: the
analysis pipeline calls it for a malicious verdict, while ``cleanup_upload``
deletes the upload-area copy either way. These tests pin that property:

* ``quarantine_file`` copies the sample and **leaves the original in place**,
  so quarantine cannot destroy evidence when a verdict is a false positive.

The filename-taking methods reject anything that escapes the quarantine
directory; an earlier revision joined the name unchecked and pinned that as a
known limitation. If the containment check is removed, these tests fail.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from malguard.core.exceptions import QuarantineError
from malguard.security.quarantine import QuarantineManager


@pytest.fixture
def manager(tmp_path: Path) -> QuarantineManager:
    return QuarantineManager(quarantine_dir=tmp_path / "quarantine")


@pytest.fixture
def sample(tmp_path: Path) -> Path:
    p = tmp_path / "sample.exe"
    p.write_bytes(b"MZ\x90\x00fake pe bytes")
    return p


class TestQuarantineFile:
    def test_copies_the_file_and_names_it_by_digest(
        self, manager: QuarantineManager, sample: Path
    ) -> None:
        result = manager.quarantine_file(sample)

        assert result.exists()
        assert result.read_bytes() == b"MZ\x90\x00fake pe bytes"
        # name is "<sha256>_<8 hex chars><suffix>"
        assert result.parent == manager.quarantine_dir
        assert result.suffix == ".exe"
        stem = result.stem
        digest, _, tag = stem.partition("_")
        assert len(digest) == 64
        assert len(tag) == 8
        assert int(tag, 16) >= 0

    def test_the_original_is_kept(self, manager: QuarantineManager, sample: Path) -> None:
        """Quarantine is a copy, not a destructive move."""
        manager.quarantine_file(sample)
        assert sample.exists()

    def test_digest_is_the_content_hash_of_the_original(
        self, manager: QuarantineManager, sample: Path
    ) -> None:
        from malguard.common.utils.hash_utils import sha256_file

        expected = sha256_file(sample)
        result = manager.quarantine_file(sample)
        assert result.name.startswith(expected)

    def test_two_quarantines_of_the_same_bytes_do_not_collide(
        self, manager: QuarantineManager, tmp_path: Path
    ) -> None:
        first = tmp_path / "a.exe"
        second = tmp_path / "b.exe"
        first.write_bytes(b"identical")
        second.write_bytes(b"identical")
        one = manager.quarantine_file(first)
        two = manager.quarantine_file(second)
        assert one != two
        assert len({one.name, two.name}) == 2

    def test_missing_file_raises_and_quarantines_nothing(
        self, manager: QuarantineManager, tmp_path: Path
    ) -> None:
        with pytest.raises(QuarantineError):
            manager.quarantine_file(tmp_path / "absent.exe")
        assert manager.list_quarantined_files() == []


class TestQueries:
    def test_is_quarantined_reflects_the_filesystem(
        self, manager: QuarantineManager, sample: Path
    ) -> None:
        assert manager.is_quarantined("nothing-here.exe") is False
        stored = manager.quarantine_file(sample)
        assert manager.is_quarantined(stored.name) is True

    def test_get_quarantine_path_is_under_the_quarantine_dir(
        self, manager: QuarantineManager
    ) -> None:
        path = manager.get_quarantine_path("abc.exe")
        assert path.parent == manager.quarantine_dir

    def test_get_quarantine_path_rejects_names_outside_the_directory(
        self, manager: QuarantineManager
    ) -> None:
        """A bare-name query must not double as a path-traversal primitive."""
        for name in ("..", "../outside.exe", "..\\outside.exe", "sub/inside.exe", "/outside.exe"):
            with pytest.raises(QuarantineError):
                manager.get_quarantine_path(name)

    def test_queries_and_removal_use_the_same_containment_check(
        self, manager: QuarantineManager
    ) -> None:
        outside = manager.quarantine_dir.parent / "outside.exe"
        outside.write_bytes(b"not quarantined")
        try:
            with pytest.raises(QuarantineError):
                manager.is_quarantined("../outside.exe")
            with pytest.raises(QuarantineError):
                manager.remove_from_quarantine("../outside.exe")
            assert outside.exists()
        finally:
            outside.unlink(missing_ok=True)

    def test_list_returns_every_stored_file(
        self, manager: QuarantineManager, tmp_path: Path
    ) -> None:
        for name in ("one.exe", "two.exe"):
            src = tmp_path / name
            src.write_bytes(name.encode())
            manager.quarantine_file(src)
        listed = {p.name for p in manager.list_quarantined_files()}
        assert len(listed) == 2
        assert all(n.endswith(".exe") for n in listed)

    def test_list_on_an_empty_directory_is_empty(self, manager: QuarantineManager) -> None:
        assert manager.list_quarantined_files() == []


class TestRemoval:
    def test_remove_deletes_the_stored_copy(self, manager: QuarantineManager, sample: Path) -> None:
        stored = manager.quarantine_file(sample)
        manager.remove_from_quarantine(stored.name)
        assert not stored.exists()
        assert manager.is_quarantined(stored.name) is False

    def test_remove_of_an_absent_name_is_a_no_op(self, manager: QuarantineManager) -> None:
        manager.remove_from_quarantine("never-existed.exe")
        assert manager.list_quarantined_files() == []

    def test_removal_is_not_the_only_way_to_clear(
        self, manager: QuarantineManager, sample: Path
    ) -> None:
        stored = manager.quarantine_file(sample)
        stored.unlink()
        manager.remove_from_quarantine(stored.name)


class TestConstruction:
    def test_directory_is_created_on_construction(self, tmp_path: Path) -> None:
        target = tmp_path / "created" / "quarantine"
        assert not target.exists()
        QuarantineManager(quarantine_dir=target)
        assert target.is_dir()

    def test_an_existing_directory_is_reused(self, tmp_path: Path) -> None:
        target = tmp_path / "existing"
        target.mkdir()
        (target / "keep.exe").write_bytes(b"x")
        QuarantineManager(quarantine_dir=target)
        assert (target / "keep.exe").exists()

