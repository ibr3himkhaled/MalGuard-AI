"""Behavioural tests for :class:`QuarantineManager` (SEC-20).

This module was at 0% coverage because nothing imports it -- see
``docs/deployment/SECURITY_LIMITATIONS.md`` §2, which records that quarantine is
defined but **not enforced** anywhere in the analysis pipeline.

These tests therefore pin the module's actual behaviour, including the two
properties that make wiring it up a non-trivial decision:

* ``quarantine_file`` copies *and then deletes* the original, so quarantine is
  destructive and the caller's file disappears;
* ``get_quarantine_path`` / ``is_quarantined`` take a bare filename and join it
  without containment, so they are a path-traversal primitive if ever exposed to
  a request.

Both are asserted deliberately. If either is ever changed, these tests fail, and
the failure is the reminder to update SECURITY_LIMITATIONS.md §2.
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
    def test_moves_the_file_and_names_it_by_digest(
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

    def test_the_original_is_deleted(self, manager: QuarantineManager, sample: Path) -> None:
        """Documented, asserted destructive behaviour: the copy is not a backup."""
        manager.quarantine_file(sample)
        assert not sample.exists()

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

    def test_get_quarantine_path_has_no_containment_check(
        self, manager: QuarantineManager, tmp_path: Path
    ) -> None:
        """SEC-20 §2: a bare name is joined without sanitising.

        This is the reason the method is not safe to expose on a route. The test
        exists so that adding containment is a deliberate, visible change.
        """
        outside = manager.quarantine_dir.parent.parent / "outside.exe"
        escaped = manager.get_quarantine_path(str(Path("..") / ".." / "outside.exe"))
        # Resolved, the path lands outside the quarantine directory entirely.
        assert escaped.resolve() == outside.resolve()
        assert manager.quarantine_dir.resolve() not in escaped.resolve().parents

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


class TestNotEnforced:
    """The gap SEC-20 records: no pipeline stage calls this."""

    def test_nothing_in_the_package_imports_the_manager(self) -> None:
        import ast

        root = Path(__file__).resolve().parents[2] / "malguard"
        offenders: list[str] = []
        for path in root.rglob("*.py"):
            if path.name == "quarantine.py" or "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("quarantine"):
                    offenders.append(f"{path.relative_to(root)}:{node.lineno}")
                elif isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        if alias.name in {"QuarantineManager", "quarantine_manager"}:
                            offenders.append(f"{path.relative_to(root)}:{node.lineno}")
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if "quarantine" in alias.name:
                            offenders.append(f"{path.relative_to(root)}:{node.lineno}")
        # QuarantineManager is instantiated at import time in quarantine.py only.
        assert offenders == [], (
            "quarantine is now referenced from the pipeline; update "
            "docs/deployment/SECURITY_LIMITATIONS.md section 2 to describe the "
            f"trigger policy that is now enforced. Offenders: {offenders}"
        )
