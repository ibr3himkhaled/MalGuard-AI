"""Windows path resolution and containment for the experimental root.

All tests use temporary directories and never touch repository files. On hosts
where symlink creation is unavailable, the symlink-escape test is skipped and
the limitation is recorded by the test body; the containment checks remain
enforced.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from malguard.ml.registry.model_registry import resolve_experimental_root


class TestWindowsPathResolution:
    def test_absolute_path_returned_normally(self, tmp_path: Path):
        experiments = tmp_path / "experiments"
        experiments.mkdir()
        resolved = resolve_experimental_root(tmp_path / "models", configured=str(experiments))
        assert resolved == experiments.resolve()

    def test_relative_path_is_resolved_relative_to_cwd(self, tmp_path: Path, monkeypatch):
        experiments = tmp_path / "experiments"
        experiments.mkdir()
        monkeypatch.chdir(tmp_path)
        resolved = resolve_experimental_root(tmp_path / "models", configured="experiments")
        assert resolved == experiments.resolve()

    def test_path_with_spaces_is_preserved(self, tmp_path: Path):
        experiments = tmp_path / "exp dir with spaces"
        experiments.mkdir()
        resolved = resolve_experimental_root(tmp_path / "models", configured=str(experiments))
        assert resolved == experiments.resolve()

    def test_path_with_unicode_is_preserved(self, tmp_path: Path):
        experiments = tmp_path / "эксперименты"
        experiments.mkdir()
        resolved = resolve_experimental_root(tmp_path / "models", configured=str(experiments))
        assert resolved == experiments.resolve()

    def test_empty_configuration_falls_back_to_sibling(self, tmp_path: Path):
        resolved = resolve_experimental_root(tmp_path / "models", configured="")
        assert resolved == (tmp_path / "experiments").resolve()

    def test_missing_directory_is_returned_without_creation(self, tmp_path: Path):
        missing = tmp_path / "not_mounted"
        resolved = resolve_experimental_root(tmp_path / "models", configured=str(missing))
        assert resolved == missing.resolve()
        assert not missing.exists()

    def test_traversal_escape_is_rejected(self, tmp_path: Path):
        outside = tmp_path / "outside"
        outside.mkdir()
        bad = tmp_path / "models" / ".." / ".." / "outside"
        with pytest.raises(ValueError):
            resolve_experimental_root(tmp_path / "models", configured=str(bad))

    def test_absolute_escape_outside_allowed_roots_is_rejected(self, tmp_path: Path):
        outside = tmp_path.parent / f"{tmp_path.name}_outside"
        outside.mkdir()
        with pytest.raises(ValueError):
            resolve_experimental_root(tmp_path / "models", configured=str(outside))

    def test_symlink_escape_rejected_if_creatable(self, tmp_path: Path):
        if os.name != "nt":
            pytest.skip("Windows symlink test")

        allowed = tmp_path / "allowed"
        allowed.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()

        link = tmp_path / "allowed_link"
        try:
            os.symlink(str(outside), str(link), target_is_directory=True)
        except OSError:
            pytest.skip("symlink creation unavailable on this host (permissions)")

        with pytest.raises(ValueError):
            resolve_experimental_root(tmp_path / "models", configured=str(link))

    def test_junction_escape_rejected(self, tmp_path: Path):
        """A directory junction that points outside the deployment root is refused.

        Junction creation needs no elevated privilege on Windows, so this check
        runs wherever the host allows it -- unlike symbolic links, which need
        either Administrator or Developer Mode.
        """
        if os.name != "nt":
            pytest.skip("Windows junction test")

        allowed = tmp_path / "allowed"
        allowed.mkdir()
        # The permitted root is the deployment root -- the parent of the
        # production model directory -- so the escape target must sit outside
        # ``tmp_path`` entirely.
        outside = tmp_path.parent / f"{tmp_path.name}_junction_target"
        outside.mkdir()
        try:
            link = allowed / "escape"
            result = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link), str(outside)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if result.returncode != 0:
                pytest.skip(f"junction creation unavailable on this host: {result.stderr.strip()}")

            with pytest.raises(ValueError):
                resolve_experimental_root(tmp_path / "models", configured=str(link))
        finally:
            link_path = allowed / "escape"
            if link_path.exists():
                subprocess.run(
                    ["cmd", "/c", "rmdir", str(link_path)],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
            if outside.exists():
                outside.rmdir()

    def test_junction_inside_the_deployment_root_is_accepted(self, tmp_path: Path):
        """A junction that stays inside the permitted root is not a denial."""
        if os.name != "nt":
            pytest.skip("Windows junction test")

        allowed = tmp_path / "allowed"
        allowed.mkdir()
        inside = tmp_path / "inside"
        inside.mkdir()

        link = allowed / "inside_link"
        result = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(inside)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode != 0:
            pytest.skip(f"junction creation unavailable on this host: {result.stderr.strip()}")

        resolved = resolve_experimental_root(tmp_path / "models", configured=str(link))
        assert resolved == inside.resolve()
