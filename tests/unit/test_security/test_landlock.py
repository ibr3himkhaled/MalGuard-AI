"""Kernel regression tests for the analysis worker filesystem boundary."""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from malguard.execution.landlock import landlock_abi_version


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or landlock_abi_version() < 1,
    reason="Landlock requires a supporting Linux kernel",
)
def test_landlock_allows_only_explicit_read_roots_and_private_writable_root(
    tmp_path: Path,
) -> None:
    readable = tmp_path / "readable"
    private_tmp = tmp_path / "worker-tmp"
    denied = tmp_path / "denied"
    for directory in (readable, private_tmp, denied):
        directory.mkdir()
    (readable / "evidence.txt").write_text("static evidence", encoding="utf-8")
    (denied / "secret.txt").write_text("must remain inaccessible", encoding="utf-8")

    script = textwrap.dedent(
        """
        import sys
        from pathlib import Path
        from malguard.execution.landlock import install_landlock

        readable, private_tmp, denied = map(Path, sys.argv[1:])
        install_landlock([readable], [private_tmp])
        assert (readable / "evidence.txt").read_text(encoding="utf-8") == "static evidence"

        try:
            (denied / "secret.txt").read_text(encoding="utf-8")
        except PermissionError:
            pass
        else:
            raise AssertionError("Landlock allowed reading an unlisted sibling directory")

        (private_tmp / "parser-output.bin").write_bytes(b"bounded temporary output")
        try:
            (readable / "must-not-write.txt").write_text("no", encoding="utf-8")
        except PermissionError:
            pass
        else:
            raise AssertionError("Landlock allowed writing to a read-only evidence root")
        """
    )
    repo_root = Path(__file__).resolve().parents[3]
    completed = subprocess.run(
        [sys.executable, "-c", script, str(readable), str(private_tmp), str(denied)],
        cwd=repo_root,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert completed.returncode == 0, (
        f"Landlock subprocess failed: {completed.stdout}\n{completed.stderr}"
    )
