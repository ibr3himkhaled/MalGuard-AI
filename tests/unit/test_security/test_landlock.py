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
def test_landlock_allows_private_tmp_and_null_sink_but_denies_unlisted_paths(
    tmp_path: Path,
) -> None:
    readable = tmp_path / "readable"
    private_tmp = tmp_path / "worker-tmp"
    denied = tmp_path / "denied"
    for directory in (readable, private_tmp, denied):
        directory.mkdir()
    (readable / "evidence.txt").write_text("static evidence", encoding="utf-8")
    secret = readable / ".env"
    secret.write_text("secret", encoding="utf-8")
    (denied / "secret.txt").write_text("must remain inaccessible", encoding="utf-8")

    script = textwrap.dedent(
        """
        import sys
        from pathlib import Path
        from malguard.execution.landlock import install_landlock

        readable, private_tmp, denied = map(Path, sys.argv[1:])
        install_landlock(
            [readable, Path('/dev/urandom'), Path('/dev/random')],
            [private_tmp, Path('/dev/null')],
            denied_paths=[readable / '.env'],
            list_only_paths=[Path('/dev')],
        )
        assert (readable / "evidence.txt").read_text(encoding="utf-8") == "static evidence"
        with open('/dev/null', 'w', encoding='utf-8') as sink:
            sink.write('discarded')
        try:
            open('/dev/zero', 'rb').close()
        except PermissionError:
            pass
        else:
            raise AssertionError("Landlock allowed reading an unlisted device")
        for path in (denied / "secret.txt", readable / ".env"):
            try:
                path.read_text(encoding="utf-8")
            except PermissionError:
                pass
            else:
                raise AssertionError(f"Landlock allowed an unlisted path: {path.name}")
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
