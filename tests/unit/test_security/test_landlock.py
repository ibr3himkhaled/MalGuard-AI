"""Kernel regression tests for the analysis worker filesystem boundary."""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from malguard.execution.landlock import (
    _IOCTL_DEV,
    _rights_for_abi,
    install_landlock,
    landlock_abi_version,
    validate_worker_state_paths,
)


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
        for path in (denied / "secret.txt",):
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


def test_worker_landlock_preflight_rejects_state_inside_source_root(
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    source = tmp_path / "source"
    state = source / "data"
    source.mkdir()
    settings = SimpleNamespace(
        data_path=state,
        upload_path=state / "uploads",
        quarantine_path=state / "quarantine",
        report_path=state / "reports",
        retention_path=state / "retention",
        log_file=state / "logs" / "malguard.log",
    )
    with pytest.raises(RuntimeError, match="outside the readable source tree"):
        validate_worker_state_paths(source, settings)


def test_worker_landlock_preflight_accepts_external_state_paths(
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    source = tmp_path / "source"
    state = tmp_path / "state"
    source.mkdir()
    state.mkdir()
    settings = SimpleNamespace(
        data_path=state,
        upload_path=state / "uploads",
        quarantine_path=state / "quarantine",
        report_path=state / "reports",
        retention_path=state / "retention",
        log_file=state / "logs" / "malguard.log",
    )
    validate_worker_state_paths(source, settings)


def test_worker_landlock_preflight_rejects_live_env_file(
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    source = tmp_path / "source"
    state = tmp_path / "state"
    source.mkdir()
    state.mkdir()
    (source / ".env.production").write_text("secret", encoding="utf-8")
    settings = SimpleNamespace(
        data_path=state,
        upload_path=state / "uploads",
        quarantine_path=state / "quarantine",
        report_path=state / "reports",
        retention_path=state / "retention",
        log_file=state / "logs" / "malguard.log",
    )
    with pytest.raises(RuntimeError, match="live credentials outside"):
        validate_worker_state_paths(source, settings)



def test_landlock_ioctl_device_right_is_handled_but_never_granted() -> None:
    handled, readable, writable = _rights_for_abi(5)
    assert handled & _IOCTL_DEV
    assert not (readable & _IOCTL_DEV)
    assert not (writable & _IOCTL_DEV)
