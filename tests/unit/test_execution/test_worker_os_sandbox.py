from __future__ import annotations

import subprocess
from pathlib import Path
from unittest import mock

import pytest

from config.settings import settings
from malguard.execution import pool as pool_module
from malguard.execution import worker as worker_module


def test_sandbox_command_drops_secrets_and_keeps_worker_flag_true(tmp_path):
    upload_dir = tmp_path / "uploads"
    retention_dir = tmp_path / "retention"
    upload_dir.mkdir(exist_ok=True)
    retention_dir.mkdir(exist_ok=True)
    source_env = {
        "PATH": "/usr/bin",
        "PYTHONPATH": "/srv/app",
        "MALGUARD_SECRET_KEY": "api-session-secret",
        "MALGUARD_API_TOKEN": "api-token-secret",
        "MALGUARD_WORKER_PROCESS": "1",
        "MALGUARD_WORKER_OS_SANDBOX_ENABLED": "true",
    }

    with (
        mock.patch.object(settings, "worker_os_sandbox_enabled", True),
        mock.patch.object(settings, "worker_sandbox_binary", "bwrap"),
        mock.patch.object(settings, "upload_dir", str(upload_dir)),
        mock.patch.object(settings, "retention_dir", str(retention_dir)),
        mock.patch.object(pool_module.sys, "platform", "linux"),
        mock.patch.object(pool_module.shutil, "which", return_value="/usr/bin/bwrap"),
    ):
        command, env, cwd = pool_module._sandbox_command(
            ["python", "-m", "malguard.execution.worker"],
            source_env,
            Path("/srv/app"),
        )

    assert command[0] == "/usr/bin/bwrap"
    assert "--unshare-user" in command
    assert "--unshare-net" in command
    assert "--unshare-pid" in command
    tmpfs_pairs = [
        command[i : i + 2]
        for i in range(len(command) - 1)
        if command[i] == "--tmpfs"
    ]
    assert ["--tmpfs", "/tmp"] in tmpfs_pairs
    assert ["--tmpfs", "/run"] in tmpfs_pairs
    root_mount = command.index("--ro-bind")
    assert command[root_mount : root_mount + 3] == ["--ro-bind", "/", "/"]
    assert ["--ro-bind-try", "/srv/datasets", "/srv/datasets"][0] in command
    assert "api-session-secret" not in repr(command)
    assert "api-token-secret" not in repr(command)
    assert "MALGUARD_SECRET_KEY" not in env
    assert "MALGUARD_API_TOKEN" not in env
    assert env["MALGUARD_WORKER_PROCESS"] == "1"
    flag_index = command.index("MALGUARD_WORKER_OS_SANDBOX_ENABLED")
    assert command[flag_index + 1] == "true"
    assert cwd == Path("/srv/app")


def test_sandbox_command_fails_when_bubblewrap_is_missing(tmp_path):
    with (
        mock.patch.object(settings, "worker_os_sandbox_enabled", True),
        mock.patch.object(settings, "upload_dir", str(tmp_path / "uploads")),
        mock.patch.object(settings, "retention_dir", str(tmp_path / "retention")),
        mock.patch.object(pool_module.sys, "platform", "linux"),
        mock.patch.object(pool_module.shutil, "which", return_value=None),
    ):
        with pytest.raises(pool_module.WorkerUnavailable, match="unavailable"):
            pool_module._sandbox_command(["python"], {}, tmp_path)


def test_sandbox_storage_validation_rejects_default_repo_data_dir(monkeypatch):
    monkeypatch.setattr(settings, "data_dir", "")
    monkeypatch.setattr(settings, "database_url", "")
    monkeypatch.delenv("MALGUARD_DATA_DIR", raising=False)
    monkeypatch.delenv("MALGUARD_DATABASE_URL", raising=False)

    with pytest.raises(RuntimeError, match="MalGuard data storage to resolve under /srv/data"):
        pool_module._validate_sandbox_storage_paths()


def _configure_private_sandbox_storage(monkeypatch):
    monkeypatch.setattr(settings, "data_dir", "/srv/data")
    monkeypatch.setattr(settings, "upload_dir", "/srv/data/uploads")
    monkeypatch.setattr(settings, "quarantine_dir", "/srv/data/quarantine")
    monkeypatch.setattr(settings, "retention_dir", "/srv/data/retention")
    monkeypatch.setattr(settings, "report_dir", "/srv/data/reports")
    monkeypatch.setattr(settings, "log_file", "/srv/data/logs/malguard.log")
    monkeypatch.setattr(settings, "database_url", "")
    monkeypatch.delenv("MALGUARD_DATA_DIR", raising=False)
    monkeypatch.delenv("MALGUARD_DATABASE_URL", raising=False)


def test_sandbox_storage_validation_accepts_data_and_sqlite_db_under_root(monkeypatch):
    _configure_private_sandbox_storage(monkeypatch)

    pool_module._validate_sandbox_storage_paths()


@pytest.mark.parametrize(
    ("setting_name", "env_name"),
    [
        ("upload_dir", "MALGUARD_UPLOAD_DIR"),
        ("quarantine_dir", "MALGUARD_QUARANTINE_DIR"),
        ("retention_dir", "MALGUARD_RETENTION_DIR"),
        ("report_dir", "MALGUARD_REPORT_DIR"),
        ("log_file", "MALGUARD_LOG_FILE"),
    ],
)
def test_sandbox_storage_validation_rejects_private_paths_outside_root(
    monkeypatch, setting_name, env_name
):
    _configure_private_sandbox_storage(monkeypatch)
    monkeypatch.setattr(settings, setting_name, "/var/lib/malguard/private")

    with pytest.raises(RuntimeError, match=f"{env_name} to resolve under /srv/data"):
        pool_module._validate_sandbox_storage_paths()


def test_sandbox_storage_validation_rejects_sqlite_database_outside_root(monkeypatch):
    _configure_private_sandbox_storage(monkeypatch)
    monkeypatch.setenv("MALGUARD_DATA_DIR", "")
    monkeypatch.setenv("MALGUARD_DATABASE_URL", "sqlite:////var/lib/malguard/prod.db")

    with pytest.raises(RuntimeError, match="SQLite database file under /srv/data"):
        pool_module._validate_sandbox_storage_paths()


def test_sandbox_storage_validation_allows_external_db_dsn_with_private_local_data(monkeypatch):
    _configure_private_sandbox_storage(monkeypatch)
    monkeypatch.setenv("MALGUARD_DATA_DIR", "")
    monkeypatch.setenv("MALGUARD_DATABASE_URL", "postgresql://db.example/malguard")

    pool_module._validate_sandbox_storage_paths()


def test_sandbox_preflight_mounts_runtime_root_and_fails_closed(monkeypatch):
    completed = subprocess.CompletedProcess(
        args=["bwrap"], returncode=0, stdout=b"", stderr=b""
    )
    monkeypatch.setattr(settings, "env", "development")
    monkeypatch.setattr(settings, "worker_os_sandbox_enabled", True)
    monkeypatch.setattr(settings, "worker_sandbox_binary", "bwrap")
    _configure_private_sandbox_storage(monkeypatch)
    monkeypatch.setattr(pool_module.sys, "platform", "linux")
    monkeypatch.setattr(pool_module.shutil, "which", lambda _: "/usr/bin/bwrap")
    with mock.patch.object(pool_module.subprocess, "run", return_value=completed) as run:
        pool_module._verify_sandbox_available()
    probe = run.call_args.args[0]
    root_mount = probe.index("--ro-bind")
    assert probe[root_mount : root_mount + 3] == ["--ro-bind", "/", "/"]
    assert pool_module.sys.executable in probe
    assert "pass" in probe

    denied = subprocess.CompletedProcess(
        args=["bwrap"], returncode=1, stdout=b"",
        stderr=b"No permissions to create new namespace",
    )
    with mock.patch.object(pool_module.subprocess, "run", return_value=denied):
        with pytest.raises(RuntimeError, match="No permissions to create new namespace"):
            pool_module._verify_sandbox_available()


def test_linux_production_requires_sandbox_at_pool_start(monkeypatch):
    monkeypatch.setattr(settings, "env", "production")
    monkeypatch.setattr(settings, "worker_os_sandbox_enabled", False)
    monkeypatch.setattr(pool_module.sys, "platform", "linux")

    with pytest.raises(RuntimeError, match="requires MALGUARD_WORKER_OS_SANDBOX_ENABLED"):
        pool_module._verify_sandbox_available()


def test_worker_pool_does_not_start_when_sandbox_preflight_fails():
    instance = pool_module.WorkerPool(max_workers=1)
    with mock.patch.object(
        pool_module, "_verify_sandbox_available",
        side_effect=RuntimeError("sandbox unavailable"),
    ):
        with pytest.raises(RuntimeError, match="sandbox unavailable"):
            instance.start()
    assert instance._running is False
    assert instance._reaper is None


def test_worker_sample_paths_map_to_read_only_mounts(tmp_path, monkeypatch):
    uploads = tmp_path / "uploads"
    retention = tmp_path / "retention"
    monkeypatch.setenv("MALGUARD_WORKER_UPLOAD_SOURCE", str(uploads))
    monkeypatch.setenv("MALGUARD_WORKER_UPLOAD_TARGET", "/tmp/malguard-uploads")
    monkeypatch.setenv("MALGUARD_WORKER_RETENTION_SOURCE", str(retention))
    monkeypatch.setenv("MALGUARD_WORKER_RETENTION_TARGET", "/tmp/malguard-retention")

    assert worker_module._sandbox_storage_path(str(uploads / "a" / "sample.exe")) == (
        Path("/tmp/malguard-uploads") / "a" / "sample.exe"
    )
    assert worker_module._sandbox_storage_path(str(retention / "sample.pdf")) == (
        Path("/tmp/malguard-retention") / "sample.pdf"
    )


def test_live_sandbox_probe_program_compiles_and_checks_boundaries():
    from malguard.execution.sandbox_probe import _probe_program

    program = _probe_program(
        sample_name="probe-sample.txt",
        sample_content="benign-test-content",
        sentinel_name="probe-sentinel.secret",
        expected_api_secret_digest="a" * 64,
        parent_namespaces={
            "user": "user:[parent]",
            "net": "net:[parent]",
            "ipc": "ipc:[parent]",
            "pid": "pid:[parent]",
            "mnt": "mnt:[parent]",
        },
    )
    compile(program, "<malguard-sandbox-probe>", "exec")

    for required_check in (
        "sample_readable",
        "sample_read_only",
        "host_data_hidden",
        "private_tmpfs_writable",
        "api_secret_not_inherited",
        "database_url_not_inherited",
        "worker_seccomp_active",
        "worker_seccomp_filters",
        "no_new_privileges",
        "apparmor_profile_enforced",
        "worker_network_syscalls_blocked",
        "user_namespace_is_private",
        "net_namespace_is_private",
        "ipc_namespace_is_private",
        "pid_namespace_is_private",
        "mnt_namespace_is_private",
    ):
        assert required_check in program


def test_worker_rejects_sample_paths_outside_sandbox_mounts(tmp_path, monkeypatch):
    uploads = tmp_path / "uploads"
    retention = tmp_path / "retention"
    uploads.mkdir(exist_ok=True)
    retention.mkdir(exist_ok=True)
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"not an allowed analysis sample")

    monkeypatch.setenv("MALGUARD_WORKER_UPLOAD_SOURCE", str(uploads))
    monkeypatch.setenv("MALGUARD_WORKER_UPLOAD_TARGET", "/tmp/malguard-uploads")
    monkeypatch.setenv("MALGUARD_WORKER_RETENTION_SOURCE", str(retention))
    monkeypatch.setenv("MALGUARD_WORKER_RETENTION_TARGET", "/tmp/malguard-retention")

    with pytest.raises(ValueError, match="outside configured worker sandbox mounts"):
        worker_module._sandbox_storage_path(str(outside))
