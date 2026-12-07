from __future__ import annotations

import hashlib
import io
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from config.settings import settings
from malguard.execution import pool as pool_module
from malguard.execution import worker as worker_module


def test_sandbox_command_drops_secrets_and_mounts_only_private_sample(tmp_path):
    sample_dir = tmp_path / "per-worker-sample"
    sample_dir.mkdir(exist_ok=True)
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
        mock.patch.object(pool_module.sys, "platform", "linux"),
        mock.patch.object(pool_module.shutil, "which", return_value="/usr/bin/bwrap"),
    ):
        command, env, cwd = pool_module._sandbox_command(
            ["python", "-m", "malguard.execution.worker"],
            source_env,
            Path("/srv/app"),
            sample_source=sample_dir,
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
    sample_source_index = command.index(str(sample_dir.resolve()))
    assert command[sample_source_index - 1 : sample_source_index + 2] == [
        "--ro-bind", str(sample_dir.resolve()), "/tmp/malguard-uploads"
    ]
    assert str(settings.upload_path) not in command
    assert str(settings.retention_path) not in command
    assert "MALGUARD_WORKER_RETENTION_SOURCE" not in command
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


def test_sandbox_command_requires_private_sample_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "worker_os_sandbox_enabled", True)
    monkeypatch.setattr(settings, "worker_sandbox_binary", "bwrap")
    monkeypatch.setattr(pool_module.sys, "platform", "linux")
    monkeypatch.setattr(pool_module.shutil, "which", lambda _: "/usr/bin/bwrap")

    with pytest.raises(pool_module.WorkerUnavailable, match="private per-worker sample directory"):
        pool_module._sandbox_command(["python"], {}, tmp_path)


def test_stage_worker_sample_copies_and_verifies_only_one_file(tmp_path, monkeypatch):
    from malguard.execution.contracts import AnalysisJob

    upload_dir = tmp_path / "uploads"
    retention_dir = tmp_path / "retention"
    sample_dir = tmp_path / "worker-sample"
    upload_dir.mkdir(exist_ok=True)
    retention_dir.mkdir(exist_ok=True)
    sample_dir.mkdir(exist_ok=True)
    original = upload_dir / "customer-a.exe"
    payload = b"single customer sample payload"
    original.write_bytes(payload)
    monkeypatch.setattr(settings, "upload_dir", str(upload_dir))
    monkeypatch.setattr(settings, "retention_dir", str(retention_dir))

    job = AnalysisJob(
        analysis_id="stage-copy-1",
        storage_path=str(original),
        file_name="customer-a.exe",
        file_type="pe",
        sha256=hashlib.sha256(payload).hexdigest(),
        file_size=len(payload),
    )
    staged = pool_module._stage_worker_sample(job, sample_dir)

    assert staged.analysis_id == job.analysis_id
    assert staged.file_name == job.file_name
    assert staged.storage_path != job.storage_path
    assert Path(staged.storage_path).parent == sample_dir
    assert Path(staged.storage_path).read_bytes() == payload
    assert list(sample_dir.iterdir()) == [Path(staged.storage_path)]


def test_stage_worker_sample_accepts_a_verified_retention_rescan_source(tmp_path, monkeypatch):
    from malguard.execution.contracts import AnalysisJob

    upload_dir = tmp_path / "uploads"
    retention_dir = tmp_path / "retention"
    sample_dir = tmp_path / "worker-sample"
    upload_dir.mkdir(exist_ok=True)
    retention_dir.mkdir(exist_ok=True)
    sample_dir.mkdir(exist_ok=True)
    retained_source = retention_dir / "verified-sample.bin"
    payload = b"retained sample for a retro-hunt rescan"
    retained_source.write_bytes(payload)
    monkeypatch.setattr(settings, "upload_dir", str(upload_dir))
    monkeypatch.setattr(settings, "retention_dir", str(retention_dir))

    job = AnalysisJob(
        analysis_id="stage-retention-rescan",
        storage_path=str(retained_source),
        file_name="original-upload.exe",
        file_type="pe",
        sha256=hashlib.sha256(payload).hexdigest(),
        file_size=len(payload),
    )
    staged = pool_module._stage_worker_sample(job, sample_dir)

    assert Path(staged.storage_path).read_bytes() == payload
    assert Path(staged.storage_path).parent == sample_dir
    assert staged.file_name == job.file_name
    assert staged.file_type == job.file_type


def test_stage_worker_sample_rejects_source_outside_upload_and_retention(tmp_path, monkeypatch):
    from malguard.execution.contracts import AnalysisJob

    upload_dir = tmp_path / "uploads"
    retention_dir = tmp_path / "retention"
    sample_dir = tmp_path / "worker-sample"
    outside = tmp_path / "private.db"
    upload_dir.mkdir(exist_ok=True)
    retention_dir.mkdir(exist_ok=True)
    sample_dir.mkdir(exist_ok=True)
    outside.write_bytes(b"not an analysis sample")
    monkeypatch.setattr(settings, "upload_dir", str(upload_dir))
    monkeypatch.setattr(settings, "retention_dir", str(retention_dir))

    job = AnalysisJob(
        analysis_id="stage-outside-1",
        storage_path=str(outside),
        file_name="private.db",
        file_type="unknown",
        sha256=hashlib.sha256(outside.read_bytes()).hexdigest(),
        file_size=outside.stat().st_size,
    )
    with pytest.raises(pool_module.WorkerUnavailable, match="outside allowed upload/retention"):
        pool_module._stage_worker_sample(job, sample_dir)
    assert list(sample_dir.iterdir()) == []


def test_stage_worker_sample_rejects_digest_mismatch(tmp_path, monkeypatch):
    from malguard.execution.contracts import AnalysisJob

    upload_dir = tmp_path / "uploads"
    retention_dir = tmp_path / "retention"
    sample_dir = tmp_path / "worker-sample"
    upload_dir.mkdir(exist_ok=True)
    retention_dir.mkdir(exist_ok=True)
    sample_dir.mkdir(exist_ok=True)
    source = upload_dir / "sample.exe"
    source.write_bytes(b"changed content")
    monkeypatch.setattr(settings, "upload_dir", str(upload_dir))
    monkeypatch.setattr(settings, "retention_dir", str(retention_dir))

    job = AnalysisJob(
        analysis_id="stage-digest-1",
        storage_path=str(source),
        file_name="sample.exe",
        file_type="pe",
        sha256="0" * 64,
        file_size=source.stat().st_size,
    )
    with pytest.raises(pool_module.WorkerUnavailable, match="digest changed"):
        pool_module._stage_worker_sample(job, sample_dir)
    assert list(sample_dir.iterdir()) == []


def test_sandbox_worker_is_terminated_and_sample_dir_removed_after_each_job(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "worker_os_sandbox_enabled", True)
    sample_dir = tmp_path / "worker-sample"
    sample_dir.mkdir(exist_ok=True)
    (sample_dir / "sample.exe").write_bytes(b"sample")
    proc = mock.Mock()
    proc.stdin = io.BytesIO()
    proc.stdout = None
    proc.stderr = None
    proc.poll.return_value = 0
    worker = pool_module._Worker(proc, sample_dir=sample_dir)
    pool = pool_module.WorkerPool(max_workers=1)
    pool._workers.append(worker)

    pool._release(worker)

    assert proc.wait.called
    assert not sample_dir.exists()
    assert pool.stats()["workers"] == 0
    assert pool.stats()["jobs_completed"] == 1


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


def test_worker_sample_paths_map_only_the_private_staged_sample(tmp_path, monkeypatch):
    sample_root = tmp_path / "worker-samples" / "one-job"
    shared_retention = tmp_path / "retention"
    monkeypatch.setenv("MALGUARD_WORKER_UPLOAD_SOURCE", str(sample_root))
    monkeypatch.setenv("MALGUARD_WORKER_UPLOAD_TARGET", "/tmp/malguard-uploads")
    monkeypatch.delenv("MALGUARD_WORKER_RETENTION_SOURCE", raising=False)
    monkeypatch.delenv("MALGUARD_WORKER_RETENTION_TARGET", raising=False)

    assert worker_module._sandbox_storage_path(str(sample_root / "sample.exe")) == (
        Path("/tmp/malguard-uploads") / "sample.exe"
    )
    with pytest.raises(ValueError, match="outside configured worker sandbox mounts"):
        worker_module._sandbox_storage_path(str(shared_retention / "sample.bin"))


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
        "unshare_syscall_blocked",
        "setns_syscall_blocked",
        "_namespace_is_private",
        '"parent_namespaces"',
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
