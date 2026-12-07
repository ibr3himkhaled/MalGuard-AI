"""Live, non-destructive verification of the Linux worker sandbox.

Run inside the production Compose container after installing the host
AppArmor profile::

    docker compose exec -T malguard python -m malguard.execution.sandbox_probe

The probe exercises the same Bubblewrap command builder and worker seccomp
installer used by real analysis workers. It creates temporary benign files
inside the configured upload/data volumes and removes them on exit.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

from config.settings import settings
from malguard.execution.pool import (
    _sandbox_command,
    _verify_sandbox_available,
    build_worker_environment,
)


def _probe_program(
    *,
    sample_name: str,
    sample_content: str,
    sentinel_name: str,
    expected_api_secret_digest: str,
    parent_namespaces: dict[str, str],
) -> str:
    """Build the small stdlib-only program that runs inside Bubblewrap."""
    values = json.dumps(
        {
            "sample_name": sample_name,
            "sample_content": sample_content,
            "sentinel_name": sentinel_name,
            "expected_api_secret_digest": expected_api_secret_digest,
            "parent_namespaces": parent_namespaces,
        }
    )
    return f"""
import ctypes
import errno
import hashlib
import json
import os
import socket
import sys
from pathlib import Path

from malguard.execution.worker import _install_worker_os_limits

expected = json.loads({values!r})
_install_worker_os_limits()

checks = {{}}
sample = Path("/tmp/malguard-uploads") / expected["sample_name"]
sentinel = Path("/srv/data") / expected["sentinel_name"]

try:
    checks["sample_readable"] = sample.read_text(encoding="utf-8") == expected["sample_content"]
except OSError:
    checks["sample_readable"] = False

try:
    sample.write_text("must-not-overwrite", encoding="utf-8")
    checks["sample_read_only"] = False
except OSError:
    checks["sample_read_only"] = True

checks["host_data_hidden"] = not sentinel.exists()
try:
    sentinel.write_text("worker-private-tmpfs-marker", encoding="utf-8")
    checks["private_tmpfs_writable"] = True
except OSError:
    checks["private_tmpfs_writable"] = False

for namespace, parent_identity in expected["parent_namespaces"].items():
    try:
        worker_identity = os.readlink(f"/proc/self/ns/{{namespace}}")
        checks[f"{{namespace}}_namespace_is_private"] = worker_identity != parent_identity
    except OSError:
        checks[f"{{namespace}}_namespace_is_private"] = False

worker_secret = os.environ.get("MALGUARD_SECRET_KEY", "")
checks["api_secret_not_inherited"] = (
    bool(worker_secret)
    and hashlib.sha256(worker_secret.encode("utf-8")).hexdigest()
    != expected["expected_api_secret_digest"]
)
checks["database_url_not_inherited"] = "MALGUARD_DATABASE_URL" not in os.environ
checks["sensitive_environment_not_inherited"] = not any(
    marker in key.upper()
    for key in os.environ
    for marker in (
        "API_TOKEN",
        "API_KEY",
        "PASSWORD",
        "PRIVATE_KEY",
        "DATABASE_URL",
        "SECRET_ENCRYPTION",
    )
)

env_file = Path("/srv/app/.env")
checks["dotenv_hidden"] = not env_file.exists() or env_file.read_bytes() == b""

status = {{}}
for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
    key, separator, value = line.partition(":")
    if separator:
        status[key] = value.strip()
try:
    checks["worker_seccomp_active"] = status.get("Seccomp") == "2"
    checks["worker_seccomp_filters"] = int(status.get("Seccomp_filters", "0")) >= 2
    checks["no_new_privileges"] = status.get("NoNewPrivs") == "1"
except ValueError:
    checks["worker_seccomp_active"] = False
    checks["worker_seccomp_filters"] = False
    checks["no_new_privileges"] = False

try:
    apparmor = Path("/proc/self/attr/current").read_text(encoding="utf-8").strip()
except OSError:
    apparmor = ""
checks["apparmor_profile_enforced"] = (
    "malguard-bwrap" in apparmor and "enforce" in apparmor
)

try:
    network_socket = socket.socket()
except OSError as exc:
    checks["worker_network_syscalls_blocked"] = exc.errno in (errno.EPERM, errno.EACCES)
else:
    network_socket.close()
    checks["worker_network_syscalls_blocked"] = False

# The Docker seccomp profile permits these while Bubblewrap creates its
# namespaces. The worker's stacked filter must deny them after exec. Invalid
# arguments distinguish a seccomp EPERM from the normal EINVAL/EBADF errors.
libc = ctypes.CDLL(None, use_errno=True)
libc.unshare.argtypes = [ctypes.c_int]
libc.unshare.restype = ctypes.c_int
ctypes.set_errno(0)
unshare_result = libc.unshare(0)
checks["unshare_syscall_blocked"] = (
    unshare_result == -1 and ctypes.get_errno() == errno.EPERM
)

libc.setns.argtypes = [ctypes.c_int, ctypes.c_int]
libc.setns.restype = ctypes.c_int
ctypes.set_errno(0)
setns_result = libc.setns(-1, 0)
checks["setns_syscall_blocked"] = (
    setns_result == -1 and ctypes.get_errno() == errno.EPERM
)

print(json.dumps(checks, sort_keys=True))
sys.exit(0 if all(checks.values()) else 1)
"""


def main() -> int:
    """Run the live sandbox probe and preserve the host data volume."""
    if not sys.platform.startswith("linux"):
        print("FAIL: the worker OS sandbox is Linux-only", file=sys.stderr)
        return 2
    if not settings.worker_os_sandbox_enabled or not settings.require_worker_seccomp:
        print(
            "FAIL: production worker Bubblewrap and seccomp must both be enabled",
            file=sys.stderr,
        )
        return 2

    _verify_sandbox_available()

    data_root = settings.data_path.expanduser().resolve()
    sample_root = data_root / "worker-samples"
    sample_root.mkdir(parents=True, exist_ok=True)
    data_root.mkdir(parents=True, exist_ok=True)

    nonce = secrets.token_hex(12)
    sample_name = f".malguard-sandbox-probe-{nonce}.txt"
    sentinel_name = f".malguard-sandbox-probe-{nonce}.secret"
    sample_content = f"benign-malguard-sandbox-probe:{nonce}"
    host_sentinel_content = f"host-data-must-remain-unchanged:{nonce}"
    sample_dir = sample_root / f"probe-{nonce}"
    sample_path = sample_dir / sample_name
    sentinel_path = data_root / sentinel_name
    sample_dir_created = False
    sample_created = False
    sentinel_created = False

    try:
        sample_dir.mkdir(mode=0o700, exist_ok=False)
        sample_dir_created = True
        # Exclusive creation prevents the probe from overwriting an existing
        # file, even in the astronomically unlikely event of a nonce collision.
        with sample_path.open("x", encoding="utf-8") as handle:
            handle.write(sample_content)
        sample_created = True
        with sentinel_path.open("x", encoding="utf-8") as handle:
            handle.write(host_sentinel_content)
        sentinel_created = True

        secret_digest = hashlib.sha256(settings.secret_key.encode("utf-8")).hexdigest()
        parent_namespaces = {
            name: os.readlink(f"/proc/self/ns/{name}")
            for name in ("user", "net", "ipc", "pid", "mnt")
        }
        probe = _probe_program(
            sample_name=sample_name,
            sample_content=sample_content,
            sentinel_name=sentinel_name,
            expected_api_secret_digest=secret_digest,
            parent_namespaces=parent_namespaces,
        )
        command, child_env, cwd = _sandbox_command(
            [sys.executable, "-c", probe],
            build_worker_environment(),
            Path.cwd(),
            sample_source=sample_dir,
        )
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=child_env,
            timeout=30,
            check=False,
        )

        if completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", "replace")[-2000:]
            try:
                report = json.loads(completed.stdout.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                report = None
            print(
                json.dumps(
                    {
                        "passed": False,
                        "exit_code": completed.returncode,
                        "checks": report,
                        "stderr_tail": detail,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 1

        try:
            checks = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(f"FAIL: worker probe returned invalid JSON: {exc}", file=sys.stderr)
            return 1

        host_data_unchanged = sentinel_path.read_text(encoding="utf-8") == (
            host_sentinel_content
        )
        checks["host_data_unchanged_after_worker_exit"] = host_data_unchanged
        passed = all(checks.values())
        print(json.dumps({"passed": passed, "checks": checks}, indent=2, sort_keys=True))
        return 0 if passed else 1
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"FAIL: live worker sandbox probe could not complete: {exc}", file=sys.stderr)
        return 1
    finally:
        if sample_created:
            sample_path.unlink(missing_ok=True)
        if sentinel_created:
            sentinel_path.unlink(missing_ok=True)
        if sample_dir_created:
            shutil.rmtree(sample_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
