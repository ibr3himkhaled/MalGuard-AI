"""Linux Landlock filesystem confinement for untrusted analysis workers.

The caller supplies read-only roots and one private writable directory. Paths
outside those roots are denied after restrict_self() succeeds. Landlock is a
filesystem boundary only; seccomp separately denies networking.
"""
from __future__ import annotations

import ctypes
import os
import platform
import sys
from pathlib import Path
from typing import Iterable

_SYSCALLS = {
    "x86_64": (444, 445, 446),
    "amd64": (444, 445, 446),
    "aarch64": (444, 445, 446),
    "arm64": (444, 445, 446),
    "riscv64": (444, 445, 446),
}
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38

_EXECUTE = 1 << 0
_WRITE_FILE = 1 << 1
_READ_FILE = 1 << 2
_READ_DIR = 1 << 3
_REMOVE_DIR = 1 << 4
_REMOVE_FILE = 1 << 5
_MAKE_CHAR = 1 << 6
_MAKE_DIR = 1 << 7
_MAKE_REG = 1 << 8
_MAKE_SOCK = 1 << 9
_MAKE_FIFO = 1 << 10
_MAKE_BLOCK = 1 << 11
_MAKE_SYM = 1 << 12
_REFER = 1 << 13
_TRUNCATE = 1 << 14
_IOCTL_DEV = 1 << 15


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
        ("reserved", ctypes.c_uint32),
    ]


def _syscalls() -> tuple[int, int, int]:
    machine = platform.machine().lower()
    try:
        return _SYSCALLS[machine]
    except KeyError as exc:
        raise RuntimeError(
            f"Landlock syscall numbers are not defined for architecture {machine!r}"
        ) from exc


def landlock_abi_version() -> int:
    """Return the kernel Landlock ABI version, or 0 when unavailable."""
    if not sys.platform.startswith("linux"):
        return 0
    try:
        create_ruleset, _, _ = _syscalls()
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        result = int(
            libc.syscall(
                create_ruleset,
                ctypes.c_void_p(),
                ctypes.c_size_t(0),
                ctypes.c_uint32(_CREATE_RULESET_VERSION),
            )
        )
        return result if result > 0 else 0
    except (OSError, RuntimeError, AttributeError):
        return 0


def _rights_for_abi(abi: int) -> tuple[int, int, int]:
    handled = (
        _EXECUTE
        | _WRITE_FILE
        | _READ_FILE
        | _READ_DIR
        | _REMOVE_DIR
        | _REMOVE_FILE
        | _MAKE_CHAR
        | _MAKE_DIR
        | _MAKE_REG
        | _MAKE_SOCK
        | _MAKE_FIFO
        | _MAKE_BLOCK
        | _MAKE_SYM
    )
    if abi >= 2:
        handled |= _REFER
    if abi >= 3:
        handled |= _TRUNCATE
    if abi >= 5:
        handled |= _IOCTL_DEV
    readable = _EXECUTE | _READ_FILE | _READ_DIR
    writable = readable | _WRITE_FILE | _REMOVE_DIR | _REMOVE_FILE | _MAKE_DIR | _MAKE_REG
    if abi >= 2:
        writable |= _REFER
    if abi >= 3:
        writable |= _TRUNCATE
    return handled, readable, writable


def _normalise_rules(
    read_only_paths: Iterable[Path],
    writable_paths: Iterable[Path],
    readable_rights: int,
    writable_rights: int,
    list_only_paths: Iterable[Path] = (),
) -> dict[Path, int]:
    rules: dict[Path, int] = {}

    def add(path: Path, rights: int) -> None:
        resolved = path.expanduser().resolve(strict=True)
        if resolved.is_dir():
            for parent in reversed(resolved.parents):
                rules[parent] = rules.get(parent, 0) | _EXECUTE
            rules[resolved] = rules.get(resolved, 0) | rights
        elif resolved.is_file() or resolved.is_char_device():
            for parent in reversed(resolved.parents):
                rules[parent] = rules.get(parent, 0) | _EXECUTE
            file_rights = rights & (_READ_FILE | _WRITE_FILE)
            rules[resolved] = rules.get(resolved, 0) | file_rights
        else:
            raise RuntimeError(f"Landlock rule path is not a file or directory: {resolved}")

    for path in read_only_paths:
        add(Path(path), readable_rights)
    for path in writable_paths:
        add(Path(path), writable_rights)
    # Directory listing without file reads is useful for /dev while avoiding
    # broad access to device nodes.
    for path in list_only_paths:
        add(Path(path), _EXECUTE | _READ_DIR)
    return rules


def install_landlock(
    read_only_paths: Iterable[Path],
    writable_paths: Iterable[Path],
    list_only_paths: Iterable[Path] = (),
) -> int:
    """Confine this process and descendants; return the Landlock ABI used."""
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Landlock is Linux-only")
    create_ruleset, add_rule, restrict_self = _syscalls()
    abi = landlock_abi_version()
    if abi < 1:
        raise RuntimeError("the running Linux kernel does not support Landlock")
    handled, readable, writable = _rights_for_abi(abi)
    rules = _normalise_rules(
        read_only_paths, writable_paths, readable, writable,
        list_only_paths=list_only_paths,
    )

    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    ruleset_attr = _RulesetAttr(handled)
    ruleset_fd = int(
        libc.syscall(
            create_ruleset,
            ctypes.byref(ruleset_attr),
            ctypes.sizeof(ruleset_attr),
            ctypes.c_uint32(0),
        )
    )
    if ruleset_fd < 0:
        error = ctypes.get_errno()
        raise OSError(error, "landlock_create_ruleset failed")

    path_fds: list[int] = []
    try:
        for path, rights in rules.items():
            path_fd = os.open(path, getattr(os, "O_PATH", 0o10000000) | os.O_CLOEXEC)
            path_fds.append(path_fd)
            attr = _PathBeneathAttr(rights, path_fd, 0)
            result = int(
                libc.syscall(
                    add_rule,
                    ctypes.c_int(ruleset_fd),
                    ctypes.c_int(_RULE_PATH_BENEATH),
                    ctypes.byref(attr),
                    ctypes.c_uint32(0),
                )
            )
            if result != 0:
                error = ctypes.get_errno()
                raise OSError(error, f"landlock_add_rule failed for {path}")

        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            error = ctypes.get_errno()
            raise OSError(error, "PR_SET_NO_NEW_PRIVS failed before Landlock")
        result = int(
            libc.syscall(
                restrict_self,
                ctypes.c_int(ruleset_fd),
                ctypes.c_uint32(0),
            )
        )
        if result != 0:
            error = ctypes.get_errno()
            raise OSError(error, "landlock_restrict_self failed")
    finally:
        for path_fd in path_fds:
            os.close(path_fd)
        os.close(ruleset_fd)
    return abi


def validate_worker_state_paths(repo_root: Path, settings) -> None:
    """Reject writable state and live credentials beneath the worker's read root.

    Landlock is an allow-list, not a deny-list. Since the application source
    tree must be readable by the worker, sensitive state must be stored outside
    that tree before the broader source root can be granted read access.
    """
    root = repo_root.expanduser().resolve(strict=True)
    state_paths = {
        "data": settings.data_path,
        "uploads": settings.upload_path,
        "quarantine": settings.quarantine_path,
        "reports": settings.report_path,
        "retention": settings.retention_path,
        "log file": settings.log_file,
    }
    inside: list[str] = []
    for label, value in state_paths.items():
        candidate = Path(value).expanduser().resolve(strict=False)
        try:
            candidate.relative_to(root)
        except ValueError:
            continue
        inside.append(f"{label}={candidate}")

    sensitive: list[str] = []
    for name in (
        ".env", "users.json", "sessions.json", "api_tokens.json",
        ".git", "secrets",
    ):
        candidate = root / name
        if candidate.exists():
            sensitive.append(str(candidate))
    for candidate in root.glob(".env.*"):
        if candidate.name != ".env.example":
            sensitive.append(str(candidate))

    if inside or sensitive:
        details = "; ".join([*inside, *sensitive])
        raise RuntimeError(
            "Linux worker Landlock requires application state and live "
            "credentials outside the readable source tree. Move these paths "
            f"outside {root} or remove local secret files: {details}"
        )


def install_worker_landlock(settings) -> int:
    """Install the production worker allow-list using effective settings."""
    # Derive the source root without importing the pool during worker bootstrap.
    repo_root = Path(__file__).resolve().parents[2]
    validate_worker_state_paths(repo_root, settings)
    required = [
        Path(sys.prefix),
        Path("/usr"),
        Path("/etc"),
        Path("/proc/self"),
        repo_root,
        Path(settings.upload_path),
    ]
    optional_values = (
        settings.model_dir,
        settings.dataset_dir,
        settings.experimental_model_dir,
        settings.attack_dataset_path,
        settings.yara_trusted_rules_path,
        settings.yara_fixture_dir,
    )
    optional = [
        Path(value).expanduser()
        for value in optional_values
        if isinstance(value, str)
        and value.strip()
        and Path(value).expanduser().exists()
    ]
    tmp_value = os.environ.get("TMPDIR") or os.environ.get("TEMP") or os.environ.get("TMP")
    if not tmp_value:
        raise RuntimeError("worker private temporary directory is not configured")
    tmp_dir = Path(tmp_value).resolve(strict=True)
    if not tmp_dir.is_dir():
        raise RuntimeError("worker private temporary path is not a directory")
    # Preserve a conventional null output sink. Other device nodes remain
    # read-only; this does not grant access to persistent application files.
    writable_paths = [tmp_dir, Path("/dev/null")]
    read_only_devices = [
        path for path in (Path("/dev/urandom"), Path("/dev/random"))
        if path.exists()
    ]
    return install_landlock(
        [*required, *optional, *read_only_devices],
        writable_paths,
        list_only_paths=[Path("/dev")],
    )
