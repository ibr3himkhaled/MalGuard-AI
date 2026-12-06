"""Shared on-disk document store for the M5 security state.

Users, sessions and API tokens live in small JSON documents. Reads and writes
are serialized across threads and processes; writes are atomic and owner-only.
A malformed or unexpectedly missing existing store is a hard error: silently
replacing credential state with an empty document could enable unsafe recovery.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

from malguard.common.utils.logger import get_logger

logger = get_logger("security.store")

_OWNER_ONLY = 0o600
_MAX_STORE_BYTES = 32 * 1024 * 1024
_FRESH_WINDOW_SECONDS = 1.0



def _windows_file_lock(fd: int, *, unlock: bool = False) -> None:
    """Lock or unlock byte zero of a Windows file descriptor."""
    import msvcrt

    lock_mode = getattr(msvcrt, "LK_UNLCK" if unlock else "LK_LOCK")
    lock_file = getattr(msvcrt, "locking")
    lock_file(fd, lock_mode, 1)


class StoreCorruptionError(RuntimeError):
    """A security-state file is corrupt or disappeared unexpectedly."""


class SecureJsonStore:
    """A single JSON object guarded by a thread lock and an OS file lock."""

    def __init__(self, path: Path, default: dict[str, Any] | None = None) -> None:
        self._lock = threading.RLock()
        self._default = copy.deepcopy(default or {})
        self._data: dict[str, Any] = self._empty()
        self._signature: tuple[int, int, int, int] | None = None
        self._corruption: str | None = None
        self._path = Path(path)
        self._load()

    def _empty(self) -> dict[str, Any]:
        return copy.deepcopy(self._default)

    @property
    def path(self) -> Path:
        return self._path

    @path.setter
    def path(self, value: Path) -> None:
        with self._lock:
            self._path = Path(value)
            self._signature = None
            self._corruption = None
            self._data = self._empty()
            self._load()

    @staticmethod
    def _file_signature(stat: os.stat_result) -> tuple[int, int, int, int]:
        return (
            int(getattr(stat, "st_mtime_ns", stat.st_mtime * 1_000_000_000)),
            int(stat.st_size),
            int(getattr(stat, "st_ino", 0)),
            int(getattr(stat, "st_ctime_ns", stat.st_ctime * 1_000_000_000)),
        )

    def _mark_corrupt(
        self,
        reason: str,
        signature: tuple[int, int, int, int] | None,
    ) -> None:
        self._data = self._empty()
        self._signature = signature
        self._corruption = reason
        logger.critical(
            "security store %s is unavailable (%s); reads and writes are blocked "
            "until the file is restored from a trusted backup",
            self._path.name,
            reason,
        )

    def _load(self) -> None:
        try:
            stat = self._path.stat()
        except FileNotFoundError:
            if self._signature is not None:
                self._mark_corrupt("file disappeared after being loaded", None)
            else:
                self._data = self._empty()
                self._corruption = None
            return
        except OSError as exc:
            self._mark_corrupt(f"could not stat file ({type(exc).__name__})", None)
            return

        signature = self._file_signature(stat)
        try:
            if stat.st_size > _MAX_STORE_BYTES:
                raise ValueError("security store exceeds the maximum permitted size")
            payload = json.loads(self._path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("security store must be a JSON object")
            for key, template_value in self._default.items():
                if key in payload and not isinstance(payload[key], type(template_value)):
                    raise ValueError(f"security store field {key!r} has an invalid type")
        except Exception as exc:  # noqa: BLE001 - never overwrite unreadable auth state
            self._mark_corrupt(
                f"file is unreadable or malformed ({type(exc).__name__})",
                signature,
            )
            return

        self._data = payload
        self._signature = signature
        self._corruption = None

    def _refresh_if_changed(self) -> None:
        """Reload a changed document, including atomic replacements by another process."""
        try:
            stat = self._path.stat()
        except FileNotFoundError:
            if self._signature is not None:
                self._mark_corrupt("file disappeared while the service was running", None)
            return
        except OSError as exc:
            self._mark_corrupt(f"could not stat file ({type(exc).__name__})", None)
            return

        signature = self._file_signature(stat)
        if (
            signature != self._signature
            or time.time() - stat.st_mtime < _FRESH_WINDOW_SECONDS
        ):
            self._load()

    def _ensure_healthy(self) -> None:
        if self._corruption is not None:
            raise StoreCorruptionError(
                f"Security store '{self._path.name}' is corrupt or unavailable. "
                "Restore it from a trusted backup before retrying."
            ) from None

    @contextmanager
    def _process_lock(self) -> Iterator[None]:
        """Serialize access across API/CLI processes on Windows and POSIX."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self._path.with_name(self._path.name + ".lock")
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(lock_path, flags, _OWNER_ONLY)
        locked = False
        try:
            try:
                os.fchmod(fd, _OWNER_ONLY)
            except (AttributeError, OSError):  # pragma: no cover - platform ACLs
                try:
                    os.chmod(lock_path, _OWNER_ONLY)
                except OSError:
                    pass

            if os.name == "nt":
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
                _windows_file_lock(fd)
                locked = True
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
            yield
        finally:
            if locked:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    _windows_file_lock(fd, unlock=True)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _save(self, document: dict[str, Any]) -> None:
        """Durably replace the document without sharing a predictable temp name."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        encoded = json.dumps(document, indent=1, sort_keys=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self._path.name}.",
            suffix=".tmp",
            dir=str(self._path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            try:
                os.fchmod(fd, _OWNER_ONLY)
            except (AttributeError, OSError):  # pragma: no cover - platform ACLs
                pass
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self._path)
            if os.name != "nt":
                try:
                    directory_fd = os.open(self._path.parent, os.O_RDONLY)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                except OSError:  # pragma: no cover - filesystem may not support it
                    pass
            stat = self._path.stat()
            self._data = document
            self._signature = self._file_signature(stat)
            self._corruption = None
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def read(self) -> dict[str, Any]:
        with self._lock, self._process_lock():
            self._refresh_if_changed()
            self._ensure_healthy()
            return copy.deepcopy(self._data)

    def mutate(self, fn: Callable[[dict[str, Any]], Any]) -> Any:
        """Run a transaction against a private copy and persist only on success."""
        with self._lock, self._process_lock():
            self._refresh_if_changed()
            self._ensure_healthy()
            working = copy.deepcopy(self._data)
            result = fn(working)
            self._save(working)
            return copy.deepcopy(result)
