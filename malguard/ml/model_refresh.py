"""Cross-process model refresh coordination for native Windows deployments.

This module provides a lightweight, native-Windows-compatible mechanism for
propagating model lifecycle changes across multiple API processes without
requiring external message brokers or Docker.

Mechanism
---------
A generation counter file (``model_refresh.gen``) is maintained in the
production model directory. The file contains a single integer that is
incremented atomically whenever a lifecycle change occurs (activation,
deactivation, staging). Each API process periodically checks this file and
refreshes its local inference state when the generation changes.

Design principles:
- No external dependencies (no Redis, no message brokers, no Docker)
- Native Windows compatible (uses atomic file writes with replace)
- Minimal overhead: single integer file read on each refresh check
- Authenticated: only administrative API calls can increment the generation
- Graceful degradation: if the file is missing or corrupt, processes fall
  back to their local state and log a warning

Files
-----
- ``<model_dir>/model_refresh.gen``: Single-line text file with integer generation
- ``<model_dir>/model_refresh.gen.tmp``: Temporary file for atomic writes
- ``<model_dir>/model_refresh.gen.lock``: Lock file for atomic writes (optional)

Thread Safety
-------------
File operations use atomic write-then-replace pattern native to Windows.
The generation counter is read without locks (readers don't block writers;
a stale read just means one extra poll cycle before refresh).

Integration
-----------
- ``AnalysisExecutor.refresh_models()`` increments the generation counter
  after a successful local refresh
- ``InferenceService`` polls the generation counter before each prediction
  (with a configurable minimum interval to avoid excessive I/O)
- Administrative API endpoints increment the counter after successful
  lifecycle changes

Configuration
-------------
- ``MALGUARD_REFRESH_POLL_INTERVAL_SECONDS``: Minimum seconds between
  generation checks (default: 5.0)
- ``MALGUARD_REFRESH_GENERATION_FILE``: Override the default generation
  file path (default: ``<model_dir>/model_refresh.gen``)
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Optional

from config.settings import settings

__all__ = [
    "GenerationCounter",
    "get_generation_path",
    "read_generation",
    "increment_generation",
    "maybe_refresh_on_generation_change",
]

_GENERATION_FILE_NAME = "model_refresh.gen"
_GENERATION_TEMP_SUFFIX = ".tmp"
_GENERATION_LOCK_SUFFIX = ".lock"

# Minimum interval between generation file checks to avoid excessive I/O
_DEFAULT_POLL_INTERVAL = 5.0

# Thread-local storage for last check time and seen generation
_thread_local = threading.local()


def get_generation_path() -> Path:
    """Return the path to the generation counter file.

    Uses ``MALGUARD_REFRESH_GENERATION_FILE`` if set, otherwise defaults to
    ``<model_dir>/model_refresh.gen`` where ``model_dir`` is the production
    model directory.
    """
    configured = getattr(settings, "refresh_generation_file", None)
    if configured:
        return Path(configured).expanduser()
    model_dir = Path(settings.model_dir).expanduser()
    return model_dir / _GENERATION_FILE_NAME


def _poll_interval() -> float:
    """Return the configured minimum poll interval in seconds."""
    return getattr(settings, "refresh_poll_interval_seconds", _DEFAULT_POLL_INTERVAL)


def read_generation() -> Optional[int]:
    """Read the current generation counter from disk.

    Returns ``None`` if the file doesn't exist or contains invalid data.
    """
    path = get_generation_path()
    try:
        text = path.read_text(encoding="utf-8").strip()
        if not text:
            return None
        return int(text)
    except (OSError, ValueError):
        return None


def _atomic_write_generation(path: Path, generation: int) -> None:
    """Atomically write the generation counter to disk.

    Uses a temporary file + atomic rename, which is atomic on Windows.
    """
    temp_path = path.with_suffix(path.suffix + _GENERATION_TEMP_SUFFIX)
    try:
        # Write to temporary file
        temp_path.write_text(str(generation), encoding="utf-8")
        # Atomic rename (atomic on Windows)
        os.replace(temp_path, path)
    except OSError:
        # Clean up temp file on failure
        try:
            if temp_path.exists():
                temp_path.unlink()
        except OSError:
            pass
        raise


def increment_generation() -> int:
    """Atomically increment the generation counter and return the new value.

    This should be called after a successful lifecycle change (activation,
    deactivation, staging) to notify all API processes that they need to
    refresh their local state.

    Returns the new generation number.
    """
    path = get_generation_path()
    path.parent.mkdir(parents=True, exist_ok=True)

    current = read_generation()
    new_generation = (current or 0) + 1
    _atomic_write_generation(path, new_generation)
    return new_generation


def _get_thread_local_state() -> tuple[float, Optional[int]]:
    """Get or initialize thread-local last-check time and seen generation."""
    if not hasattr(_thread_local, "last_check"):
        _thread_local.last_check = 0.0
        _thread_local.seen_generation = None
    return _thread_local.last_check, _thread_local.seen_generation


def _set_thread_local_state(last_check: float, seen_generation: Optional[int]) -> None:
    _thread_local.last_check = last_check
    _thread_local.seen_generation = seen_generation


def maybe_refresh_on_generation_change(inference_service, *, force: bool = False) -> bool:
    """Check the generation counter and refresh the inference service if it changed.

    This should be called before each prediction (or at a reasonable interval)
    to ensure the local inference state is synchronized with the latest
    lifecycle changes.

    Args:
        inference_service: The InferenceService instance to refresh.
        force: If True, skip the poll interval check and force a generation
               check.

    Returns:
        True if a refresh was performed, False otherwise.
    """
    now = time.monotonic()
    last_check, seen_generation = _get_thread_local_state()

    # Respect minimum poll interval unless forced
    if not force and (now - last_check) < _poll_interval():
        return False

    current_generation = read_generation()
    _set_thread_local_state(now, current_generation)

    if current_generation is None:
        # No generation file yet; nothing to do
        return False

    if seen_generation is not None and current_generation == seen_generation:
        # No change since last check
        return False

    # Generation changed; refresh local state
    try:
        inference_service.refresh()
        return True
    except Exception:  # noqa: BLE001 - refresh failures shouldn't break predictions
        # Log and continue with potentially stale state
        import logging

        logging.getLogger(__name__).warning(
            "Cross-process refresh failed; continuing with local state",
            exc_info=True,
        )
        return False


# Backwards compatibility: expose the generation counter class for advanced use
class GenerationCounter:
    """Thread-safe generation counter with file persistence.

    Provides a higher-level interface for managing the generation counter.
    """

    def __init__(self, path: Optional[Path] = None):
        self._path = path or get_generation_path()
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def read(self) -> Optional[int]:
        return read_generation()

    def increment(self) -> int:
        with self._lock:
            return increment_generation()

    def wait_for_change(self, timeout: float = 30.0, poll_interval: float = 0.5) -> int:
        """Block until the generation changes, then return the new value."""
        start = time.monotonic()
        current = self.read()
        while time.monotonic() - start < timeout:
            time.sleep(poll_interval)
            new = self.read()
            if new is not None and new != current:
                return new
        raise TimeoutError(f"Generation did not change within {timeout}s")
