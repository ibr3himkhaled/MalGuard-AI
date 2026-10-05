"""Shared on-disk document store for the M5 security state.

Users, sessions and API tokens live in small JSON documents next to the
existing analysis history. The format deliberately mirrors
``malguard.api.analysis_store`` so the project keeps one persistence style
until SQLAlchemy lands in M7.

The files hold credentials-adjacent material, so every write is atomic and the
file is best-effort chmod-ed to owner-only permissions.
"""

from __future__ import annotations

import copy
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from malguard.common.utils.logger import get_logger

logger = get_logger("security.store")

_OWNER_ONLY = 0o600

#: Treat a file younger than this as "possibly changed but not yet visible
#: through its mtime"; see :meth:`SecureJsonStore._refresh_if_changed`.
_FRESH_WINDOW_SECONDS = 1.0


class SecureJsonStore:
    """A single JSON object on disk, guarded by a re-entrant lock.

    The document is re-read when the on-disk mtime moves, so swapping
    ``store.path`` (which the test suite does to isolate storage) invalidates
    the cache instead of serving stale records.
    """

    def __init__(self, path: Path, default: dict[str, Any] | None = None) -> None:
        self._lock = threading.RLock()
        self._default = default or {}
        self._data: dict[str, Any] = self._empty()
        self._mtime: float | None = None
        self.path = Path(path)
        self._load()

    def _empty(self) -> dict[str, Any]:
        """A *deep* copy of the template.

        ``dict(self._default)`` shares the nested containers, so a write before the
        file first exists lands in the template itself. The consequence is not
        visible until someone re-points the path: :attr:`path` exists to let the
        test suite swap in isolated storage, and a re-point to a fresh file was
        restoring the *polluted* template rather than starting empty. That is an
        isolation failure dressed up as a passing assertion -- a test can create an
        account, re-point to a clean file, and still find that account present.
        """
        return copy.deepcopy(self._default)

    # ----------------------------------------------------------------- I/O

    @property
    def path(self) -> Path:
        return self._path

    @path.setter
    def path(self, value: Path) -> None:
        self._path = Path(value)
        self._mtime = None
        self._data = self._empty()
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            mtime = self._path.stat().st_mtime
            payload = json.loads(self._path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("security store must be a JSON object")
            self._data = payload
            self._mtime = mtime
        except Exception as exc:  # noqa: BLE001 - a corrupt file must not crash auth
            logger.error(
                "could not read %s (%s: %s) -- starting empty",
                self._path,
                type(exc).__name__,
                exc,
            )
            self._data = self._empty()
            self._mtime = None

    def _refresh_if_changed(self) -> None:
        """Re-read when another writer may have touched the file.

        Two conditions force a reload:

        * the recorded mtime moved, or
        * the file is *very fresh* (younger than :data:`_FRESH_WINDOW_SECONDS`).

        The second condition is not paranoia. Filesystem timestamps are
        coarsely quantised -- on this project's own platform six consecutive
        writes landed on an identical ``st_mtime`` -- so an mtime comparison
        alone would silently miss a change made moments after the last read.
        That is exactly the ``python -m malguard.security.create_admin`` case:
        an administrator created in a second terminal has to become visible to
        an already-running server.

        The cost is bounded: a reload only happens in the one second after a
        write, and these documents are kilobytes, not the 285 KB analysis
        history that motivated the M4 threading work.
        """
        try:
            stat = self._path.stat()
        except OSError:
            return
        if self._mtime is None or stat.st_mtime != self._mtime:
            self._load()
            return
        if time.time() - stat.st_mtime < _FRESH_WINDOW_SECONDS:
            self._load()

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        tmp.write_text(json.dumps(self._data, indent=1, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, _OWNER_ONLY)
        except OSError:  # pragma: no cover - Windows without an ACL for chmod
            pass
        tmp.replace(self._path)
        self._mtime = self._path.stat().st_mtime

    # ------------------------------------------------------------ accessors

    def read(self) -> dict[str, Any]:
        with self._lock:
            self._refresh_if_changed()
            return json.loads(json.dumps(self._data))

    def mutate(self, fn: Callable[[dict[str, Any]], Any]) -> Any:
        """Run ``fn`` against the live document and persist the result."""
        with self._lock:
            self._refresh_if_changed()
            result = fn(self._data)
            self._save()
            return result
