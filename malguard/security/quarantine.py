from __future__ import annotations

import uuid
from pathlib import Path

from config.settings import settings
from malguard.common.utils.file_utils import copy_file_to_dir, delete_file, safe_ensure_dir
from malguard.common.utils.hash_utils import sha256_file
from malguard.core.exceptions import QuarantineError


class QuarantineManager:
    def __init__(self, quarantine_dir: Path | None = None) -> None:
        self.quarantine_dir = quarantine_dir or settings.quarantine_path
        safe_ensure_dir(self.quarantine_dir)

    def quarantine_file(self, file_path: Path) -> Path:
        """Copy a file into quarantine and return the stored copy.

        The original is deliberately left in place. Deleting it here made
        quarantine destructive: a false positive destroyed the evidence an
        analyst needed, and history pointed at a file that no longer existed.
        Removing the original is the caller's decision; the pipeline already
        deletes every upload after the analysis finishes.
        """
        if not file_path.exists():
            raise QuarantineError(f"File not found: {file_path}")

        file_hash = sha256_file(file_path)
        quarantine_name = f"{file_hash}_{uuid.uuid4().hex[:8]}{file_path.suffix}"
        return copy_file_to_dir(file_path, self.quarantine_dir, quarantine_name)

    def get_quarantine_path(self, filename: str) -> Path:
        return self._validated_path(filename)

    def is_quarantined(self, filename: str) -> bool:
        return self._validated_path(filename).exists()

    def remove_from_quarantine(self, filename: str) -> None:
        path = self._validated_path(filename)
        if path.exists():
            delete_file(path)

    def _validated_path(self, filename: str) -> Path:
        """Return ``filename`` joined to the quarantine directory, or refuse.

        ``filename`` is meant to be a bare name produced by
        :meth:`quarantine_file`. Joining anything else would let a caller read
        or delete an arbitrary path, so containment is checked here rather than
        left to every caller.
        """
        path = self.quarantine_dir / filename
        # Treat both separator styles as path syntax on every platform.
        # pathlib.Path on POSIX does not consider a backslash a separator, but
        # the same input becomes traversal syntax if this value later reaches
        # a Windows worker or deployment.
        if (
            not filename
            or filename in {".", ".."}
            or "/" in filename
            or "\\" in filename
            or Path(filename).name != filename
        ):
            raise QuarantineError(f"Invalid quarantine filename: {filename!r}")
        try:
            contained = path.resolve().parent == self.quarantine_dir.resolve()
        except (OSError, RuntimeError):
            contained = False
        if not contained:
            raise QuarantineError(f"Invalid quarantine filename: {filename!r}")
        return path

    def list_quarantined_files(self) -> list[Path]:
        return list(self.quarantine_dir.iterdir())
