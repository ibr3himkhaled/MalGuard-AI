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
        if not file_path.exists():
            raise QuarantineError(f"File not found: {file_path}")

        file_hash = sha256_file(file_path)
        quarantine_name = f"{file_hash}_{uuid.uuid4().hex[:8]}{file_path.suffix}"
        quarantine_path = copy_file_to_dir(file_path, self.quarantine_dir, quarantine_name)

        delete_file(file_path)
        return quarantine_path

    def get_quarantine_path(self, filename: str) -> Path:
        return self.quarantine_dir / filename

    def is_quarantined(self, filename: str) -> bool:
        return (self.quarantine_dir / filename).exists()

    def remove_from_quarantine(self, filename: str) -> None:
        path = self.quarantine_dir / filename
        if path.exists():
            delete_file(path)

    def list_quarantined_files(self) -> list[Path]:
        return list(self.quarantine_dir.iterdir())


quarantine_manager = QuarantineManager()
