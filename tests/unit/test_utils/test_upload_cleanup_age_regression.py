"""Startup cleanup must not delete uploads that may still be in flight."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path

from malguard.common.utils.file_utils import cleanup_orphaned_uploads


class UploadCleanupAgeTests(unittest.TestCase):
    def test_recent_uploads_survive_when_age_limit_is_set(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fresh = root / "fresh.bin"
            stale = root / "stale.bin"
            fresh.write_bytes(b"fresh")
            stale.write_bytes(b"stale")
            old = time.time() - 3600
            os.utime(stale, (old, old))

            removed = cleanup_orphaned_uploads(root, max_age_seconds=60)

            self.assertEqual(removed, ["stale.bin"])
            self.assertTrue(fresh.exists())
            self.assertFalse(stale.exists())

    def test_default_call_keeps_legacy_all_files_behaviour(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "sample.bin"
            sample.write_bytes(b"sample")

            self.assertEqual(cleanup_orphaned_uploads(root), ["sample.bin"])
            self.assertFalse(sample.exists())


if __name__ == "__main__":
    unittest.main()
