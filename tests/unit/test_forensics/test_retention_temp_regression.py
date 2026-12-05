"""Regression tests for retention temp-file handling.

Retention used a digest-derived temp name (``<sha256>.tmp``), so two
concurrent retentions of the same sample copied into the same temp path and
one rename could delete the other's partial file. Read-only paths also created
the managed root as a side effect.
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).resolve().parents[3] / "malguard" / "forensics" / "retention.py"
DIGEST = "b" * 64


class _Result:
    def scalar_one_or_none(self):
        return None

    def scalar_one(self):
        return 0


class _Query:
    def where(self, *args):  # noqa: ANN002
        return self


class _Column:
    def __eq__(self, other):  # noqa: ANN001
        return "expr"

    def __le__(self, other):  # noqa: ANN001
        return "expr"

    def is_not(self, other):  # noqa: ANN001
        return "expr"


class _RetainedSample:
    sha256 = _Column()
    status = _Column()
    file_size = _Column()

    def __init__(self, sha256: str) -> None:
        self.sha256 = sha256


class _Db:
    def __init__(self) -> None:
        self.added: list[object] = []

    def execute(self, _query):
        return _Result()

    def add(self, obj) -> None:
        self.added.append(obj)


def _load(db: _Db):
    sa = types.ModuleType("sqlalchemy")
    sa.select = lambda *a: _Query()  # noqa: E731
    sa.func = types.SimpleNamespace(coalesce=lambda *a: "expr", sum=lambda *a: "expr")
    sa.orm = types.ModuleType("sqlalchemy.orm")
    sa.orm.Session = object

    def module(name: str, **attrs) -> types.ModuleType:
        mod = types.ModuleType(name)
        mod.__path__ = []  # type: ignore[attr-defined]
        for key, value in attrs.items():
            setattr(mod, key, value)
        return mod

    settings = types.SimpleNamespace(
        retention_enabled=True,
        retention_path=Path(tempfile.gettempdir()) / "malguard-retention-test",
        retention_days=30,
        retention_max_sample_bytes=1024 * 1024,
        retention_max_total_bytes=1024 * 1024,
    )
    log = types.SimpleNamespace(info=lambda *a, **k: None, warning=lambda *a, **k: None)

    @contextmanager
    def session_scope():
        yield db

    modules = {
        "sqlalchemy": sa,
        "sqlalchemy.orm": sa.orm,
        "config": module("config"),
        "config.settings": module("config.settings", settings=settings),
        "malguard": module("malguard"),
        "malguard.common": module("malguard.common"),
        "malguard.common.utils": module("malguard.common.utils"),
        "malguard.common.utils.hash_utils": module(
            "malguard.common.utils.hash_utils", sha256_file=lambda p: DIGEST
        ),
        "malguard.common.utils.logger": module(
            "malguard.common.utils.logger", get_logger=lambda name: log
        ),
        "malguard.db": module("malguard.db"),
        "malguard.db.models": module("malguard.db.models"),
        "malguard.db.models.audit_event": module(
            "malguard.db.models.audit_event", AuditEvent=type("AuditEvent", (), {})
        ),
        "malguard.db.models.rescan": module(
            "malguard.db.models.rescan", RetainedSample=_RetainedSample
        ),
        "malguard.db.models.user": module("malguard.db.models.user"),
        "malguard.db.session": module("malguard.db.session", session_scope=session_scope),
    }
    patcher = mock.patch.dict(sys.modules, modules)
    patcher.start()
    spec = importlib.util.spec_from_file_location("retention_temp_under_test", SOURCE)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod, patcher


class RetentionTempTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "retention"
        db = _Db()
        mod, patcher = _load(db)
        self.addCleanup(patcher.stop)
        mod.settings.retention_path = self.root
        self.mod = mod
        self.source = Path(self.tmp.name) / "source.bin"
        self.source.write_bytes(b"payload")

    def _retain(self) -> None:
        self.mod.retention_store.retain_upload(
            source_path=self.source,
            sha256=DIGEST,
            file_name="sample.bin",
            file_type="pe",
            file_size=self.source.stat().st_size,
            mime_type=None,
            source_analysis_id="an-1",
            owner_id=None,
            owner_username=None,
        )

    def test_root_path_does_not_create_the_managed_directory(self) -> None:
        self.assertFalse(self.root.exists())

        self.mod.retention_store._root_path()

        self.assertFalse(self.root.exists())

    def test_concurrent_copies_of_one_digest_use_distinct_temp_names(self) -> None:
        destinations: list[str] = []
        real_copy = self.mod.shutil.copy2

        def spy(src, dst, *args, **kwargs):  # noqa: ANN001
            destinations.append(Path(dst).name)
            return real_copy(src, dst, *args, **kwargs)

        self.mod.shutil.copy2 = spy
        self.addCleanup(setattr, self.mod.shutil, "copy2", real_copy)
        self._retain()
        self._retain()

        self.assertEqual(len(destinations), 2)
        self.assertNotEqual(destinations[0], destinations[1])
        self.assertTrue((self.root / f"{DIGEST}.bin").exists())


if __name__ == "__main__":
    unittest.main()
