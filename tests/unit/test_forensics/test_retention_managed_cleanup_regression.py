"""Regression tests for managed retention cleanup and owner metadata.

stdlib unittest only: SQLAlchemy is not installed in this environment, so the
imports of the module under test are stubbed here rather than in production code.
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import types
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

SOURCE = (
    Path(__file__).resolve().parents[3]
    / "malguard"
    / "forensics"
    / "retention.py"
)
DIGEST = "a" * 64


class _Query:
    def __init__(self, kind: str) -> None:
        self.kind = kind

    def where(self, *args):  # noqa: ANN002
        return self

    def limit(self, *args):  # noqa: ANN002
        return self


class _Result:
    def __init__(self, *, one=None, scalar=None, scalars_list=None) -> None:
        self._one = one
        self._scalar = scalar
        self._rows = list(scalars_list or [])

    def scalar_one_or_none(self):
        return self._one

    def scalar_one(self):
        return self._scalar

    def scalars(self):
        return self

    def all(self):
        return self._rows

    def first(self):
        return self._rows[0] if self._rows else None


class _Column:
    def __eq__(self, other):  # noqa: ANN001
        return "expr"

    def is_not(self, other):  # noqa: ANN001
        return "expr"

    def __le__(self, other):  # noqa: ANN001
        return "expr"


class _RetainedSample:
    _stub_kind = "retained"
    sha256 = _Column()
    status = _Column()
    expires_at = _Column()
    file_size = _Column()

    def __init__(self, **kwargs) -> None:
        self.__dict__.update(kwargs)


class _User:
    _stub_kind = "user"
    username = _Column()


class _Db:
    def __init__(self, results: dict[str, _Result]) -> None:
        self.results = results
        self.added: list[object] = []

    def execute(self, query: _Query) -> _Result:
        return self.results.get(query.kind, _Result())

    def add(self, obj) -> None:
        self.added.append(obj)

    def flush(self) -> None:
        return None


def _load_retention(test_case, holder: dict, db: _Db):
    sa = types.ModuleType("sqlalchemy")

    def select(*args):
        first = args[0] if args else None
        kind = getattr(first, "_stub_kind", "other")
        return _Query(str(kind))

    sa.select = select
    sa.func = types.SimpleNamespace(
        coalesce=lambda *a: "expr", sum=lambda *a: "expr"
    )
    orm = types.ModuleType("sqlalchemy.orm")
    orm.Session = object
    sa.orm = orm

    def _module(name: str, **attrs) -> types.ModuleType:
        mod = types.ModuleType(name)
        mod.__path__ = []  # type: ignore[attr-defined]
        for key, value in attrs.items():
            setattr(mod, key, value)
        return mod

    log = types.SimpleNamespace(
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        debug=lambda *a, **k: None,
        exception=lambda *a, **k: None,
    )
    settings = types.SimpleNamespace(
        retention_enabled=True,
        retention_path=Path(holder["root"]) / "retention",
        retention_days=30,
        retention_max_sample_bytes=1024 * 1024,
        retention_max_total_bytes=1024 * 1024,
    )

    @contextmanager
    def session_scope():
        yield db

    modules = {
        "sqlalchemy": sa,
        "sqlalchemy.orm": orm,
        "config": _module("config"),
        "config.settings": _module("config.settings", settings=settings),
        "malguard": _module("malguard"),
        "malguard.common": _module("malguard.common"),
        "malguard.common.utils": _module("malguard.common.utils"),
        "malguard.common.utils.hash_utils": _module(
            "malguard.common.utils.hash_utils", sha256_file=lambda p: DIGEST
        ),
        "malguard.common.utils.logger": _module(
            "malguard.common.utils.logger", get_logger=lambda name: log
        ),
        "malguard.db": _module("malguard.db"),
        "malguard.db.models": _module("malguard.db.models"),
        "malguard.db.models.audit_event": _module(
            "malguard.db.models.audit_event", AuditEvent=type("AuditEvent", (), {})
        ),
        "malguard.db.models.rescan": _module(
            "malguard.db.models.rescan", RetainedSample=_RetainedSample
        ),
        "malguard.db.models.user": _module(
            "malguard.db.models.user", User=_User
        ),
        "malguard.db.session": _module(
            "malguard.db.session", session_scope=session_scope
        ),
    }

    patcher = mock.patch.dict(sys.modules, modules)
    patcher.start()
    test_case.addCleanup(patcher.stop)
    spec = importlib.util.spec_from_file_location("retention_under_test", SOURCE)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _row(**overrides):
    row = types.SimpleNamespace(
        sha256=DIGEST,
        status="retained",
        expires_at=datetime.now(timezone.utc) - timedelta(days=1),
        storage_ref=f"{DIGEST}.bin",
        owner_id=None,
        owner_username=None,
        source_analysis_id=None,
        file_size=8,
        cleanup_outcome=None,
        cleanup_error=None,
    )
    for key, value in overrides.items():
        setattr(row, key, value)
    return row


class RetentionManagedCleanupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.holder = {"root": self.tmp.name}

    def _store(self, results):
        db = _Db(results)
        mod = _load_retention(self, self.holder, db)
        return mod, db

    def test_cleanup_is_noop_when_retention_is_disabled(self) -> None:
        mod, _ = self._store(
            {"retained": _Result(scalars_list=[_row()])}
        )
        mod.settings.retention_enabled = False
        managed = Path(mod.settings.retention_path) / f"{DIGEST}.bin"
        managed.parent.mkdir(parents=True, exist_ok=True)
        managed.write_bytes(b"payload")

        result = mod.retention_store.cleanup_expired()

        self.assertEqual(
            result, {"expired": 0, "deleted": 0, "errors": 0}
        )
        self.assertTrue(managed.exists())

    def test_cleanup_never_follows_storage_ref_outside_managed_root(self) -> None:
        row = _row(storage_ref="../outside.bin")
        mod, _ = self._store(
            {"retained": _Result(scalars_list=[row])}
        )
        outside = Path(self.tmp.name) / "outside.bin"
        outside.write_bytes(b"not-a-managed-sample")

        result = mod.retention_store.cleanup_expired()

        self.assertEqual(result["deleted"], 0)
        self.assertEqual(result["errors"], 1)
        self.assertTrue(outside.exists())
        self.assertEqual(row.cleanup_outcome, "expired_delete_failed")

    def test_cleanup_deletes_expired_file_inside_managed_root(self) -> None:
        row = _row()
        mod, _ = self._store(
            {"retained": _Result(scalars_list=[row])}
        )
        managed = Path(mod.settings.retention_path) / row.storage_ref
        managed.parent.mkdir(parents=True, exist_ok=True)
        managed.write_bytes(b"payload")

        result = mod.retention_store.cleanup_expired()

        self.assertEqual(
            result, {"expired": 1, "deleted": 1, "errors": 0}
        )
        self.assertFalse(managed.exists())
        self.assertEqual(row.status, "expired")

    def test_retain_resolves_owner_id_from_username(self) -> None:
        user = types.SimpleNamespace(id="user-uuid-1", username="alice")
        mod, db = self._store(
            {
                "retained": _Result(one=None),
                "user": _Result(one=user),
                "other": _Result(scalar=0),
            }
        )
        source = Path(self.tmp.name) / "source.bin"
        source.write_bytes(b"payload")

        outcome = mod.retention_store.retain_upload(
            source_path=source,
            sha256=DIGEST,
            file_name="sample.bin",
            file_type="pe",
            file_size=source.stat().st_size,
            mime_type=None,
            source_analysis_id="an-1",
            owner_id=None,
            owner_username="alice",
        )

        self.assertTrue(outcome.retained)
        self.assertEqual(len(db.added), 1)
        self.assertEqual(db.added[0].owner_id, "user-uuid-1")
        self.assertEqual(db.added[0].owner_username, "alice")

    def test_existing_retained_row_gets_owner_metadata_backfilled(self) -> None:
        row = _row()
        user = types.SimpleNamespace(id="user-uuid-2", username="alice")
        mod, db = self._store(
            {
                "retained": _Result(one=row),
                "user": _Result(one=user),
            }
        )
        managed = Path(mod.settings.retention_path) / row.storage_ref
        managed.parent.mkdir(parents=True, exist_ok=True)
        managed.write_bytes(b"payload")
        source = Path(self.tmp.name) / "source.bin"
        source.write_bytes(b"payload")

        outcome = mod.retention_store.retain_upload(
            source_path=source,
            sha256=DIGEST,
            file_name="sample.bin",
            file_type="pe",
            file_size=source.stat().st_size,
            mime_type=None,
            source_analysis_id="an-2",
            owner_id=None,
            owner_username="alice",
        )

        self.assertTrue(outcome.retained)
        self.assertEqual(db.added, [])
        self.assertEqual(row.owner_id, "user-uuid-2")
        self.assertEqual(row.owner_username, "alice")


if __name__ == "__main__":
    unittest.main()
