"""Tests for the isolated SQLite schema-template clone used by pytest."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from tests.conftest import _clone_sqlite_database


def test_sqlite_clone_preserves_schema_and_data_but_is_write_isolated(
    tmp_path: Path,
) -> None:
    source = tmp_path / "template.db"
    destination = tmp_path / "per-test" / "isolated.db"

    with sqlite3.connect(source) as connection:
        connection.execute(
            "CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)"
        )
        connection.execute(
            "INSERT INTO alembic_version(version_num) VALUES (?)",
            ("20261201_current_head",),
        )
        connection.execute(
            "CREATE TABLE analyses (id TEXT PRIMARY KEY, status TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO analyses(id, status) VALUES (?, ?)",
            ("template-row", "completed"),
        )

    _clone_sqlite_database(source, destination)

    with sqlite3.connect(destination) as clone:
        assert clone.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone() == ("20261201_current_head",)
        assert clone.execute(
            "SELECT id, status FROM analyses"
        ).fetchone() == ("template-row", "completed")
        clone.execute(
            "INSERT INTO analyses(id, status) VALUES (?, ?)",
            ("isolated-row", "failed"),
        )

    with sqlite3.connect(source) as original:
        rows = original.execute(
            "SELECT id, status FROM analyses ORDER BY id"
        ).fetchall()

    assert rows == [("template-row", "completed")]


def test_sqlite_clone_refuses_missing_or_existing_paths(tmp_path: Path) -> None:
    missing = tmp_path / "missing.db"
    destination = tmp_path / "clone.db"

    with pytest.raises(FileNotFoundError):
        _clone_sqlite_database(missing, destination)

    source = tmp_path / "source.db"
    sqlite3.connect(source).close()
    destination.write_bytes(b"do not overwrite")

    with pytest.raises(FileExistsError):
        _clone_sqlite_database(source, destination)

    assert destination.read_bytes() == b"do not overwrite"
