"""Every normal Windows startup resolves the same durable database by default.

The database used to be chosen by a relative ``MALGUARD_DATA_DIR=./data`` that
resolved against the process working directory, so ``run_gui.bat`` and
``python -m malguard.api.server_entry`` could open different files. The single
rule now lives in ``config/database.py``:

* an explicit ``MALGUARD_DATABASE_URL`` wins, then an explicit
  ``MALGUARD_DATA_DIR``;
* otherwise Windows uses ``%LOCALAPPDATA%\\MalGuard\\database`` and every other
  platform keeps ``<repo>/data``;
* relative configured values resolve against the repository root, never the CWD.

Temporary database configuration stays available to tests through
``MALGUARD_DATA_DIR``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from config.database import (
    REPO_ROOT,
    UnsafeDatabaseTargetError,
    resolve_database,
)

LAUNCHER = REPO_ROOT / "run_gui.bat"
GUI_DATA_DIR = r"%LOCALAPPDATA%\MalGuard\database"


class _Settings:
    """A settings stand-in, so the real singleton is never mutated."""

    def __init__(self, data_dir: str = "", database_url: str = "") -> None:
        self.data_dir = data_dir
        self.database_url = database_url


def _windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")


def test_gui_launcher_pins_the_same_default_without_overriding_explicit_config() -> None:
    text = LAUNCHER.read_text(encoding="utf-8")
    # The pin is conditional: an explicit MALGUARD_DATA_DIR still wins.
    assert "if not defined MALGUARD_DATA_DIR (" in text
    assert f'set "MALGUARD_DATA_DIR={GUI_DATA_DIR}"' in text
    # A configured URL is the operator's choice; the launcher must not clear it.
    assert 'set "MALGUARD_DATABASE_URL="' not in text
    # The signup probe must look at the same directory the database uses.
    assert '"%MALGUARD_DATA_DIR%\\users.json"' in text


def test_windows_default_is_appdata_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _windows(monkeypatch)
    resolved = resolve_database(
        environ={"LOCALAPPDATA": str(tmp_path)}, settings=_Settings("")
    )
    expected = (tmp_path / "MalGuard" / "database" / "malguard.db").resolve()
    assert resolved.path == expected
    assert resolved.path is not None and resolved.path.is_absolute()
    assert "platform default" in resolved.source


def test_windows_default_does_not_fall_back_when_localappdata_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _windows(monkeypatch)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    with pytest.raises(UnsafeDatabaseTargetError):
        resolve_database(environ={}, settings=_Settings(""))


def test_windows_default_is_protected_like_the_repository_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A destructive run must not treat the durable Windows file as disposable."""
    _windows(monkeypatch)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    target = tmp_path / "MalGuard" / "database" / "malguard.db"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"SQLite format 3\x00")

    resolved = resolve_database(
        environ={"LOCALAPPDATA": str(tmp_path)}, settings=_Settings("")
    )
    assert resolved.is_production_default is True

    from config.database import require_disposable

    with pytest.raises(UnsafeDatabaseTargetError):
        require_disposable(resolved, purpose="rewrite the database", environ={})


def test_non_windows_default_stays_the_repository_data_dir(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    resolved = resolve_database(environ={}, settings=_Settings(""))
    assert resolved.path == (REPO_ROOT / "data" / "malguard.db").resolve()


def test_default_is_independent_of_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _windows(monkeypatch)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    monkeypatch.chdir(tmp_path)
    env = {"LOCALAPPDATA": str(tmp_path)}
    from_elsewhere = resolve_database(environ=env, settings=_Settings(""))
    monkeypatch.chdir(REPO_ROOT)
    from_repo = resolve_database(environ=env, settings=_Settings(""))

    assert from_elsewhere.path == from_repo.path
    assert from_elsewhere.url == from_repo.url


def test_relative_data_dir_resolves_against_repo_root_not_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    from_elsewhere = resolve_database(environ={"MALGUARD_DATA_DIR": "./data"})
    monkeypatch.chdir(REPO_ROOT)
    from_repo = resolve_database(environ={"MALGUARD_DATA_DIR": "./data"})

    assert from_elsewhere.path == (REPO_ROOT / "data" / "malguard.db").resolve()
    assert from_repo.path == from_elsewhere.path
    assert from_elsewhere.url == from_repo.url


def test_settings_data_dir_is_cwd_independent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    resolved = resolve_database(environ={}, settings=_Settings("./data"))
    assert resolved.path == (REPO_ROOT / "data" / "malguard.db").resolve()
    assert resolved.source == "MALGUARD_DATA_DIR (settings)"


def test_settings_data_path_uses_the_platform_default_when_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _windows(monkeypatch)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    from config.settings import settings

    monkeypatch.setattr(settings, "data_dir", "")
    assert settings.data_path == (tmp_path / "MalGuard" / "database").resolve()


def test_consecutive_launches_resolve_the_same_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    gui_dir = tmp_path / "MalGuard" / "database"
    monkeypatch.setenv("MALGUARD_DATA_DIR", str(gui_dir))

    first = resolve_database()
    second = resolve_database()

    assert first.path is not None and first.path.is_absolute()
    assert second.path == first.path
    assert second.url == first.url


def test_explicit_database_url_is_respected(tmp_path: Path) -> None:
    target = tmp_path / "explicit.db"
    resolved = resolve_database(
        environ={
            "MALGUARD_DATABASE_URL": f"sqlite:///{target.as_posix()}",
            "MALGUARD_DATA_DIR": str(tmp_path / "ignored"),
        }
    )
    assert resolved.path == target.resolve()
    assert resolved.source == "MALGUARD_DATABASE_URL (process environment)"


def test_temporary_data_dir_still_redirects(tmp_path: Path) -> None:
    resolved = resolve_database(environ={"MALGUARD_DATA_DIR": str(tmp_path)})
    assert resolved.path == (tmp_path / "malguard.db").resolve()
    assert not resolved.is_production_default


def test_invalid_configured_url_fails_instead_of_falling_back(tmp_path: Path) -> None:
    with pytest.raises(UnsafeDatabaseTargetError):
        resolve_database(
            environ={
                "MALGUARD_DATABASE_URL": ":: not a database url ::",
                "MALGUARD_DATA_DIR": str(tmp_path),
            }
        )


def test_env_file_is_read_from_the_project_root() -> None:
    from config.settings import Settings

    env_file = Path(Settings.model_config["env_file"])
    assert env_file.is_absolute()
    assert env_file == REPO_ROOT / ".env"
