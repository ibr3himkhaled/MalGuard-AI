"""The optional-corpus availability helper must not hide real I/O failures."""

from __future__ import annotations

import errno

import pytest

from tests.conftest import _optional_path_exists


def test_missing_path_is_unavailable(tmp_path):
    assert _optional_path_exists(str(tmp_path / "absent")) is False


def test_existing_path_is_available(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    assert _optional_path_exists(str(corpus)) is True


def test_access_denied_is_unavailable(monkeypatch):
    class _Unreadable:
        def exists(self) -> bool:
            raise PermissionError(errno.EACCES, "access denied")

    monkeypatch.setattr("tests.conftest._corpus_path", lambda raw: _Unreadable())
    assert _optional_path_exists("I:/corpus") is False


@pytest.mark.parametrize("winerror", [2, 3, 5, 53, 433])
def test_unreachable_windows_device_is_unavailable(monkeypatch, winerror):
    class _MissingDevice:
        def exists(self) -> bool:
            error = OSError(22, "a device which does not exist")
            error.winerror = winerror
            raise error

    monkeypatch.setattr("tests.conftest._corpus_path", lambda raw: _MissingDevice())
    assert _optional_path_exists("I:/corpus") is False


def test_unexpected_io_error_propagates(monkeypatch):
    class _Broken:
        def exists(self) -> bool:
            raise OSError(errno.EIO, "input/output error")

    monkeypatch.setattr("tests.conftest._corpus_path", lambda raw: _Broken())
    with pytest.raises(OSError):
        _optional_path_exists("I:/corpus")


def test_unexpected_windows_error_propagates(monkeypatch):
    class _Broken:
        def exists(self) -> bool:
            error = OSError(22, "unexpected")
            error.winerror = 999
            raise error

    monkeypatch.setattr("tests.conftest._corpus_path", lambda raw: _Broken())
    with pytest.raises(OSError):
        _optional_path_exists("I:/corpus")
