"""Health payloads must stay safe to republish.

The detailed ``/health`` response is authenticated today but is the payload most
likely to end up on a status page. A failing check therefore reports the
exception class, never the exception message, which routinely contains an
absolute path or a DSN.
"""

from __future__ import annotations

from pathlib import Path

from malguard.api.routes.health import _check_storage


def test_storage_failure_reports_no_filesystem_path(tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")

    result = _check_storage(blocker)

    assert result["ok"] is False
    assert result["detail"]
    assert str(blocker) not in result["detail"]
