"""The ratchet's per-target scope must not follow imports into other targets."""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "check_python_ratchet",
    REPO_ROOT / "scripts" / "quality" / "check_python_ratchet.py",
)
ratchet = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ratchet)


def test_mypy_scope_covers_only_the_requested_targets() -> None:
    targets = ["config", "main.py"]

    assert ratchet._in_scope("config/settings.py", targets)
    assert ratchet._in_scope("main.py", targets)
    # Import-following must not leak malguard's debt into this baseline.
    assert not ratchet._in_scope("malguard/ml/routing.py", targets)
    # A sibling whose name merely shares the prefix is out of scope.
    assert not ratchet._in_scope("configuration/app.py", targets)
    assert not ratchet._in_scope("main.py.bak", targets)
