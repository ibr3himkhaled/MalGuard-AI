"""Every class a template references must exist in a stylesheet we ship."""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load_checker():
    spec = importlib.util.spec_from_file_location(
        "check_frontend_classes", ROOT / "scripts" / "check_frontend_classes.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_template_class_is_missing_from_the_shipped_stylesheets() -> None:
    checker = _load_checker()
    built: set[str] = set()
    for sheet in checker.STYLESHEETS:
        assert sheet.exists(), f"{sheet} does not exist"
        built |= checker.selectors_in(sheet.read_text(encoding="utf-8"))
    used: set[str] = set()
    for path in sorted((ROOT / "malguard" / "dashboard" / "templates").glob("*.html")):
        used |= checker.classes_in(path.read_text(encoding="utf-8"))
    for path in sorted((ROOT / "malguard" / "dashboard" / "static" / "js").glob("*.js")):
        used |= checker.classes_in(path.read_text(encoding="utf-8"))
    missing = sorted(c for c in used if c not in built)
    assert not missing, f"classes with no stylesheet rule: {missing}"
