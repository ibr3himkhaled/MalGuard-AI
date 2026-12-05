"""Verify that dashboard template and script classes exist in compiled CSS.

This parser deliberately reads only class-bearing attributes and classList calls;
scanning every quoted string mistakes prose, placeholders and Jinja keywords for
CSS utilities. Jinja control blocks are removed while their literal class values
are retained, and interpolated expressions are marked so dynamic fragments are
not treated as standalone selectors.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STYLESHEETS: tuple[Path, ...] = (
    ROOT / "malguard/dashboard/static/css/app.css",
    ROOT / "malguard/dashboard/static/css/malguard.components.css",
)
TEMPLATES = ROOT / "malguard/dashboard/templates"
SCRIPTS = ROOT / "malguard/dashboard/static/js"

# Tailwind's group/peer tokens affect descendant variants but intentionally have
# no selector of their own.
NON_SELECTOR_MARKERS = frozenset({"group", "peer"})

CLASS_ATTRIBUTE = re.compile(r"""\bclass\s*=\s*(["'])(.*?)\1""", re.S)
CLASS_NAME = re.compile(r"""\bclassName\s*=\s*(["'])(.*?)\1""", re.S)
CLASS_LIST_CALL = re.compile(r"\bclassList\.(?:add|remove|toggle)\s*\(([^)]*)\)", re.S)
QUOTED_TOKEN = re.compile(r"""["']([^"']+)["']""")


def selectors_in(css: str) -> set[str]:
    """Every class name the stylesheet defines, with CSS escapes resolved."""
    out: set[str] = set()
    for match in re.finditer(r"\.((?:[A-Za-z0-9_-]|\\.)+)", css):
        out.add(re.sub(r"\\(.)", r"\1", match.group(1)))
    return out


def _clean_jinja(source: str) -> str:
    """Remove control statements, but preserve class text in their branches."""
    source = re.sub(r"{%.*?%}", " ", source, flags=re.S)
    source = re.sub(r"{{.*?}}", "\x00", source, flags=re.S)
    return re.sub(r"{#.*?#}", " ", source, flags=re.S)


def classes_in(source: str) -> set[str]:
    """Extract literal class tokens from HTML/JS class-bearing constructs."""
    cleaned = _clean_jinja(source)
    values: list[str] = []
    for pattern in (CLASS_ATTRIBUTE, CLASS_NAME):
        values.extend(match.group(2) for match in pattern.finditer(cleaned))
    for call in CLASS_LIST_CALL.finditer(cleaned):
        values.extend(match.group(1) for match in QUOTED_TOKEN.finditer(call.group(1)))

    found: set[str] = set()
    for value in values:
        for token in value.split():
            token = token.strip()
            if token and "\x00" not in token and token not in NON_SELECTOR_MARKERS:
                found.add(token)
    return found


def main() -> int:
    missing_sheets = [str(sheet) for sheet in STYLESHEETS if not sheet.is_file()]
    if missing_sheets:
        for sheet in missing_sheets:
            print(f"FAIL  missing stylesheet: {sheet}")
        return 1

    built: set[str] = set()
    for sheet in STYLESHEETS:
        built |= selectors_in(sheet.read_text(encoding="utf-8"))

    used: set[str] = set()
    for path in sorted(TEMPLATES.glob("*.html")):
        used |= classes_in(path.read_text(encoding="utf-8"))
    for path in sorted(SCRIPTS.glob("*.js")):
        used |= classes_in(path.read_text(encoding="utf-8"))

    missing = sorted(used - built)
    print(f"  sheets checked:          {len(STYLESHEETS)}")
    print(f"  class tokens referenced: {len(used)}")
    print(f"  defined in stylesheets:  {len(used) - len(missing)}")
    print(f"  MISSING:                 {len(missing)}")
    for name in missing:
        print(f"    {name}")
    if not missing:
        print("  OK: every literal class reference has a stylesheet selector")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
