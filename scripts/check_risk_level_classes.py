"""Does the compiled stylesheet cover every risk-level class the templates use?

`index.html` and `reports.html` build the class as ``risk-{{ r.risk_level }}``.
Tailwind's build-time scanner strips the Jinja expression, so it never sees
``risk-critical`` / ``risk-high`` / ... as tokens in those two files. Under the
old Play CDN the class was found by watching the live DOM, so this never
surfaced. Under a compiled build, a risk level that is not also written out
literally *somewhere* in the templates has no styles at all.

This reports which risk classes are discoverable and which are not.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CSS = ROOT / "malguard/dashboard/static/css/app.css"
TEMPLATES = ROOT / "malguard/dashboard/templates"

RISK_CLASSES = ("risk-critical", "risk-high", "risk-medium", "risk-low")


def main() -> int:
    css = CSS.read_text(encoding="utf-8")
    built = set(re.findall(r"\.((?:[A-Za-z0-9_-]|\\.)+)", css))
    built = {re.sub(r"\\(.)", r"\1", b) for b in built}

    composed: list[str] = []
    literal: dict[str, list[str]] = {c: [] for c in RISK_CLASSES}
    for path in sorted(TEMPLATES.glob("*.html")):
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r'class="([^"]*)"', text):
            value = m.group(1)
            if re.search(r"risk-\{\{", value):
                composed.append(f"{path.name}: {value.strip()[:70]}")
            for cls in RISK_CLASSES:
                if re.search(rf"(?<![\w-]){re.escape(cls)}(?![\w-])", value):
                    literal[cls].append(path.name)

    print("  Jinja-composed risk classes (invisible to the build scanner):")
    for line in composed:
        print(f"    {line}")
    print("  literal occurrences per class (what the scanner can see):")
    for cls in RISK_CLASSES:
        where = sorted(set(literal[cls]))
        print(f"    {cls:<14} {', '.join(where) if where else '-- nowhere --'}")

    missing = [c for c in RISK_CLASSES if c not in built]
    print("  present in app.css:")
    for cls in RISK_CLASSES:
        print(f"    {cls:<14} {'yes' if cls in built else 'NO'}")

    if missing:
        print(f"  FAIL: absent from the build, so these render unstyled: {missing}")
        return 1
    print(
        "  OK: all four risk levels are styled.\n"
        "  NOTE: coverage comes from the hand-written .risk-* rules in\n"
        "  malguard.src.css, which deliberately sit OUTSIDE any @layer --\n"
        "  Tailwind tree-shakes layered rules it cannot see in content, and\n"
        "  the templates compose the class as risk-{{ ... }}, which the\n"
        "  scanner strips. That combination silently dropped all four colours\n"
        "  on the first build."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
