"""Check that every class the templates use exists in the compiled stylesheet.

Roadmap FE-14 replaced the Tailwind Play CDN -- which inspected the live DOM at
runtime -- with a compiled stylesheet. That trade is only safe if the build
covers every class the markup references, including ones assembled inside JS
string literals, and if no class is silently missing. A missing class renders as
an unstyled element, which no unit test would catch, so this is checked
explicitly.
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
CSS = STYLESHEETS[0]
TEMPLATES = ROOT / "malguard/dashboard/templates"
SCRIPTS = ROOT / "malguard/dashboard/static/js"

# Classes that are exempt from the build-coverage check. Intentionally empty.
#
# It used to hold three entries, and each one was hiding something:
#   progress-track, progress-indeterminate -- real rules, but they lived in
#       upload.html's <style> block. FE-14 moved them into malguard.src.css, so
#       they are compiled now and the exemption was obsolete.
#   report-row -- no CSS rule, no JS reference, no test. A dead class name, kept
#       alive only by the exemption. Removed from reports.html.
#
# Adding an entry here suppresses a class that would otherwise render unstyled.
# Prefer defining the class, or deleting it if it is dead.
KNOWN_NON_UTILITY: set[str] = set()

# Bare Tailwind keywords carry no digit, colon, slash or bracket, so the
# "looks like a utility" test below cannot recognise them. Enumerated instead --
# this is the complete set of hyphenless keywords the templates use.
BARE_KEYWORDS = {
    "block",
    "flex",
    "grid",
    "hidden",
    "inline",
    "table",
    "truncate",
    "uppercase",
    "lowercase",
    "capitalize",
    "italic",
    "underline",
    "container",
    "prose",
    "isolate",
    "border",
    "rounded",
    "shadow",
    "ring",
    "sr-only",
    "not-sr-only",
    "appearance-none",
    "antialiased",
}


def looks_like_utility(token: str) -> bool:
    """True for something that could plausibly be a Tailwind class.

    Any real utility other than a bare keyword contains a digit (h-7, text-sm is
    hyphenated so it is caught by the hyphen test), a variant separator
    (hover:), a slash (bg-white/50), or brackets (text-[10px]). Requiring one of
    those is what keeps English prose inside JS string literals -- "the", "says",
    "use" -- out of the results.
    """
    if token in BARE_KEYWORDS:
        return True
    if any(ch in token for ch in ":/[]"):
        return True
    if any(ch.isdigit() for ch in token):
        return True
    return "-" in token


def selectors_in(css: str) -> set[str]:
    """Every class name the stylesheet defines, escapes resolved."""
    out: set[str] = set()
    for match in re.finditer(r"\.((?:[A-Za-z0-9_-]|\\.)+)", css):
        out.add(re.sub(r"\\(.)", r"\1", match.group(1)))
    return out


def classes_in(text: str) -> set[str]:
    """Class tokens referenced by markup or JS string literals."""
    # Replace Jinja blocks with a sentinel rather than a space. A space would
    # leave the *prefix* of a composed class behind as a bogus token: markup
    # like `class="risk-{{ r.risk_level }}"` is the class `risk-critical` at
    # runtime, but stripping the expression yields the token `risk-`, which
    # matches no selector and is reported as missing. The sentinel lets the
    # token be recognised as composed and dropped here, after which
    # check_risk_level_classes.py asserts the four real names are present.
    cleaned = re.sub(r"{[%{].*?[%}]}", "\x00", text, flags=re.S)
    found: set[str] = set()
    for attr in re.findall(r'class="([^"]*)"', cleaned):
        found.update(t for t in attr.split() if "\x00" not in t)
    for literal in re.findall(r"className\s*=\s*['\"]([^'\"]+)['\"]", cleaned):
        found.update(t for t in literal.split() if "\x00" not in t)
    # Tailwind utilities are lowercase/digit/colon/dash/dot/percent/slash/bracket
    # only. Requiring a leading lowercase letter and at least one separator keeps
    # this from harvesting whole sentences; looks_like_utility() then discards
    # the ordinary words that still get through.
    pattern = r"['\"]([a-z][a-z0-9:/\[\].%-]*(?:\s+[a-z][a-z0-9:/\[\].%-]*)+)['\"]"
    for literal in re.findall(pattern, cleaned):
        found.update(t for t in literal.split() if looks_like_utility(t) and "\x00" not in t)
    return found


def main() -> int:
    if not CSS.exists():
        print(f"FAIL  {CSS} does not exist -- build the stylesheet first")
        return 1
    built: set[str] = set()
    for sheet in STYLESHEETS:
        if sheet.exists():
            built |= selectors_in(sheet.read_text(encoding="utf-8"))
    if len(STYLESHEETS) > 1:
        print(f"  sheets checked: {len(STYLESHEETS)}")

    used: set[str] = set()
    for path in sorted(TEMPLATES.glob("*.html")):
        used |= classes_in(path.read_text(encoding="utf-8"))
    for path in sorted(SCRIPTS.glob("*.js")):
        used |= classes_in(path.read_text(encoding="utf-8"))

    missing = sorted(c for c in used if c not in built and c not in KNOWN_NON_UTILITY)
    print(f"  class tokens referenced: {len(used)}")
    print(f"  defined in app.css:     {len(used) - len(missing)}")
    print(f"  MISSING:                {len(missing)}")
    for name in missing:
        print(f"    {name}")
    if not missing:
        print("  OK: every class the markup references is present in the build")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
