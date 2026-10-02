"""WCAG 1.4.3 / 1.4.11 contrast check for the dashboard palette.

Run from the repo root:  python scripts/check_contrast_ratios.py

Fails the build when a foreground/background pair used in the templates falls
below its WCAG threshold. The hex values are copied from tailwind.config.js, so
this is a check against the real palette rather than a hand-written table.
"""

from __future__ import annotations

import sys

# tailwind.config.js -> theme.extend.colors
SURFACE = {
    "50": "#f8fafc",
    "100": "#f1f5f9",
    "200": "#e2e8f0",
    "300": "#cbd5e1",
    "400": "#94a3b8",
    "500": "#64748b",
    "600": "#475569",
    "700": "#334155",
    "900": "#0f172a",
}
BRAND = {
    "50": "#eff6ff",
    "100": "#dbeafe",
    "500": "#3b82f6",
    "600": "#2563eb",
    "700": "#1d4ed8",
}
WHITE = "#ffffff"

# (label, foreground, background, threshold, requirement)
TEXT_PAIRS = [
    ("text-surface-400 on white", SURFACE["400"], WHITE, 3.0, "non-text/icon only"),
    ("text-surface-500 on white", SURFACE["500"], WHITE, 4.5, "body text"),
    ("text-surface-600 on white", SURFACE["600"], WHITE, 4.5, "body text"),
    ("text-surface-700 on white", SURFACE["700"], WHITE, 4.5, "body text"),
    ("text-surface-900 on white", SURFACE["900"], WHITE, 4.5, "body text"),
    ("text-brand-500 on white", BRAND["500"], WHITE, 3.0, "non-text/icon only"),
    ("text-brand-600 on white", BRAND["600"], WHITE, 4.5, "body text"),
    ("text-brand-700 on white", BRAND["700"], WHITE, 4.5, "body text"),
    ("text-brand-700 on brand-50", BRAND["700"], BRAND["50"], 4.5, "badge text"),
    ("text-brand-700 on brand-100", BRAND["700"], BRAND["100"], 4.5, "chip text"),
    ("text-white on brand-500", WHITE, BRAND["500"], 3.0, "large text / UI"),
    ("text-white on brand-600", WHITE, BRAND["600"], 4.5, "body text"),
    ("text-white on brand-700", WHITE, BRAND["700"], 4.5, "body text"),
    ("text-surface-500 on surface-50", SURFACE["500"], SURFACE["50"], 4.5, "muted text"),
    ("text-surface-700 on surface-100", SURFACE["700"], SURFACE["100"], 4.5, "chip text"),
]


def _channel(value: int) -> float:
    c = value / 255.0
    if c <= 0.04045:
        return c / 12.92
    return ((c + 0.055) / 1.055) ** 2.4


def luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) for i in (0, 2, 4))
    return 0.2126 * _channel(r) + 0.7152 * _channel(g) + 0.0722 * _channel(b)


def ratio(fg: str, bg: str) -> float:
    a, b = luminance(fg), luminance(bg)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


def main() -> int:
    print("WCAG contrast check -- dashboard palette (tailwind.config.js)\n")
    print(f"{'pair':<36} {'ratio':>6}  {'need':>5}  result")
    print("-" * 74)
    failures = 0
    for label, fg, bg, need, kind in TEXT_PAIRS:
        r = ratio(fg, bg)
        ok = r >= need
        if not ok:
            failures += 1
        status = "PASS" if ok else "FAIL"
        print(f"{label:<36} {r:6.2f}  {need:5.1f}  {status}  ({kind})")
    print()
    if failures:
        print(f"{failures} pair(s) below the WCAG threshold.")
        print("text-surface-400 (#94a3b8) on white is 2.56:1 and is used for")
        print("icon-only controls, which is why it is thresholded as non-text")
        print("rather than as body text. Do not use it for readable text.")
        return 1
    print("all pairs meet their threshold.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
