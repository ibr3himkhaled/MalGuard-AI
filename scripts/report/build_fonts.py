"""Build the PDF report's static TTF font assets from the GUI's own fonts.

The GUI ships variable woff2 files; ReportLab cannot read either format. This
script instantiates static weights once and writes them into
``malguard/report/fonts/``. It is not run at report time.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from urllib.request import Request, urlopen

from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "malguard" / "report" / "fonts"
FONT_SOURCE = ROOT / "frontend" / "node_modules" / "@fontsource-variable"
#: The same upstream variable files the committed assets were built from. Used
#: when the GUI's node_modules is absent, so the assets stay reproducible on a
#: machine that has only the repo and a network.
GOOGLE_FONTS = "https://raw.githubusercontent.com/google/fonts/main/ofl"
FALLBACK_URLS = {
    "inter": f"{GOOGLE_FONTS}/inter/Inter%5Bopsz%2Cwght%5D.ttf",
    "jetbrains-mono": f"{GOOGLE_FONTS}/jetbrainsmono/JetBrainsMono%5Bwght%5D.ttf",
}
ARABIC_URL = f"{GOOGLE_FONTS}/notonaskharabic/NotoNaskhArabic%5Bwght%5D.ttf"


def _static(source: Path, target: Path, weight: int, extra: dict | None = None) -> None:
    font = TTFont(source)
    if "fvar" in font:
        location = {"wght": weight}
        location.update(extra or {})
        try:
            font = instantiateVariableFont(font, location, inplace=True)
        except Exception:  # noqa: BLE001 - an axis the file does not carry
            font = TTFont(source)
            font = instantiateVariableFont(font, {"wght": weight}, inplace=True)
    # woff2 sources keep their WOFF2 flavour after instancing; ReportLab needs
    # the underlying sfnt tables, so write a plain TTF.
    font.flavor = None
    font.save(target)
    font.close()
    print(f"{target.name}: {target.stat().st_size:,} bytes")


def _fetch(url: str, target: Path) -> Path:
    request = Request(url, headers={"User-Agent": "malguard-font-build"})
    with urlopen(request, timeout=60) as response:  # noqa: S310 - fixed HTTPS URL
        target.write_bytes(response.read())
    return target


def _source(family: str) -> Path:
    """The GUI's own woff2 if node_modules is present, else the upstream file."""
    local = FONT_SOURCE / family / "files" / f"{family}-latin-wght-normal.woff2"
    if local.is_file():
        print(f"{family}: using {local.relative_to(ROOT)}")
        return local
    url = FALLBACK_URLS[family]
    cached = Path(tempfile.mkdtemp(prefix="malguard-font-")) / f"{family}.variable.ttf"
    print(f"{family}: node_modules absent, fetching {url}")
    return _fetch(url, cached)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    # Inter carries an optical-size axis as well; pinning it at the body size the
    # report sets (14pt) is what makes the committed files a static face rather
    # than a variable font with an unused axis. The console lets the browser pick
    # opsz by font size, so 14 is the same choice it makes for body copy.
    for name, family, extra in (
        ("Inter", "inter", {"opsz": 14}),
        ("JetBrainsMono", "jetbrains-mono", None),
    ):
        source = _source(family)
        for weight, label in ((400, "Regular"), (600, "SemiBold"), (700, "Bold")):
            _static(source, OUT / f"{name}-{label}.ttf", weight, extra)

    arabic = OUT / "NotoNaskhArabic.ttf"
    if not arabic.is_file():
        try:
            _fetch(ARABIC_URL, arabic)
            _static(arabic, arabic, 400)
        except Exception as exc:  # noqa: BLE001 - asset is optional at runtime
            print(f"Arabic font download failed ({exc}); runtime will use a system fallback")
            arabic.unlink(missing_ok=True)

    print(f"font assets in {OUT}")


if __name__ == "__main__":
    main()
