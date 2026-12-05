"""Build the PDF report's static TTF font assets from the GUI's own fonts.

The GUI ships variable woff2 files; ReportLab cannot read either format. This
script instantiates static weights once and writes them into
``malguard/report/fonts/``. It is not run at report time.
"""

from __future__ import annotations

from pathlib import Path
from urllib.request import Request, urlopen

from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "malguard" / "report" / "fonts"
FONT_SOURCE = ROOT / "frontend" / "node_modules" / "@fontsource-variable"
ARABIC_URL = (
    "https://raw.githubusercontent.com/google/fonts/main/ofl/notonaskharabic/"
    "NotoNaskhArabic%5Bwght%5D.ttf"
)


def _static(source: Path, target: Path, weight: int) -> None:
    font = TTFont(source)
    if "fvar" in font:
        font = instantiateVariableFont(font, {"wght": weight}, inplace=True)
    # woff2 sources keep their WOFF2 flavour after instancing; ReportLab needs
    # the underlying sfnt tables, so write a plain TTF.
    font.flavor = None
    font.save(target)
    font.close()
    print(f"{target.name}: {target.stat().st_size:,} bytes")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    inter = FONT_SOURCE / "inter" / "files" / "inter-latin-wght-normal.woff2"
    mono = FONT_SOURCE / "jetbrains-mono" / "files" / "jetbrains-mono-latin-wght-normal.woff2"
    for name, source in (("Inter", inter), ("JetBrainsMono", mono)):
        if not source.is_file():
            raise SystemExit(f"missing GUI font source: {source}")
        for weight, label in ((400, "Regular"), (600, "SemiBold"), (700, "Bold")):
            _static(source, OUT / f"{name}-{label}.ttf", weight)

    arabic = OUT / "NotoNaskhArabic.ttf"
    if not arabic.is_file():
        try:
            request = Request(ARABIC_URL, headers={"User-Agent": "malguard-font-build"})
            with urlopen(request, timeout=40) as response:  # noqa: S310 - fixed HTTPS URL
                arabic.write_bytes(response.read())
            _static(arabic, arabic, 400)
        except Exception as exc:  # noqa: BLE001 - asset is optional at runtime
            print(f"Arabic font download failed ({exc}); runtime will use a system fallback")
            arabic.unlink(missing_ok=True)

    print(f"font assets in {OUT}")


if __name__ == "__main__":
    main()
