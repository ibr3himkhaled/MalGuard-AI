"""Generate the desktop application icons from scratch.

Run once during the build: ``python packaging/make_icons.py``.
Outputs the files referenced by ``desktop/tauri.conf.json``.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
ICONS = ROOT / "desktop" / "icons"

BACKGROUND = (10, 18, 32, 255)
ACCENT = (56, 189, 248, 255)
ACCENT_DIM = (14, 116, 144, 255)
WHITE = (241, 245, 249, 255)


def draw(size: int) -> Image.Image:
    # Draw at 4x and downsample so the mark stays clean at 32 px.
    scale = 4
    px = size * scale
    image = Image.new("RGBA", (px, px), BACKGROUND)
    draw = ImageDraw.Draw(image)

    margin = int(px * 0.12)
    draw.rounded_rectangle(
        (margin, margin, px - margin, px - margin),
        radius=int(px * 0.18),
        outline=ACCENT_DIM,
        width=max(1, int(px * 0.02)),
    )

    # Shield outline.
    left = int(px * 0.30)
    right = int(px * 0.70)
    top = int(px * 0.24)
    bottom = int(px * 0.78)
    mid = (left + right) // 2
    shield = [
        (left, top),
        (mid, int(px * 0.18)),
        (right, top),
        (right, int(px * 0.52)),
        (mid, bottom),
        (left, int(px * 0.52)),
    ]
    draw.polygon(shield, fill=(15, 35, 58, 255), outline=ACCENT)

    # "M" mark.
    stroke = max(1, int(px * 0.035))
    baseline = int(px * 0.60)
    draw.line((int(px * 0.40), baseline, int(px * 0.40), int(px * 0.36)), fill=WHITE, width=stroke)
    draw.line((int(px * 0.40), int(px * 0.36), mid, baseline), fill=WHITE, width=stroke)
    draw.line((mid, baseline, int(px * 0.60), int(px * 0.36)), fill=WHITE, width=stroke)
    draw.line((int(px * 0.60), int(px * 0.36), int(px * 0.60), baseline), fill=WHITE, width=stroke)

    return image.resize((size, size), Image.LANCZOS)


def main() -> int:
    ICONS.mkdir(parents=True, exist_ok=True)
    sizes = (32, 128, 256)
    images = {size: draw(size) for size in sizes}
    images[32].save(ICONS / "32x32.png")
    images[128].save(ICONS / "128x128.png")
    images[256].save(
        ICONS / "icon.ico",
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print(f"icons written to {ICONS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
