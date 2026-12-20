# Report font assets

These files are the typefaces the PDF report embeds. They are committed, not
generated at build time, so a checkout renders the report identically on a
machine with no network and no `frontend/node_modules`.

| File | Family | Weights | Upstream | Licence |
| --- | --- | --- | --- | --- |
| `Inter-*.ttf` | Inter | 400, 600, 700 | https://github.com/rsms/inter (via the Google Fonts `ofl/inter` variable file) | SIL OFL 1.1, `LICENSES/inter-OFL.txt` |
| `JetBrainsMono-*.ttf` | JetBrains Mono | 400, 600, 700 | https://github.com/JetBrains/JetBrainsMono (via the Google Fonts `ofl/jetbrainsmono` variable file) | SIL OFL 1.1, `LICENSES/jetbrains-mono-OFL.txt` |
| `NotoNaskhArabic.ttf` | Noto Naskh Arabic | 400 | https://github.com/notofonts/arabic (via the Google Fonts `ofl/notonaskharabic` variable file) | SIL OFL 1.1, `LICENSES/noto-naskh-arabic-OFL.txt` |

The SIL Open Font License requires the copyright notice and the licence text to
travel with the font software. Each family's licence text is therefore present
twice: beside the fonts here (`OFL-<Family>.txt`) so it travels with them into
the wheel and the frozen bundle, and in `LICENSES/` as part of the repository's
licence set. The copyright line for each family is the first line of its licence
file.

Distribution: `pyproject.toml` ships `malguard/report/fonts/*` as package data and
declares `LICENSES/*` as licence files, so a wheel carries both; the PyInstaller
spec bundles this folder and the `LICENSES/` folder, so the frozen build does
too.

## Regenerating

    python scripts/report/build_fonts.py

The script instantiates static weights (400/600/700) from the variable sources
with `fontTools.varLib.instancer`, which is what produces the files above. It
reads `frontend/node_modules/@fontsource-variable/*` when that directory exists
(the offline path) and falls back to the same Google Fonts variable files the
committed assets were built from. Re-running it should reproduce these files
byte for byte; if an upstream release moves, diff the output before committing.

## Runtime behaviour

`malguard/report/design.py` registers these files at import. If one is missing,
the report does **not** silently change typeface: `register_fonts()` records the
substitution in `design.FONT_FALLBACKS`, logs a warning naming the missing file,
and every generated PDF carries `font-fallback: ...` in its document metadata so
a report produced with a base font can be identified after the fact.
