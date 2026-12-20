"""Visual foundation for the MalGuard PDF report.

One source of truth for the palette, the registered fonts and the text helpers.
Every value here is taken from the console's own stylesheet,
``frontend/src/index.css`` ("Visual identity v3, Instrument"): the same accent
hue, the same verdict-owned hues, the same risk ramp, the same five-step type
scale and the same 4px/hairline structure. The report is the paper edition of
that console, not a second identity.

Two themes, both from that file:

* the **light** tokens (``--bg``, ``--surface``, ``--text`` ... under
  ``[data-theme="light"]``) paint the page, because a report is printed;
* the **dark** tokens (``--bg-deep``, ``--ink`` ...) paint the masthead band,
  which is the console's product identity carried over to paper.

The fonts are the console's own Inter and JetBrains Mono, converted to static
TTFs at build time by ``scripts/report/build_fonts.py``.
"""

from __future__ import annotations

import itertools
import logging
import re
from collections.abc import Sequence
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    CondPageBreak,
    Flowable,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from malguard.common.constants import EVIDENCE_MODEL_SIGNAL

try:
    import arabic_reshaper
    from bidi.algorithm import get_display
except ImportError:  # pragma: no cover - the packages are declared dependencies
    arabic_reshaper = None  # type: ignore[assignment]
    get_display = None  # type: ignore[assignment]

#: Colours copied from ``frontend/src/index.css``. The key names are the
#: console's own CSS custom properties, so a change there maps 1:1 to a change
#: here. ReportLab accepts ``#RRGGBB`` strings directly.
PALETTE = {
    # ---- light theme: the printed page -------------------------------------
    "bg": "#F5F6F8",  # --bg
    "paper": "#FFFFFF",  # --surface
    "surface": "#F4F6F9",  # --surface-2
    "surface_2": "#E8ECF2",  # --surface-3
    "line": "#D5DAE2",  # --line
    "line_strong": "#A8B2BF",  # --line-strong
    "text": "#0E1218",  # --text
    "muted": "#414A57",  # --text-2
    "faint": "#5A6472",  # --text-3
    "accent": "#07687A",  # --accent
    "accent_deep": "#054E5C",  # --accent-deep
    "action": "#0E1218",  # --action
    "action_ink": "#FFFFFF",  # --action-ink
    "success": "#0A7350",  # --success
    "warning": "#7D5300",  # --warning
    "high": "#A33C00",  # --high
    "critical": "#B01F28",  # --critical
    # ---- risk ramp: risk is a ramp, never a second set of traffic lights ---
    "risk_1": "#9AA3B0",
    "risk_2": "#78828F",
    "risk_3": "#55606E",
    "risk_4": "#333C48",
    "risk_5": "#0E1218",
    # ---- dark theme: the masthead band -------------------------------------
    "ink": "#08090B",  # --bg (dark)
    "ink_2": "#0B0D10",  # --bg-deep (dark)
    "ink_surface": "#101318",  # --surface (dark)
    "ink_line": "#232830",  # --line (dark)
    "ink_text": "#EDF1F7",  # --text (dark)
    "ink_text_2": "#AAB4C2",  # --text-2 (dark)
    "ink_text_3": "#8B95A4",  # --text-3 (dark)
    "accent_on_dark": "#5FD4E8",  # --accent (dark)
}

#: The console's five-step type scale (12 / 14 / 16 / 22 / 32 px), carried to
#: print at the same ratios so the hierarchy reads identically on paper.
TYPE = {
    "meta": 8.2,  # --text-meta   (12px)
    "body": 9.6,  # --text-body   (14px)
    "subhead": 11.0,  # --text-subhead (16px)
    "heading": 15.0,  # --text-heading (22px)
    "display": 22.0,  # --text-display (32px)
}

#: Headings in the console carry ``letter-spacing: -0.02em``; the verdict word
#: carries ``-0.03em``. Expressed in points for ReportLab's ``charSpace``.
TRACK_TIGHT = -0.02 * TYPE["body"]
TRACK_DISPLAY = -0.03 * TYPE["display"]
TRACK_LABEL = 0.06 * TYPE["meta"]

#: Radius 4px in the console. ReportLab has no rounded rectangles in tables, so
#: the radius is expressed as the one place a corner would show: nothing. The
#: constant is kept so the intent stays visible in code.
RADIUS = 4

FONT_DIR = Path(__file__).resolve().parent / "fonts"

FONT_SANS = "MGInter"
FONT_MONO = "MGMono"
FONT_ARABIC = "MGArabic"

_FONT_FILES = {
    "MGInter": "Inter-Regular.ttf",
    "MGInter-SemiBold": "Inter-SemiBold.ttf",
    "MGInter-Bold": "Inter-Bold.ttf",
    "MGMono": "JetBrainsMono-Regular.ttf",
    "MGMono-SemiBold": "JetBrainsMono-SemiBold.ttf",
    "MGMono-Bold": "JetBrainsMono-Bold.ttf",
    FONT_ARABIC: "NotoNaskhArabic.ttf",
}

_WEIGHT_FONTS = {
    "regular": FONT_SANS,
    "semibold": "MGInter-SemiBold",
    "bold": "MGInter-Bold",
}

_MONO_WEIGHT_FONTS = {
    "regular": FONT_MONO,
    "semibold": "MGMono-SemiBold",
    "bold": "MGMono-Bold",
}

_ARABIC_RANGE = (
    "\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff"
    "\ufb50-\ufdff\ufe70-\ufeff"
)
# Match whole Arabic runs (including the spaces between words) so reshaping and
# bidi reordering see a phrase, not isolated letters.
_ARABIC_RE = re.compile(
    f"(?=[{_ARABIC_RANGE} \\u0660-\\u0669]*[{_ARABIC_RANGE}])"
    f"[{_ARABIC_RANGE} \\u0660-\\u0669]+"
)
_STYLE_IDS = itertools.count(1)

#: Logical font name -> the base font it degraded to, for every asset that was
#: missing when the fonts were registered. Empty when the report renders in the
#: console's own typefaces. Read by the generator so a degraded report says so in
#: its metadata instead of quietly looking like a different product.
FONT_FALLBACKS: list[tuple[str, str]] = []

_LOGGER = logging.getLogger(__name__)


def register_fonts() -> dict[str, str]:
    """Register the report fonts once; return logical-name → PDF-name mapping.

    Missing assets degrade to the PDF base fonts instead of breaking report
    generation: a report about a failed analysis must still be printable.
    """
    from reportlab.pdfbase.pdfmetrics import Font

    registered = set(pdfmetrics.getRegisteredFontNames())
    # This call is the record of what is on disk right now, so a previous
    # registration cannot leave a stale substitution behind.
    FONT_FALLBACKS.clear()
    missing: list[tuple[str, str, str]] = []
    for name, filename in _FONT_FILES.items():
        if name in registered:
            continue
        path = FONT_DIR / filename
        fallback = "Courier" if name.startswith("MGMono") else "Helvetica"
        if path.is_file():
            try:
                pdfmetrics.registerFont(TTFont(name, str(path)))
                continue
            except Exception:  # noqa: BLE001 - a corrupt asset must not lose the report
                pass
        # Alias to a base font so Paragraph's <font> tag still resolves.
        pdfmetrics.registerFont(Font(name, fallback, "WinAnsiEncoding"))
        missing.append((name, filename, fallback))

    if missing:
        FONT_FALLBACKS[:] = [(name, fallback) for name, _, fallback in missing]
        _LOGGER.warning(
            "report font assets missing from %s: %s. The PDF is still produced, but it "
            "falls back to %s instead of the console's typefaces; run "
            "scripts/report/build_fonts.py to restore them.",
            FONT_DIR,
            ", ".join(f"{name} ({filename})" for name, filename, _ in missing),
            ", ".join(sorted({fallback for _, _, fallback in missing})),
        )

    # Paragraph's mini-language maps a font name to a family via ps2tt(); without
    # this registration it raises on the custom "MGInter"/"MGMono" names.
    pdfmetrics.registerFontFamily(
        FONT_SANS,
        normal=FONT_SANS,
        bold="MGInter-Bold",
        italic=FONT_SANS,
        boldItalic="MGInter-Bold",
    )
    pdfmetrics.registerFontFamily(
        FONT_MONO,
        normal=FONT_MONO,
        bold="MGMono-Bold",
        italic=FONT_MONO,
        boldItalic="MGMono-Bold",
    )

    # Paragraph resolves the exact style fontName through its family map. These
    # concrete semibold faces are used directly by some report styles.
    pdfmetrics.registerFontFamily(
        "MGInter-SemiBold", normal="MGInter-SemiBold",
        bold="MGInter-Bold", italic="MGInter-SemiBold",
        boldItalic="MGInter-Bold",
    )
    pdfmetrics.registerFontFamily(
        "MGInter-Bold", normal="MGInter-Bold", bold="MGInter-Bold",
        italic="MGInter-Bold", boldItalic="MGInter-Bold",
    )
    pdfmetrics.registerFontFamily(
        "MGMono-SemiBold", normal="MGMono-SemiBold",
        bold="MGMono-Bold", italic="MGMono-SemiBold",
        boldItalic="MGMono-Bold",
    )
    pdfmetrics.registerFontFamily(
        "MGMono-Bold", normal="MGMono-Bold", bold="MGMono-Bold",
        italic="MGMono-Bold", boldItalic="MGMono-Bold",
    )

    return {"sans": FONT_SANS, "mono": FONT_MONO, "arabic": FONT_ARABIC}


def font_status_subject() -> str:
    """The PDF metadata line that says which typefaces the report really used.

    A missing asset used to change the report's typeface with nothing to show for
    it. The substitution is now recorded on the document itself, so a report that
    was rendered with a base font can be identified after the fact instead of
    being discovered by eye.
    """
    if not FONT_FALLBACKS:
        return "fonts: console typefaces (Inter, JetBrains Mono)"
    substituted = ", ".join(f"{name}->{fallback}" for name, fallback in FONT_FALLBACKS)
    return f"font-fallback: {substituted}"


def _style(name: str, **kwargs: object) -> ParagraphStyle:
    return ParagraphStyle(f"mg-{name}-{next(_STYLE_IDS)}", **kwargs)


def sans(style: str = "regular", size: float = TYPE["body"], **kwargs: object) -> ParagraphStyle:
    """A report paragraph style using the console's sans family."""
    options: dict[str, object] = {
        "fontName": _WEIGHT_FONTS.get(style, FONT_SANS),
        "fontSize": size,
        "leading": round(size * 1.48, 2),
        "textColor": PALETTE["text"],
        "spaceAfter": 0,
        "splitLongWords": 1,
        "allowWidows": 0,
        "allowOrphans": 0,
    }
    options.update(kwargs)
    return _style(f"sans-{style}-{size}", **options)


def mono(style: str = "regular", size: float = TYPE["meta"], **kwargs: object) -> ParagraphStyle:
    """A report paragraph style using the console's monospaced family.

    Mono is reserved for hashes, identifiers and code, exactly as the console
    reserves it; prose and labels are set in the sans family.
    """
    options: dict[str, object] = {
        "fontName": _MONO_WEIGHT_FONTS.get(style, FONT_MONO),
        "fontSize": size,
        "leading": round(size * 1.48, 2),
        "textColor": PALETTE["muted"],
        "spaceAfter": 0,
        "splitLongWords": 1,
        "allowWidows": 0,
        "allowOrphans": 0,
    }
    options.update(kwargs)
    return _style(f"mono-{style}-{size}", **options)


#: Console type helpers (``.mg-eyebrow``, ``.mg-section-title`` ...) as styles.
def eyebrow_style(color: str = "faint", **kwargs: object) -> ParagraphStyle:
    """``.mg-eyebrow``: meta, semibold, uppercase, 0.06em tracking."""
    return sans(
        "semibold",
        TYPE["meta"],
        textColor=_c(color),
        charSpace=TRACK_LABEL,
        **kwargs,
    )


def body_style(color: str = "text", **kwargs: object) -> ParagraphStyle:
    return sans("regular", TYPE["body"], textColor=_c(color), **kwargs)


def lede_style(**kwargs: object) -> ParagraphStyle:
    return sans("regular", TYPE["body"], textColor=_c("muted"), **kwargs)


def subhead_style(**kwargs: object) -> ParagraphStyle:
    """``.mg-section-title``: subhead, semibold, -0.01em."""
    return sans(
        "semibold",
        TYPE["subhead"],
        textColor=_c("text"),
        charSpace=-0.01 * TYPE["subhead"],
        **kwargs,
    )


def heading_style(**kwargs: object) -> ParagraphStyle:
    """``.mg-page-title``: heading size, semibold, -0.03em."""
    return sans(
        "semibold",
        TYPE["heading"],
        textColor=_c("text"),
        charSpace=-0.03 * TYPE["heading"],
        leading=TYPE["heading"] * 1.15,
        **kwargs,
    )


def display_style(color: str = "text", **kwargs: object) -> ParagraphStyle:
    return sans(
        "bold",
        TYPE["display"],
        textColor=_c(color),
        charSpace=TRACK_DISPLAY,
        leading=TYPE["display"] * 1.05,
        **kwargs,
    )


def escape(value: object) -> str:
    """Escape a value before it enters ReportLab's Paragraph mini-language."""
    return _xml_escape(str(value))


def wrap_long(text: object, width: int = 48) -> str:
    """Return report text unchanged; Paragraph's ``splitLongWords`` wraps it.

    Inserting U+200B used to produce a .notdef glyph in the embedded TTF, which
    showed up as a NUL in the extracted report text. ReportLab already wraps
    over-long tokens at the frame edge, so no mutation is needed. ``width`` is
    kept for call-site compatibility.
    """
    return str(text)


def script_runs(text: object) -> str:
    """Escape text and mark Arabic runs with the shaping font.

    ReportLab has no bidi or OpenType shaping, so Arabic is reshaped and
    reordered here before it reaches the Paragraph parser.
    """
    value = str(text)
    pieces: list[str] = []
    position = 0
    for match in _ARABIC_RE.finditer(value):
        if match.start() > position:
            pieces.append(escape(value[position : match.start()]))
        run = match.group(0)
        if arabic_reshaper is not None and get_display is not None:
            try:
                run = get_display(arabic_reshaper.reshape(run))
            except Exception:  # noqa: BLE001 - never drop text for a shaping failure
                pass
        pieces.append(f'<font name="{FONT_ARABIC}">{escape(run)}</font>')
        position = match.end()
    if position < len(value):
        pieces.append(escape(value[position:]))
    return "".join(pieces)


# ---------------------------------------------------------------------------
# Page geometry and shared primitives
# ---------------------------------------------------------------------------

PAGE_W, PAGE_H = letter
MARGIN_X = 0.62 * inch
MARGIN_TOP = 0.68 * inch
MARGIN_BOTTOM = 0.62 * inch
CONTENT_W = PAGE_W - 2 * MARGIN_X

#: ``SimpleDocTemplate`` pads its frame by 6pt on every side. Subtracting that
#: from the margin puts the frame's text edge exactly on MARGIN_X, so the
#: running header rule, the footer and every component share one left edge.
FRAME_PAD = 6.0


def doc_margins() -> dict[str, float]:
    """Margins that make the document frame exactly ``CONTENT_W`` wide."""
    return {
        "leftMargin": MARGIN_X - FRAME_PAD,
        "rightMargin": MARGIN_X - FRAME_PAD,
        "topMargin": MARGIN_TOP - FRAME_PAD,
        "bottomMargin": MARGIN_BOTTOM - FRAME_PAD,
    }

#: Rendered instead of a risk score when a result was never scored.
NOT_SCORED = "-- not scored --"

#: Console hue vocabulary. A verdict owns its hue; a risk level reads off the
#: ramp. Severity (a finding) uses the same four hues as the console badges.
_TONE_COLOR = {
    "critical": "critical",
    "high": "high",
    "warning": "warning",
    "success": "success",
    "accent": "accent",
    "neutral": "line_strong",
}

#: ``--risk-1`` .. ``--risk-5``: the ramp, light to dark.
_RAMP = {
    "low": "risk_2",
    "medium": "risk_3",
    "high": "risk_4",
    "critical": "risk_5",
    "inconclusive": "risk_2",
}


def _c(name: str):
    return colors.HexColor(PALETTE.get(name, PALETTE["line_strong"]))


def _mix(base: str, other: str, weight: float):
    """``color-mix(in srgb, base weight, other)`` for two palette keys."""
    a = _c(base)
    b = _c(other)
    return colors.Color(
        a.red * weight + b.red * (1 - weight),
        a.green * weight + b.green * (1 - weight),
        a.blue * weight + b.blue * (1 - weight),
    )


def _cell(text: object, style: ParagraphStyle) -> Paragraph:
    """A Paragraph cell with Arabic-aware, escaped report text."""
    return Paragraph(script_runs(text), style)


def PageBreakIfNeeded(height: float = 60):
    """Move the next block to a fresh page when little vertical room is left."""
    return CondPageBreak(height)


class _Surface(Flowable):
    """A bordered surface with the console's structure, drawn under content.

    Mirrors the console's panel rules: a ``--surface`` fill, a 1px ``--line``
    border, an optional 4px verdict tone bar down the left edge, and the one
    gradient the product allows (the verdict band's 16% tone wash).
    """

    def __init__(
        self,
        content: Flowable,
        *,
        fill: str = "paper",
        tone: str | None = None,
        gradient: bool = False,
        bar: float = 0.0,
        edges: tuple[str, ...] = ("top", "bottom", "left", "right"),
        padding: tuple[float, float, float, float] = (12.0, 12.0, 12.0, 12.0),
    ) -> None:
        super().__init__()
        self.content = content
        self.fill = fill
        self.tone = tone
        self.gradient = gradient
        self.bar = bar
        self.edges = edges
        self.padding = padding

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        pad_l, pad_t, pad_r, pad_b = self.padding
        self.width = availWidth
        inner = max(availWidth - pad_l - pad_r - self.bar, 12)
        _, content_h = self.content.wrap(inner, availHeight)
        self.height = content_h + pad_t + pad_b
        return self.width, self.height

    def draw(self) -> None:
        canv = self.canv
        pad_l, pad_t, pad_r, pad_b = self.padding
        w, h = self.width, self.height

        if self.gradient and self.tone:
            canv.saveState()
            path = canv.beginPath()
            path.rect(0, 0, w, h)
            canv.clipPath(path, stroke=0, fill=0)
            try:
                canv.linearGradient(
                    0,
                    0,
                    w,
                    0,
                    [_mix(self.tone, self.fill, 0.16), _c(self.fill)],
                    positions=[0, 0.58],
                    extend=True,
                )
            except Exception:  # noqa: BLE001 - a gradient must never lose a report
                canv.setFillColor(_c(self.fill))
                canv.rect(0, 0, w, h, stroke=0, fill=1)
            canv.restoreState()
        else:
            canv.setFillColor(_c(self.fill))
            canv.rect(0, 0, w, h, stroke=0, fill=1)

        canv.setStrokeColor(_c("line"))
        canv.setLineWidth(0.6)
        if "top" in self.edges:
            canv.line(0, h, w, h)
        if "bottom" in self.edges:
            canv.line(0, 0, w, 0)
        if "left" in self.edges:
            canv.line(0, 0, 0, h)
        if "right" in self.edges:
            canv.line(w, 0, w, h)

        if self.bar and self.tone:
            canv.setFillColor(_c(self.tone))
            canv.rect(0, 0, self.bar, h, stroke=0, fill=1)

        self.content.drawOn(canv, pad_l + self.bar, pad_b)


def Badge(text: object, tone: str = "neutral") -> Paragraph:
    """``.mg-badge``: a status pill, tone at 12% fill and 34% border."""
    color = _c(_TONE_COLOR.get(tone, "neutral"))
    style = _style(
        f"badge-{tone}",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["meta"] - 0.2,
        leading=TYPE["meta"] + 2.2,
        textColor=color,
        backColor=_mix(_TONE_COLOR.get(tone, "neutral"), "paper", 0.12),
        borderWidth=0.6,
        borderColor=_mix(_TONE_COLOR.get(tone, "neutral"), "paper", 0.34),
        borderPadding=3,
        alignment=TA_CENTER,
        charSpace=0.1,
        splitLongWords=1,
    )
    return Paragraph(script_runs(str(text).upper()), style)


class _Band(Flowable):
    """The masthead band: dark fill, the console's grid motif, accent edge."""

    def __init__(self, left: list, right: list, left_ratio: float = 0.62) -> None:
        super().__init__()
        self.left = left
        self.right = right
        self.left_ratio = left_ratio

    def _table(self, width: float) -> Table:
        if not self.right:
            table = Table([[self.left]], colWidths=[width - 40])
        else:
            table = Table(
                [[self.left, self.right]],
                colWidths=[width * self.left_ratio - 40, width * (1 - self.left_ratio) - 6],
            )
        table.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                    ("TOPPADDING", (0, 0), (-1, -1), 0),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        return table

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        self.width = availWidth
        self.table = self._table(availWidth)
        _, h = self.table.wrap(availWidth - 32, availHeight)
        self.height = h + 30
        return self.width, self.height

    def draw(self) -> None:
        canv = self.canv
        w, h = self.width, self.height
        canv.setFillColor(_c("ink_2"))
        canv.rect(0, 0, w, h, stroke=0, fill=1)
        # The console's 64px grid, at the 2.8% it uses on the dark surface.
        canv.saveState()
        canv.setStrokeColor(_c("accent_on_dark"))
        canv.setStrokeAlpha(0.07)
        canv.setLineWidth(0.4)
        step = 48
        x = step
        while x < w:
            canv.line(x, 0, x, h)
            x += step
        y = step
        while y < h:
            canv.line(0, y, w, y)
            y += step
        canv.restoreState()
        canv.setFillColor(_c("accent_on_dark"))
        canv.rect(0, 0, 3, h, stroke=0, fill=1)
        self.table.drawOn(canv, 18, 15)


def _mast_heading() -> ParagraphStyle:
    return _style(
        "mast-title",
        fontName="MGInter-Bold",
        fontSize=TYPE["display"],
        leading=TYPE["display"] * 1.12,
        textColor=_c("ink_text"),
        charSpace=TRACK_DISPLAY,
    )


def _mast_eyebrow() -> ParagraphStyle:
    return _style(
        "mast-eyebrow",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["meta"],
        leading=TYPE["meta"] + 2,
        textColor=_c("accent_on_dark"),
        charSpace=TRACK_LABEL,
    )


def _mast_key() -> ParagraphStyle:
    return _style(
        "mast-key",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["meta"] - 1.0,
        leading=TYPE["meta"] + 1,
        textColor=_c("ink_text_3"),
        charSpace=0.4,
    )


def _mast_value() -> ParagraphStyle:
    return _style(
        "mast-value",
        fontName=FONT_MONO,
        fontSize=TYPE["meta"],
        leading=TYPE["meta"] + 3,
        textColor=_c("ink_text"),
        splitLongWords=1,
    )


def Masthead(title: object, subtitle: object, report_id: object, timestamp: object) -> list:
    """The dark identity band that opens the analysis report.

    The console's own dark surface, its grid motif and its accent, carried to
    the top of the page. The report id and the timestamp are identifiers, so
    they stay in the monospaced family; everything else is the sans family.
    """
    left = [
        _cell("MALGUARD  /  THREAT ANALYSIS REPORT", _mast_eyebrow()),
        Spacer(1, 7),
        _cell(title, _mast_heading()),
        Spacer(1, 5),
        _cell(
            subtitle,
            _style(
                "mast-sub",
                fontName=FONT_SANS,
                fontSize=TYPE["body"],
                leading=TYPE["body"] * 1.5,
                textColor=_c("ink_text_2"),
            ),
        ),
    ]
    right = [
        _cell("REPORT ID", _mast_key()),
        _cell(report_id, _mast_value()),
        Spacer(1, 6),
        _cell("GENERATED (UTC)", _mast_key()),
        _cell(timestamp, _mast_value()),
    ]
    return [_Band(left, right), Spacer(1, 14)]


def SummaryMasthead(title: object, note: object) -> list:
    """The same band for the portfolio export.

    A second export from the same product is the same product: it opens with the
    same dark band. It carries only the strings that export already prints -- its
    own title and its own generated timestamp -- and invents no report id.
    """
    note_style = _style(
        "mast-note",
        fontName=FONT_MONO,
        fontSize=TYPE["meta"],
        leading=TYPE["meta"] + 3,
        textColor=_c("ink_text_2"),
    )
    left = [
        _cell(title, _mast_heading()),
        Spacer(1, 6),
        _cell(note, note_style),
    ]
    return [_Band(left, []), Spacer(1, 16)]


def SectionHeader(index: str, title: object) -> list:
    """A numbered section heading with a hairline rule.

    The heading stays a single ``Paragraph`` (so callers and tests can read the
    exact words off the story), and the rule under it is the console's
    ``.mg-rule`` drawn as its own flowable. The index and the title are one run
    of text, so the heading's left edge is the body's left edge: the number is a
    label, not an indent.
    """
    style = _style(
        "section-title",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["subhead"],
        leading=TYPE["subhead"] + 4,
        textColor=_c("text"),
        charSpace=-0.01 * TYPE["subhead"],
        spaceBefore=13,
        spaceAfter=5,
        keepWithNext=1,
    )
    label = (
        f'<font size="{TYPE["meta"]}" color="{PALETTE["accent"]}">'
        f"{escape(index)}</font>\u00a0\u00a0\u00a0"
    )
    return [PageBreakIfNeeded(84), Paragraph(label + script_runs(title), style), Rule(0, 8)]


def SubHeader(title: object, size: float | None = None) -> Paragraph:
    """A section's own sub-heading (console: a panel title)."""
    style = _style(
        "subhead",
        fontName="MGInter-SemiBold",
        fontSize=size or TYPE["body"] + 0.6,
        leading=(size or TYPE["body"] + 0.6) * 1.4,
        textColor=_c("text"),
        spaceBefore=6,
        spaceAfter=3,
        keepWithNext=1,
    )
    return _cell(title, style)


def Rule(space_before: float = 2, space_after: float = 6) -> Flowable:
    """``.mg-rule``: one hairline, the console's only divider."""

    class _Rule(Flowable):
        def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
            self.width = availWidth
            self.height = space_before + space_after + 0.6
            return self.width, self.height

        def draw(self) -> None:
            self.canv.setStrokeColor(_c("line"))
            self.canv.setLineWidth(0.6)
            self.canv.line(0, space_after, self.width, space_after)

    return _Rule()


def VerdictPanel(result) -> Flowable:
    """The verdict band: the console's signature element, on paper.

    The verdict word is the display step in its own hue, on the 16% tone wash
    the console gives this one component. The wording is unchanged: the small
    ``Verdict:`` prefix and the word it labels are one run of text, so the
    report still says exactly what it said before.
    """
    verdict = result.verdict.upper()
    tone = {
        "MALICIOUS": "critical",
        "SUSPICIOUS": "warning",
        "LOW_RISK": "neutral",
        "BENIGN": "success",
        "FAILED": "warning",
        "INCONCLUSIVE": "warning",
    }.get(verdict, "neutral")
    label_text = {
        "LOW_RISK": "LOW RISK",
        "SUSPICIOUS": "SUSPICIOUS",
        "FAILED": "Failed",
    }.get(verdict, verdict)

    level = str(result.risk_result.level or "inconclusive")
    ramp = _RAMP.get(level.lower(), "risk_3")

    tag = (
        f'<font size="{TYPE["meta"]}" color="{PALETTE["faint"]}">Verdict:</font> '
    )
    big = _style(
        "verdict-word",
        fontName="MGInter-Bold",
        fontSize=TYPE["display"],
        leading=TYPE["display"] * 1.05,
        textColor=_c(_TONE_COLOR[tone]) if tone != "neutral" else _c("text"),
        charSpace=TRACK_DISPLAY,
        splitLongWords=1,
    )
    level_label = _style(
        "verdict-level-label",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["meta"],
        leading=TYPE["meta"] + 2,
        textColor=_c("faint"),
        charSpace=TRACK_LABEL,
    )
    level_style = _style(
        "verdict-level",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["heading"],
        leading=TYPE["heading"] * 1.1,
        textColor=_c(ramp),
        charSpace=-0.02 * TYPE["heading"],
        splitLongWords=1,
    )
    detail = sans("regular", TYPE["body"], textColor=_c("muted"), leading=TYPE["body"] * 1.55)

    if verdict in {"FAILED", "INCONCLUSIVE"}:
        summary = (
            "No malware verdict was reached for this file. This is not a clean "
            "result and must not be read as 'not malicious'."
        )
    elif verdict == "SUSPICIOUS":
        summary = result.verdict_reason or (
            "Static indicators warrant analyst review; this is not a confirmed "
            "malicious verdict."
        )
    elif verdict == "LOW_RISK":
        summary = result.verdict_reason or (
            "Static risk is low. This is an assessment of risk, not a confirmation "
            "that the file is clean."
        )
    else:
        summary = result.explanation or "Verdict recorded from the analysis."

    level_stack = Table(
        [
            [Paragraph("RISK LEVEL", level_label)],
            [_cell(level.upper(), level_style)],
        ],
        colWidths=[(CONTENT_W - 32) * 0.38 - 8],
    )
    level_stack.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 4),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 0),
            ]
        )
    )
    inner = Table(
        [
            [Paragraph(tag + escape(label_text), big), level_stack],
            [Paragraph(script_runs(summary), detail), ""],
        ],
        colWidths=[(CONTENT_W - 32) * 0.62, (CONTENT_W - 32) * 0.38],
    )
    inner.setStyle(
        TableStyle(
            [
                ("SPAN", (0, 1), (1, 1)),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 0),
            ]
        )
    )
    return _Surface(
        inner,
        tone=tone if tone != "neutral" else "accent",
        gradient=True,
        bar=4,
        edges=("top", "left", "right"),
        padding=(18, 14, 14, 12),
    )


def RiskGauge(score: float | None, level: str, scored: bool = True) -> Flowable:
    """Risk score with the console's 4px gauge and an explicit unscored state.

    The gauge is the console's ``.mg-gauge``: a 4px track, filled in the risk
    ramp's tone for the level, never in a verdict hue. A score that was never
    computed prints the explicit unscored string, not a zero.
    """
    ramp = _RAMP.get(str(level).lower(), "risk_3")
    score_text = f"{score:.1f}/100" if scored and score is not None else NOT_SCORED

    label = _style(
        "gauge-label",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["meta"],
        leading=TYPE["meta"] + 2,
        textColor=_c("faint"),
        charSpace=TRACK_LABEL,
    )
    value = _style(
        "gauge-value",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["heading"],
        leading=TYPE["heading"] * 1.05,
        textColor=_c("text"),
        charSpace=-0.02 * TYPE["heading"],
    )
    track_w = CONTENT_W - 24
    filled = max(0.0, min(1.0, (score or 0) / 100)) * track_w if scored else 0.0

    bar = Table(
        [["", ""]],
        colWidths=[max(filled, 0.01), max(track_w - filled, 0.01)],
        rowHeights=[4],
    )
    bar.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), _c(ramp) if scored else _c("line")),
                ("BACKGROUND", (1, 0), (1, 0), _c("surface_2")),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    body = Table(
        [
            [_cell("RISK SCORE", label), ""],
            [
                Paragraph(
                    f'<font size="{TYPE["meta"]}" color="{PALETTE["faint"]}">'
                    f"Risk Score:</font> {escape(score_text)}",
                    value,
                ),
                "",
            ],
            [bar, ""],
        ],
        colWidths=[track_w, 0.01],
    )
    body.setStyle(
        TableStyle(
            [
                ("SPAN", (0, 0), (1, 0)),
                ("SPAN", (0, 1), (1, 1)),
                ("SPAN", (0, 2), (1, 2)),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (0, 0), 0),
                ("BOTTOMPADDING", (0, 0), (0, 0), 2),
                ("TOPPADDING", (0, 1), (0, 1), 0),
                ("BOTTOMPADDING", (0, 1), (0, 1), 7),
                ("TOPPADDING", (0, 2), (0, 2), 0),
                ("BOTTOMPADDING", (0, 2), (0, 2), 0),
            ]
        )
    )
    return _Surface(
        body,
        fill="paper",
        edges=("left", "right"),
        padding=(12, 6, 12, 10),
    )


def MetricGrid(
    items: Sequence[tuple[object, object]], *, upper: bool = True
) -> Flowable:
    """``.mg-metarail``: the one dense strip under the verdict band."""
    label = _style(
        "metric-label",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["meta"] - 0.8,
        leading=TYPE["meta"] + 1,
        textColor=_c("faint"),
        charSpace=0.4,
    )
    mono_value = mono("regular", TYPE["meta"] - 0.6, textColor=_c("text"), leading=TYPE["meta"] + 2)
    sans_value = sans("regular", TYPE["body"], textColor=_c("text"), leading=TYPE["body"] * 1.4)

    count = max(len(items), 1)
    weights = [1.5, 1.8, 0.55, 1.05] if count == 4 else [1.0] * count
    total_weight = sum(weights)
    rail_w = CONTENT_W - 24
    widths = [rail_w * w / total_weight for w in weights]
    cells = []
    for position, (key, value) in enumerate(items):
        name = str(key).upper() if upper else str(key)
        cell_w = widths[position] if position < len(widths) else rail_w / count
        is_identifier = name in {"SHA-256", "SHA-1", "SHA1", "MD5", "REPORT ID"}
        stack = Table(
            [
                [_cell(name, label)],
                [_cell(wrap_long(value, width=40), mono_value if is_identifier else sans_value)],
            ],
            colWidths=[cell_w - 18],
        )
        stack.setStyle(
            TableStyle(
                [
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                    ("TOPPADDING", (0, 0), (-1, -1), 0),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ]
            )
        )
        cells.append(stack)

    row = Table([cells], colWidths=widths)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LINEAFTER", (0, 0), (-2, -1), 0.6, _c("line")),
    ]
    row.setStyle(TableStyle(style))
    return _Surface(row, fill="paper", edges=("left", "right", "bottom"), padding=(0, 0, 0, 0))


def KeyValueGrid(items: Sequence[tuple[object, object]]) -> Table:
    """``.mg-def``: a two-column definition list."""
    label = _style(
        "kv-label",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["meta"] - 0.6,
        leading=TYPE["meta"] + 2,
        textColor=_c("faint"),
        charSpace=0.4,
    )
    value = sans("regular", TYPE["body"], textColor=_c("text"), leading=TYPE["body"] * 1.45)
    rows = [[_cell(str(k).upper(), label), _cell(wrap_long(v, width=60), value)] for k, v in items]
    table = Table(rows, colWidths=[118, CONTENT_W - 118])
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, _c("line")),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return table


def FindingCard(finding) -> Table:
    """One risk finding as a console result card, unable to split across pages."""
    sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
    tone = {
        "low": "success",
        "medium": "warning",
        "high": "high",
        "critical": "critical",
    }.get(str(sev).lower(), "neutral")
    evidence = "model output" if finding.evidence == EVIDENCE_MODEL_SIGNAL else "observed"

    name = sans("semibold", TYPE["body"] + 0.4, textColor=_c("text"), leading=TYPE["body"] * 1.4)
    desc = sans("regular", TYPE["body"] - 0.4, textColor=_c("muted"), leading=TYPE["body"] * 1.45)
    meta = _style(
        "finding-meta",
        fontName=FONT_MONO,
        fontSize=TYPE["meta"] - 1,
        leading=TYPE["meta"] + 1,
        textColor=_c("faint"),
    )
    inner = Table(
        [
            [_cell(finding.factor_name, name), Badge(sev, tone)],
            [_cell(finding.description or "\u2014", desc), ""],
            [_cell(f"+{finding.contribution:.1f}  \u00b7  {evidence}", meta), ""],
        ],
        colWidths=[CONTENT_W - 96, 84],
    )
    inner.setStyle(
        TableStyle(
            [
                ("SPAN", (0, 1), (1, 1)),
                ("SPAN", (0, 2), (1, 2)),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ALIGN", (1, 0), (1, 0), "RIGHT"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    return _Surface(inner, tone=_TONE_COLOR[tone], bar=3, padding=(12, 9, 10, 9))


def DataTable(
    rows: Sequence[Sequence[object]],
    col_widths: Sequence[float],
    *,
    repeat_header: bool = True,
    right_cols: tuple[int, ...] = (),
) -> Table:
    """``.mg-table``: a hairline table with a tinted heading row.

    The heading row is ``--surface-2`` with uppercase meta labels in
    ``--text-3``; body rows carry only the horizontal hairlines the console
    uses, and the header repeats on every page it spans.
    """
    header_style = _style(
        "table-header",
        fontName="MGInter-SemiBold",
        fontSize=TYPE["meta"] - 0.8,
        leading=TYPE["meta"] + 1,
        textColor=_c("faint"),
        charSpace=0.4,
    )
    cell_style = sans(
        "regular", TYPE["body"] - 0.6, textColor=_c("text"), leading=TYPE["body"] * 1.35
    )
    right_style = sans(
        "regular",
        TYPE["body"] - 0.6,
        textColor=_c("text"),
        leading=TYPE["body"] * 1.35,
        alignment=TA_RIGHT,
    )
    mono_style = mono(
        "regular", TYPE["meta"] - 0.6, textColor=_c("text"), leading=TYPE["body"] * 1.3
    )

    body: list[list] = []
    for r, row in enumerate(rows):
        rendered = []
        for c, cell in enumerate(row):
            if isinstance(cell, Paragraph):
                rendered.append(cell)
            elif r == 0:
                rendered.append(_cell(cell, header_style))
            else:
                style = right_style if c in right_cols else cell_style
                if isinstance(cell, str) and len(cell) > 24 and " " not in cell:
                    style = mono_style
                rendered.append(_cell(wrap_long(cell, width=42), style))
        body.append(rendered)

    # A table is part of the text column, not a centred object: it starts on the
    # body's left edge and its last column absorbs any slack, so a narrow table
    # never floats in the middle of the page.
    widths = list(col_widths)
    slack = CONTENT_W - sum(widths)
    if slack > 0:
        widths[-1] += slack
    table = Table(body, colWidths=widths, repeatRows=1 if repeat_header else 0)
    table.hAlign = "LEFT"
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), _c("surface")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, 0), 0.6, _c("line_strong")),
        ("LINEBELOW", (0, 1), (-1, -2), 0.4, _c("line")),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for c in right_cols:
        style.append(("ALIGN", (c, 1), (c, -1), "RIGHT"))
    table.setStyle(TableStyle(style))
    return table


def NoteCallout(text: object, tone: str = "accent") -> Flowable:
    """A compact explanatory note; never a source of new claims."""
    body = sans("regular", TYPE["body"] - 0.4, textColor=_c("muted"), leading=TYPE["body"] * 1.5)
    return _Surface(
        _cell(text, body),
        fill="surface",
        tone=_TONE_COLOR.get(tone, "accent"),
        bar=2.5,
        padding=(12, 8, 10, 8),
    )


# ---------------------------------------------------------------------------
# Page chrome
# ---------------------------------------------------------------------------


def _report_id(doc) -> str:
    return str(getattr(doc, "mg_report_id", "MALGUARD"))


def _draw_footer(canv: Canvas) -> None:
    canv.setFont("MGInter-SemiBold", 7.4)
    canv.setFillColor(_c("faint"))
    canv.drawString(MARGIN_X, 0.30 * inch, "MALGUARD")
    canv.setFont(FONT_SANS, 7.4)
    canv.setFillColor(_c("faint"))
    canv.drawCentredString(PAGE_W / 2, 0.30 * inch, "INTERNAL - ANALYSIS OUTPUT")


def page_chrome(canv: Canvas, doc) -> None:
    """Running header and footer for every page after the cover."""
    canv.saveState()
    canv.setFont("MGInter-SemiBold", 7.2)
    canv.setFillColor(_c("faint"))
    canv.drawString(MARGIN_X, PAGE_H - 0.40 * inch, "MALGUARD / THREAT ANALYSIS REPORT")
    canv.setFont(FONT_MONO, 7.2)
    canv.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 0.40 * inch, _report_id(doc))
    canv.setStrokeColor(_c("line"))
    canv.setLineWidth(0.6)
    canv.line(MARGIN_X, PAGE_H - 0.46 * inch, PAGE_W - MARGIN_X, PAGE_H - 0.46 * inch)
    _draw_footer(canv)
    canv.restoreState()


def cover_page(canv: Canvas, doc) -> None:
    """Cover page keeps the footer but drops the running header."""
    canv.saveState()
    _draw_footer(canv)
    canv.restoreState()


class NumberedCanvas(Canvas):
    """Two-pass canvas so the footer can print the true total page count."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._mg_states: list[dict] = []

    def showPage(self) -> None:  # noqa: N802 - ReportLab's API
        self._mg_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:  # noqa: N802 - ReportLab's API
        total = len(self._mg_states)
        for state in self._mg_states:
            self.__dict__.update(state)
            self.setFont(FONT_MONO, 7.2)
            self.setFillColor(_c("faint"))
            self.drawRightString(
                PAGE_W - MARGIN_X, 0.30 * inch, f"Page {self._pageNumber} of {total}"
            )
            super().showPage()
        super().save()


# Register at import so every component can be used without a manual setup call.
register_fonts()
