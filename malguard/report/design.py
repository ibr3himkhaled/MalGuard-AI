"""Visual foundation for the MalGuard PDF report.

One source of truth for the palette, the registered fonts and the text helpers.
The values mirror the GUI's "Intelligence Workstation" identity in
``frontend/src/index.css``; the fonts are the GUI's own Inter and JetBrains Mono,
converted to static TTFs at build time by ``scripts/report/build_fonts.py``.
"""

from __future__ import annotations

import itertools
import re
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
    HRFlowable,
    KeepTogether,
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

#: Colours copied from ``frontend/src/index.css`` (light "Paper" theme plus the
#: dark "Ink" masthead). ReportLab accepts ``#RRGGBB`` strings directly.
PALETTE = {
    "ink": "#0B0E14",
    "ink_2": "#11161F",
    "paper": "#FFFFFF",
    "surface": "#F3F5F9",
    "surface_2": "#E9EDF3",
    "line": "#D9E0EA",
    "line_strong": "#B6C2D2",
    "text": "#131B2A",
    "muted": "#49586D",
    "faint": "#6B7A90",
    "accent": "#245BD8",
    "accent_deep": "#1B47A8",
    "accent_on_dark": "#7BA7FF",
    "action": "#1A2942",
    "success": "#0D8259",
    "warning": "#9A6700",
    "high": "#B45309",
    "critical": "#C0272D",
}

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


def register_fonts() -> dict[str, str]:
    """Register the report fonts once; return logical-name → PDF-name mapping.

    Missing assets degrade to the PDF base fonts instead of breaking report
    generation: a report about a failed analysis must still be printable.
    """
    from reportlab.pdfbase.pdfmetrics import Font

    registered = set(pdfmetrics.getRegisteredFontNames())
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


def _style(name: str, **kwargs: object) -> ParagraphStyle:
    return ParagraphStyle(f"mg-{name}-{next(_STYLE_IDS)}", **kwargs)


def sans(style: str = "regular", size: float = 9.0, **kwargs: object) -> ParagraphStyle:
    """A report paragraph style using the GUI's sans family."""
    options: dict[str, object] = {
        "fontName": _WEIGHT_FONTS.get(style, FONT_SANS),
        "fontSize": size,
        "leading": size * 1.45,
        "textColor": PALETTE["text"],
        "spaceAfter": 0,
        "splitLongWords": 1,
        "allowWidows": 0,
        "allowOrphans": 0,
    }
    options.update(kwargs)
    return _style(f"sans-{style}-{size}", **options)


def mono(style: str = "regular", size: float = 8.0, **kwargs: object) -> ParagraphStyle:
    """A report paragraph style using the GUI's monospaced family."""
    options: dict[str, object] = {
        "fontName": _MONO_WEIGHT_FONTS.get(style, FONT_MONO),
        "fontSize": size,
        "leading": size * 1.45,
        "textColor": PALETTE["muted"],
        "spaceAfter": 0,
        "splitLongWords": 1,
        "allowWidows": 0,
        "allowOrphans": 0,
    }
    options.update(kwargs)
    return _style(f"mono-{style}-{size}", **options)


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
# Page geometry and reusable components
# ---------------------------------------------------------------------------

PAGE_W, PAGE_H = letter
MARGIN_X = 0.62 * inch
MARGIN_TOP = 0.68 * inch
MARGIN_BOTTOM = 0.62 * inch
CONTENT_W = PAGE_W - 2 * MARGIN_X

#: Rendered instead of a risk score when a result was never scored.
NOT_SCORED = "-- not scored --"

_TONE_COLOR = {
    "critical": "critical",
    "high": "high",
    "warning": "warning",
    "success": "success",
    "accent": "accent",
    "neutral": "line_strong",
}


def _c(name: str):
    return colors.HexColor(PALETTE.get(name, PALETTE["line_strong"]))


def _cell(text: object, style: ParagraphStyle) -> Paragraph:
    """A Paragraph cell with Arabic-aware, escaped report text."""
    return Paragraph(script_runs(text), style)


def PageBreakIfNeeded(height: float = 60):
    """Move the next block to a fresh page when little vertical room is left."""
    return CondPageBreak(height)


def Badge(text: object, tone: str = "neutral") -> Paragraph:
    """A compact status pill, e.g. a severity or verdict."""
    color = _c(_TONE_COLOR.get(tone, "neutral"))
    style = _style(
        f"badge-{tone}",
        fontName=FONT_MONO,
        fontSize=7.5,
        leading=10,
        textColor=color,
        backColor=colors.HexColor(PALETTE["surface"]),
        borderWidth=0.5,
        borderColor=color,
        borderPadding=3,
        alignment=TA_CENTER,
        splitLongWords=1,
    )
    return Paragraph(script_runs(str(text).upper()), style)


def Masthead(title: object, subtitle: object, report_id: object, timestamp: object) -> list:
    """The dark ink identity band that opens the report."""
    eyebrow = _style(
        "mast-eyebrow",
        fontName="MGMono-SemiBold",
        fontSize=7.5,
        leading=10,
        textColor=_c("accent_on_dark"),
        letterSpacing=1.1,
    )
    heading = sans("bold", 21, textColor=colors.white, leading=25)
    sub = sans("regular", 9, textColor=colors.HexColor("#AEBBD0"))
    key = _style(
        "mast-key",
        fontName=FONT_MONO,
        fontSize=6.8,
        leading=9,
        textColor=colors.HexColor("#7F90AA"),
    )
    value = _style(
        "mast-value",
        fontName=FONT_MONO,
        fontSize=8.2,
        leading=11,
        textColor=colors.HexColor("#D8E2F2"),
        splitLongWords=1,
    )

    left = [
        _cell("MALGUARD  /  SECURITY INTELLIGENCE", eyebrow),
        _cell(title, heading),
        _cell(subtitle, sub),
    ]
    right = [
        _cell("REPORT ID", key),
        _cell(report_id, value),
        _cell("GENERATED (UTC)", key),
        _cell(timestamp, value),
    ]
    table = Table(
        [[left, right]],
        colWidths=[CONTENT_W * 0.60, CONTENT_W * 0.40],
    )
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _c("ink_2")),
                ("LINEBEFORE", (0, 0), (0, -1), 3, _c("accent")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (0, -1), 14),
                ("LEFTPADDING", (1, 0), (1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return [table, Spacer(1, 12)]


def SectionHeader(index: str, title: object) -> list:
    """A numbered section heading with a hairline rule, kept with its body."""
    number = _style(
        "section-index",
        fontName="MGMono-SemiBold",
        fontSize=9,
        leading=12,
        textColor=_c("accent"),
    )
    heading = sans("bold", 12.5, textColor=_c("ink"), leading=16)
    table = Table([[_cell(index, number), _cell(title, heading)]], colWidths=[30, CONTENT_W - 30])
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    rule = HRFlowable(width="100%", thickness=0.7, color=_c("line_strong"), spaceAfter=7)
    return [PageBreakIfNeeded(70), KeepTogether([table, rule])]


def VerdictPanel(result) -> Table:
    """The executive verdict block: the most prominent element on page 1."""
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

    label = _style(
        "verdict-label",
        fontName=FONT_MONO,
        fontSize=7,
        leading=9,
        textColor=_c("faint"),
    )
    big = sans("bold", 19, textColor=_c(_TONE_COLOR[tone]), leading=23)
    detail = sans("regular", 8.5, textColor=_c("muted"), leading=12)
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

    inner = Table(
        [
            [_cell("VERDICT", label), _cell("RISK LEVEL", label)],
            [_cell(f"Verdict: {label_text}", big), _cell(result.risk_result.level.upper(), big)],
            [_cell(summary, detail), ""],
        ],
        colWidths=[CONTENT_W * 0.66, CONTENT_W * 0.34],
    )
    inner.setStyle(
        TableStyle(
            [
                ("SPAN", (0, 2), (1, 2)),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, 1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, 1), 7),
                ("BOTTOMPADDING", (0, 2), (0, 2), 0),
            ]
        )
    )
    outer = Table([[inner]], colWidths=[CONTENT_W])
    outer.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.white),
                ("LINEBEFORE", (0, 0), (0, -1), 3, _c(_TONE_COLOR[tone])),
                ("BOX", (0, 0), (-1, -1), 0.5, _c("line")),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    return outer


def RiskGauge(score: float | None, level: str, scored: bool = True) -> Table:
    """Risk score with a proportional bar and an explicit unscored state."""
    tone = {
        "low": "success",
        "medium": "warning",
        "high": "high",
        "critical": "critical",
    }.get(level.lower(), "neutral")
    color = _c(_TONE_COLOR[tone])

    key = _style(
        "gauge-key",
        fontName=FONT_MONO,
        fontSize=7,
        leading=9,
        textColor=_c("faint"),
    )
    number = sans("bold", 14, textColor=_c("ink"), leading=17)
    level_style = sans("semibold", 9, textColor=color, leading=12)

    score_text = f"{score:.1f}/100" if scored and score is not None else NOT_SCORED
    bar_width = CONTENT_W - 24
    filled = max(0.0, min(1.0, (score or 0) / 100)) * bar_width if scored else 0
    bar = Table([["", ""]], colWidths=[filled, bar_width - filled], rowHeights=[7])
    bar.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), color if scored else _c("line")),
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
            [_cell("RISK SCORE", key), _cell("RISK LEVEL", key)],
            [
                _cell(f"Risk Score: {score_text}", number),
                _cell(f"Risk Level: {level.upper()}", level_style),
            ],
            [bar, ""],
        ],
        colWidths=[CONTENT_W * 0.58, CONTENT_W * 0.42],
    )
    body.setStyle(
        TableStyle(
            [
                ("SPAN", (0, 2), (1, 2)),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, 1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, 1), 6),
                ("BOTTOMPADDING", (0, 2), (0, 2), 0),
            ]
        )
    )
    outer = Table([[body]], colWidths=[CONTENT_W])
    outer.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.5, _c("line")),
                ("BACKGROUND", (0, 0), (-1, -1), colors.white),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    return outer


def MetricGrid(items: list[tuple[object, object]], *, upper: bool = True) -> Table:
    """Two label/value pairs per row, used for file identity."""
    label = _style(
        "metric-label",
        fontName=FONT_MONO,
        fontSize=7,
        leading=9,
        textColor=_c("faint"),
    )
    value = mono("regular", 8.5, textColor=_c("text"))
    col = (CONTENT_W - 16) / 2
    widths = [86, col - 86, 86, col - 86]
    rows: list[list] = []
    for i in range(0, len(items), 2):
        pair = items[i : i + 2]
        row: list = []
        for key, val in pair:
            name = str(key).upper() if upper else str(key)
            row.extend([_cell(name, label), _cell(wrap_long(val, width=44), value)])
        if len(pair) == 1:
            row.extend(["", ""])
        rows.append(row)
    table = Table(rows, colWidths=widths)
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, _c("line")),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return table


def KeyValueGrid(items: list[tuple[object, object]]) -> Table:
    """A simple two-column detail list."""
    label = _style(
        "kv-label",
        fontName=FONT_MONO,
        fontSize=7.5,
        leading=10,
        textColor=_c("faint"),
    )
    value = sans("regular", 8.5, textColor=_c("text"))
    rows = [[_cell(str(k).upper(), label), _cell(wrap_long(v, width=60), value)] for k, v in items]
    table = Table(rows, colWidths=[145, CONTENT_W - 145])
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, _c("line")),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return table


def FindingCard(finding) -> Table:
    """One risk finding, unable to split across pages."""
    sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
    tone = {
        "low": "success",
        "medium": "warning",
        "high": "high",
        "critical": "critical",
    }.get(str(sev).lower(), "neutral")
    evidence = "model output" if finding.evidence == EVIDENCE_MODEL_SIGNAL else "observed"

    name = sans("semibold", 9, textColor=_c("ink"), leading=12)
    desc = sans("regular", 8, textColor=_c("muted"), leading=11)
    meta = _style(
        "finding-meta",
        fontName=FONT_MONO,
        fontSize=7.5,
        leading=10,
        textColor=_c("faint"),
    )
    inner = Table(
        [
            [_cell(finding.factor_name, name), Badge(sev, tone)],
            [_cell(finding.description or "—", desc), ""],
            [
                _cell(f"+{finding.contribution:.1f}  ·  {evidence}", meta),
                "",
            ],
        ],
        colWidths=[CONTENT_W - 92, 80],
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
    outer = Table([[inner]], colWidths=[CONTENT_W])
    outer.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.white),
                ("LINEBEFORE", (0, 0), (0, -1), 2.5, _c(_TONE_COLOR[tone])),
                ("BOX", (0, 0), (-1, -1), 0.4, _c("line")),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    return outer


def DataTable(
    rows: list[list[object]],
    col_widths: list[float],
    *,
    repeat_header: bool = True,
    right_cols: tuple[int, ...] = (),
) -> Table:
    """A hairline data table with a dark header and repeating heading row."""
    header_style = _style(
        "table-header",
        fontName="MGMono-SemiBold",
        fontSize=7.5,
        leading=10,
        textColor=colors.white,
    )
    cell_style = sans("regular", 8, textColor=_c("text"), leading=11)
    right_style = sans("regular", 8, textColor=_c("text"), leading=11, alignment=TA_RIGHT)

    body: list[list] = []
    for r, row in enumerate(rows):
        rendered = []
        for c, cell in enumerate(row):
            if isinstance(cell, Paragraph):
                rendered.append(cell)
            else:
                style = header_style if r == 0 else (right_style if c in right_cols else cell_style)
                rendered.append(_cell(wrap_long(cell, width=42) if r else cell, style))
        body.append(rendered)

    table = Table(body, colWidths=col_widths, repeatRows=1 if repeat_header else 0)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), _c("action")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, _c("accent")),
        ("LINEBELOW", (0, 1), (-1, -2), 0.35, _c("line")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _c("surface")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for c in right_cols:
        style.append(("ALIGN", (c, 1), (c, -1), "RIGHT"))
    table.setStyle(TableStyle(style))
    return table


def NoteCallout(text: object, tone: str = "accent") -> Table:
    """A compact explanatory note; never a source of new claims."""
    color = _c(_TONE_COLOR.get(tone, "accent"))
    body = sans("regular", 8, textColor=_c("muted"), leading=11.5)
    table = Table([[_cell(text, body)]], colWidths=[CONTENT_W])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _c("surface")),
                ("LINEBEFORE", (0, 0), (0, -1), 2.5, color),
                ("BOX", (0, 0), (-1, -1), 0.4, _c("line")),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    return table


# ---------------------------------------------------------------------------
# Page chrome
# ---------------------------------------------------------------------------


def _report_id(doc) -> str:
    return str(getattr(doc, "mg_report_id", "MALGUARD"))


def _draw_footer(canv: Canvas) -> None:
    canv.setFont(FONT_MONO, 7.2)
    canv.setFillColor(_c("faint"))
    canv.drawString(MARGIN_X, 0.30 * inch, "MALGUARD")
    canv.drawCentredString(PAGE_W / 2, 0.30 * inch, "INTERNAL - ANALYSIS OUTPUT")


def page_chrome(canv: Canvas, doc) -> None:
    """Running header and footer for every page after the cover."""
    canv.saveState()
    canv.setFont("MGMono-SemiBold", 7.2)
    canv.setFillColor(_c("muted"))
    canv.drawString(MARGIN_X, PAGE_H - 0.40 * inch, "MALGUARD / THREAT ANALYSIS REPORT")
    canv.setFont(FONT_MONO, 7.2)
    canv.drawRightString(PAGE_W - MARGIN_X, PAGE_H - 0.40 * inch, _report_id(doc))
    canv.setStrokeColor(_c("line"))
    canv.setLineWidth(0.5)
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
