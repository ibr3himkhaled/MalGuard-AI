# MalGuard PDF Report Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: use `superpowers:executing-plans` natively in this session. Do not use subagents (explicit user constraint). Steps use `- [ ]` checkboxes. Do not commit, stage, reset, revert, stash or clean (explicit user constraint); record task completion in `.superpowers/sdd/<plan>/progress.md` instead.

**Goal:** Rebuild MalGuard's downloadable PDF into a premium, adaptive, on-brand security report without changing any analysis logic.

**Architecture:** Keep ReportLab. Add one `design.py` module holding the visual tokens, registered fonts, styles, reusable flowables and the page-chrome callback. Reduce `generator.py` to orchestration plus adaptive section builders that emit only data-backed content. Fonts become local TTF assets converted from the GUI's own woff2 files.

**Tech Stack:** Python 3.12, ReportLab (installed), PyMuPDF (render/audit only), fontTools + brotli (font conversion), `python-bidi` + `arabic-reshaper` (Arabic shaping).

**Spec:** `docs/superpowers/specs/2026-11-21-pdf-report-redesign-design.md`

## Global Constraints

- Do not change detection, risk-scoring, model-selection or enforcement logic.
- Do not fabricate findings, severities, confidences, contributions, counters or subsystem usage.
- Do not change the public API: `generate_pdf(result, output_path=None) -> Path`, `generate_summary_pdf(results, output_path=None) -> Path`, `NOT_SCORED`, `_is_scored`, `_text`.
- `tests/integration/test_m6_report.py` must pass unchanged; its exact flattened strings are a hard contract.
- No new Python PDF rendering dependency; `python-bidi` and `arabic-reshaper` are the only added packages.
- No commit, stage, reset, revert, stash or clean; preserve all pre-existing dirty state.
- Use `.venv\Scripts\python.exe -X utf8` and `PYTHONPATH=D:\MalGuard` for all Python commands.

## Review Focus

- **Unscored result** — must print `-- not scored --`, never `0`; pinned in Task 3 via the existing integration test plus a new page-1 assertion.
- **Failed / inconclusive verdict** — must never read as clean; pinned in Task 3 via `test_failed_analysis_is_never_called_benign`.
- **Report-only ML** — must never read as influencing the verdict; pinned in Task 3 via `test_risk_table_separates_observed_from_model_output` plus a new executive-summary assertion.
- **Long filename / hash / Arabic text** — must wrap and render without overflow or dropped glyphs; pinned in Task 1 (`_wrap_long`, `script_runs`) and Task 5 (sample + geometry audit).
- **Many findings / multi-page** — tables must repeat headers, cards must not split, section titles must not be orphaned; pinned in Task 2 (component render test) and Task 5 (geometry audit).
- **Optional evidence missing** — no empty sections, no invented "not detected" claims; pinned in Task 3 (adaptive section test).

---

### Task 1: Visual tokens, fonts and safe text handling

**Files:**
- Create: `malguard/report/design.py`
- Create: `malguard/report/fonts/*.ttf` (generated assets)
- Create: `scripts/report/build_fonts.py`
- Create: `tests/unit/test_report/test_pdf_design.py`
- Modify: `pyproject.toml` (two dependencies)

**Interfaces:**
- Consumes: nothing from later tasks.
- Produces: `design.PALETTE` (dict of hex strings), `design.register_fonts() -> dict[str, str]` (logical name → registered font name), `design.sans(style: str, size: float, **kw) -> ParagraphStyle`, `design.mono(...)`, `design.escape(text: object) -> str`, `design.script_runs(text: str) -> str`, `design.wrap_long(text: str, width: int = 48) -> str`, `design.FONT_SANS`, `design.FONT_MONO`, `design.FONT_ARABIC`.

- [ ] **Step 1: Write the failing test**

Create `tests/unit/test_report/test_pdf_design.py` with:

```python
def test_palette_matches_gui_identity():
    assert design.PALETTE["ink"] == "#0B0E14"
    assert design.PALETTE["accent"] == "#245BD8"
    assert design.PALETTE["critical"] == "#C0272D"
    assert design.PALETTE["success"] == "#0D8259"

def test_fonts_register_and_arabic_is_available():
    names = design.register_fonts()
    assert set(names) >= {"sans", "mono", "arabic"}
    assert names["sans"] in design.FONT_SANS

def test_escape_still_blocks_markup():
    assert design.escape("<img src=x>").startswith("&lt;img")

def test_arabic_run_is_reshaped_and_marked():
    out = design.script_runs("done تم")
    assert "<font" in out and "تم" in _strip_marks(out)

def test_long_hash_is_soft_broken():
    out = design.wrap_long("a" * 120, width=32)
    assert "\u200b" in out and len(max(out.split("\u200b"))) <= 32
```

(`_strip_marks` removes Arabic diacritics/bidi control characters before the glyph assertion.)

- [ ] **Step 2: Run the test to confirm it fails**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_report/test_pdf_design.py -q`
Expected: FAIL — module `malguard.report.design` missing.

- [ ] **Step 3: Add the dependencies and build the font assets**

Add `python-bidi>=0.4.2` and `arabic-reshaper>=3.0.0` to `pyproject.toml`; install both into `.venv`.
Write `scripts/report/build_fonts.py` that reads
`frontend/node_modules/@fontsource-variable/inter/files/inter-latin-wght-normal.woff2`
and the matching `jetbrains-mono-latin-wght-normal.woff2`, instantiates weights 400/600/700
with `fontTools.varLib.instancer`, and writes static TTFs into `malguard/report/fonts/`.
Attempt to download an OFL Noto Naskh Arabic TTF from the Google Fonts repository as
`malguard/report/fonts/NotoNaskhArabic.ttf`. If the download is unavailable, fall back to a
Unicode-capable system font at runtime and record the limitation in the progress ledger;
never drop Arabic text.

- [ ] **Step 4: Implement `malguard/report/design.py`**

Implement exactly the interfaces listed above. `escape` must delegate to the current
`xml.sax.saxutils.escape` behaviour of `generator._text` (keep `_text` as a thin alias).
`script_runs` splits Latin/Arabic, applies `arabic_reshaper.reshape` then `bidi.get_display`
to Arabic runs, and emits `<font name="...">` spans. `wrap_long` inserts U+200B soft breaks
without altering the visible characters. `register_fonts` is idempotent and never raises if a
font asset is missing — it registers fallbacks.

- [ ] **Step 5: Run the tests**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_report/test_pdf_design.py -q`
Expected: PASS (4 tests).

- [ ] **Step 6: Record completion**

Append a `Task 1: complete` line with the command output to `.superpowers/sdd/2026-11-21-pdf-redesign/progress.md`.

---

### Task 2: Reusable components and page chrome

**Files:**
- Modify: `malguard/report/design.py`
- Modify: `tests/unit/test_report/test_pdf_design.py`

**Interfaces:**
- Consumes: all Task 1 interfaces.
- Produces: `design.Masthead(title, subtitle, report_id, timestamp) -> list[Flowable]`, `design.SectionHeader(index: str, title: str) -> list[Flowable]`, `design.VerdictPanel(result) -> Table`, `design.RiskGauge(score: float | None, level: str) -> Table`, `design.MetricGrid(items: list[tuple[str, str]]) -> Table`, `design.KeyValueGrid(items: list[tuple[str, str]]) -> Table`, `design.FindingCard(finding) -> Table`, `design.Badge(text: str, tone: str) -> Paragraph`, `design.DataTable(rows, col_widths, repeat_header=True) -> Table`, `design.NoteCallout(text: str, tone: str) -> Table`, `design.page_chrome(canvas, doc) -> None` (canvas callback; draws running header and footer with `Page X of Y`), `design.cover_page(canvas, doc) -> None`.

- [ ] **Step 1: Write the failing test**

Append to the test file:

```python
def test_page_chrome_prints_page_numbers_and_report_id(tmp_path):
    from reportlab.platypus import SimpleDocTemplate, Paragraph
    from malguard.report.design import page_chrome, PALETTE
    out = tmp_path / "chrome.pdf"
    doc = SimpleDocTemplate(str(out), pagesize=letter)
    doc.build([Paragraph("body")], onFirstPage=page_chrome, onLaterPages=page_chrome)
    text = _pdf_text(out)
    assert "Page 1 of 1" in text
    assert "MALGUARD" in text
    assert "INTERNAL" in text

def test_components_do_not_overflow_the_frame():
    # build a one-page doc with VerdictPanel, RiskGauge, MetricGrid, FindingCard
    # and DataTable; assert every text block bbox is inside the 0.62in margins
```

Use the existing stream-decoding helpers from `tests/integration/test_m6_report.py` (copy the small `_decode_stream`/`_unescape` helpers) and PyMuPDF for the geometry assertion.

- [ ] **Step 2: Run the test to confirm it fails**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_report/test_pdf_design.py -q`
Expected: FAIL — component attributes missing.

- [ ] **Step 3: Implement the components**

Implement the exact interfaces above in `design.py`. All components must use `PALETTE` and
the style factories; no component may hardcode a colour or font. Tables use
`repeatRows=1` in `DataTable`, `VALIGN=TOP`, hairline borders and alternating very light
row fills. `VerdictPanel` and `FindingCard` are single-cell tables with a 2–3 pt coloured
left stripe so they cannot split across pages. `RiskGauge` draws a proportional bar from a
real score and renders the literal `NOT_SCORED` when `score is None`/not scored.

- [ ] **Step 4: Run the tests**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_report/test_pdf_design.py -q`
Expected: PASS (6 tests).

- [ ] **Step 5: Record completion**

Append `Task 2: complete` to the progress ledger.

---

### Task 3: Adaptive one-file report rebuild

**Files:**
- Modify: `malguard/report/generator.py`
- Modify: `tests/unit/test_report/test_pdf_design.py`
- Test: `tests/integration/test_m6_report.py` (unchanged, must pass)

**Interfaces:**
- Consumes: every Task 1/2 interface; `AnalysisResult`, `MLResult`, `RiskResult`, `RiskFinding` from `malguard.common.types`.
- Produces: private builders `executive_summary(result) -> list`, `file_profile(result) -> list`, `threat_assessment(result) -> list`, `detection_breakdown(result) -> list`, `ml_analysis(result) -> list`, `evidence_findings(result) -> list`, `risk_explanation(result) -> list`, `technical_appendix(result) -> list`. Each returns `[]` when its backing data is absent.

- [ ] **Step 1: Write the failing tests**

Append tests for: (a) a malicious result's page 1 contains verdict, risk score and file name
while page 2 contains the SHAP section; (b) a failed result omits the ML analysis section
heading but keeps `Verdict:FAILED`; (c) a result with `ml_result.report_only=True` has the
words report-only on page 1; (d) a report with no `structural_validation`/`evidence` has no
empty appendix heading. Use PyMuPDF `page.get_text()` for page-scoped assertions and the
existing flat-stream helper for exact contract strings.

- [ ] **Step 2: Run the tests to confirm they fail**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_report/test_pdf_design.py -q`
Expected: FAIL — builder functions missing / wrong page placement.

- [ ] **Step 3: Rewrite `generator.py`**

Keep `_text` (alias of `design.escape`), `NOT_SCORED`, `_is_scored`, `_ml_section` wording
source, `_capability_section` truth rules, `_shap_section` and `_global_importance_section`
exact contractual sentences. Compose `generate_pdf` as: cover masthead + executive summary +
file profile + threat assessment on page 1 (explicit `PageBreak`), then detection breakdown,
ML analysis, evidence/findings, risk explanation and technical appendix on following pages.
Use `onFirstPage=design.cover_page`, `onLaterPages=design.page_chrome`. Use `KeepTogether`
around every card and `DataTable` everywhere a table is rendered. Pass the analysis id
(derived from `result.sha256[:12]`) to the chrome via `doc` attributes.

- [ ] **Step 4: Run both test files**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_report/test_pdf_design.py tests/integration/test_m6_report.py -q`
Expected: PASS (all new tests plus the unchanged integration contract).

- [ ] **Step 5: Record completion**

Append `Task 3: complete` to the progress ledger.

---

### Task 4: Summary report rebuild

**Files:**
- Modify: `malguard/report/generator.py`
- Modify: `tests/unit/test_report/test_pdf_design.py`

**Interfaces:**
- Consumes: Task 2 components; unchanged `generate_summary_pdf` signature.
- Produces: no new public API.

- [ ] **Step 1: Write the failing test**

Append a test asserting the summary PDF has the masthead, footer with page numbers, the
existing exact strings (`TotalFilesAnalyzed:3`, `--notscored--`) and a repeated table header
when forced to two pages with 60 results.

- [ ] **Step 2: Run the test to confirm it fails**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_report/test_pdf_design.py -q`
Expected: FAIL — summary has no chrome.

- [ ] **Step 3: Rebuild `generate_summary_pdf`**

Use `design.Masthead`, `design.MetricGrid`, `design.DataTable` and `design.page_chrome`.
Preserve the `NOT_SCORED`/`is_scored` logic and every exact sentence the existing integration
test asserts.

- [ ] **Step 4: Run the tests**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_report/test_pdf_design.py tests/integration/test_m6_report.py -q`
Expected: PASS.

- [ ] **Step 5: Record completion**

Append `Task 4: complete` to the progress ledger.

---

### Task 5: Generate real samples, render and audit

**Files:**
- Create: `scripts/report/render_samples.py`
- Create: `docs/reports/pdf_redesign_samples/*.pdf` and `*.png` (generated artifacts)

**Interfaces:**
- Consumes: `ReportGenerator.generate_pdf` / `generate_summary_pdf`.
- Produces: sample PDFs + PNGs + a geometry-audit JSON under `docs/reports/pdf_redesign_samples/`.

- [ ] **Step 1: Write the sample/audit script**

`render_samples.py` builds five results from the project's own fixture shapes: malicious with
SHAP and findings; benign sparse; failed/inconclusive; long filename + Arabic explanation;
and a 60-result summary. Each is generated, opened with PyMuPDF and rendered to PNG at 110 dpi.
The audit writes, per page: page count, every text block bbox, whether any bbox crosses the
0.62" margin, whether header/footer text is present, and whether any glyph maps to `.notdef`.

- [ ] **Step 2: Run it**

Run: `.venv\Scripts\python.exe -X utf8 scripts/report/render_samples.py`
Expected: exit 0, five PDFs, PNG for every page, `audit.json` with zero margin violations and
zero notdef glyphs.

- [ ] **Step 3: Fix anything the audit reports**

For each violation, adjust only component geometry or wrapping in `design.py` / `generator.py`;
never change report data or thresholds. Re-run Step 2 until clean.

- [ ] **Step 4: Final verification**

Run all of:

```text
.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_report/test_pdf_design.py tests/integration/test_m6_report.py -q
.venv\Scripts\python.exe -X utf8 -m pytest tests/integration/test_dedicated_pdf_pipeline_e2e.py -q
.venv\Scripts\python.exe -X utf8 -m ruff check malguard/report tests/unit/test_report scripts/report
```

Expected: all pass.

- [ ] **Step 5: Record completion and report**

Append `Task 5: complete` with the exact commands/results and the sample paths to the ledger.
The final answer must list files changed, architecture changes, tests, sample PDF paths, an
explicit statement of what was rendered/inspected and any remaining limitation.
