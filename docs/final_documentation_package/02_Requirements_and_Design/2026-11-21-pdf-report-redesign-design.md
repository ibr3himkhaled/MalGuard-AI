# MalGuard — Complete PDF Report Visual Redesign (design)

Date: 2026-11-21
Status: awaiting approval

## Intent and why

The downloadable analysis PDF is the artifact a security professional takes away. Today it
does not look like it came from the same product as the MalGuard GUI: it uses ReportLab's
default Helvetica sample stylesheet, grey grid tables, default margins, no masthead, no
footer and no page numbers. The verdict is buried below file metadata and the risk score
falls on page 2; a table splits across pages without a repeated header. The goal is an
official-looking, premium cybersecurity report that adapts to the real analysis data,
without changing one bit of the analysis engine.

## Goals

1. A complete visual rebuild matching the GUI's "Intelligence Workstation" identity:
   graphite ink, hairline structure, ion-signal accent, Inter + JetBrains Mono, restrained
   severity colours, compact uppercase mono labels.
2. Executive summary on page 1: verdict and risk score as the primary focal points, plus
   file identity and a plain-language result summary.
3. Logical document flow: Executive Summary → File Profile → Threat Assessment → Detection
   Breakdown → ML Analysis → Evidence & Findings → Risk Explanation → Technical Appendix.
   Empty sections must not appear.
4. Reusable report components (masthead, section header, verdict panel, risk gauge, metadata
   grid, finding cards, badges, tables, footers, page numbers) with one source of styling.
5. Professional pagination: no clipped/overlapping text, no orphaned headings, repeated
   table headers, deliberate page breaks, consistent margins on every page.
6. Preserve every existing report test contract and every existing finding; unscored never
   prints as 0; report-only ML never reads as enforced; severity/confidence/contributions
   are never changed for visual reasons.
7. Latin and Arabic text render correctly; long filenames, hashes and indicators wrap safely.

## Non-goals

- No GUI redesign, no new API endpoint, no change to detection, risk, model-selection or
  enforcement logic.
- No new analysis fields, no fabricated findings, no hardcoded counters or placeholder data.
- No new Python PDF rendering dependency.

## Constraints

- The public API of `malguard.report.generator` (`generate_pdf`, `generate_summary_pdf`,
  `NOT_SCORED`, `_is_scored`, `_text`) is consumed by `malguard/api/routes/reports.py` and by
  existing tests; it must keep working unchanged.
- `tests/integration/test_m6_report.py` decodes ReportLab content streams and asserts exact
  wording (`Verdict:FAILED`, `RiskLevel:INCONCLUSIVE`, `per-predictionSHAP`,
  `notameasureofthreatseverity`, `--notscored--`, `modeloutput`, etc.). Those strings must
  survive the redesign verbatim.
- ReportLab cannot shape Arabic by itself (no bidi/GSUB). Correct Arabic needs the small pure
  Python packages `python-bidi` and `arabic-reshaper`, plus an Arabic-capable Unicode font.
- Font assets: convert the repo's existing Inter / JetBrains Mono woff2 files to static TTF
  with the already-installed `fontTools` + `brotli`, and bundle an OFL Arabic font (e.g. Noto
  Naskh Arabic) when a download is available. If the Arabic font cannot be obtained, fall
  back to a Unicode system font and record that limitation rather than silently dropping
  Arabic text.
- Report text must be escaped before entering ReportLab's Paragraph mini-language (current
  `_text` behaviour, proven by the markup-injection test).

## Approaches considered

1. **Rebuild in ReportLab (chosen).** Keep the installed renderer. Add a design-token /
   component module, custom flowables, `onPage` masthead + footer, `KeepTogether` cards,
   `Table(repeatRows=1)` and explicit page orchestration. Fonts become local TTF assets.
   *Trade-off:* layout is hand-built rather than CSS, but it keeps the working download
   endpoint, the existing tests, deterministic output and zero new rendering dependency.
2. **WeasyPrint HTML/CSS → PDF.** Would mirror GUI CSS closely. Rejected: heavy system
   dependency (Pango/Cairo), risks the working download path, and the stream-decoding tests
   would have to be rewritten.
3. **Hand-drawn ReportLab canvas.** Rejected: reimplements wrapping and pagination for no
   benefit over option 1.

## Design decisions (builder to implement)

### Architecture

- `malguard/report/design.py` — single source of visual truth: palette, registered fonts,
  `ParagraphStyle` factories, and reusable flowables/callbacks:
  `Masthead`, `ReportFooter` (`canvas` callback drawing page X/Y, report id, classification),
  `SectionHeader` (index + rule), `VerdictPanel`, `RiskGauge`, `MetricGrid`, `KeyValueGrid`,
  `FindingCard`, `Badge`, `DataTable`, `NoteCallout`, `PageBreakIfNeeded`.
- `malguard/report/generator.py` — thin orchestration. Keeps `_text`, `NOT_SCORED`,
  `_is_scored`, the two public methods, and section builder functions that return `[]` when
  their data is absent. Each section reads only fields that exist on `AnalysisResult`.
- `malguard/report/fonts/` — static TTF assets converted from the GUI's woff2 files, plus an
  Arabic-capable font where obtainable.
- `tests/unit/test_report/test_pdf_design.py` — new tests for adaptive sections, Arabic
  shaping/escaping, long-string wrapping, and layout invariants.
- `scripts/report/render_samples.py` — generates sample PDFs from real project fixtures,
  renders each page to PNG with PyMuPDF, and runs a geometric audit (text inside margins,
  no overlapping text blocks, header/footer present, glyph coverage, page count).

### Page composition

- Letter page, 0.62" horizontal / 0.68" top / 0.62" bottom margins; content width ≈ 523 pt.
- **Page 1 (cover + executive summary).** Dark ink masthead band with a drawn geometric
  MalGuard mark, "MALGUARD / THREAT ANALYSIS REPORT", report id and generated timestamp.
  Large verdict panel (verdict word, risk score /100, risk-level badge, horizontal gauge,
  one-sentence plain-language summary). Compact file-profile metric grid (name, type, size,
  SHA-256, PE subtype when present, timestamps). Threat-assessment finding cards (top
  findings with real severity/confidence/evidence). Detection-at-a-glance status row built
  only from subsystems that actually produced evidence. Risk explanation using the backend's
  own `explanation` and `score_basis`.
- **Page 2+ (analysis detail).** ML analysis (route, selected algorithm/version, prediction,
  model probability explicitly labelled as a probability, selection/report-only status,
  fallback disclosure, limitations) → detection breakdown table (category, contribution,
  severity, evidence; observed vs model output) → evidence & findings (global importance,
  verified SHAP with additivity, structural validation / extraction provenance / decision
  trace / consistency report only when recorded) → risk explanation detail → technical
  appendix (full hash, top features, model metadata, verification identifiers).
- Every page: thin running header (report id + section) and footer (MalGuard, page X of Y,
  classification "INTERNAL — ANALYSIS OUTPUT"). Page 1 uses the masthead instead of the
  running header but keeps the footer.
- Explicit `PageBreak` after the executive summary; `KeepTogether` around cards;
  `CondPageBreak` before section headers; `repeatRows=1` on all tables.

### Data integrity rules

- Sections are emitted only when their backing data exists. Never invent a subsystem, a
  finding, a severity, a confidence or a contribution.
- Keep the existing truth sentences: failed/inconclusive is not "clean"; a missing SHAP or
  global ranking is stated as missing; model score is a probability, not threat severity;
  observed factors are not confirmed behaviour; a missing breakdown is not absence of risk.
- `is_scored` governs all score rendering. Unscored prints `NOT_SCORED`, never `0`.
- ML fallback names both original and executed candidate with the backend's exact reason.
- Report-only ML is always labelled report-only and never described as affecting the verdict.

### Unicode handling

- `_text()` keeps XML escaping. A new `script_runs()` splits a string into Latin and Arabic
  runs, applies `arabic_reshaper.reshape` + `python-bidi.get_display` to Arabic runs, and
  wraps each run in the matching `<font name="...">`. Fallback font is used when the Arabic
  asset is unavailable; no text is dropped.
- Long unbroken strings use `splitLongWords=1` and explicit soft-break insertion so hashes
  and filenames cannot overflow the text frame.

## What is left to the builder

- Exact component geometry (pt values, spacing, gauge width) within the margins above.
- Which Arabic font asset is obtainable in this environment; record the choice.
- Fine-tuning pagination after inspecting the generated samples and the geometric audit.
- No product decisions are left open: content order, truth rules and architecture are fixed.
