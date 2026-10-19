# OOXML Real-File Acceptance — Browser-to-Result Validation

**Decision:** `OOXML_REAL_FILE_ACCEPTANCE_PASSED`
**Date:** 2026-10-19
**Baseline commit:** `aea7175` (clean, in sync with `origin/main` before work).
**Companion JSON:** `experiments/ooxml_real_file_acceptance.json`
(browser evidence: `experiments/ooxml_browser_acceptance.json`).

## 1. Git baseline

- HEAD `aea7175` — "Validate OOXML analysis end-to-end and calibrate risk
  proportionality". Working tree clean before this sprint.
- Changes from this sprint are limited to: one reproduced one-line detector
  regression fix (§14), one new acceptance script, two focused test files and
  the two report artifacts. No push performed.

## 2. Test environment

- **Browser:** Google Chrome (system install), `--headless=new`, driven over
  the Chrome DevTools Protocol. The harness primitives come from the
  established `scripts/live_gui_acceptance.py`; no framework was installed.
- **Application:** real `uvicorn malguard.api.server:app` on a free localhost
  port, disposable scratch data store with `MALGUARD_REQUIRE_DISPOSABLE_DB=1`
  and `MALGUARD_REQUIRE_DISPOSABLE_STORES=1`, four alembic migrations, seeded
  fixture account (`browser-admin`) via the established
  `scripts/seed_browser_env.py` mechanism. Production databases, `models/`
  artifacts and the normal `data/` store were never touched.
- **Sample generation (venv-local, not added to requirements):**
  python-docx 1.2.0, openpyxl 3.1.5, python-pptx 1.0.2.
- Everything project-side lives outside the repository
  (`E:\MalGuard-data\ooxml_real_file_acceptance\run-…`); 21 screenshots and
  all samples stayed out of Git. No absolute scratch paths are recorded
  below; sample identity is by SHA-256.

## 3. Sample inventory and provenance

| sample_id | format | filename | size | sha256 (full) | sample_origin | sample_type |
|---|---|---|---|---|---|---|
| O1 | DOCX | `mg-intro.docx` | 36 628 | `8582b662c8027e602d75da5c5adca2743262ed501620abce773c2bf27dd675a4` | `generated_with_office_library` (python-docx) | synthetic_valid_office_document |
| O2 | XLSX | `mg-sheet.xlsx` | 4 918 | `6c440814f6f6e7d9c3d9f2e444e82acacea378622f77ef311e90b8f769e883f5` | `generated_with_office_library` (openpyxl) | synthetic_valid_office_document |
| O3 | PPTX | `mg-deck.pptx` | 28 311 | `5d0d3b8b5aa3d3c6b175b4933eb8177e81b3e1f790d84b81415877519c24f6d6` | `generated_with_office_library` (python-pptx) | synthetic_valid_office_document |
| O4 | DOCM | `mg-fixture.docm` | 594 | `57663d7797d6d572dee6f82d4fd69d3ce3b9b54ec3737f4065b3c5c3cc0d2c37` | `synthetic_structural_fixture` | labelled structural shell |
| N1 | disguised ZIP | `zip-renamed.docx` | 231 | `ad2bea0b66e90adeffec9be701f521bfb8d65118ed53cd5cb9e1e7f22210abdc` | local build | negative control |
| N2 | empty | `empty.docx` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | empty file | negative control |
| N3 | corrupt ZIP | `malformed.docx` | 84 | `ba95abac2fe28ef06d87077f6ead58591f0bfbdafd817195311bfb039f7a095b` | local build (PK header + garbage) | negative control |
| N4 | DOCX↔PDF lie | `renamed.pdf` | 36 628 | `8582b662…675a4` (same bytes as O1) | content mislabeled | negative control |
| N5 | real PDF lie | `pdf-renamed.docx` | 1 461 493 | `3f7a8798847f5007989069a05345101d137afcc1e971bc69dbc9fc8f5615b886` | `existing_local_file_renamed` (staged `0001-pdf.pdf`; hash unchanged from staging) | negative (policy) control |
| N6 | unknown | `mystery.xyz` | 25 | `e3d897c5ff96feed90da7ca6b40d58ab37234a24d83b875bf673ab3e1c3c9f08` | text file | negative control |

**Real Office samples for DOCX/DOCM/XLSM/PPTM: `REAL_SAMPLE_NOT_AVAILABLE`**
(no legitimate Office file of these types exists locally on the searched
locations). No external dataset was downloaded. The mislabeled *real* PDF
(N5) is the only genuinely real-file-derived input, and it validates
detection policy rather than Office content analysis. The generator-built
documents are **genuine, structurally valid OOXML files of known origin** —
they are recorded as `synthetic_valid_office_document` and are not claimed to
be real-world user documents. Nothing was executed: no Word/Excel/PowerPoint
was launched, no macro or OLE content was run, every touch is bounded static
parsing.

## 4. Macro-enabled coverage

| Format | Real file | Result |
|---|---|---|
| DOCM | not available | `REAL_SAMPLE_NOT_AVAILABLE`; validated with the labelled structural fixture (subtype `docm`, one VBA observation) |
| XLSM | not available | `NOT TESTED` with real/generated macro files — the *extension* is accepted by the gate and confirmed structurally by the existing contract suite; no real corpus evidence |
| PPTM | not available | same as XLSM |

Not claimed: any real macro-enabled corpus behavior beyond the fixture.

## 5. Structural pre-check (offline, parse-only)

Before the browser run, every sample was measured by the detector (and the
analyzer's feature extraction for the OOXML cases). Recorded values at the
time of the run:

| sample | detector family | subtype | analysis mode | has_vba_project |
|---|---|---|---|---|
| `mg-intro.docx` | `ooxml` | `docx` | `static_heuristic` | false |
| `mg-sheet.xlsx` | `ooxml` | `xlsx` | `static_heuristic` | false |
| `mg-deck.pptx` | `ooxml` | `pptx` | `static_heuristic` | false |
| `mg-fixture.docm` | `ooxml` | `docm` | `static_heuristic` | true |
| `zip-renamed.docx` | `archive` | — | — | — |
| `empty.docx` | unknown (refused) | — | — | — |
| `malformed.docx` | `archive` | — | — | — |
| `renamed.pdf` | `archive` | — | — | — |
| `pdf-renamed.docx` | `pdf` | — | — | — |
| `mystery.xyz` | unknown (refused) | — | — | — |

## 6. Material defect found, reproduced and minimally corrected

**Detector regression (real, reproducible, blocked XLSX).** The first
pre-check measured the *library-generated XLSX as a plain `archive`*, while
DOCX/PPTX measured `ooxml`. Root cause in
`malguard/core/file_type_detector.py::_confirm_ooxml` (introduced in commit
`8dd94cb`): the lower-cased member list was a **generator**; the first
`any()` (content-types check) consumed it (it short-circuits on the first
match), and the root-part `any()` then scanned the *exhausted remainder*.
Classification therefore silently depended on the position of
`[Content_Types].xml` in the ZIP central directory: every package that stores
the entry *after* its family parts — real openpyxl XLSX is exactly like that
(`[Content_Types].xml` is the final member of `mg-sheet.xlsx`) — degraded
into a plain archive. The hand-built fixtures used in earlier sprints always
wrote `[Content_Types].xml` first, which is why this never showed before.

Minimal correction (one line + comment): materialize the list once
(`lowered = [name.lower() for name in names]`). Regression tests added in
`tests/unit/test_analyzers/test_ooxml_detector_ordering.py`
(content-types-last / content-types-first ordering, plus library-generated
XLSX/DOCX/PPTX recognitions). A browser run **before** the fix can be
inferred from the dry-run pre-check table above; the**browser cases in this
report ran with the correction applied** (reported honestly in §9).

## 7. Browser workflow results (after the correction)

The real browser flow (login form → dashboard → upload screen → real file
selection → submit → progress → auto-redirect → detail page) ran 10 cases:

| id | label | detected | terminal | risk | model | ml refusal recorded | page honesty markers |
|---|---|---|---|---|---|---|---|
| O1 | generated DOCX | `ooxml` | completed, **passed** | 0.0 low | none | yes | static-rule-engine ✓, static-indicators ✓, no-model-verdict ✓ |
| O2 | generated XLSX | `ooxml` | completed, **passed** | 0.0 low | none | yes | same, all ✓ |
| O3 | generated PPTX | `ooxml` | completed, **passed** | 0.0 low | none | yes | same, all ✓ |
| O4 | DOCM structural fixture | `ooxml` | completed, **passed** | 12.0 low | none | yes | same + VBA factor shown ✓, "not a verdict of malicious behaviour" shown ✓ |
| N1 | generic ZIP renamed `.docx` | `archive` | completed, **passed** | 0.0 low | none | yes (archive refused) | honest archive facts |
| N2 | empty `.docx` | refused **422** before analysis, **passed** | — | — | — | — | upload-screen alert shown |
| N3 | malformed OOXML `.docx` | `archive` | completed, **passed** | 0.0 low | none | yes | — |
| N4 | valid DOCX named `.pdf` | `archive` | completed, **passed** | 0.0 low | none | yes | content decided (rule 1); never claimed PDF |
| N5 | real PDF named `.docx` | `pdf` | completed, **passed** | 19.5 low | **xgboost v1.0**, ML answer present (production PDF path intact) | no refusal (model serves PDF) | model identity agrees with the recorded prediction |
| N6 | `.xyz` | refused **422**, **passed** | — | — | — | — | — |

- `upload_http` recorded per case: 200 for the eight analysed cases, 422 for
  both refusals.
- No page in any case leaked sensitive content (leak scan: `[]` for all ten,
  covering tracebacks, stack markers, store paths, csrf markers).
- Every analysed form's `risk_score_basis` was the static-only basis string.
- Harness note: the first run's N5 evidence snapshot took a *processing-era*
  API body (the poll predicate accepted `is_scored=False`), disagreed with
  the rendered page and was corrected in this script by re-polling to the
  terminal state; with the terminal snapshot the page and the API agree
  exactly. Recorded as a harness race, not a product issue.

## 8. History / detail verification

- History after the run: the seeded store carries 60 analyses; the rendered
  history page showed 50 rows (first page). All eight accepted file names
  appear in history (`successful_files_in_history` all true), and **neither
  refused input appears** (`empty.docx`, `mystery.xyz` absent — true).
- Clicking the history row for `mg-intro.docx` opened
  `/dashboard/analysis/4be3731e-…` (HTTP 200): `Format: OOXML`,
  `Verdict: Inconclusive`, `Model: none`, `No model verdict for this file.` —
  no HTTP 500 anywhere in the run.
- Server stayed healthy after every case (`health_after: alive`), including
  after the malformed-package analysis.

## 9. Focused tests

- `tests/unit/test_analyzers/test_ooxml_detector_ordering.py` — **5 passed**
  (ordering regression + library-generated XLSX/DOCX/PPTX recognitions).
- `tests/integration/test_ooxml_real_file_acceptance.py` — **13 passed**
  (generated DOCX/XLSX/PPTX end-to-end static-only, macro fixture
  observation-only, five negative controls incl. no-analysis-record for
  refusals, detail-page honesty, inactive sidecar, runtime universal-refusal
  check).
- Adjacent regression batches re-run: detector suite, OOXML analyzer suite,
  risk-engine, contract/gate/honesty/history workflow suites,
  end-to-end flow (PDF/APK/PE regression included) — **total 152 passed,
  0 failed**; the full project suite was deliberately not run.

Ruff: passes on all four touched Python files.

## 10. Verification checklist

- OOXML analysis static-only: `analysis_mode == "static_heuristic"`,
  `model_name` always `None` for the six formats, refusal text present —
  verified at API level and on the rendered pages.
- No inactive ML candidate invoked: `document_type_candidate` sidecar
  (`experiments/exp-010-document-model/…`) still `is_active: false`,
  `experimental: true`; `InferenceService.check("ooxml")` refuses at runtime
  with the universal contract's honest reason.
- PDF/APK/PE behavior unchanged: all adjacent suites pass; the served PDF
  path ran through the browser (N5) with the production model intact.
- Production artifacts unchanged: `models/xgboost_v1.0.joblib`
  `a763c06f3bc03798…cf706e7fc58c7ab8`, `models/xgboost_v1.0.json`
  `77ada6cbeb4d92f0…538a3a61f4780769` (re-hashed during this sprint,
  identical).
- No raw Office documents committed (samples live in the scratch run
  directory); no credentials committed (fixture passphrase stays in
  `seed_browser_env.py`'s documented mechanism; run manifest explicitly
  stores no passwords); report and JSON agree on every number.

## 11. Remaining limitations

- No real Office corpus: DOCX/XLSX/PPTX acceptance rests on
  generator-built documents of known provenance, not user documents;
  DOCM/XLSM/PPTM real-file cases remain `NOT TESTED`.
- The XLSX mis-classification existed since commit `8dd94cb` for any
  valid OOXML package with late content-types ordering; it is fixed and
  regression-locked here, but the broader sprints should keep ordering
  variance in mind for future package producers.
- Macro analysis remains name/presence-based (`vbaProject.bin`); stream
  internals are future work (unchanged from the previous sprint).

## 12. Recommended next task

If a trusted macro-enabled corpus (benign and labeled) becomes available,
re-run this acceptance with real DOCM/XLSM/PPTM files; otherwise the next
highest-value OOXML step remains bounded `vbaProject.bin` stream analysis.
