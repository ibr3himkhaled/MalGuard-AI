# OOXML Real-File Validation and Risk Calibration — Report

**Decision:** `OOXML_VALIDATION_PASSED`
**Date:** 2026-10-18
**Baseline commit:** `8dd94cb` ("Add bounded static analysis for Office Open XML
packages"); branch `main`, 17 commits ahead of `origin/main`, clean tree
before this sprint's two test-only commits.

## 1. Scope of this sprint

Validation and calibration only. The OOXML analyzer, detection gate, risk
engine and result presentation were exercised end-to-end through the real
application workflow (HTTP upload → detection gate → analyzer → risk engine →
persistence → detail page) and against real local sample files where
available. **No product code was changed.** The only working-tree changes are
one new focused validation suite and one stale assertion in an existing
regression suite that contradicted the OOXML capability (see §14/§15).

No model was trained, no dataset was acquired, no candidate was activated,
nothing was pushed.

## 2. Real samples vs synthetic fixtures

Real files on this machine (reused from `E:\MalGuard-data\real_file_validation\samples\`,
verified by path before use):

| Real file | Used for |
|---|---|
| `0001-pdf.pdf` | PDF production-path regression (P2 priority in the plan) |
| `app-release.apk` | APK production-path regression (P1) |
| `where.exe` | PE static-only regression (P2) |
| `notreally.pdf` | signature-first text-as-PDF refusal |
| `ps_sample_01.ps1` | (present; currently covered by this sprint only as file-family regression in existing suites) |
| `empty.pdf` | (covered by existing suites) |
| `XLS-small.zip` | inspected and **rejected as an OOXML sample** — it is a corpus archive, not a spreadsheet |

**OOXML real samples: `REAL_SAMPLE_NOT_AVAILABLE`.** No `.docx/.docm/.xlsx/
.xlsm/.pptx/.pptm` file exists anywhere on the local drives (verified by
recursive search of `D:\` and `E:\MalGuard-data`). All six OOXML formats are
therefore covered by **deterministic synthetic structural fixtures only**,
clearly labelled as such in the suite (`SYNTHETIC FIXTURE` marker bytes in
inert stand-in parts). No synthetic fixture is claimed to represent
real-world malware. No sample was executed; all inspection is bounded static
package reading; no malware dataset was downloaded.

## 3. File-type detection results (through the real workflow)

| Input | Result |
|---|---|
| Valid synthetic DOCX package, named `.docx` | `ooxml`, analysis completed |
| Generic ZIP (plain text member) renamed `.docx` | `archive` — a ZIP signature establishes nothing Office-like |
| Malformed container (`PK\x03\x04` + garbage) named `.docx` | `archive` — never silently accepted as Office; analysed as a (broken) archive |
| Plain text named `.docx` | refused **422**, detail: "content is not a ZIP package with an Office Open XML structure …" |
| Zero-byte file named `.docx` | refused **422** |
| Real text masquerading as `.pdf` (`notreally.pdf`) | refused **422**, detail: "content does not begin with a PDF header (%PDF) …" |
| Legacy OLE bytes named `.doc` | refused 422 (legacy extension set unchanged) |

Subtype separation (DOCX vs DOCM/XLSM/PPTM) and the `"undetermined"`
not-guessed fallback were already unit-verified in
`tests/unit/test_analyzers/test_ooxml_analyzer.py` (23 tests, re-passed) and
the gate/UI contract in `tests/integration/test_supported_types_contract.py`
(re-passed). At the workflow level this sprint re-proved the family routing
and the safe refusals above.

## 4. Static indicators — measurement accuracy

Every indicator in `malguard/analyzers/ooxml/features.py` was checked against
its fixture condition. Results:

| Indicator | Fixture condition | Measured | Routing into risk |
|---|---|---|---|
| `has_vba_project` / `macro_part_count` | 1 inert `word/vbaProject.bin` | present / 1 | "Office Macro Project (VBA)" +12.0 medium |
| `external_relationship_count` → `network_indicators` | 1 external target | 1 → 1 | "Network Indicators" +4.0 each |
| same, 2 external targets | 2 | 2 | "Network Indicators" +8.0 |
| `num_embedded_files` (OLE + ActiveX) | 1 `word/embeddings/oleObject1.bin` + 1 `word/activeX/activeX1.bin` | 2 | "Embedded Objects" +6.0 |
| `xml_parse_warning_count` | relationship part whose XML declaration lacks its version (`<?xml?>`) | 1 | none (warning only) — analyzer degrades safely |
| non-scoring observations (executable-like members, encryption, truncation, unsafe paths) | — | — | deliberately not risk-mapped; no partial evidence is invented into a score |

Nothing was invented and nothing was overstated: a ZIP container's byte
entropy is the format, not a threat indicator, and it remains un-emitted
(carried over from the design sprint).

**False alarm resolved during validation:** an initial scenario showed 0
external relationships and score 0 where one was expected. Root cause was a
fixture defect — the writer had produced `<?xml?>` without the required
version attribute, i.e. invalid XML — after which the corrected fixture
measured `external_relationship_count=1`, `relationship_count=2`, warnings 0
exactly as intended. Not a product defect; recorded here so the fixture trap
is documented.

## 5. Central question — the "+12 VBA" risk factor proportionality

All five plan scenarios, exercised through the real upload workflow
(`synthetic, labelled` = deterministic package; scores are the scores the
product returned):

| Scenario | Package | Score | Level | Verdict | Breakdown |
|---|---|---|---|---|---|
| S1 | macro-free OOXML (`synthetic`) | 0.0 | low | inconclusive (`is_malicious=None`) | none |
| S2 | VBA project only (`synthetic`) | **12.0** | **low** | inconclusive | exactly one finding: VBA +12.0, medium, evidence `static_indicator` |
| S3 | external relationships only (2 targets) | 8.0 | low | inconclusive | Network Indicators +8.0 |
| S4 | VBA + 1 external + embedded OLE + ActiveX | 22.0 | low | inconclusive | VBA +12.0, Network +4.0, Embedded +6.0 |
| S5 | malformed container | routed to `archive` before any analyzer ran | — | — | — |

Assessment against the required principle ("a macro is an observation, not a
proof of maliciousness"):

- **No correction needed.** The +12 factor is the *single largest* static
  weight the engine gives Office structure, and it still lands at 12 ≤ 25 →
  LOW, `inconclusive`, `is_malicious=None`. Neither the VBA-only scenario nor
  any combination of structural findings reached MEDIUM (22.0 < 25), and no
  scenario produced a malicious or benign verdict from static evidence alone.
- The finding's language is honest and is asserted in the test:
  *"…an observed package property, **not a verdict of malicious
  behaviour**"* plus the explicit "Macros are never executed, opened or
  analysed here" disclosure.
- Scoring is **deterministic**: two uploads of byte-identical packages produced
  identical `sha256`, score, breakdown and verdict.

## 6. Explanation and result honesty (UI)

For the VBA-only DOCM the real detail page
(`/dashboard/analysis/{id}`) was fetched and asserted to contain:

- the factor name and its full "not a verdict of malicious behaviour"
  description;
- "The risk score below comes from the rule-based risk engine only." — the
  static-score attribution rule, given no model ran;
- no "Confirmed malicious" wording.

The API basis string returned by the product is
`"static analysis indicators only; no model prediction was available"`, and
the ML withholding is recorded as a refusal, not silence:

```
ml_prediction = null, model_name = null,
ml_error = "model 'xgboost' (schema …) was not trained on 'ooxml' files; supported file types: pdf, apk"
```

The existing `test_result_detail_honesty.py` suite (re-passed) continues to
pin the page contract for scored/unscored/declined states.

## 7. End-to-end application workflow

Exercised via the real FastAPI application (TestClient with live lifespan,
worker pool, cookie/CSRF login, real upload route, real persistence):
uploads, polling of the documented status endpoint, persistence, and detail
page rendering. 14 focused end-to-end tests (§11). No browser automation was
used in this sprint (Playwright absent from the environment); the browser
level of the result UI was validated against real files in the earlier
live-GUI acceptance sprint (`LIVE_GUI_ACCEPTANCE_PASSED`, commit `8cc1973`),
and the page contracts asserted here are the same templates. Recorded as a
limitation, not a gap in product behavior.

## 8. PDF / APK / PE / script regression (real files)

| Check | Real file | Result |
|---|---|---|
| PDF production inference | `0001-pdf.pdf` | completed; model answer present; `model_name == "xgboost"`; scored |
| APK production inference | `app-release.apk` | completed; model answer present; `model_name == "xgboost"` |
| PE static-only + inactive candidates blocked | `where.exe` | completed; scored statically; `ml_prediction=None`, refusal recorded; `pe_subtype` named |
| text-as-PDF refusal | `notreally.pdf` | 422, signature-first message |
| generic-archive behavior, PS1 behavior, empty/text refusals | existing suites | re-passed (`test_analysis_workflow` 6, `test_file_type_validation`, `test_end_to_end_flow` 12) |

No active model artifact, schema or activation flag changed: the registry,
`xgboost` universal model, and inactive document-ML candidates are untouched
(verified — this sprint modified only test files).

## 9. Focused test matrix

New file `tests/integration/test_ooxml_validation.py` — **14 tests, all
passing**:

1. generic ZIP renamed `.docx` → archive (masquerade refusal)
2. malformed container → archive, never silently Office
3. text-as-`.docx` → 422 with structural reason
4. empty `.docx` → 422
5. valid DOCX detected and analysed
6. VBA-only DOCM: exact single-factor score (12.0/low/inconclusive) + ML refusal wording
7. VBA-only detail page: evidence shown, static-score attribution shown, no malicious claim
8. external relationships measured and scored (2 × +4.0 = +8.0, LOW)
9. combined findings accumulate deterministically (22.0 = 12+4+6; identical replay)
10. macro-free package scores 0.0 with empty breakdown and stated ML withholding
11. real PDF production contract
12. real APK production inference
13. real PE static-only with inactive-candidate refusal
14. real text-as-PDF signature refusal

The real-file tests skip themselves with `REAL_SAMPLE_NOT_AVAILABLE` when the
local corpus is absent, so the suite stays honest rather than fabricating
environment-dependent results.

## 10. Suites re-run (focused + adjacent; full suite deliberately not run)

| Suite | Result |
|---|---|
| `tests/integration/test_ooxml_validation.py` (new) | 14 passed |
| `tests/unit/test_analyzers/test_ooxml_analyzer.py` | 23 passed |
| contract + gate-refusal + result-page-honesty batches (`test_supported_types_contract.py`, `test_file_type_validation.py`, `test_result_detail_honesty.py` — run with the new suite and unit suite, 90 total) | 53 passed |
| `tests/integration/test_end_to_end_flow.py` | 12 passed |
| risk engine + verdict + analysis-workflow batches (`test_risk_engine.py`, `test_verdict.py`, `test_analysis_workflow.py`) | 20 passed |

Ruff: `check` passes on both touched files
(`test_ooxml_validation.py`, `test_end_to_end_flow.py`).

## 11. Defects discovered

1. **Stale regression assertion (existing suite, product behavior already
   correct).** `test_end_to_end_flow.py::test_unsupported_extensions_are_rejected_at_the_upload_gate`
   still expected `.docx` to be refused as an unsupported extension — a
   pre-OOXML statement contradicted by the enabled OOXML formats. A bare ZIP
   named `report.docx` is now *accepted* and honestly analysed as an archive.
2. **Fixture trap (not a product defect).** `<?xml?>` without version is
   invalid XML and quietly degrades OOXML indicator accounting in fixtures;
   the analyzer's behavior in that case is correct (warning recorded, no
   score invented).
3. No product-code defect found in the analyzer, risk engine, contracts or
   presentation layer during this sprint.

## 12. Fixes applied (test-only)

- New focused validation suite
  `tests/integration/test_ooxml_validation.py` (14 tests).
- `test_end_to_end_flow.py`: the refused-extension case list now reflects the
  current contract — `.docx` removed (supported), legacy `.doc` (OLE) added
  as a refusal case, with a comment pointing at the OOXML archive-routing
  behavior covered by the new suite.

## 13. Remaining limitations

- **No real OOXML samples** were available (`REAL_SAMPLE_NOT_AVAILABLE` for
  all six formats). Subtype separation and structural-indicator accuracy
  therefore rest on labeled synthetic fixtures plus the prior sprint's unit
  coverage, not real files with known provenance.
- No browser run in this sprint (see §7); page-level honesty was verified
  through the rendered HTML of the real templates against uploaded fixtures.
- The VBA analysis remains name/presence-based; `vbaProject.bin` stream
  internals (module inventory, `auto-open` entrypoints) are future work and
  would be the natural next step.
- The `XLS-small.zip` corpus is not usable as an OOXML sample and was not
  claimed otherwise.

## 14. Recommended next step

VBA `vbaProject.bin` stream analysis (module inventory and auto-run
entrypoint detection) as the next indicator set, still fully static and
bounded — and, if a trusted benign/macro-labeled Office sample corpus becomes
available, re-running this validation with real files to close the
`REAL_SAMPLE_NOT_AVAILABLE` gap.
