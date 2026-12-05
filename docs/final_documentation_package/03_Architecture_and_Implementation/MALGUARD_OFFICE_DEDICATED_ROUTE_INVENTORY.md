# MalGuard — Dedicated Office Candidate Route Inventory

**Date:** 2026-11-18 · **Scope:** WordprocessingML and SpreadsheetML OOXML serving
**Status: authoritative for `.docx` / `.docm` / `.xlsx` / `.xlsm`**
Companion documents: `MALGUARD_OFFICE_DEDICATED_CANDIDATES_REPORT.md` (training, routing,
cleanup, regression) and `MALGUARD_FINAL_ROUTE_INVENTORY.md` (all formats).

## 1. Contract

One file format → one dedicated ML candidate → one serving route. There is no shared Office
ML candidate, no generic `OOXML Word/Excel` route, and no second model competing for the same
structural subtype. PresentationML remains on `pptx_candidate v0.6.0`, unchanged.

The selector is the package's **structure**, never its filename:

1. The executor sniffs PresentationML from the package's own `[Content_Types].xml`; a
   PresentationML package is delegated to the unchanged PowerPoint branch.
2. Otherwise `malguard.analyzers.ooxml.package.inspect_package()` classifies
   WordprocessingML vs SpreadsheetML and macro-free vs macro-enabled, using declared main
   parts, VBA project parts and XLM macro-sheet parts.
3. The resulting structural subtype (`docx`, `docm`, `xlsx`, `xlsm`) selects exactly one
   registered candidate through `malguard.ml.routing._route_ooxml`.
4. Any package whose structure cannot be established is withheld from ML; it is not handed
   to the nearest model.

## 2. Authoritative mapping

| Structural subtype | Candidate | Version | Target analyzer | Artifact SHA-256 | Features | Threshold | Mode | Held-out test (MCC / FPR / recall) |
|---|---|---|---|---|---|---|---|---|
| `docx` (macro-free WordprocessingML) | `docx_candidate` | 0.1.0 | `docx_ooxml` | `7f60a120953c4deb88dbaa35f96d16795d6cc3f21cae0fd69a798b522592ff00` | 43 | 0.9007822871208191 | active, report-only | 0.7062 / 0.0000 / 0.5000 |
| `docm` (macro-enabled WordprocessingML) | `docm_candidate` | 0.1.0 | `docm_ooxml` | `54f8cc0762d95f1fae73ec15deaec3bf55af0957fcac8badc7428b0690582205` | 43 | 0.5 (validation-MCC fallback) | active, report-only | 0.0000 / 1.0000 / 1.0000 |
| `xlsx` (macro-free SpreadsheetML) | `xlsx_candidate` | 0.1.0 | `xlsx_ooxml` | `ef47dd3a63995dca5233d3b1269d9deadc33e233337b8abc39dafc776917f610` | 44 | 0.49337753653526306 | active, report-only | 0.6841 / 0.0076 / 0.7000 |
| `xlsm` (macro-enabled SpreadsheetML, incl. XLM-only) | `xlsm_candidate` | 0.1.0 | `xlsm_ooxml` | `b5bee5459a489c534ce9d66357b121dcefa37370ea7575aafc2c3d699be46429` | 44 | 0.9445262551307678 | active, report-only | 0.7633 / 0.0000 / 0.9710 |
| PresentationML (`.pptx` / `.pptm`, unchanged) | `pptx_candidate` | 0.6.0 | `powerpoint_ooxml` | `9fd6055a7bf3198f4661853a38ff1d2adb201dce2095daf13e274c940835cf09` | 62 | 0.9958878221541306 | active, full enforcement | preserved (not re-evaluated here) |

Schema IDs: `docx` `a7d915eca7c007c4`, `docm` `065ea5e99b352ad1`, `xlsx` `42d8eb29ef8eab38`,
`xlsm` `50d5fa709f5fd40a`. Every feature name carries its format prefix
(`docx_…`, `docm_…`, `xlsx_…`, `xlsm_…`); no two candidates share a schema or extractor.

**Report-only semantics.** All four dedicated Word/Excel candidates are active and really score
the file. They store the enforced `prediction=0`, keep the would-be verdict in
`shadow_prediction`, and the risk engine states “the model score is report-only and was not
enforced”. They are not inactive, and they are not silent: every report-only decision returns
a real score, threshold and model identity. `xlsx_candidate` was moved from full enforcement to
active report-only by configuration change; its artifact, threshold, schema, extractor and
training metadata are unchanged, and its score is recorded as a shadow verdict without
enforcement. The policy reasons for each candidate are recorded in their training reports.

## 3. Routing guarantees

| Guarantee | Implementation / evidence |
|---|---|
| Extension cannot override structure | A DOCX package named `.xlsx` still routes to `docx_candidate`; a PPTX package named `.docx` still routes to the PowerPoint branch. |
| No cross-format selection | `_route_ooxml` admits only the candidate whose `supported_format` equals `TARGET_BY_SUBTYPE[subtype]`; the final read-back shows exactly one eligible candidate per subtype. |
| No shared Office fallback | `office_shared_candidate` v0.2.0/v0.3.0 are `status=retired`, `selectable=false`, `is_active=false`; provenance retained. No candidate declares the old shared target. |
| No legacy fallback | `_predict_legacy_office` accepts only `.doc`, `.xls` and `.ppt`-family names; `.docx/.docm/.xlsx/.xlsm` are refused before a legacy model is considered. |
| No PPTX leakage | Word/Excel subtypes can never select `pptx_candidate`; PresentationML is dispatched to the unchanged `_predict_pptx_ooxml` branch. |
| Malformed / ambiguous packages | Unreadable ZIP, missing/unreadable `[Content_Types].xml`, missing canonical main part, undetermined subtype, and OLE bytes carrying `.docx` names are all withheld with a stated reason. |
| Real inference | `AnalysisExecutor._predict` scored mounted test-split files with the dedicated model identities; see `experiments/office_dedicated_candidates/reports/final_real_inference.json`. |

## 4. Deliberate non-routes

- **`office_shared_candidate`** — retired from selection and serving; historical sidecars,
  provenance and audit records preserved. It is not an Office route.
- **Generic `OOXML Word/Excel`** — removed from the AI/ML route inventory. The `ooxml`
  container label is not a model population; only a structural subtype is.
- **`OpenDocument`** — remains identified and statically analysed by `ODFAnalyzer`
  (`.odt/.ods/.odp`), but is **not** an ML route and has no candidate. ODF static analysis
  was not removed.
- **Legacy OLE Office** — remains `.doc → word_candidate`, `.xls → excel_candidate`,
  `.ppt`-family → `ppt_candidate`; OOXML names are outside those gates.

## 5. Registry / artifact verification

Read-back from `ModelRegistry.get_active_for_analyzer`:

```text
docx_ooxml       → docx_candidate v0.1.0  (active_report_only, thr 0.900782, 43 features)
docm_ooxml       → docm_candidate v0.1.0  (active_report_only, thr 0.500000, 43 features)
xlsx_ooxml       → xlsx_candidate v0.1.0  (active_report_only,  thr 0.493378, 44 features)
xlsm_ooxml       → xlsm_candidate v0.1.0  (active_report_only, thr 0.944526, 44 features)
powerpoint_ooxml → pptx_candidate v0.6.0  (active,              thr 0.995888, 62 features)
```

Every artifact SHA-256 above matches the `provenance.artifact_sha256` stored in its sidecar.
The verification record is
`experiments/office_dedicated_candidates/reports/final_serving_verification.json`.

The four new sidecars' evidence/split-manifest pointers were later rewritten from absolute paths
to repo-relative paths so the provenance API cannot expose internal filesystem paths. This was
metadata-only: no artifact byte, schema id, threshold, metric or activation field changed. The
before/after sidecar digests and the post-sanitisation read-back are in
`experiments/office_dedicated_candidates/sidecar_sanitization.json`.

## 6. Evidence index

| Evidence | Location |
|---|---|
| Dataset manifests, split reports, dataset digests | `experiments/office_dedicated_candidates/manifests/` |
| Split / duplicate / leakage verification | `experiments/office_dedicated_candidates/reports/split_leakage_verification.json` |
| Per-format training reports and thresholds | `experiments/office_dedicated_candidates/reports/*_training_report.json` |
| Consolidated training summary | `experiments/office_dedicated_candidates/reports/training_summary.json` |
| Registry retirement record | `experiments/office_dedicated_candidates/registry_retirement.json` |
| Sidecar path-sanitisation record (metadata only) | `experiments/office_dedicated_candidates/sidecar_sanitization.json` |
| Serving/registry/artifact read-back | `experiments/office_dedicated_candidates/reports/final_serving_verification.json` |
| Post-sanitisation acceptance re-check (registry, artifacts, `_predict`, cleanup, PPTX preservation) | `experiments/office_dedicated_candidates/reports/final_acceptance_check.json` |
| Real-inference evidence | `experiments/office_dedicated_candidates/reports/final_real_inference.json` |
| Targeted final suite (123 tests) | `experiments/office_dedicated_candidates/reports/targeted_final.log` |
| Full-suite logs and failure triage | `experiments/office_dedicated_candidates/reports/full_regression.log` (first run, 82), `full_regression_post_expectation_fixes.log` (78), `full_regression_final_run3_with_flake.log` (78: path leak gone, one order-dependent concurrency flake), `full_regression_final.log` (authoritative), `regression_triage.json` |
| Dedicated-candidate test suite | `tests/unit/test_ml/test_ooxml_dedicated_candidates.py` |

## 7. Reproduce the checks

```powershell
.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_ooxml_dedicated_candidates.py -q
.venv\Scripts\python.exe -m pytest tests/integration/test_ooxml_validation.py tests/integration/test_ooxml_real_file_acceptance.py -q
```

All checks above are read-only with respect to the source datasets; no sample, macro or script
is executed, and no dataset is modified.
