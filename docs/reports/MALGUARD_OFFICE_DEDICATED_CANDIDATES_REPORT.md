# MalGuard — Dedicated Office Candidates: Training, Routing, Cleanup and Regression

**Date:** 2026-11-18 · **Status:** implemented, trained, activated, verified
**Authoritative route map:** `docs/reports/MALGUARD_OFFICE_DEDICATED_ROUTE_INVENTORY.md`

This report records the evidence for the Office dedicated-candidate mission:

- **A. Route inventory** — the companion inventory document above.
- **B. Training evidence** — §1 below.
- **C. Routing evidence** — §2 below.
- **D. Cleanup evidence** — §3 below.
- **E. Regression results** — §4 below.
- **F. Per-format status** — §5 below.

All training used only local, read-only datasets. No file was downloaded, moved, renamed,
deleted, re-extracted over, executed or interpreted. Macros, scripts and samples were inspected
statically only. The encrypted Contagio inner archive remains excluded.

---

## 1. Training evidence (B)

### 1.1 Pipeline and environment

| Item | Value |
|---|---|
| Builder | `experiments/office_dedicated_candidates/build_dataset.py` |
| Trainer / registrar | `experiments/office_dedicated_candidates/train_candidates.py` |
| Interpreter | `.venv\Scripts\python.exe` (Python 3.12) |
| Learner | XGBoost 3.3.0 — the same version bound into serving |
| Reproducibility | fixed seed `20261118`; split assignment, group keys, thresholds and dataset digests recorded in the manifests/reports |
| Serve-time contract | one bounded numeric extractor over `inspect_package()` per format; no macro is opened |
| Outputs | per-format artifact, sidecar, manifest, split report, training report |

The pipeline was run twice; the final run used the venv interpreter so the serialized booster
matches the serving runtime. The old `exp-014` 700/700 eligibility gate was **not** used as a
blocker: weak-support formats were registered and activated as report-only instead of being left
inactive or fabricated into compliance.

### 1.2 Corpus, labels and deduplication

Local sources: CIC-Trap4Phish 2025, Govdocs1 Pilot 10 GiB, Govdocs1 MacroBenign Follow-up,
MalwareBazaar OOXML, NapierOne, DikeDataset. Scan rows: 40,379 (CIC + local document scans) plus
1,971 Dike rows; 24,215 rows selected before deduplication.

| Format | Rows selected | Trainable | Benign | High malicious | Auxiliary | Auxiliary classes | Groups | Runtime subtype mismatch | Extraction errors |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| DOCX | 11,491 | 11,332 | 11,276 | 56 | 159 | provisional_benign 126, suspicious 31, medium_malicious 2 | 1,583 | 0 | 0 |
| DOCM | 385 | 329 | 3 | 326 | 56 | medium_malicious 56 | 124 | 0 | 0 |
| XLSX | 11,654 | 11,615 | 11,349 | 266 | 39 | provisional_benign 24, suspicious 10, medium_malicious 5 | 10,484 | 0 | 0 |
| XLSM | 521 | 509 | 20 | 489 | 12 | medium_malicious 12 | 90 | 0 | 0 |

Deduplication: 24,215 input rows → 24,051 unique SHA-256 values → 164 duplicate extras dropped;
**0 label-conflicting hashes**. Label confidence is kept distinguishable rather than collapsed:

- trainable: `benign`, `high_malicious`;
- excluded from training but recorded as auxiliary: `provisional_benign`, `suspicious`,
  `medium_malicious`.

The auxiliary rows were **not** silently promoted to high-confidence labels. No manifest row has
more than one label class (`label_conflicts = 0`).

### 1.3 Splits and leakage checks

Every format used a family-aware, class-stratified 70/15/15 split. Group keys are the recorded
family/source grouping in the manifest; a group is assigned wholly to one split.

| Format | Train | Val | Test | Test benign | Test malicious | Group overlap (train/val, train/test, val/test) | SHA-256 overlap | Label conflicts |
|---|---:|---:|---:|---:|---:|---|---|---:|
| DOCX | 9,836 | 748 | 748 | 744 | 4 | 0 / 0 / 0 | 0 / 0 / 0 | 0 |
| DOCM | 230 | 49 | 50 | 1 | 49 | 0 / 0 / 0 | 0 / 0 / 0 | 0 |
| XLSX | 8,130 | 1,743 | 1,742 | 1,702 | 40 | 0 / 0 / 0 | 0 / 0 / 0 | 0 |
| XLSM | 331 | 106 | 72 | 3 | 69 | 0 / 0 / 0 | 0 / 0 / 0 | 0 |

Verification is in `reports/split_leakage_verification.json`. It intersects the recorded group
keys **and** SHA-256 values across all split pairs; every intersection is empty. This is
manifest-level proof, not a re-hash of source files.

### 1.4 Threshold selection and calibration

- The decision threshold is selected on the **validation** split by maximum MCC.
- No post-hoc calibrator was fitted; probabilities are raw XGBoost decision scores, not calibrated
  risk estimates. Fitting a calibrator on the same split used for threshold selection would leak
  selection into the score.
- If validation MCC never exceeds 0, no threshold is invented: the pipeline falls back to 0.5 and
  records that the model has **no measured discrimination**. This applies to DOCM.

### 1.5 Final metrics and activation mode

Held-out test metrics (the split never used for training or threshold selection):

| Format | Features | Threshold | TP | FP | TN | FN | MCC | FPR | Recall | ROC AUC | Mode |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| DOCX | 43 | 0.9007822871208191 | 2 | 0 | 744 | 2 | 0.7062 | 0.0000 | 0.5000 | 0.9681 | report-only |
| DOCM | 43 | 0.5 (fallback) | 49 | 1 | 0 | 0 | 0.0000 | 1.0000 | 1.0000 | 0.5000 | report-only |
| XLSX | 44 | 0.49337753653526306 | 28 | 13 | 1,689 | 12 | 0.6841 | 0.0076 | 0.7000 | 0.9865 | report-only |
| XLSM | 44 | 0.9445262551307678 | 67 | 0 | 3 | 2 | 0.7633 | 0.0000 | 0.9710 | 0.9879 | report-only |

Activation policy (recorded in every training report and in `training_summary.json`): full
enforcement requires held-out ≥100 benign, ≥20 malicious, MCC ≥0.50, FPR ≤0.05 and recall ≥0.70;
otherwise the candidate is registered and activated as **report-only**. Results:

- **XLSX** moved to active report-only by configuration change; its artifact, threshold,
  schema, extractor and training metadata are unchanged. Scores and shadow verdicts are
  recorded; nothing is enforced.
- **DOCX** fails the malicious-support floor (4 < 20) and the recall floor (0.50 < 0.70) →
  active report-only, despite MCC 0.7062 and FPR 0.
- **DOCM** has one benign test row, MCC 0 and FPR 1.0 → active report-only. The model's validation
  scores show no measured discrimination; this is stated rather than hidden behind a high
  threshold.
- **XLSM** has three benign test rows, far below the 100-row floor → active report-only, despite
  MCC 0.7633, FPR 0 and recall 0.9710.

Weak metrics were **not** used to block registration or activation, and no metric was fabricated,
rounded up or inferred from training data.

### 1.6 Artifacts, contracts and registry identity

| Format | Schema ID | Candidate | Target | Sidecar status | Artifact SHA-256 |
|---|---|---|---|---|---|
| DOCX | `a7d915eca7c007c4` | `docx_candidate v0.1.0` | `docx_ooxml` | `active_report_only` | `7f60a120…592ff00` |
| DOCM | `065ea5e99b352ad1` | `docm_candidate v0.1.0` | `docm_ooxml` | `active_report_only` | `54f8cc07…0582205` |
| XLSX | `42d8eb29ef8eab38` | `xlsx_candidate v0.1.0` | `xlsx_ooxml` | `active_report_only` | `ef47dd3a…917f610` |
| XLSM | `50d5fa709f5fd40a` | `xlsm_candidate v0.1.0` | `xlsm_ooxml` | `active_report_only` | `b5bee545…be46429` |

Each candidate has its own feature-name prefix, schema contract, extractor, artifact, sidecar,
version, threshold/calibration record, registry entry, serving route, tests and report. No schema
or extractor is shared between formats. The sidecars' `provenance.artifact_sha256` matches the
stored artifact bytes (verified in `reports/final_serving_verification.json`).

During the security regression, the four sidecars were found to carry absolute
`D:\MalGuard\...` evidence pointers. Those pointers were rewritten to repo-relative paths before
the final freeze; the artifact bytes, schema ids, feature counts, thresholds, metrics and active
status are unchanged. The sidecar SHA-256 before/after is recorded in
`experiments/office_dedicated_candidates/sidecar_sanitization.json`, and the hashes in the
training reports were refreshed accordingly.

Recorded defects and limitations (verbatim from the per-format reports):

- DOCX: benign population dominated by CIC templates and synthetic NapierOne documents; only 4
  held-out malicious rows, so recall has a wide confidence interval.
- DOCM: only 3 benign DOCM files exist locally; macro-enabled Word files that declare no macros
  are structurally DOCX and route there.
- XLSX: benign population dominated by CIC spreadsheet templates; real-world benign diversity is
  limited.
- XLSM: only 20 benign XLSM files; XLM-only macro sheets route here by structural macro evidence,
  not extension.
- All four: metrics are training-time measurements on the recorded split, not independently
  reproduced; source labels are corpus/directory derived, not per-sample AV ground truth.

### 1.7 Preserved PowerPoint candidate

`pptx_candidate v0.6.0` was not retrained, replaced or modified:

- artifact SHA-256
  `9fd6055a7bf3198f4661853a38ff1d2adb201dce2095daf13e274c940835cf09` (unchanged);
- threshold `0.9958878221541306` (unchanged);
- 62 features, target `powerpoint_ooxml`, full enforcement (unchanged);
- its route still delegates PresentationML packages to the original `_predict_pptx_ooxml` branch.

---

## 2. Routing evidence (C)

### 2.1 Dispatch order

`AnalysisExecutor._predict` for `file_type == "ooxml"` now calls `_predict_ooxml_document`:

1. sniff PresentationML from the package's own content types; if PresentationML, call the
   unchanged PowerPoint branch;
2. otherwise call `inspect_package()` and take the structural subtype;
3. pass the subtype through `InferenceService.route(..., structural_subtype=...)` to
   `routing._route_ooxml`;
4. admit only the candidate whose declared contract is the target for that subtype;
5. if anything above cannot be established, return a withholding reason.

`_route_ooxml` also filters to **active** candidates before subtype matching, so a retired or
inactive sidecar can never win by ranking. A final read-back of the live service shows exactly
one eligible model per subtype:

```text
docx → docx_candidate v0.1.0   (predict, eligible: [docx_candidate v0.1.0])
docm → docm_candidate v0.1.0   (predict, eligible: [docm_candidate v0.1.0])
xlsx → xlsx_candidate v0.1.0   (predict, eligible: [xlsx_candidate v0.1.0])
xlsm → xlsm_candidate v0.1.0   (predict, eligible: [xlsm_candidate v0.1.0])
pptx → pptx_candidate v0.6.0   (unchanged branch)
```

No subtype supplied → `INCONCLUSIVE_SUBTYPE`, not a guess. Unknown subtype → the same refusal.

### 2.2 Structural override and negative controls

Evidence from the dedicated test suite:

- DOCX bytes named `.xlsx` → `inspect_package().subtype == "docx"` and
  `AnalysisExecutor._predict` returns `model_name == "docx_candidate"`.
- DOCM bytes named `.docx` → subtype `docm`, candidate `docm_candidate`.
- XLM-only workbook (macro-free content type plus `xl/macrosheets/…`) → subtype `xlsm`;
  `.xlsx`-named XLM workbook routes to `xlsm_candidate`.
- PPTX package named `.docx` → PresentationML branch, never a Word candidate.
- `.doc/.docm/.xlsx/.xlsm` names are refused by `_predict_legacy_office` before any legacy model
  is considered.
- OLE/CFB bytes named `.docx` are withheld by the OOXML branch and never reach a Word/Excel
  contract.

### 2.3 Malformed and ambiguous packages

| Condition | Result |
|---|---|
| Unreadable ZIP | withheld: “OOXML package has no readable [Content_Types].xml” |
| Missing `[Content_Types].xml` | withheld, naming the missing declaration |
| Declared canonical main part absent | withheld: “canonical docx main part …” |
| No recognizable Word/Excel family | withheld: “no dedicated Word/Excel model …” |
| Content type readable but subtype undetermined | withheld; `INCONCLUSIVE_SUBTYPE` at the router |

None of these produce a fabricated prediction, a nearest-model score, or a legacy fallback.

### 2.4 Real inference through the production path

One mounted test-split file per format through `AnalysisExecutor._predict` (static inspection
only):

| Format | File (label) | Subtype | Model | Score | Threshold | Prediction | Shadow | Mode |
|---|---|---|---:|---|---:|---:|---:|---|
| DOCX | CIC benign `.docx` | docx | `docx_candidate v0.1.0` | 0.014155 | 0.900782 | 0 | 0 | report-only |
| DOCM | MalwareBazaar malicious `.docm` | docm | `docm_candidate v0.1.0` | 0.995652 | 0.5 | 0 | 1 | report-only |
| XLSX | CIC benign `.xlsx` | xlsx | `xlsx_candidate v0.1.0` | 0.002982 | 0.493378 | 0 | — | report-only |
| XLSM | Govdocs benign `.xlsm` | xlsm | `xlsm_candidate v0.1.0` | 0.584899 | 0.944526 | 0 | 0 | report-only |
| PPTX | Zenodo benign `.pptx` | pptx | `pptx_candidate v0.6.0` | 0.000202 | 0.995888 | 0 | — | full enforcement |

Additional malicious/disguised-extension probes from `reports/_scratch_serving_check.json`:

- malicious DOCX package named `.doc` → `docx_candidate`, score 0.952302, shadow 1;
- malicious DOCM → `docm_candidate`, score 0.995652, shadow 1;
- malicious XLSX → `xlsx_candidate`, score 0.992239, **shadow prediction 1** (report-only,
  not enforced);
- malicious XLSM workbook named `.xlsx` → `xlsm_candidate`, score 0.998776, shadow 1.

The report-only records intentionally show `prediction=0`: the score is real, the enforcement is
withheld, and the would-be verdict is preserved in `shadow_prediction`. The risk engine states
this explicitly (“the model score is report-only and was not enforced”). API responses expose the
enforced `ml_prediction` and the model identity; direct executor results carry the shadow field.

End-to-end (FastAPI → worker → registry) generated-document checks also passed: DOCX model
`docx_candidate v0.1.0` / prediction 0; XLSX `xlsx_candidate v0.1.0` / prediction 0; PPTX
`pptx_candidate v0.6.0` / prediction 0; synthetic DOCM `docm_candidate v0.1.0` / prediction 0,
shadow 1, report-only basis in the API result.

### 2.5 Why no shared or generic route remains

- The shared candidate's sidecars are retired (`status=retired`, `retired=true`,
  `selectable=false`, `is_active=false`); its provenance and historical experiment records remain.
- `_route_ooxml` has no “fall back to shared” branch. A subtype with no dedicated active candidate
  is `UNSUPPORTED_SUBTYPE`, not served by another Office model.
- The generic `ooxml` container is not a selection key. Without a structural subtype the router
  returns `INCONCLUSIVE_SUBTYPE`.
- No candidate declares the old shared target or a second OOXML contract.

---

## 3. Cleanup evidence (D)

### 3.1 Registry retirement

`experiments/office_dedicated_candidates/registry_retirement.json` records both
`office_shared_candidate` versions (0.2.0, 0.3.0) as retired with `is_active=false`,
`selectable=false`, `retired=true`. Historical provenance, metrics and experiment records were
preserved; nothing was deleted. Tests assert the sidecar state and that no routing candidate with
`office_shared` can be eligible.

### 3.2 Route inventory cleanup

- Removed the stale `OOXML Word/Excel` and `OpenDocument` rows from the AI/ML route inventory in
  `docs/reports/MALGUARD_MODEL_NAMING_STANDARDIZATION_REPORT.md`.
- Removed the corresponding `OOXML Office` and `OpenDocument` entries from
  `experiments/model_naming_standardization/coverage_audit.json` and recomputed its totals over
  the remaining 14 rows (9 active, 5 static-only, 64.29 %).
- Added explicit revision notes so the retained count snapshots are not mistaken for the new
  route map.
- Updated `docs/reports/MALGUARD_FINAL_ROUTE_INVENTORY.md` to 15 serving models / 23 sidecars and
  rewrote its OOXML section for the dedicated routes.

### 3.3 Preserved behaviour

- **ODF:** `FileType.ODF`, `ODF_EXTENSIONS = {".odt", ".ods", ".odp"}`, `ODFAnalyzer` and its
  static analysis remain wired. No ODF candidate was created and no ODF ML route is claimed.
- **Unrelated formats:** RTF, MSI, archives, scripts, PE, ELF, APK, PDF and legacy Office routes
  are untouched. The inventory rows for them remain.
- **PowerPoint:** `pptx_candidate v0.6.0` artifact, schema, threshold and serving behaviour are
  unchanged.

### 3.4 Code and test changes (mission scope)

| Area | Files |
|---|---|
| Structural inspection | `malguard/analyzers/ooxml/package.py` |
| Dedicated contracts / extractors | `malguard/ml/ooxml_document_schema.py`, `malguard/ml/ooxml_document_features.py` |
| Compatibility | `malguard/ml/compatibility.py` |
| Routing | `malguard/ml/routing.py`, `malguard/ml/inference.py` |
| Serving dispatch | `malguard/execution/executor.py` |
| Report-only risk wording | `malguard/risk/engine.py` |
| Training / registration | `experiments/office_dedicated_candidates/{build_dataset,common,train_candidates}.py` |
| Tests | `tests/unit/test_ml/test_ooxml_dedicated_candidates.py`, `test_compatibility_matrix.py`, `test_office_shared.py`, `test_subtype_candidates.py`, `tests/integration/test_ooxml_validation.py`, `tests/integration/test_ooxml_real_file_acceptance.py`, `tests/integration/test_final_office_integration_e2e.py` |
| Documentation | this report, route inventory, naming report, final route inventory, coverage audit |

Pre-existing unrelated working-tree changes were not overwritten or reverted.

---

## 4. Regression results (E)

### 4.1 Targeted suites

The final targeted campaign covered the ten mission areas, the OOXML integration files, the
subtype/registry guard and the security regression found during the full-suite triage:

```text
.venv\Scripts\python.exe -m pytest \
  tests/unit/test_ml/test_ooxml_dedicated_candidates.py \
  tests/integration/test_ooxml_validation.py \
  tests/integration/test_ooxml_real_file_acceptance.py \
  tests/unit/test_ml/test_subtype_candidates.py \
  tests/integration/test_final_office_integration_e2e.py \
  tests/integration/security/test_authorization.py::TestProvenanceEndpoint::test_no_filesystem_paths_leak \
  -q
```

**123 passed, 0 failed, 0 skipped, 0 xfailed in 135.02 s** — `reports/targeted_final.log`.
This includes the 10-area suite (structural identification, single selection, no cross-format
selection, no shared fallback, no legacy fallback, no PresentationML leakage, real inference,
malformed/ambiguous packages, PPTX preservation, umbrella-row removal), all three OOXML
integration files, the subtype guard, the final Office e2e, and the path-leak regression.

### 4.2 Full suite

Three full runs were recorded with the same invocation, no cache and the venv interpreter:

```text
.venv\Scripts\python.exe -m pytest -q --no-header -p no:cacheprovider --tb=no -rf
```

| Run | State | Result | Duration | Log |
|---|---|---|---:|---|
| 1 | Implementation complete; stale Office expectations not yet corrected | 82 failed, 5,082 passed, 92 skipped, 1 xfailed | 1,971.51 s | `reports/full_regression.log` |
| 2 | Four `test_final_office_integration_e2e` expectations corrected | 78 failed, 5,086 passed, 92 skipped, 1 xfailed | 1,995.44 s | `reports/full_regression_post_expectation_fixes.log` |
| 3 | After the sidecar path sanitisation; one order-dependent concurrency flake | 78 failed, 5,086 passed, 92 skipped, 1 xfailed | 1,953.52 s | `reports/full_regression_final_run3_with_flake.log` |
| 4 | **Final authoritative run** | **77 failed, 5,087 passed, 92 skipped, 1 xfailed** | **1,954.79 s** | `reports/full_regression_final.log` |

Run 1 → 2 removed exactly the four `test_final_office_integration_e2e` cases and added none.
Run 2 → 3 removed exactly `test_no_filesystem_paths_leak` and added exactly
`test_shared_byte_stats.py::test_concurrent_analyses_compute_their_own_statistics`, which passes
in isolation and is timing/order dependent (the test monkeypatches `np.bincount` process-wide and
asserts an exact call count while two threads run). It is unrelated to Office: no Office code
path is exercised. Run 4 reproduced the expected 77: the flake passed, so run 2 → 4 removes
exactly the path-leak test and adds none. **77 = 37 unit failures + 40 integration failures, all
pre-existing; no task-caused failure remains.** The final failure IDs are retained in
`reports/full_regression_final_failed_ids.json`.

#### Failure classification (run 1's 82)

| Classification | Count | Detail |
|---|---:|---|
| Task-caused, fixed | 4 | 3 route expectations (`docx`, `xlsx_valid`, `pptx`) invalidated by the new dedicated routes, plus 1 provenance path leak introduced by the new sidecars |
| Pre-existing, fixed opportunistically | 1 | `test_final_office_integration_e2e[ppt_legacy]` — stale “no model” expectation vs the already-active `ppt_candidate` (P5 report item 10); corrected while editing the same table |
| Pre-existing, remaining | 77 | table below |

The 77 remaining failures in the final run, by cause:

| Cause | Count |
|---|---:|
| `/api/v1/models/` `NaN` serialisation from pre-mission PPT/PPTX sidecars | 11 |
| M11 protected-artifact drift (`data/malguard.db`, `models/xgboost_v1.0.json`) | 7 |
| Stale ELF static-only expectations | 6 |
| Stale end-to-end script/APK/PE/history expectations | 5 |
| Security/provenance assumptions predating the lifecycle and universal changes | 4 |
| Stale legacy-PPT “no model” expectations | 2 |
| Known win64 order-dependent failures | 2 |
| Stale script-inconclusive expectations (`test_pe_inference`, `test_m4_isolation`) | 2 |
| Stale universal APK/PDF expectation (`test_file_type_validation`) | 1 |
| Unit: canonical-evaluation universal-era expectations | 18 |
| Unit: evidence consistency/trace/m11-matrix universal-era expectations | 8 |
| Unit: universal-retirement digest groups (`test_m8_provenance`, `test_m9_1_cardinality`, `test_m9_metric_display`) | 5 |
| Unit: fabricated-vector / APK-parity / vector-identity baselines | 5 |
| Unit: PowerShell inactive-era premise | 1 |
| **Total** | **77** |

**Why the 11 `NaN` failures are not mission-caused.** Every one ends in
`ValueError: Out of range float values are not JSON compliant: nan`. Serialising the 19
sidecars that predate this mission with `allow_nan=False` reproduces the error; serialising
only the four new sidecars succeeds. The non-finite values live in
`provenance.evaluation_report.test_metrics.by_source` of `pptx_candidate v0.1.0`–`v0.6.0`
and `ppt_candidate v0.1.0` (sidecars dated 2026-11-16/17, before this mission's 2026-11-18
work).

**Why the path leak was mission-caused, and how it was fixed.** The new sidecars stored
`evidence` pointers such as `D:\MalGuard\experiments\...`, which the provenance endpoint
serialised verbatim (`test_no_filesystem_paths_leak` failed with “leaked the project name”).
The four sidecars were rewritten to repo-relative paths (`experiments/...`), the training
pipeline was corrected to emit relative paths, and the sidecar digests recorded in the
training reports were refreshed. Artifacts, schemas, feature counts, thresholds, metrics and
active status are unchanged. Before/after hashes and post-sanitisation inference are in
`experiments/office_dedicated_candidates/sidecar_sanitization.json`; the focused regression
passed in the 123-test targeted run.

The full failure sets are retained verbatim: `full_regression_failed_ids.json` (82),
`full_regression_post_expectation_fixes_failed_ids.json` (78) and
`full_regression_final_failed_ids.json` (77), with the classifications in
`reports/regression_triage.json`. Run 3's lone flake is preserved in
`reports/full_regression_final_run3_with_flake.log`; the focused recheck of its file is
`reports/flake_recheck_shared_byte_stats.log` (**30 passed**), and the same test passed in
the authoritative run 4.

The post-freeze acceptance re-check (`reports/final_acceptance_check.json`) re-read the live
registry and artifact digests for all five formats, re-ran `_predict` on the mounted samples,
confirmed both shared sidecars are retired, confirmed no `ocm_candidate` exists, and confirmed
the recomputed inventory totals (14 routes / 9 active / 5 static-only / 64.29 %).



---

## 5. Per-format status (F)

| Format | Identification | Candidate | Registry | Serving | Enforcement | Evidence class |
|---|---|---|---|---|---|---|
| `.docx` | structural `docx`; extension ignored | `docx_candidate v0.1.0` | active | verified through `_predict` | **report-only** | experimental; 4 held-out malicious rows, recall 0.50 |
| `.docm` | structural `docm` (VBA/XLM evidence) | `docm_candidate v0.1.0` | active | verified through `_predict` | **report-only** | experimental; no measured discrimination, 1 held-out benign row |
| `.xlsx` | structural `xlsx`; extension ignored | `xlsx_candidate v0.1.0` | active | verified through `_predict` | **report-only** | moved to report-only by configuration change; artifact, threshold, schema, extractor and training metadata unchanged; MCC 0.6841, FPR 0.0076, recall 0.70 |
| `.xlsm` | structural `xlsm` incl. XLM-only | `xlsm_candidate v0.1.0` | active | verified through `_predict` | **report-only** | experimental; 3 held-out benign rows, MCC 0.7633, recall 0.9710 |
| `.pptx`/`.pptm` | PresentationML, unchanged | `pptx_candidate v0.6.0` | active | unchanged branch | **full enforcement** | preserved artifact/threshold/behaviour |

**Bottom line:** four dedicated candidates are active and serving their own structural subtype;
the shared candidate is retired from selection and serving; the generic Office/OpenDocument ML
inventory rows are gone; ODF static analysis and PowerPoint v0.6.0 are intact. Weak support is
reported honestly as report-only rather than hidden, and no fallback can move a file into a
format it does not structurally match.
