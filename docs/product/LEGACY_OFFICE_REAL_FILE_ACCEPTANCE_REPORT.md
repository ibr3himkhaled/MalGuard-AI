# Legacy Office Real-Format Acceptance Report

**Sprint:** Legacy Office real-format acceptance & end-to-end validation
**Git baseline:** `3e847b5` — working tree clean, `main` ahead 2 of `origin/main`, **not pushed** (sprint rule)
**Date:** 2026-10-19
**Decision:** `LEGACY_OFFICE_ACCEPTANCE_PASSED`

> Scope honesty: this sprint validates format recognition, the static analysis
> path and the live workflow on **locally generated valid legacy documents**.
> It does NOT establish malware-classification accuracy or generalization to
> real-world Office files — no real-world DOC/XLS/PPT samples of any kind were
> available on this machine (see §1).

---

## 1. Samples available

A bounded scan of likely local directories (`Documents`, `Desktop`,
`Downloads`, `D:\`, `E:\MalGuard-data`) found **zero** pre-existing
DOC/XLS/PPT files. The existing staged corpus (`E:\MalGuard-data\real_file_validation\samples`) holds PDF/APK/PE/PowerShell samples only.
No internet sample search was performed (sprint rule).

## 2. Sample provenance and hashes

Free generation tooling (LibreOffice et al.) was absent; the **installed
Microsoft Office 16 suite** exists and produced all three formats through its
own SaveAs legacy filters (`wdFormatDocument97`, `xlExcel8`, default `.ppt`),
from simple, harmless, self-authored content (one paragraph, a few cells, one
plain slide). No VBA, links or embedded objects were included. Sample files
live outside the repository and were **never committed**:
`E:\MalGuard-data\legacy_office_acceptance\run-20261019-041955\samples\`
(naming in the repo artifacts only; no absolute user-identity paths are
recorded in committed files).

| sample | size | SHA-256 | origin | expected format |
| --- | --- | --- | --- | --- |
| malguard-format-validation.doc | 25 088 | `03ed3e23ffd390be045f3ab9dd574f9e927df99d5e35ac71ad9e8a03f57a90b0` | generated_valid_legacy_document (Word 16) | legacy DOC |
| malguard-format-validation.xls | 26 112 | `995e58f80e059ef13a8b9c287634d93194644f7de7ef0af7d7208d95d194d0f9` | generated_valid_legacy_document (Excel 16) | legacy XLS |
| malguard-format-validation.ppt | 276 480 | `2953428e06bbc5c2ccbf0014598428ea3c11206fe50235299146be5cbf8a4de3` | generated_valid_legacy_document (PowerPoint 16) | legacy PPT |

Static checks on the generated outputs showed all three are genuine OLE/CFB
containers (magic `D0 CF 11 E0 A1 B1 1A E1` at offset 0), verified without
ever opening or executing them.

## 3. CFB and subtype detection (actual implementation)

Detection rules came from `malguard/core/file_type_detector.py::_confirm_legacy_office`
+ the single bounded CFB walker — verified results:

1. **Generated DOC → `legacy_office`, subtype `doc`** (evidence stream
   `WordDocument`; `analysis_mode=static_heuristic`; 5 streams).
2. **Generated XLS → `legacy_office`, subtype `xls`** (`Workbook` … 3 streams).
3. **Generated PPT → `legacy_office`, subtype `ppt`**
   (`PowerPoint Document`/`Current User` … 4 streams).
4. **Unknown CFB → refused** (`unknown-cfb.doc`, correct `SummaryInformation`
   only, named `.doc` → 422 "content is not an OLE compound file carrying a
   legacy Office document structure").
5. **Conflicting markers → `legacy_office` accepted** with the established
   internal `undetermined` + `subtype_conflict` behaviour; analysis completed
   with risk 0.0, inconclusive, no model.
6. **Non-CFB bytes named .doc/.xls/.ppt → refused** (plaintext masquerades).
7. **Empty and truncated inputs → refused safely**, server healthy.

## 4. Live browser workflow (`scripts/legacy_office_browser_acceptance.py`)

Real disposable headless Chrome over CDP, real login, real scratch server run
`2026-10-19T04:34:25+0300 → 04:35:11`, 21 screenshots:

- **L1 DOC / L2 XLS / L3 PPT (passed):** upload → progress → detail page.
  All three: detected `legacy_office`, `Format: LEGACY_OFFICE` rendered,
  risk 0.0 (no VBA in the samples — correct, zero findings), model `none`,
  inference refusal recorded in `ml_error`, `is_scored=true`,
  `presentation_issue` false, HTTP 200, no 500s.
- **N1–N7 rejections passed:** plaintext .doc/.xls/.ppt masquerades, empty
  .xls, truncated CFB, unknown CFB, unsupported extension — every case shows
  the upload screen error, **no analysis record created**, no scored result.
- **N5 conflicting CFB (passed):** accepted as `legacy_office`, honest static
  presentation, risk 0.0.
- **N6 real PDF renamed `.doc` (passed):** content signature decides; scored
  by the active production model → `pdf`, model `xgboost`, risk 19.5. The
  production path is intact and does not route legacy Office anywhere.
- **History:** 50 rows; all three generated names present; all rejected
  names absent; detail re-opened from history shows
  `Format: LEGACY_OFFICE | Verdict: Inconclusive | Model: none`.
- Sensitive-leak scan: **0 hits** server-wide across all 10 cases.
- Health after run: alive.

## 5. ML withholding verification

`InferenceService.predict` (the single documented inference path) was wrapped
by an in-test spy that records every call's `file_type`, `target_analyzer`
and outcome:

- For each generated legacy sample: **exactly one** `predict` call with
  `file_type='legacy_office'` and `target='universal'`, returning **refusal
  (scored=False)**; no model name; `ml_error` contains
  `was not trained on 'legacy_office' files; supported file types: pe, apk, pdf`.
- For every rejected control: **0 inference calls**.
- `document_type_candidate v0.1.0` and `document_malware_candidate v0.1.0`
  remain inactive and uninvoked (their unit suites re-passed, `is_active` asserted false).
- Positive proof of spy validity: the spy *did* observe real scoring in the
  same suite when the PDF content was analysed (model_name present, scored).
  An inconclusive verdict alone was never relied upon.

## 6. Findings and risk validation

For the harmless generated samples: zero static factors (no VBA names, no
`Obj*`/`MBD*` entries) — risk 0.0 / low / inconclusive — exactly what the
structure shows. The description-vs-evidence mapping and the "not a verdict"
rule are continuously covered for macro-bearing legacy fixtures by the
standing tests (`…legacy_office_analyzer.py::…_vba_…` asserts the single +12
contribution and the "not a verdict of malicious behaviour" wording). No risk
engine change was needed; none made.

## 7. PDF/APK/PE/OOXML regression

Focused batch re-run — **114 passed, 0 failed**:
legacy unit + workflow suites, supported-types contract, OOXML validation
(incl. real-sample cases), file-type validation, result-detail honesty,
compatibility matrix, inference service. Browser N6 additionally proved the
PDF production path live. Model artifacts unchanged
(`xgboost_v1.0.joblib` `a763c06f3bc03798…cf706e7fc58c7ab8`,
`xgboost_v1.0.json` `77ada6cbeb4d92f0…538a3a61f4780769`).

## 8. Focused tests

- `tests/integration/test_legacy_office_acceptance.py` — **12 tests**
  (3 full generated-workflow contracts with the inference spy; detail-page
  honesty; history re-open; 6 negative/spy zero-do-call cases; conflicting
  CFB). **12 passed, 0 failed.**
- Prior sprint's 27 legacy tests re-passed inside the regression batch.

## 9. Static-only safety

No document was opened in Word/Excel/PowerPoint after generation (Office was
launched only once, to *create* the harmless sources, and quit immediately);
no macro, embedded object or DDE trigger activated; nothing rendered; the
analyzer stayed purely in name-only directory parsing; analysis window and
all limits untouched.

## 10. Remaining limitations

- **Real-world corpus:** not available. All results come from locally
  generated valid legacy documents + synthetic controls. Generalization to
  external Office files and malware-classification accuracy are not
  established.
- **Legacy macro files:** the SaveAs path produces macro-free documents, so a
  real generated `.doc`/`.xls` with VBA was NOT TESTED; macros on legacy
  formats remain covered by synthetic fixture tests only.
- Word's scripted SaveAs initially stalled on a hidden modal (its own
  first-run behaviour); resolved before any analysis ran — noted for
  reproducibility.
- No performance/soak testing beyond the 10-case workflow sprint.

## 11. Recommended next step

Acquire a trusted benign legacy-Office corpus (user-provided, license-checked)
for a real-sample acceptance run; then implement bounded `vbaProject.bin`
stream analysis (module inventory, auto-open entry points) for legacy macros.
