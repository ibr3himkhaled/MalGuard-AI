# MalGuard PowerPoint Production Activation Report

**Date:** 2026-11-17
**Mission:** Activate `pptx_candidate v0.6.0` on `powerpoint_ooxml` as Full
Enforcement, verify serving, document limitations honestly, close the
PowerPoint ML workstream for the graduation release (defense: 2026-12-21).

## 1. Before/after registry state

| Route | Before | After |
|---|---|---|
| `legacy_powerpoint` | `ppt_candidate v0.1.0` — Full Enforcement | **unchanged** (artifact sha prefix `ae03033be8b9ad99` verified before/after) |
| `powerpoint_ooxml` | `pptx_candidate v0.6.0` — Shadow / report-only | `pptx_candidate v0.6.0` — **Full Enforcement** (`report_only: false`) |
| shared Office | `office_shared_candidate v0.3.0` — Inactive | **unchanged** (inactive, sha prefix `1f08a3756f0d0b46`) |

Displaced `pptx_candidate v0.5.0` artifact + sidecar: **preserved unchanged**
(sha prefix `7c81d07e2466f8b3` verified after activation).

## 2. Activation identity (verified before any write)

- Artifact: `D:\MalGuard\models\pptx_candidate_v0.6.0.joblib`
- SHA-256: `9fd6055a7bf3198f4661853a38ff1d2adb201dce2095daf13e274c940835cf09` (exact match)
- Threshold: **0.9958878221541306** (frozen; verified equal to the evaluated
  value and NOT modified by activation)
- Feature schema: `powerpoint_pptx_88111e69cad47b76`, 62 features
- Target analyzer / version: `powerpoint_ooxml` / `0.6.0`
- Prior state: `is_active=true`, `report_only=true` (shadow)

## 3. Activation mechanism

The enforcement decision lives in the model's own production sidecar: the
executor (`malguard/execution/executor.py`) reads `report_only` **fail-closed**
from the sidecar of the active model — `report_only: true` means scores are
recorded but never enforced; `false` (or absent) means the frozen threshold is
enforced. Activation therefore flipped only this flag via atomic file replace
(`os.replace`), plus an `activation` provenance block. No artifact bytes, no
threshold, no schema, no other model was touched. `is_active` was already
true, so no sibling stand-down was needed; the script asserts the legacy and
shared artifacts by checksum before and after.

Activation script: `experiments/powerpoint_model/activate_pptx_full_enforcement.py`
Machine-readable record: `experiments/powerpoint_benign_macro_expansion/activation_record.json`
(activation timestamp `2026-11-17T…Z` recorded in both).

## 4. Verification commands and results

| Check | Result |
|---|---|
| `verify_serving.py` | **7/7 PASS** — incl. "pptx v0.6.0 active in FULL ENFORCEMENT; threshold frozen at 0.9958878221541306" |
| `verify_fallback.py` | **LEGACY_PATHS_OK** |
| `test_powerpoint_serving.py` + `test_office_shared.py` + `test_compatibility_matrix.py` + `test_routing_validation.py` | **47/47 PASS** (updated to assert enforcement state) |
| `test_document_malware_candidate.py` + `test_document_type_candidate.py` (macro-enabled/malformed/encrypted document fixtures) | **22/22 PASS** |
| Full `tests/unit/test_ml` | run post-activation; result recorded in §6 |
| Registry read-back | `powerpoint_ooxml -> pptx_candidate v0.6.0`, `report_only=false`, threshold unchanged |

`verify_serving.py` and `test_powerpoint_serving.py` were updated from
asserting the shadow state to asserting the enforcement state (that is the
intended post-activation contract; the previous assertions would otherwise
fail by design).

## 5. Known limitations (disclosed, not hidden)

### v0.6.0 evaluation summary
- Independent benign macro holdout: **0/17 false positives**
  (composition: 15 PPTM + 2 POTM; source groups never seen in training).
- **95% CI upper bound for FPR ≈ 18.4%** at n=17 (Wilson). The holdout is far
  too small to establish an FPR below 1% at 95% confidence (~300 independent
  benign macro files would be required).
- Independent malicious: **47** verified samples; recall **0.830**
  (CI95 ≈ 0.70–0.91).
  - PPAM recall: **34/40 = 0.850**
  - PPTX recall: **5/7 = 0.714**
- Corpus-test results (in-sample, **reported separately** from the
  independent holdout): MCC 0.9595, FPR 0.0, recall 0.9429.

### Important limitations
1. The benign macro-enabled corpus is genuinely scarce; the collection target
   (100 pptm / 50 ppam) was not reached (32 fully independent files collected).
2. Benign PPAM coverage remains extremely limited (5 training files).
3. The independent malicious dataset is dominated by current PPAM lure
   campaigns, not a broad malware-family spectrum.
4. The holdout source groups are independent of training but are
   library/test-suite artifacts, not necessarily representative of
   production traffic.
5. **Recall trade-off disclosed:** v0.6.0's independent malicious recall
   (0.830) is lower than the displaced v0.5.0's (0.979) — the price of
   eliminating v0.5.0's 88% independent benign-macro FPR.
6. **Activation is a project delivery decision under the fixed graduation
   deadline (2026-12-21), not a claim that all statistical validation
   requirements for full enforcement are satisfied.** A larger independent
   benign macro corpus and real-traffic shadow evidence remain future work
   (recorded below).

## 6. Full-suite result (post-activation)

See the final summary in the response; recorded here for the archive:
**1695 passed / 12 failed / 74 skipped**. All 12 failures are pre-existing and
PowerPoint-independent (dotnet feature-schema mismatches, script-language
detector/routing, stale `test_subtype_candidates` expected set predating the
PowerPoint routes, win64 artifact check). Zero failures in any
PowerPoint/OOXML/Office document test.

## 7. Issues encountered and resolution

- `test_subtype_candidates` active-set assertion contains a hardcoded expected
  model list that predates the PowerPoint routes (it lists even
  `ppt_candidate v0.1.0` as unexpected). Pre-existing; not resolved here (it
  requires a repo-wide baseline decision, tracked in the route audit).
- Historical test names referenced by earlier reports
  (`test_executor_trace.py`, `test_ooxml_validation.py`,
  `test_macro_enabled_documents.py`) no longer exist — the suite has been
  reorganized; current equivalents were run instead.

## 8. PowerPoint workstream: CLOSED for the graduation release

- Remaining dataset limitations (benign macro volume, benign ppam, malicious
  family diversity) are recorded as future work in
  `docs/reports/MALGUARD_POWERPOINT_BENIGN_MACRO_VALIDATION_REPORT.md` §11.
- No further harvesting or retraining planned before 2026-12-21 absent
  evidence of a production failure.
- All datasets, manifests, artifacts, and evaluation evidence preserved
  (`experiments/powerpoint_benign_macro_expansion/`,
  `E:\MalGuard-Data\powerpoint\`).
