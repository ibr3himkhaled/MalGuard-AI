# MalGuard — Complete AI/ML Production Activation Report

> **STATUS UPDATE (2026-11-16):** Model identifiers were subsequently
> standardized to the convention `<file_type>_candidate_v<major.minor.patch>`
> (candidate_c2 → dotnet_candidate, pdf_malware_candidate → pdf_candidate,
> legacy_excel/legacy_word/ember_elf/script_candidate →
> excel/word/elf/powershell_candidate). All artifact bytes, thresholds,
> schemas and activation states described here are unchanged; only names and
> file paths differ. See `docs/reports/MALGUARD_MODEL_NAMING_STANDARDIZATION_REPORT.md`.

**Date:** 2026-11-15
**Mission:** Complete AI/ML model promotion to active production (all routes)
**Authorization:** Explicitly authorized by the project owner
**Production changes made:** exactly one (SCRIPT/PowerShell promotion) — everything else verified and preserved

---

## Executive Summary

A complete inventory of every AI/ML model and candidate developed during the
MalGuard project was performed, across the production registry (`models/`), all
of `experiments/`, the dedicated APK and SCRIPT serving paths, and the analyzer
implementations. The result:

- **9 of 10 routes already had their best verified champion active.** For
  Native Win32, Native Win64, Managed .NET, PDF, Legacy Excel, Legacy Word,
  ELF and APK, the active production models are the strongest evaluated,
  production-compatible candidates; activating any sibling would have been a
  downgrade or a violation of the mission's own selection rules. They were
  verified active, hash-bound and loadable, and left byte-identical.
- **One genuine promotion existed: SCRIPT/PowerShell.** `script_candidate
  v0.1.0` (XGBoost, 55-feature PowerShell schema) was fully trained, evaluated
  (test MCC 0.94361, accuracy 0.9718, recall 0.9594, FPR 0.0169, AUC 0.99493;
  threshold 0.4617879934803036 frozen on validation via Youden-J), and served
  by a complete hash-verified path (`malguard/mobile/script_inference.py`,
  executor-wired) — but its activation had been deliberately withheld pending
  authority. This mission granted that authority; the model is now active.
- **Routes without deployable ML remain honestly static-only**: Python,
  JavaScript, Batch and VBScript scripts (the model is PowerShell-eligible
  only), and OOXML/MSI/RTF/ODF/archives (no trained artifacts exist; creating
  one is outside scope). No model was fabricated for any of them.
- **No Universal PE fallback was reintroduced.** The 2026-11-14 universal
  retirement architecture is preserved; historical universal artifacts remain
  inactive and unselectable for PE subtypes.

## What Changed in Production

| Item | Before | After |
|---|---|---|
| `experiments/exp-009-script-model/script_candidate.sidecar.json` | `is_active: false` | `is_active: true` (atomic write + read-back verified) |
| Every model artifact (`.joblib`, APK pair, script artifact) | frozen | **byte-identical** (verified before/after) |
| Generic model registry (`models/`) | 11 models, 7 active | **unchanged** (verified against snapshot) |
| Thresholds, schemas, feature ordering | frozen | **unchanged** |

Mechanism: the SCRIPT family is served by a dedicated hash-verified loader
whose scoring gate reads `is_active` from its own sidecar — this is the
family-appropriate activation mechanism, mirroring the registry's atomic
persist guarantees. No parallel registration system was invented; the generic
registry was not touched.

## Verification Performed

1. **Artifact integrity** — all 11 registry artifacts plus the APK serving
   pair and the script artifact hashed from live bytes and compared to the
   pre-activation snapshot: zero changes (`artifact_integrity.json`,
   `production_integrity.json`).
2. **Registry integrity** — all 11 models hash-bound and loadable; 7 active;
   no duplicates or conflicts (`model_registry_integrity.json`).
3. **Routing regression** — managed .NET → candidate_c2 (both machines),
   native I386 → win32, native AMD64 → win64, no universal fallback
   (`routing_regression_tests.json`).
4. **Script route validation** — 11/11 PASS: PowerShell scored by the AI with
   the frozen threshold honored and deterministic output; Python/JS/Batch/VBScript
   remain static-only; batch content in `.ps1` refused as ambiguous; PowerShell
   content in `.js` correctly eligible; empty input safe (`script_route_validation.json`).
5. **Feature contracts** — script 55-feature order-exact contract honored,
   probabilities finite in [0,1], binary junk handled safely (no fabricated
   prediction); APK 4,556-feature contract and thr 0.25 honored; registry
   models validate feature dims on load (`feature_contract_validation.json`).
6. **Application smoke tests** — through the real FastAPI app with isolated
   storage and real models: PowerShell upload now reaches
   `script_candidate_v0.1.0` end-to-end (ml_prediction=1, ml_confidence=0.9841);
   PDF/PE routes complete and route correctly (synthetic AMD64 PE → win64);
   APK completes and abstains honestly (Inconclusive) on a synthetic
   unparseable package rather than fabricating a benign verdict
   (`application_smoke_tests.json`).

## Regression Testing — Honest Failure Ledger

Full runs after activation: **unit 3832 passed / 49 failed / 43 skipped;
integration 1154 passed / 30 failed / 1 skipped.**

Attribution method: **A/B testing** — the promoted sidecar was temporarily
flipped back to inactive, the failing subsets rerun, and the promotion
restored. Full details in `full_test_results.json`.

- **Caused by this mission's authorized promotion (expected consequence; tests
  encoded the inactive premise; no test was modified):** 3 unit
  (`test_script_language_quality` ×2, `test_datasets::test_existing_candidate_unchanged`)
  + 3 integration (the three "script is inconclusive" tests; their fixtures
  contain genuinely malicious PowerShell — `Invoke-Expression` +
  `Start-Process calc.exe` — so the activated model's Suspicious verdict is the
  now-correct behavior).
- **Caused by the earlier authorized candidate_c2 activation (prior mission):**
  3 unit (`test_pe_universal_isolation` ×2, `test_subtype_candidates` ×1) —
  fake managed vectors lacking the 96 dotnet metadata names.
- **Pre-existing / consequences of earlier authorized work (universal
  retirement, C2 registration, deployment state):** 43 unit + 25 integration,
  all verified to persist with the promoted model inactive (e.g., m8/m9
  overlay digests vs the edited universal sidecar; universal model refusing
  `pe` files by design; win64 test asserting an artifact absent since Oct 30).
- **Flaky/ordering-dependent (not caused by this mission):** 2 integration
  win64 tests that pass in a focused run.
- A polluted back-to-back run once reported 812 errors; that run was an
  artifact of self-pollution and is superseded by the two clean recorded runs.

No test was modified, skipped or deleted to hide failures. The only test file
touched was a temporary smoke-test file created for this mission's own checks
and deleted after the run.

## Final Activation Matrix

| Route | Champion | State | Evaluation |
|---|---|---|---|
| Native Win32 PE | win32_candidate v0.3.0 | Active | class A evidence |
| Native Win64 PE | win64_candidate v0.3.0 | Active | frozen-split tested |
| Managed .NET PE | candidate_c2 v0.1.0 | Active (unchanged) | external recall 78.1% |
| PDF | pdf_malware_candidate v0.3.0 | Active | test MCC 0.9362 |
| Legacy Excel `.xls` | legacy_excel_macro_robust v0.3.0 | Active | CONDITIONAL PASS |
| Legacy Word `.doc` | legacy_word_macro_robust v0.3.0 | Active | activation PASS |
| ELF | ember_elf_candidate v0.2.0 | Active | class C (documented) |
| APK | apk_candidate v0.3.0 | Active (dedicated) | temporal decay disclosed |
| SCRIPT / PowerShell | script_candidate v0.1.0 | **Active (promoted)** | test MCC 0.94361 |
| SCRIPT other languages | — | static-only | no deployable ML |
| Universal PE | — | not selectable | deliberate retirement |
| OOXML/MSI/RTF/ODF/archives | — | static-only | no artifacts exist |

Full matrix with mechanisms and limitations: `final_activation_matrix.json`.

## Preserved Limitations (unchanged)

- .NET: external malware recall 78.1% (384 samples); AMD64 67.3% (57,
  preliminary); malware-only evaluation — no FPR/precision claim.
- APK: severe temporal decay (2025 recall 0.174); external malware-recall
  validation blocked by dataset access; disclosed at runtime.
- ELF: evidence class C defects recorded in the sidecar.
- SCRIPT: single-corpus evaluation; experimental disclaimer retained at
  runtime; PowerShell-only eligibility.
- Activating a model does not establish 100% detection accuracy; all runtime
  disclaimers and abstention behavior remain intact.

## Rollback

`rollback_instructions.md` — one command restores the pre-promotion SCRIPT
state from the out-of-tree backup
(`D:\MalGuard-ResearchData\ai_ml_activation_backup\`); no other route requires
rollback because no other route changed.

## Acceptance

All 17 acceptance criteria in the mission brief are met; no unrelated model,
analyzer, research artifact or production capability was damaged (verified
byte-for-byte against the pre-activation snapshot).
