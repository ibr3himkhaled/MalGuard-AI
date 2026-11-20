# MalGuard PE/.NET Routing Fix Report (P1)

**Date:** 2026-11-17 · **Scope:** P1 only · Deadline 2026-12-21

## 1. Root cause

The reported "double-activation conflict" was **not** a routing conflict.
Investigation established:

1. **Both `pe`-target models being active is the intended architecture.**
   `win32_candidate v0.3.0` declares `supported_pe_subtypes: ["win32"]`;
   `dotnet_candidate v0.1.0` declares `["dotnet"]`. The inference service
   (`InferenceService.predict_pe` → `route_pe`) routes by the *detected
   subtype* against these capability records, so the two models are mutually
   exclusive by construction: native Win32 → Win32 model, managed .NET →
   .NET model, and each capability record refuses the other's subtype.
   Live probes confirmed: a native-vector PE routes `PREDICT` to
   `win32_candidate v0.3.0`, and the win64/dotnet/unknown subtypes each
   resolve to their own model or refuse.

2. **The genuine defect was a stale expectation + an unclear refusal.**
   The 2026-11-13 PE-separation baseline recorded `dotnet_candidate` as an
   *inactive* experimental candidate: a managed .NET upload was refused with
   `ExperimentalCandidateInactive`, and `test_pe_universal_isolation`
   encoded that. The candidate-C activation sprint (2026-11-14/15, external
   recall 0.781, CI95 0.737–0.822) then activated it. After activation:
   - **Real managed .NET files work end-to-end** (verified with a real
     benign .NET assembly from the candidate-C research set: the analyzer's
     fail-closed Layer-5 extraction emitted the 469-key hybrid vector, the
     router selected `dotnet_candidate v0.1.0`, and it scored benign
     0.0151 with the frozen post-hoc threshold 0.055296 applied).
   - **Files whose hybrid extraction fails** (e.g. a malformed/stub
     "managed" file whose CLR metadata cannot be parsed) had the hybrid
     block correctly withheld, but the *remaining generic vector* then hit
     the engine's schema check, raising a raw `FeatureSchemaMismatch`
     (fail-safe: caught as `withheld` → static analysis stands, no verdict).
     Safe, but the message did not carry the routing context, and the tests
     demanded the pre-activation error type.

## 2. Routing behavior

| Input | Before | After |
|---|---|---|
| Native Win32 PE | `win32_candidate v0.3.0` | unchanged |
| Native Win64 PE | `win64_candidate v0.3.0` | unchanged |
| Managed .NET, extractable metadata | `dotnet_candidate v0.1.0` scored (469-vector) | unchanged |
| Managed .NET, extraction withheld | `FeatureSchemaMismatch` deep in the engine, no routing context | **Same typed refusal, raised at the routing layer with the routing reason attached, before any model call** |
| Ambiguous/malformed PE (no machine+CLR signal) | `PESubtypeIndeterminate` | unchanged |
| Native PE without CLR header | `win32`/`win64` by machine code | unchanged (ARMNT-class machine codes intentionally classified 32-bit; documented) |

## 3. Changes

**Code (1 file, minimal):** `malguard/ml/inference.py` —
`InferenceService._score_with` now runs `engine.check_compatibility(...)`
**before** `engine.predict(...)` and, if incompatible, raises the same
`FeatureSchemaMismatch` type with the routing context prepended
("PE routing selected … for subtype '…', but the extracted feature vector
does not satisfy that model's schema contract"). Refusal semantics are
unchanged (executor maps it to `withheld`; static analysis stands); the
estimator is now provably never invoked with an incompatible vector.

No routing subsystem was introduced; dispatch eligibility and the
feature-extractor selection (PE analyzer Layers 2/4/5) were already correct
and remain byte-for-byte unchanged.

**Tests:**
- `tests/unit/test_ml/test_pe_universal_isolation.py` — the two stale
  expectations updated to the post-activation contract with documented
  rationale; the universal-isolation assertions are *strengthened* (a new
  `MLEngine.predict` spy proves the estimator runs only for Win32/Win64).
- `tests/unit/test_ml/test_pe_dotnet_routing.py` — **new** focused suite,
  11 tests covering all 12 mission scenarios (see §5).

## 4. Artifact checksums (before == after, byte-identical)

| Model | SHA-256 (prefix) |
|---|---|
| `win32_candidate v0.3.0` | `2b7faaf7e906d0d9…` |
| `win64_candidate v0.3.0` | `8d9e49f03a5e3c8c…` |
| `dotnet_candidate v0.1.0` | `6c1f6f39b9a4888a…` |
| `ppt_candidate v0.1.0` | `ae03033be8b9ad99…` |
| `pptx_candidate v0.6.0` | `9fd6055a7bf3198f…` |
| `office_shared_candidate v0.3.0` | `1f08a3756f0d0b46…` |

Full digests: `experiments/pe_dotnet_routing_fix/artifact_hashes_before.json`
and `…_after.json` — **no artifact bytes changed**. No thresholds,
schemas, versions, activations, or renames were touched. PowerPoint remains
in Full Enforcement (`pptx_candidate v0.6.0`, serving verification 7/7 PASS,
fallback LEGACY_PATHS_OK).

## 5. Focused test results

`test_pe_universal_isolation.py` (13) + `test_pe_dotnet_routing.py` (11):
**24/24 PASS.** Scenario coverage:

1. Valid native Win32 PE → `win32_candidate` ✅
2. Valid native Win64 PE → `win64_candidate` ✅
3. Real managed .NET → `dotnet_candidate`, 469-hybrid keys present, frozen threshold ✅ (skipif research volume absent)
4. Managed .NET with unextractable metadata → refused before the estimator, routing reason in message ✅
5. Native PE without CLR header → never reaches the .NET model ✅
6. Ambiguous/malformed PE → `PESubtypeIndeterminate` ✅
7. Unsupported architecture (machine 392) → indeterminate refusal ✅
8. Hybrid schema exactly 469 features, contract order ✅
9. Incorrect .NET feature count → `FeatureSchemaMismatch` before inference ✅
10. Win32/Win64 candidates refuse the dotnet-detected vector ✅
11. Dotnet candidate refuses generic native vectors ✅
12. .NET extraction failure → typed refusal, estimator never invoked (predict-spy) ✅

## 6. Full-suite result

**1708 passed / 10 failed / 74 skipped** (725 s), compared by name against the
12-failure audit baseline:

- **Fixed by P1 (2):** `test_pe_universal_isolation::TestUniversalIsolation::test_no_pe_route_reaches_a_universal_target_analyzer` and `::TestBaselineParity::test_dotnet_gate_unchanged` — both now pass with the corrected post-activation expectations.
- **Unchanged pre-existing (10):** script-language detector/routing ×5, stale `test_subtype_candidates` expected set ×1, stale `test_win64_candidate` expectation ×1, `test_pe_sprint3` (historical no-capability expectation vs the current multi-subtype registry state), `test_pe_sprint5` (checks `win32_candidate v0.1.0`'s legacy `target_analyzer='universal'` sidecar), `test_pdf_malware_schema` (report/JSON bookkeeping). None of the ten exercises the P1 change path; all are P2 (stale-baseline) material.
- **Newly introduced: 0.** Passed count rose 1695 → 1708 (+13 = the 2 fixed + the 11 new focused routing tests).

## 7. Remaining limitations / blockers

1. `dotnet_candidate v0.1.0` and `win32_candidate v0.3.0` are both active on
   `target=pe` **by design**; the registry's `get_active_for_analyzer("pe")`
   returns one of them (currently dotnet) — consumers that use the
   analyzer-level active lookup rather than subtype routing (e.g. the stale
   `test_subtype_candidates` expected set) see this and must use the
   subtype-aware path. Tracked as P2 (stale test baselines).
2. The managed-.NET research fixtures live outside the repository
   (`D:\MalGuard-ResearchData\…`); the end-to-end scoring test skips when
   the volume is not mounted.
3. The 1024-byte PE stubs in the PE-separation baseline are synthetic; they
   exercise the fail-closed paths but are not production-representative
   binaries (the real-file scenario covers that).

## 8. Completion criteria check

1. Native Win32 → correct model ✅ 2. Native Win64 → correct model ✅
3. Managed .NET → dedicated pipeline (real file scored) ✅
4. .NET model receives its exact schema (469 hybrid keys; 492-key superset
   accepted; contract order enforced) ✅
5. Incompatible vectors rejected before inference ✅
6. Fallback functional (LEGACY_PATHS_OK, withheld → static) ✅
7. No regressions (artifact bytes identical; serving 7/7) ✅
8. Results documented ✅ — **P1 is genuinely complete.**
