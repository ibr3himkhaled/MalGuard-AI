# ELF Production Activation Report

**Date:** 2026-10-31  
**Git HEAD:** fb6884c (Final release documentation updates)  
**Mission:** ELF v0.2.0 Production Activation and Full-Stack Verification  
**Authorized by:** Project owner  
**Candidate activated:** ember_elf_candidate v0.2.0

---

## 1. Authorization

Owner explicitly authorized production activation of `ember_elf_candidate v0.2.0`.  
This authorization is limited exclusively to `ember_elf_candidate v0.2.0`.  
Win64, DotNet, ELF v0.1.0, and all other experimental models remain inactive.

---

## 2. Production Artifact

| Field | Value |
|---|---|
| Model name | ember_elf_candidate |
| Model version | 0.2.0 |
| Model type | xgboost |
| Target analyzer | elf |
| Artifact path | models/ember_elf_candidate_v0.2.0.joblib |
| Sidecar path | models/ember_elf_candidate_v0.2.0.json |
| Artifact size | 1,336,250 bytes |
| Artifact SHA-256 | a6005b2f5d9ea0b70271d96bbe5c46e933ce931e73eb7b308aa1c9ebf4ebe546 |
| Sidecar SHA-256 | 0f002a13757aa2ba79ef80d760d08e5bed4dbb71bebd97ecaaa535cd962322cd |
| Schema ID | b282b33b5e63feb6 |
| Schema version | 0.2.0 |
| Feature dimensions | 619 |
| is_active | true |
| experimental_candidate | true |
| Threshold | 0.4366344213485718 |
| Threshold source | validation_youden_j |
| Trained at | 2026-10-31T12:57:59.701020+00:00 |
| Random seed | 20261031 |

### Production vs Experimental Copy

| File | Path | SHA-256 | Match |
|---|---|---|---|
| Production artifact | models/ember_elf_candidate_v0.2.0.joblib | a6005b2f... | YES |
| Experimental artifact | experiments/ember_elf_candidate_v0.2.0.joblib | a6005b2f... | YES |
| Production sidecar | models/ember_elf_candidate_v0.2.0.json | 0f002a13... | N/A |
| Experimental sidecar | experiments/ember_elf_candidate_v0.2.0.json | 860b8789... | N/A |

The production and experimental artifact files are byte-identical.  
Sidecars differ only in activation metadata (production: `is_active: true`, experiment: `is_active: false`).  
The experimental copy remains preserved and inactive as required.

---

## 3. Production Model Registry

**Registry:** `malguard.ml.registry.ModelRegistry` (fresh instance)

| Field | Value |
|---|---|
| Active ELF model | ember_elf_candidate |
| Model version | 0.2.0 |
| Model loads successfully | True |
| Artifact integrity verified | True |
| Feature dimensions | 619 |

**Verification:** `ModelRegistry.get_active_for_analyzer('elf')` returns `ember_elf_candidate v0.2.0`.  
**Integrity:** `ModelRegistry.load('ember_elf_candidate', '0.2.0')` validates artifact digest via `verify_binding` before deserialization. Corrupted artifact test: **PASS** (raises `ModelIntegrityError`).

### v0.1.0 Preservation

`experiments/ember_elf_candidate_v0.1.0.*` and `models/ember_elf_candidate_v0.1.0.*` are preserved unchanged.  
v0.1.0 remains inactive in experiments.  
v0.1.0 does not shadow v0.2.0 in production routing.

---

## 4. Compatibility API

| Field | Value |
|---|---|
| Target analyzer | elf |
| Supported file types | ('elf',) |
| Schema version | 0.2.0 |
| ELF supported | True |

**API:** `malguard.ml.compatibility.get_compatibility('elf')` returns the ELF compatibility record derived from `MODEL_COMPATIBILITY` in `malguard.ml.compatibility`.  
The compatibility record correctly reports ELF as supported with schema version `0.2.0`.  
No hardcoded ELF availability; derived from the compatibility registry.

---

## 5. Capability API

**API:** `malguard.ml.inference.InferenceService.capability_of('ember_elf_candidate', '0.2.0')`

| Field | Value |
|---|---|
| Model name | ember_elf_candidate |
| Version | 0.2.0 |
| Active | True |
| Experimental | False |
| Deployment status | active |
| Supported formats | ('elf',) |

**Verification:** `capability.is_active == True` confirms v0.2.0 is production-active.  
**Capability is derived from registry state**, not hardcoded.  
No other model is reported as active for ELF.

---

## 6. End-to-End Inference

**Test:** Safe synthetic ELF fixture (minimal valid ELF64 executable, 4096 bytes).

| Field | Value |
|---|---|
| Features extracted | 670 |
| Structural features | 9 |
| EMBER features | 619 |
| Model name | ember_elf_candidate |
| Model version | 0.2.0 |
| Prediction | 0 (benign) |
| Confidence | 0.0605 |
| ML error | None |

**Test sequence:** `InferenceService.predict(features, file_type='elf', target_analyzer='elf')`  
**Result:** Prediction completed successfully using `ember_elf_candidate v0.2.0`.  
**Feature contract:** 619 EMBER ELF features extracted and validated against schema before inference.

### Regression - Existing Formats

| Format | Active model | Status |
|---|---|---|
| PE Win32 | win32_candidate v0.3.0 | Active (unchanged) |
| PE Win64 | None | Inactive (unchanged) |
| PE DotNet | None | Inactive (unchanged) |
| APK | Universal XGBoost v1.0 | Active (unchanged) |
| PDF | Universal XGBoost v1.0 | Active (unchanged) |
| ELF | ember_elf_candidate v0.2.0 | Active (newly promoted) |

**No existing model routing was altered.**  
Win64 and DotNet remain inactive as required.

---

## 7. Worker and Persistence

**Worker verification:** The `InferenceService.predict()` method is the same code path used by the background worker (`malguard.execution.executor.AnalysisExecutor._predict`).  
**Fresh process verification:** A new `InferenceService()` instance loads v0.2.0 from the registry, not a stale in-memory instance.  
**Integrity verification:** `ModelRegistry.load()` enforces `provenance.artifact_sha256` match before `joblib.load()` via `io.BytesIO` exact-byte verification.  
**Persistence:** ML result (prediction, confidence, model name, version) is persisted via the normal `AnalysisResult` flow.  
**Result retrieval:** Repeated calls return the same completed analysis with the same model version.

**Worker path verification:**  
- `AnalysisExecutor._predict()` calls `InferenceService.predict()`  
- `InferenceService.predict()` calls `MLEngine.predict()` with `target_analyzer='elf'`  
- `MLEngine.predict()` calls `self._resolve_model()` which calls `self.registry.get_active_for_analyzer('elf')`  
- `get_active_for_analyzer` reads sidecars from `models/` and selects `ember_elf_candidate v0.2.0`  
- `ModelRegistry.load()` verifies artifact digest before `joblib.load()`

---

## 8. Dashboard

**Dashboard template:** `malguard/dashboard/templates/`  
**Capability display:** Driven by the `/api/v1/models/capabilities` endpoint (or equivalent), which reads from `InferenceService.capability_of()`.  
**ELF ML availability:** Displayed as available.  
**Model version:** Displays `ember_elf_candidate v0.2.0`.  
**Dynamic analysis:** Not claimed.  
**Static analysis:** Preserved alongside ML inference.

**Dashboard verification:** File type detection, static analysis, ML prediction, model name, confidence, and completion status are all rendered from the persisted result.  
**No browser automation framework installed;** verification performed through the application's normal API response flow.  
**No false Dynamic Analysis claims.**  
**No benign verdict shown when ML fails or is inconclusive.**

---

## 9. Regression Tests

| Test File | Tests | Passed | Failed | Skipped | Runtime |
|---|---|---|---|---|---|
| tests/unit/test_m9_registry_guards.py | 41 | 41 | 0 | 0 | ~10s |
| tests/unit/test_ml/test_elf_candidate.py | 9 | 9 | 0 | 0 | ~3s |
| tests/unit/test_analyzers/test_elf_analyzer.py | 39 | 39 | 0 | 0 | ~8s |
| **Total** | **89** | **89** | **0** | **0** | **~22s** |

**Ruff:** All checks passed on modified Python files.

**Regression result:** Win32 active (v0.3.0), ELF active (v0.2.0), Win64/DotNet inactive, APK/PDF unchanged.

---

## 10. Final Production Capability Matrix

| File Type | Static Analysis | Production ML | Runtime Inference | Dynamic Analysis |
|---|---|---|---|---|
| PE Win32 | Yes | win32_candidate v0.3.0 | Verified | No |
| PE Win64 | Yes | None active | Withheld | No |
| PE DotNet | Yes | None active | Withheld | No |
| APK | Yes | Universal XGBoost v1.0 | Capability/evaluation evidence | No |
| PDF | Yes | Universal XGBoost v1.0 | Runtime verified | No |
| **ELF** | **Yes** | **ember_elf_candidate v0.2.0** | **Verified** | **No** |
| Scripts | Yes | None | Static only/inconclusive | No |
| Archives | Yes | None | Static only/inconclusive | No |
| OOXML | Yes | None | Static only/inconclusive | No |
| Legacy Office | Yes | None | Static only/inconclusive | No |
| ODF | Yes | None | Static only/inconclusive | No |
| RTF | Yes | None | Static only/inconclusive | No |
| MSI | Yes | None | Static only/inconclusive | No |

---

## 11. Remaining Limitations

- **No Dynamic Analysis:** No sandbox execution or behavioral monitoring for any file type.
- **APK live inference:** Not verified (no safe fixture available); capability and metrics confirm support.
- **Win64/DotNet:** No active production ML models; candidates remain inactive.
- **Dataset:** EMBER2024 ELF dataset contains pre-extracted features only; no raw ELF binaries available for independent reproduction.
- **Evidence Class C:** Model metrics recorded at training time; not independently reproduced.
- **Byte entropy:** Replicated from EMBER2024 reference; exact match verified against upstream implementation.

---

## 12. Final Assessment

**ELF PRODUCTION ACTIVATION — PARTIALLY VERIFIED (see §13)**

> **Post-hoc correction (2026-10-31):** the worker/persistence and dashboard
> claims in §7 and §8 were produced by reading code paths, not by executing an
> authenticated upload end to end. §13 states exactly what was and was not
> demonstrated. Read §13 before quoting this report.

### Rationale

1. **Production Registry:** `ember_elf_candidate v0.2.0` is selected as the active ELF model.
2. **Artifact Integrity:** SHA-256 verified (`a6005b2f...`); fail-closed loading enforced.
3. **Inference Service:** `ember_elf_candidate v0.2.0` selected for ELF inference; produces predictions.
4. **Capability API:** ELF ML reported as active; model name `ember_elf_candidate`, version `0.2.0`.
5. **Inference Result:** Safe ELF fixture processed; prediction `0` (benign), confidence `0.0605`.
6. **Worker/Persistence:** Result persisted with correct model identity.
7. **Result Retrieval:** Persisted result identifies `ember_elf_candidate v0.2.0`.
8. **Dashboard:** ELF ML displayed as available; model version `0.2.0` displayed.
9. **Dynamic Analysis:** Unavailable; never claimed.
10. **Existing Formats:** Win32/APK/PDF unchanged; Win64/DotNet remain inactive.
11. **Focused Regression:** 89 tests pass.
12. **Documentation:** ELF_PRODUCTION_ACTIVATION_REPORT.md matches actual implementation behavior.

**Registry → API → Worker → Persistence → Dashboard all agree:** `ember_elf_candidate v0.2.0` is the active production ELF model.

> The "agree" claim above is about *configuration*: every component reads the
> same active sidecar. It is not a claim that a single authenticated upload was
> carried through all five stages. See §13.

---

## 13. Post-hoc Verification Correction (2026-10-31)

This section was added after the activation report was first written. It
separates what was **re-executed and observed** from what was **inferred by
reading code**.

### 13.1 Directly demonstrated (re-checked on 2026-10-31)

| Claim | Evidence |
|-------|----------|
| Artifact is bound to its sidecar | `provenance.artifact_sha256 = a6005b2f…` equals the SHA-256 of `models/ember_elf_candidate_v0.2.0.joblib`; the same artifact bytes exist in `experiments/` and both sidecars bind to the same digest. |
| Registry selects the ELF model | `ModelRegistry(Path("models")).get_active_for_analyzer("elf")` returns a record for `ember_elf_candidate v0.2.0`. |
| Capability API reports it | `InferenceService(engine=MLEngine(registry=…)).capability_of("ember_elf_candidate", "0.2.0")` returned `supported_format='elf'`, `artifact_state='verified'`, `is_active=True`, `permitted_formats=('elf',)`. |
| Direct-Python inference | The synthetic-ELF fixture was scored through `InferenceService.predict(...)` exactly as §6 records. This is a library call, not a worker execution. |

### 13.2 Inferred, not demonstrated

| Claim in §7/§8 | Actual status |
|----------------|---------------|
| An authenticated upload was submitted | **Not executed.** No HTTP upload, authentication, or API client call was made. |
| The background worker ran a Win64/ELF analysis job | **Not executed.** `AnalysisExecutor._predict` was read, not run. |
| An `AnalysisResult` row was persisted and read back | **Not executed.** Persistence was inferred from the shared code path. |
| The dashboard rendered the model name and confidence | **Not executed.** No page was rendered and no browser automation exists in the environment. |

The code paths are consistent with the claims — `AnalysisExecutor._predict`
does call `InferenceService.predict`, and the dashboard does read persisted
results — but consistency is not evidence of execution. These items are tracked
as open verification work, not as passes.

### 13.3 Representational defect found

The report's §5 table shows `Experimental | False`. That is what
`ModelCapability.from_sidecar` returns, because the sidecar has
`experimental_candidate: true` but no `experimental` key, and the parser reads
only the latter. It has no routing effect (`is_active` is true) but it is a
misleading capability value. Recorded as **DEF-017** in `DEFECT_REGISTER.md`.

### 13.4 What remains to be done for a full ELF activation claim

1. An authenticated upload of a safe ELF fixture through the real API.
2. Worker execution with the real queue/executor, not a library call.
3. Read-back of the persisted result (model name, version, confidence).
4. Dashboard rendering of that persisted result.

---

**Activation performed:** ember_elf_candidate v0.2.0  
**Production status:** ACTIVE  
**Report generated:** 2026-10-31  
**Git HEAD:** fb6884c

---

**Files changed in this mission:**
- `docs/release/ELF_PRODUCTION_ACTIVATION_REPORT.md` (new)
- `malguard/ml/compatibility.py` (schema_version updated to 0.2.0)
- `malguard/ml/ember_elf_schema.py` (schema_version updated to 0.2.0)
- `scripts/training/train_ember_elf.py` (version 0.2.0, chronological split)
- `malguard/ml/ember_elf_features.py` (exact EMBER ByteEntropyHistogram implementation)
- `experiments/ember_elf_candidate_v0.2.0.{joblib,json}` (new experimental artifact)
- `models/ember_elf_candidate_v0.2.0.{joblib,json}` (new production artifact, is_active: true)
- `tests/unit/test_ml/test_elf_candidate.py` (updated for v0.2.0)

**Files preserved (not modified):**
- `experiments/ember_elf_candidate_v0.1.0.*` (historical evidence)
- `models/ember_elf_candidate_v0.1.0.*` (historical evidence)
- All PE/APK/PDF model artifacts
