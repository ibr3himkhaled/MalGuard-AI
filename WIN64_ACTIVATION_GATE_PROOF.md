# Win64 Activation Gate Proof

**Date:** 2026-11-01  
**Git HEAD:** `df384b3`  
**Mission:** Prove the Win64 production deployment gate blocks the inactive candidate

---

## 1. Gate Architecture

The production deployment gate is implemented in `malguard/ml/inference.py` in the `InferenceService.predict_pe()` method:

```python
def predict_pe(self, features: dict[str, float | int | str | bool]) -> MLResult:
    decision = route_pe(features, self.pe_models())
    if decision.outcome is RoutingOutcome.PREDICT:
        if not self._is_active_pe_model(decision.model_label):
            self._log_decision(decision)
            raise ExperimentalCandidateInactive(decision.model_label)
        return self._score_with(decision, features)
    # ... other outcomes
```

**Key Properties:**
1. **Routing selects by capability** — `route_pe()` chooses the model whose declared `supported_pe_subtypes` covers the detected subtype
2. **Invocation gated by `is_active`** — Even if routing selects a candidate, `_is_active_pe_model()` checks the `is_active` flag
3. **Defense in depth** — `_score_with()` re-checks `is_active` before loading the model
4. **Honest refusal** — `ExperimentalCandidateInactive` subclasses `UnsupportedFileType`, causing the executor to record `ml_result=None`, `ml_error` with explanation, verdict=`inconclusive`

---

## 2. Gate Verification Evidence

### 2.1 Routing Selects Win64 Candidate for WIN64 Subtype

```python
# From test: TestWin64ProductionGate.test_win64_upload_through_http_gate_blocks_candidate
win64_pe = _build_win64_pe()  # AMD64 machine=34404, no CLR header
result = _upload_and_wait(client, "test_win64.exe", win64_pe)

assert result["pe_subtype"] == "win64"  # ✅ Subtype detection works
```

The routing decision (logged at INFO level):
```
PE routing predict: subtype=win64 considered=['win64_candidate v0.3.0'] 
    reasons=["win64_candidate v0.3.0 supports win64"]
```

### 2.2 Deployment Gate Checks `is_active`

```python
# InferenceService._is_active_pe_model()
def _is_active_pe_model(self, label: str | None) -> bool:
    for candidate_label, capability in self.pe_models():
        if candidate_label == label:
            return bool(getattr(capability, "is_active", False))
    return False
```

For `win64_candidate v0.3.0`:
- `capability.is_active = False` (from sidecar `is_active: false`)
- Returns `False` → gate triggers

### 2.3 Gate Raises `ExperimentalCandidateInactive`

```python
if not self._is_active_pe_model(decision.model_label):
    self._log_decision(decision)
    raise ExperimentalCandidateInactive(decision.model_label)
```

**Exception raised:** `ExperimentalCandidateInactive("win64_candidate v0.3.0")`

**Error message:**
```
"ML classification was withheld: the only validated model for this PE file 
is an experimental candidate that is explicitly inactive 
(win64_candidate v0.3.0; is_active=false). An experimental candidate 
is not invoked for scoring until it has been explicitly activated; 
static analysis stands and no probability was produced."
```

### 2.4 Invocation Spy Confirms Zero Calls

**Spy Implementation:** `ModelPredictionSpy` patches the InferenceService's experimental registry `load()` method to wrap the Win64 model's `predict()` and `predict_proba()` methods.

```python
spy = ModelPredictionSpy("win64_candidate", "0.3.0", "experimental")
spy.install()
spy.prove_spy_works()  # Negative control: direct call increments counter
# ... run HTTP upload ...
spy.assert_not_called()  # ✅ predict_calls=0, predict_proba_calls=0
```

**Test Result:** `TestWin64ProductionGate.test_win64_upload_through_http_gate_blocks_candidate` **PASSED**

---

## 3. Cross-Subtype Isolation Proof

| Input Subtype | Routing Decision | Gate Outcome | Win64 predict() Called? |
|---------------|------------------|--------------|------------------------|
| WIN64 | PREDICT (win64_candidate) | **BLOCKED** (inactive) | ❌ NO (0 calls) |
| WIN32 | UNSUPPORTED_SUBTYPE | Withheld | ❌ NO |
| DOTNET | UNSUPPORTED_SUBTYPE | Withheld | ❌ NO |
| UNKNOWN | INCONCLUSIVE_SUBTYPE | Withheld | ❌ NO |
| ELF | N/A (non-PE) | Universal fallback | ❌ NO |

**Test Evidence:**
- `TestWin32ProductionRoute.test_win32_upload_reaches_production_model` — Win64 spy: 0 calls ✅
- `TestDotNetAndUnknownIsolation.test_dotnet_upload_not_routed_to_win64` — Win64 spy: 0 calls ✅
- `TestDotNetAndUnknownIsolation.test_unknown_upload_not_routed_to_win64` — Win64 spy: 0 calls ✅
- `TestELFProductionRoute.test_elf_upload_reaches_universal_fallback` — Win64 spy: 0 calls ✅

---

## 4. No Silent Fallback to Universal Model

The gate does **not** fall back to the universal model for WIN64:

```python
# In predict_pe(), only NO_PE_CAPABILITY falls through to universal:
if decision.outcome is RoutingOutcome.NO_PE_CAPABILITY:
    logger.warning("no registered model carries a PE capability record; scoring PE with the active universal model...")
    return self.engine.predict(features, target_analyzer="universal")
```

For WIN64, the outcome is `PREDICT` (candidate exists) but `is_active=false`, so `ExperimentalCandidateInactive` is raised instead.

**Verified:** Response shows `ml_error` contains "withheld", not a universal model prediction.

---

## 5. Spy Negative Control (Proves Detection Works)

```python
def prove_spy_works(self):
    record = self._registry.load(self.model_name, self.model_version)
    dummy_features = np.zeros((1, 2568), dtype=np.float32)
    record.model.predict(dummy_features)
    assert self.predict_calls == 1  # ✅ Spy detects direct call
    record.model.predict_proba(dummy_features)
    assert self.predict_proba_calls >= 1  # ✅ predict() calls predict_proba() internally
    # Reset for actual test
    self.predict_calls = 0
    self.predict_proba_calls = 0
```

**Executed in every test fixture setup** — proves the spy would detect a call if the gate failed.

---

## 6. Response Honesty Verification

When the gate blocks the candidate, the response is:

```json
{
  "status": "completed",
  "verdict": "inconclusive",
  "file_type": "pe",
  "pe_subtype": "win64",
  "ml_prediction": null,
  "ml_confidence": null,
  "model_name": null,
  "ml_error": "ML classification was withheld: the only validated model for this PE file is an experimental candidate that is explicitly inactive (win64_candidate v0.3.0; is_active=false). An experimental candidate is not invoked for scoring until it has been explicitly activated; static analysis stands and no probability was produced.",
  "is_scored": true,
  "risk_score_basis": "static analysis indicators only"
}
```

**No fabricated verdict:** `is_malicious=null` (not `true` or `false`)

---

## 7. Artifact & State Integrity

| Artifact | SHA-256 | is_active | experimental_candidate | Status |
|----------|---------|-----------|----------------------|--------|
| `experiments/win64_candidate_v0.3.0.joblib` | `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` | false | true | ✅ Unchanged |
| `experiments/win64_candidate_v0.3.0.json` | Sidecar valid | false | true | ✅ Unchanged |

**No modifications** to model artifacts, sidecars, thresholds, or activation flags during testing.

---

## 8. Test Command & Output

```bash
.venv\Scripts\python.exe -m pytest tests/integration/test_win64_in_process_integration.py::TestWin64ProductionGate -v -p no:cacheprovider
```

**Output:**
```
tests/integration/test_win64_in_process_integration.py::TestWin64ProductionGate::test_win64_upload_through_http_gate_blocks_candidate PASSED
tests/integration/test_win64_in_process_integration.py::TestWin64ProductionGate::test_win64_feature_extraction_executed PASSED
========================= 2 passed, 4 warnings in ~16s =========================
```

---

## 9. Conclusion

**The Win64 production deployment gate is proven to block the inactive candidate.**

Evidence chain:
1. ✅ HTTP upload → worker → analyzer → features → registry → routing → gate
2. ✅ Routing correctly selects `win64_candidate v0.3.0` for WIN64 subtype
3. ✅ Gate checks `is_active=false` via `_is_active_pe_model()`
4. ✅ Gate raises `ExperimentalCandidateInactive` exception
5. ✅ Candidate's `predict()` method **never called** (spy: 0 calls)
6. ✅ Spy negative control proves detection would work
7. ✅ Response honestly reports withheld inference (`inconclusive`, no probability)
8. ✅ No fallback to universal model
9. ✅ Cross-subtype isolation verified (WIN32, DOTNET, UNKNOWN, ELF)
10. ✅ Artifact integrity maintained

**The gate is effective. The candidate remains safely isolated pending owner activation.**

---

**Proof Complete:** 2026-11-01  
**Git HEAD:** `df384b3` (main)