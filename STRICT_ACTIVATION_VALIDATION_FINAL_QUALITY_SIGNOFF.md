# Strict Activation Validation — Final Quality Sign-Off

**Date:** 2026-11-01
**HEAD:** `df384b3` (`main`)
**Scope:** independent reproduction of the strict-activation test evidence, node-ID reconciliation,
Ruff coverage over the complete relevant file set, artifact/sidecar integrity, and final Git inventory.
**Nature of the task:** verification and evidence reconciliation only. No activation change, no model
change, no retraining, no threshold change, no commit, no push.

## Claim labels used in this report

| Label | Meaning |
|---|---|
| **Directly verified** | Read or executed during this task; the exact command and result are recorded here. |
| **Reproduced** | A test/lint command was executed during this task and its summary was captured. |
| **Verified from source** | The claim is established by reading the file at the recorded line numbers. |
| **Historical report** | A figure that appears only in earlier documents and was not re-derived here. |
| **Not tested** | No execution or inspection covers the claim. |
| **Undetermined** | Execution or inspection was attempted but does not settle the claim. |

---

## 1. Initial Git state

**Directly verified** at the start of this task:

| Item | Value |
|---|---|
| Branch | `main` |
| HEAD | `df384b3` — "DEF-015: Documentation updates for Win64 runtime feature extraction" |
| Staged files (`git diff --cached --name-only`) | none (0) |
| Modified tracked files (`git diff --name-only`) | 10, listed in §17 |
| Untracked files | present, listed in §17 (working tree not clean) |

Previous reports in this chain stated "nine modified tracked files". **Directly verified: the count is
ten**, `malguard/ml/registry/model_registry.py` being the file omitted from that earlier count.
No staging, commit, reset, clean, rebase, or push was performed at any point.

---

## 2. Strict activation test collection

**Reproduced.** Command:

```powershell
.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_strict_activation_boolean.py --collect-only -q -p no:cacheprovider
```

**Result: 71 collected node IDs** (machine-counted by filtering collected lines containing `::`).
No skips, no conditional collection, no module-level (non-class) tests, no duplicate node IDs.

**Reproduced.** Execution:

```powershell
.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_strict_activation_boolean.py -q -p no:cacheprovider
```

| Metric | Value |
|---|---:|
| Collected | 71 |
| Passed | 71 |
| Failed | 0 |
| Skipped | 0 |
| Errors | 0 |
| Warnings | 73 (deprecation warnings from third-party packages) |
| Duration | 21.41 s |

**Directly verified — source inventory:** the file defines 6 test classes and 36 distinct test
methods. Parameterization expands 36 methods into 71 collected cases.

### 2.1 Collected cases grouped by test class

| Test class | Distinct methods | Collected node IDs | Source of expansion |
|---|---:|---:|---|
| `TestStrictActivationBooleanParser` | 13 | 26 | `test_string_values_rejected` (8), `test_integer_values_rejected` (4), `test_float_values_rejected` (4) |
| `TestModelCapabilityStrictActivation` | 9 | 20 | `test_invalid_types_raise_error` (12) |
| `TestModelRegistryStrictActivation` | 8 | 19 | `test_invalid_types_rejected` (12) |
| `TestInvalidMetadataNeverReachesPrediction` | 3 | 3 | none |
| `TestRegistryInvalidMetadataNeverReachesPrediction` | 2 | 2 | none |
| `TestSpyNegativeControl` | 1 | 1 | none |
| **Total** | **36** | **71** | +35 parameterized cases |

### 2.2 Actual collected node IDs (complete)

```text
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_valid_true
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_valid_false
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_missing_field_defaults_to_false
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_explicit_null_raises_error
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_string_values_rejected[true]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_string_values_rejected[false]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_string_values_rejected[True]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_string_values_rejected[False]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_string_values_rejected[1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_string_values_rejected[0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_string_values_rejected[true ]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_string_values_rejected[ false]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_integer_values_rejected[1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_integer_values_rejected[0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_integer_values_rejected[2]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_integer_values_rejected[-1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_float_values_rejected[1.0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_float_values_rejected[0.0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_float_values_rejected[1.5]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_float_values_rejected[-1.0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_empty_list_rejected
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_empty_dict_rejected
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_bool_int_edge_cases
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_empty_list_falsey
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_empty_dict_falsey
tests/unit/test_ml/test_strict_activation_boolean.py::TestStrictActivationBooleanParser::test_exception_message_contains_field_and_type
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_valid_active_sidecar
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_valid_inactive_sidecar
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_missing_is_active_defaults_inactive
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_explicit_null_raises_error
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[true0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[false0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[1_0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[0_0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[1_1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[0_1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[1.0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[0.0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[invalid_value8]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[invalid_value9]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[true1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_invalid_types_raise_error[false1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_valid_active_capability_serialization
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_valid_inactive_capability_serialization
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_experimental_independent_of_activation
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelCapabilityStrictActivation::test_experimental_candidate_independent
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_valid_active_model
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_valid_inactive_model
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_missing_is_active_defaults_inactive
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_explicit_null_rejected
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[true0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[false0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[1_0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[0_0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[1_1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[0_1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[1.0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[0.0]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[invalid_value8]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[invalid_value9]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[true1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_invalid_types_rejected[false1]
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_missing_sidecar_returns_false
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_malformed_json_returns_false
tests/unit/test_ml/test_strict_activation_boolean.py::TestModelRegistryStrictActivation::test_missing_sidecar_file_returns_false
tests/unit/test_ml/test_strict_activation_boolean.py::TestInvalidMetadataNeverReachesPrediction::test_invalid_activation_never_reaches_prediction
tests/unit/test_ml/test_strict_activation_boolean.py::TestInvalidMetadataNeverReachesPrediction::test_registry_rejects_invalid_is_active_before_loading
tests/unit/test_ml/test_strict_activation_boolean.py::TestInvalidMetadataNeverReachesPrediction::test_explicit_null_treated_as_inactive
tests/unit/test_ml/test_strict_activation_boolean.py::TestRegistryInvalidMetadataNeverReachesPrediction::test_invalid_activation_never_reaches_prediction
tests/unit/test_ml/test_strict_activation_boolean.py::TestRegistryInvalidMetadataNeverReachesPrediction::test_valid_active_model_can_predict
tests/unit/test_ml/test_strict_activation_boolean.py::TestSpyNegativeControl::test_spy_detects_direct_invocation
```

---

## 3. Reconciliation of the 55 vs 71 discrepancy

**Directly verified.** The earlier display breakdown

```text
23 + 10 + 15 + 3 + 3 + 1 = 55
```

does **not** describe the current file. The current file has:

```text
13 + 9 + 8 + 3 + 2 + 1 = 36 distinct methods
26 + 20 + 19 + 3 + 2 + 1 = 71 collected cases
```

**Conclusion (Directly verified):** the 55 figure was a manual count of test *methods* against an
earlier revision of the test file. In the current revision the same manual count yields 36, and the
gap to 71 is exactly the 35 parameterized expansions listed in §2.1. The 55 figure is therefore
**Historical report — not independently reproducible against the current source**. The number that
is reproducible, and the one that must be used for the test total, is **71 collected node IDs**.

---

## 4. Historical 44 and 54 counts

| Figure | Where it appears | Classification |
|---|---|---|
| **44** ("13+11+12+4+3+1") | Earlier chain summaries | **Historical report — not independently reproduced.** No source artifact in the current tree yields 44. It is a manual method count from an earlier revision. |
| **54** | `STRICT_ACTIVATION_BOOLEAN_VALIDATION_REPORT.md:121` ("Total 54") | **Historical report — not independently reproduced.** The same file asserts 54 total while §2 reproduces 71 collected cases. The earlier report predates the final parameterization. |
| **55** | Earlier chain summaries | **Historical report — not independently reproduced** (see §3). |
| **71** | This report | **Reproduced** by collection and execution. |

Historical reports are preserved unedited; this document supersedes their counts.

---

## 5. Independent results for the three test groups

Each group was collected and executed independently in this task; no result was copied from an
earlier run.

| Test Group | Collected | Passed | Failed | Skipped | Errors | Warnings | Duration |
|---|---:|---:|---:|---:|---:|---:|---:|
| Strict activation | 71 | 71 | 0 | 0 | 0 | 73 | 21.41 s |
| Integration (Win64 in-process + PE inference + ML capability) | 58 | 58 | 0 | 0 | 0 | 66 | 29.68 s |
| Routing (PE subtype routing + compatibility matrix + ELF candidate) | 103 | 103 | 0 | 0 | 0 | 110 | 29.48 s |
| **Unique node-ID union** | **232** | — | — | — | — | — | — |
| **Combined execution** | **232** | **232** | **0** | **0** | **0** | **242** | **55.38 s** |

Per-file breakdown of the integration and routing groups:

| Group | File | Collected |
|---|---|---:|
| Integration | `tests/integration/test_win64_in_process_integration.py` | 28 |
| Integration | `tests/integration/test_pe_inference.py` | 15 |
| Integration | `tests/integration/test_ml_capability_readiness.py` | 15 |
| Routing | `tests/unit/test_ml/test_pe_subtype_routing.py` | 85 |
| Routing | `tests/unit/test_ml/test_compatibility_matrix.py` | 9 |
| Routing | `tests/unit/test_ml/test_elf_candidate.py` | 9 |

Warning counts are third-party deprecation warnings (`httpx`/Starlette, `shap`, `alembic`) and vary
slightly between runs; they are informational, not failures.

---

## 6. Node-ID overlap analysis

**Directly verified** using set comparison over the exact collected node IDs (not summary counts):

| Comparison | Count |
|---|---:|
| Strict activation node IDs | 71 |
| Integration node IDs | 58 |
| Routing node IDs | 103 |
| Overlap: strict ∩ integration | 0 |
| Overlap: strict ∩ routing | 0 |
| Overlap: integration ∩ routing | 0 |
| Duplicates within each group | 0 |
| Union of all three sets | **232** |
| Combined single-invocation collection | 232 |
| Combined collection set == union set | **True** |

The three collections are completely disjoint — this is a property of the file layout (no test file
is shared between groups). The arithmetic sum 71 + 58 + 103 therefore coincides with the unique
union, and that coincidence is now demonstrated rather than assumed.

Combined collection command:

```powershell
.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_strict_activation_boolean.py tests/integration/test_win64_in_process_integration.py tests/integration/test_pe_inference.py tests/integration/test_ml_capability_readiness.py tests/unit/test_ml/test_pe_subtype_routing.py tests/unit/test_ml/test_compatibility_matrix.py tests/unit/test_ml/test_elf_candidate.py --collect-only -q -p no:cacheprovider
```

---

## 7. Combined execution

**Reproduced** once (not repeated):

```powershell
.venv\Scripts\python.exe -m pytest tests/unit/test_ml/test_strict_activation_boolean.py tests/integration/test_win64_in_process_integration.py tests/integration/test_pe_inference.py tests/integration/test_ml_capability_readiness.py tests/unit/test_ml/test_pe_subtype_routing.py tests/unit/test_ml/test_compatibility_matrix.py tests/unit/test_ml/test_elf_candidate.py -p no:cacheprovider
```

```text
===================== 232 passed, 242 warnings in 55.38s ======================
```

The combined run was executed after the Ruff corrections in §11–§13, so it is evidence that the
formatting/import-order fixes did not change test behaviour. An earlier post-fix focused run
(`test_strict_activation_boolean.py` + `test_win64_in_process_integration.py`) also passed 99/99.

---

## 8. Strict activation security coverage

**Verified from source.**

- `malguard/ml/capability.py:209-219` — `InvalidActivationMetadata(ValueError)` carries `field`,
  `value`, `reason`.
- `malguard/ml/capability.py:222-258` — `parse_is_active(sidecar)`:
  - `malguard/ml/capability.py:241-242` — field absent → returns `False` (fail-closed).
  - `malguard/ml/capability.py:245-249` — explicit `null` → raises `InvalidActivationMetadata`.
  - `malguard/ml/capability.py:252-256` — anything that is not `isinstance(value, bool)` (strings,
    ints, floats, lists, objects) → raises `InvalidActivationMetadata`.
  - `malguard/ml/capability.py:258` — returns the actual Python `bool`.
- `malguard/ml/capability.py:800` — `ModelCapability.from_sidecar()` passes
  `is_active=parse_is_active(sidecar)`.
- `malguard/ml/registry/model_registry.py:16` — imports `InvalidActivationMetadata` and
  `parse_is_active`.
- `malguard/ml/registry/model_registry.py:461-469` — `ModelRegistry._is_active()` returns `False`
  when the sidecar is missing, and catches `(json.JSONDecodeError, OSError,
  InvalidActivationMetadata)` returning `False`. Invalid metadata therefore cannot yield an active
  registry candidate.

### 8.1 Coverage classification by category

| Requirement | Evidence category | Tests | Result |
|---|---|---|---|
| 1. Both production paths use the shared strict parser | Source inspection | — | **Verified from source** (`capability.py:800`, `model_registry.py:467`) |
| 2. Valid `true` becomes active | Parser unit + capability construction + registry | `...Parser::test_valid_true`, `...Capability...::test_valid_active_sidecar`, `...Registry...::test_valid_active_model` | Pass |
| 3. Valid `false` becomes inactive | Parser unit + capability construction + registry | `test_valid_false`, `test_valid_inactive_sidecar`, `test_valid_inactive_model` | Pass |
| 4. Missing field defaults to inactive | Parser unit + capability construction + registry | `test_missing_field_defaults_to_false`, `test_missing_is_active_defaults_inactive` (×2 classes) | Pass |
| 5. Explicit `null` rejected | Parser unit + capability construction + registry + deserialization boundary | `test_explicit_null_raises_error` (×2), `test_explicit_null_rejected`, `test_explicit_null_treated_as_inactive` | Pass |
| 6. Strings rejected | Parser unit (8 cases) + capability (parametrized) + registry (parametrized) | `test_string_values_rejected[8]`, `test_invalid_types_*` | Pass |
| 7. Numeric values rejected | Parser unit (12 cases: int/float/bool-int edges) + capability + registry | `test_integer_values_rejected`, `test_float_values_rejected`, `test_bool_int_edge_cases`, `test_invalid_types_*` | Pass |
| 8. Lists and objects rejected | Parser unit + capability + registry | `test_empty_list_rejected`, `test_empty_dict_rejected`, `test_empty_list_falsey`, `test_empty_dict_falsey`, `test_invalid_types_*` | Pass |
| 9. Invalid metadata cannot become an active registry candidate | Registry rejection + deserialization boundary | `test_missing_sidecar_returns_false`, `test_malformed_json_returns_false`, `test_missing_sidecar_file_returns_false`, `test_registry_rejects_invalid_is_active_before_loading`, `test_invalid_activation_never_reaches_prediction` | Pass |
| 10. Invalid metadata cannot reach prediction | Prediction boundary | `...Prediction::test_invalid_activation_never_reaches_prediction` (both classes) | Pass (see limitation below) |
| 11. Prediction spy negative control detects direct invocation | Spy negative control + full integration | `TestSpyNegativeControl::test_spy_detects_direct_invocation`; integration Win64 spy asserts 0 calls | Pass |
| 12. Win32 and ELF remain callable | Full integration | `TestWin32ProductionRoute`, ELF production route tests in `test_win64_in_process_integration.py`; `test_elf_candidate.py` | Pass |
| 13. Win64 remains blocked | Full integration | Win64 gate tests in `test_win64_in_process_integration.py` (`ExperimentalCandidateInactive`, predict spy == 0) | Pass |
| 14. Experimental designation independent of activation | Capability construction | `test_experimental_independent_of_activation`, `test_experimental_candidate_independent` | Pass |

### 8.2 Honest limitation on category 10

The two `…NeverReachesPrediction` methods are **weak** prediction-boundary checks: the full-pipeline
variant wraps `service.predict(...)` in `try/except Exception: pass`, so it does not itself assert
that zero predictions occurred; its hard assertion is the registry state
(`registry2._is_active("test_model", "1.0") is False`). The strong prediction-boundary evidence is
the spy-based Win64 gate test in the integration suite (predict count asserted `== 0`) plus the
`TestSpyNegativeControl` proof that the spy does detect a direct call. Registry-level rejection is
fully proven; the strict parser is proven; prediction cannot be reached through the registry because
the candidate never becomes active. No test was added or changed in this task to strengthen the weak
method (out of scope). This is recorded as a **documented limitation**, not as a failure.

---

## 9. Complete Ruff file set

**Directly verified.** One deduplicated list of task-related Python files (all exist):

```text
malguard/ml/capability.py
malguard/ml/registry/model_registry.py
malguard/execution/executor.py
malguard/analyzers/pe/analyzer.py
tests/integration/test_ml_capability_readiness.py
tests/integration/test_win64_in_process_integration.py
tests/unit/test_ml/test_strict_activation_boolean.py
tests/unit/test_analyzers/test_pe_analyzer.py
tests/unit/test_ml/test_compatibility_matrix.py
```

No unrelated user script was included; no task-related test file was excluded. `test_win64_in_process_integration.py`
and `test_strict_activation_boolean.py` are both present in every command below.

---

## 10. Ruff check — initial output (before correction)

**Reproduced.** All 36 findings were in the two task test files (35 × E501, 1 × E402); the four
production files and the three modified tracked test files had no lint findings.

```text
tests/integration/test_win64_in_process_integration.py:119:101: E501 Line too long (105 > 100)
tests/integration/test_win64_in_process_integration.py:272:1: E402 Module level import not at top of file
tests/integration/test_win64_in_process_integration.py:360:101: E501 Line too long (104 > 100)
tests/integration/test_win64_in_process_integration.py:361:101: E501 Line too long (122 > 100)
tests/integration/test_win64_in_process_integration.py:364:101: E501 Line too long (138 > 100)
tests/integration/test_win64_in_process_integration.py:370:101: E501 Line too long (126 > 100)
tests/integration/test_win64_in_process_integration.py:375:101: E501 Line too long (121 > 100)
tests/integration/test_win64_in_process_integration.py:464:101: E501 Line too long (105 > 100)
tests/integration/test_win64_in_process_integration.py:470:101: E501 Line too long (101 > 100)
tests/integration/test_win64_in_process_integration.py:497:101: E501 Line too long (109 > 100)
tests/integration/test_win64_in_process_integration.py:503:101: E501 Line too long (104 > 100)
tests/integration/test_win64_in_process_integration.py:505:101: E501 Line too long (105 > 100)
tests/integration/test_win64_in_process_integration.py:507:101: E501 Line too long (111 > 100)
tests/integration/test_win64_in_process_integration.py:557:101: E501 Line too long (111 > 100)
tests/integration/test_win64_in_process_integration.py:609:101: E501 Line too long (109 > 100)
tests/integration/test_win64_in_process_integration.py:735:101: E501 Line too long (103 > 100)
tests/integration/test_win64_in_process_integration.py:884:101: E501 Line too long (109 > 100)
tests/integration/test_win64_in_process_integration.py:886:101: E501 Line too long (102 > 100)
tests/integration/test_win64_in_process_integration.py:887:101: E501 Line too long (107 > 100)
tests/integration/test_win64_in_process_integration.py:889:101: E501 Line too long (109 > 100)
tests/integration/test_win64_in_process_integration.py:904:101: E501 Line too long (103 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:131:101: E501 Line too long (126 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:176:101: E501 Line too long (109 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:193:101: E501 Line too long (135 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:199:101: E501 Line too long (138 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:205:101: E501 Line too long (137 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:214:101: E501 Line too long (106 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:219:101: E501 Line too long (104 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:225:101: E501 Line too long (104 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:263:101: E501 Line too long (126 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:357:101: E501 Line too long (102 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:391:101: E501 Line too long (102 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:418:101: E501 Line too long (102 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:456:101: E501 Line too long (102 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:513:101: E501 Line too long (102 > 100)
tests/unit/test_ml/test_strict_activation_boolean.py:579:101: E501 Line too long (102 > 100)
Found 36 errors.
```

---

## 11. Ruff check — final result

**Reproduced.** After the corrections in §13:

```text
$ ruff check malguard/ml/capability.py malguard/ml/registry/model_registry.py \
    malguard/execution/executor.py malguard/analyzers/pe/analyzer.py \
    tests/integration/test_ml_capability_readiness.py \
    tests/integration/test_win64_in_process_integration.py \
    tests/unit/test_ml/test_strict_activation_boolean.py \
    tests/unit/test_analyzers/test_pe_analyzer.py \
    tests/unit/test_ml/test_compatibility_matrix.py
All checks passed!
```

No `noqa` suppression was added, no global Ruff configuration was changed, and no production source
was edited for lint purposes.

---

## 12. Ruff format check — final result

**Reproduced.** `ruff format --check` was executed over the same nine-file list.

```text
$ ruff format --check <same nine-file list> --diff
--- malguard\analyzers\pe\analyzer.py
--- malguard\execution\executor.py
--- malguard\ml\capability.py
--- malguard\ml\registry\model_registry.py
--- tests\integration\test_ml_capability_readiness.py
--- tests\unit\test_analyzers\test_pe_analyzer.py
--- tests\unit\test_ml\test_compatibility_matrix.py
7 files would be reformatted, 2 files already formatted
```

| File | Format check | Attribution |
|---|---|---|
| `tests/integration/test_win64_in_process_integration.py` | **Already formatted** | Fixed in this task |
| `tests/unit/test_ml/test_strict_activation_boolean.py` | **Already formatted** | Fixed in this task |
| `malguard/analyzers/pe/analyzer.py` | Would be reformatted | Pre-existing (HEAD version also fails) |
| `malguard/execution/executor.py` | Would be reformatted | Pre-existing (HEAD version also fails) |
| `malguard/ml/capability.py` | Would be reformatted | Pre-existing (HEAD version also fails) |
| `malguard/ml/registry/model_registry.py` | Would be reformatted | Pre-existing (HEAD version also fails) |
| `tests/integration/test_ml_capability_readiness.py` | Would be reformatted | Pre-existing (HEAD version also fails) |
| `tests/unit/test_analyzers/test_pe_analyzer.py` | Would be reformatted | Pre-existing (HEAD version also fails) |
| `tests/unit/test_ml/test_compatibility_matrix.py` | Would be reformatted | Pre-existing (HEAD version also fails) |

**Why this is not corrected here (Directly verified):**

1. The mismatch is repo-wide, not task-specific. For every one of the seven files above,
   `git show HEAD:<path> | ruff format --check --stdin-filename <path> -` also exits 1.
   Untouched files such as `malguard/ml/discovery.py`, `malguard/ml/engine.py` and
   `malguard/ml/inference.py` likewise report "would be reformatted".
   The repository is configured with `line-length = 100` (`pyproject.toml:81`) but its sources are
   written in a narrower style, so `ruff format` proposes pure re-wrapping across the whole tree.
2. The task boundaries permit only narrow **test-only** corrections, and explicitly prohibit
   modifying production source (`capability.py`, `model_registry.py`, `executor.py`, `analyzer.py`).
   Reformatting them would rewrite production files and large parts of the user's uncommitted work
   for a cosmetic result.
3. Therefore the format gate is **NOT passed** and is reported as a remaining, non-blocking quality
   finding. `ruff check` (the lint gate) *is* fully passed on the complete relevant set.

---

## 13. E501 / E402 disposition

| Finding | Count | File | Disposition |
|---|---:|---|---|
| `E501` long lines | 35 (initial) | both task test files | **Fixed narrowly.** Long string literals wrapped or hoisted; long comments split; no assertion text changed in meaning. The repeated 64-char sidecar digest in the strict-activation test was hoisted to one module-level constant `_VALID_ARTIFACT_SHA256` with the identical value. |
| `E402` import not at top | 1 | `tests/integration/test_win64_in_process_integration.py:272` | **Fixed.** `from tests.conftest import build_elf_bytes as _build_elf_bytes` moved into the top-level import block, next to the existing `tests.conftest` import. No circular-import issue (conftest was already imported at module top). |
| Remaining after fix | 0 | — | `ruff check` reports `All checks passed!` |
| `ruff format` | — | both task test files | **Applied.** Both new test files were formatted with `ruff format`; both now report "already formatted". |

**Behaviour preservation (Reproduced):** both suites were re-executed after the corrections:
focused run 99 passed (`71` + `28`), and the full combined run 232 passed. No test was skipped,
deleted, or suppressed.

Note: an earlier report claimed "21 × E501, 1 × E402" in the Win64 integration test. The measured
figure in this task is **20 × E501 + 1 × E402** in that file (plus 15 × E501 in the strict-activation
file), i.e. 36 total; the "21" figure is a **Historical report** and is superseded here.

---

## 14. Artifact SHA-256 — before and after

**Directly verified.** "Before" = captured at the start of this task; "after" = captured after all
test, lint and formatting work. Full 64-character digests.

| File | SHA-256 before | SHA-256 after | Equal |
|---|---|---|---|
| Win64 artifact (`experiments/win64_candidate_v0.3.0.joblib`) | `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` | `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` | **Yes** |
| Win32 artifact (`models/win32_candidate_v0.3.0.joblib`) | `2b7faaf7e906d0d998230bfe006fd1d17f9edafb549499e87862502aa6f82292` | `2b7faaf7e906d0d998230bfe006fd1d17f9edafb549499e87862502aa6f82292` | **Yes** |
| ELF artifact (`models/ember_elf_candidate_v0.2.0.joblib`) | `a6005b2f5d9ea0b70271d96bbe5c46e933ce931e73eb7b308aa1c9ebf4ebe546` | `a6005b2f5d9ea0b70271d96bbe5c46e933ce931e73eb7b308aa1c9ebf4ebe546` | **Yes** |

---

## 15. Sidecar SHA-256 — before and after

| File | SHA-256 before | SHA-256 after | Equal |
|---|---|---|---|
| Win64 sidecar (`experiments/win64_candidate_v0.3.0.json`) | `66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f` | `66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f` | **Yes** |
| Win32 sidecar (`models/win32_candidate_v0.3.0.json`) | `64734ca09ee47bf44385f6d35f0bc6044281d33a1e53adbea398be7524f9fa5a` | `64734ca09ee47bf44385f6d35f0bc6044281d33a1e53adbea398be7524f9fa5a` | **Yes** |
| ELF sidecar (`models/ember_elf_candidate_v0.2.0.json`) | `0f002a13757aa2ba79ef80d760d08e5bed4dbb71bebd97ecaaa535cd962322cd` | `0f002a13757aa2ba79ef80d760d08e5bed4dbb71bebd97ecaaa535cd962322cd` | **Yes** |

Because the sidecar digests are byte-identical before and after, every field they contain —
`is_active`, `experimental`, `experimental_candidate`, `threshold`, `schema_version`,
`schema_id`, `best_iteration` (where present), provenance and training records — is unchanged.
No artifact was rewritten, retrained, recalibrated, or re-registered.

---

## 16. Activation state comparison

**Directly verified** by parsing the sidecars at the end of the task.

| Model | Top-level `is_active` | `experimental` | `experimental_candidate` | Nested `activation.is_active` |
|---|---|---|---|---|
| Win64 v0.3.0 | `false` | `true` | `true` | `false` (`eligible=false`, `auto_activate=false`) |
| Win32 v0.3.0 | `true` | `true` | `true` | `false` (legacy block, non-authoritative) |
| ELF v0.2.0 | `true` | absent (`None`) | `true` | absent |

Notes (Verified from source):

- Top-level `is_active` is the production authority; both production consumers read only that field
  (`capability.py:800`, `model_registry.py:467`).
- The nested `activation` block is present in the Win64 and Win32 sidecars but is never read by the
  activation path. Win32 being `is_active: true` at top level while its nested legacy block says
  `is_active: false` is therefore not a contradiction in production behaviour; it is stale
  metadata. **Undetermined:** whether any non-production tooling still reads the nested block; no
  consumer was found in the inspected paths.
- ELF has no `experimental` key at all; `experimental_candidate: true` is what makes it experimental.

| Integrity item | Result |
|---|---|
| Artifacts unchanged | **Directly verified** (§14) |
| Sidecars unchanged | **Directly verified** (§15) |
| Activation states unchanged | **Directly verified** (§16) |
| Thresholds unchanged | **Directly verified via sidecar byte-identity** (Win64 `0.468`, Win32 `0.4173818315437171`, ELF `0.4366344213485718`); **Undetermined** relative to any pre-task baseline other than the byte-identical sidecar |
| `best_iteration` unchanged | **Directly verified via sidecar byte-identity**; none of the three sidecars carries a `best_iteration` key (all read as `None`) |
| Schema IDs unchanged | **Directly verified via sidecar byte-identity** |
| Training records unchanged | **Directly verified via sidecar byte-identity** (no training/experiment directory was written) |

---

## 17. Final Git inventory

**Directly verified** after all work.

`git diff --cached --name-only` → **empty (0 staged files)**.
No `git add`, commit, reset, clean, restore, rebase or push was run.

### 17.1 Modified tracked files — 10 unique paths

```text
docs/release/DEFECT_REGISTER.md
docs/release/ELF_PRODUCTION_ACTIVATION_REPORT.md
docs/release/WIN64_RUNTIME_FEATURE_INTEGRATION_REPORT.md
malguard/analyzers/pe/analyzer.py
malguard/execution/executor.py
malguard/ml/capability.py
malguard/ml/registry/model_registry.py
tests/integration/test_ml_capability_readiness.py
tests/unit/test_analyzers/test_pe_analyzer.py
tests/unit/test_ml/test_compatibility_matrix.py
```

These are preserved exactly as found plus only the narrow lint corrections described in §13 (which
touched only the two untracked test files, not these ten).

### 17.2 Untracked files — 79 unique paths (before this report was written)

| Category | Count | Examples / notes |
|---|---:|---|
| Markdown audit/report files | 18 | `WIN64_*`, `FINAL_*`, `STRICT_ACTIVATION_BOOLEAN_VALIDATION_REPORT.md`, `TEST_EXPECTATION_RECONCILIATION.md`, `M40_REPORT.md`, … (origin: prior task chain / user — **Historical report**, not created by this task, except this report) |
| Ad-hoc `check_*.py` / `fix_*.py` / `test_*.py` scripts | 51 | `check_active.py`, `fix_activation.py`, `test_pe_upload.py`, … — pre-existing user tooling; **not modified, not deleted** |
| Experiment artifacts/data | 4 | `experiments/win64_candidate_v0.3.0.joblib`, `experiments/win64_candidate_v0.3.0.json`, `experiments/ember_elf_candidate_v0.1.0.json`, `experiments/win64_v030/` |
| Binary fixtures | 2 | `test.exe`, `test_pe64.exe` |
| Task test files | 2 | `tests/integration/test_win64_in_process_integration.py`, `tests/unit/test_ml/test_strict_activation_boolean.py` (created by the preceding task chain; **modified in this task** for lint/format only) |
| Other text | 2 | `DEBUG_entropy.txt`, `commit_msg.txt` |

This report adds one further untracked file (`STRICT_ACTIVATION_VALIDATION_FINAL_QUALITY_SIGNOFF.md`);
after it exists the untracked count is **80**.

**Origin honesty:** only this report is established as created by this task. The two test files and
the 18 markdown documents belong to the preceding task chain per that chain's own records; the
remaining untracked files are pre-existing with origin **Undetermined**. None were deleted or
renamed.

**Final wording:**

> **No commits or pushes created — existing uncommitted changes preserved — working tree not clean.**

---

## 18. Remaining limitations

1. **Ruff format gate does not pass** on the complete relevant file set: 7 of 9 files would be
   reformatted. This is a repo-wide pre-existing baseline (proven: the HEAD version of every one of
   the seven files, and untouched files such as `malguard/ml/discovery.py`, also fail). It was not
   "fixed" because doing so requires reformatting production source and large volumes of the user's
   uncommitted work, which the task boundaries forbid.
2. **Historical counts 44, 54 and 55 are not reproducible** against the current source. They are
   classified as historical reports. The reproducible figure is 71 collected cases, 232 unique cases
   across the three groups.
3. **Prediction-boundary coverage is partly indirect** (§8.2): two prediction tests assert registry
   state rather than a zero-invocation spy; the strong zero-invocation evidence is the Win64 gate spy
   in the integration suite plus the spy negative control.
4. **Warning counts vary** between runs (73 / 66 / 110 / 242) because third-party deprecation
   warnings are emitted non-deterministically; this does not affect pass/fail status.
5. **Nested `activation` metadata** in the Win32/Win64 sidecars is stale and non-authoritative; no
   production consumer was found, but tooling outside the inspected paths was not audited.
6. **Not tested:** full `pytest` over the entire repository, mypy, coverage gates, and any runtime
   deployment beyond the in-process integration suite. This task covers only the three named test
   groups, the nine named Python files, and the six artifact/sidecar files.
7. **This task did not re-run** the production HTTP server against real models; inference evidence is
   the in-process TestClient suite.

---

## 19. Final quality gate summary

| Quality gate | Result |
|---|---|
| Strict activation collection reproduced | **PASS** — 71 collected, 71 passed |
| Node-ID unique total established | **PASS** — union 232, overlaps 0, combined set == union set |
| Integration suite | **PASS** — 58/58 |
| Routing suite | **PASS** — 103/103 |
| Combined execution (232) | **PASS** — 232 passed in 55.38 s |
| Shared strict parser used by both production paths | **PASS** — verified from source |
| Invalid metadata rejected / cannot activate | **PASS** — parser, capability, registry and integration tests |
| Win32 + ELF callable, Win64 blocked | **PASS** — spy-verified integration suite |
| Relevant file coverage | **COMPLETE** — 9/9 files, including both previously omitted test files |
| Ruff check | **PASS** — `All checks passed!` |
| Ruff format check | **NOT PASSED** — 7 files, repo-wide pre-existing baseline (§12) |
| Artifact hashes unchanged | **PASS** — 3/3 byte-identical |
| Sidecar hashes unchanged | **PASS** — 3/3 byte-identical |
| Activation states unchanged | **PASS** — Win64 inactive, Win32 and ELF active |
| Git inventory deduplicated | **PASS** — 10 modified, 0 staged, 79→80 untracked |
| No staging / commit / push | **PASS** |
| Working tree clean | **NO** — accurately reported as not clean |

---

## 20. Final decision

**Option B**

> **STRICT ACTIVATION SECURITY FIX VERIFIED — NON-BLOCKING QUALITY FINDINGS REMAIN**

Rationale: the strict activation security fix is verified end-to-end (shared parser, fail-closed
default, rejection of `null`/strings/numbers/lists/objects, registry rejection, Win64 blocked,
Win32/ELF callable), all 232 unique tests were reproduced and pass, and the complete relevant file
set now passes `ruff check`. Option A is **not** claimed because `ruff format --check` does not pass
on the complete relevant set: seven files carry pre-existing, repo-wide formatting drift that cannot
be corrected without modifying production source and extensive pre-existing user changes.

**Win64 activation was not performed, not authorised, and not implied by this report. Win64
(`experiments/win64_candidate_v0.3.0`) remains `is_active: false`.**

**No commits or pushes created — existing uncommitted changes preserved — working tree not clean.**
