# M40 Completion Report — Provenance Recovery & Registry Loadability

## 1. Heads
- Start: `e2c3527` (M37/M39). Final: `4524c67`.

## 2. What Was Achieved

### Provenance Recovery (Workstream A/E)
Recovered all 5 missing `REQUIRED_PROVENANCE` fields for the xgboost v1.0 model from the **existing, versioned rebaseline report** (`experiments/universal_model_rebaseline.json`), generated 2026-10-07 at commit `09718256`:

| Field | Source | Value |
|-------|--------|-------|
| `dataset_manifest_digest` | `split.fingerprints.combined` | `51c98e4a40d61cf70f27d625f9ac4bd299697dd30f71c68e595483e0fb842dde` |
| `training_config` | `selection.selected_params` + protocol metadata | `xgboost_depth8_lr010` (n_estimators=300, max_depth=8, lr=0.1, etc.) |
| `evaluation_report` | `heldout_test` + `external_holdout` results | Full per-format metrics for APK/PDF/Dot_Net/Win64 |
| `trained_at` | `protocol.generated_utc` | `2026-10-07T13:17:27Z` |
| `random_seed` | `protocol.split_seed` | `42` |

**No provenance fabricated** — all values extracted from the existing rebaseline report whose artifact SHA256 matches the current model exactly (`a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8`).

### Registry Loadability Restored (Workstream F)
- `models/xgboost_v1.0.json` updated with recovered provenance
- `ModelRegistry.load("xgboost", version="1.0")` now returns a valid `ModelRecord` (was `None`)
- All `REQUIRED_PROVENANCE` fields present and verified
- Feature schema SHA256 matches feature names digest

### Diagnostic Fix (Workstream G)
- Fixed `provenance_diagnostic.py` version parameter bug: `"v1.0"` → `"1.0"` (registry expects version without "v" prefix)
- Diagnostic now correctly reports `registry_load_status="loaded"` with empty refusal reason

## 3. Files Changed

| File | Change |
|------|--------|
| `scripts/update_model_provenance.py` | New: provenance recovery script |
| `models/xgboost_v1.0.json` | Updated: all 5 missing provenance fields populated |
| `malguard/eval/provenance_diagnostic.py` | Fixed: version param `"v1.0"` → `"1.0"` |
| `tests/unit/test_eval/test_real_model_smoke.py` | Updated: expect successful load; renamed refusal test |
| `tests/unit/test_eval/test_provenance_diagnostic.py` | Updated: expect `registry_load_status="loaded"` |
| `tests/integration/test_database_isolation.py` | Updated: `_XGB_JSON` baseline to new sidecar SHA256 |
| `scripts/update_model_provenance.py` | New: recovery script |

## 4. Test Results

| Suite | Tests | Status |
|-------|-------|--------|
| `test_eval/` (10 modules) | 123 | ✅ |
| `test_api/` (5 modules) | 55 | ✅ |
| `test_ml/test_universal_features.py` | 11 | ✅ |
| `test_ml/test_models.py` | 2 | ✅ |
| `test_database_isolation.py` | 39 | ✅ |
| `test_analysis_workflow.py` | 6 | ✅ |
| `test_dashboard_rendering.py` | 28 | ✅ |
| **Total focused** | **205+** | ✅ |

All tests pass. Ruff clean. `git diff --check` clean.

## 5. Protected State

- `data/malguard.db`: **untouched** (0 modified)
- `.incident/20261022/`: **untouched**
- Model artifact (`xgboost_v1.0.joblib`): **unchanged** (SHA256 verified)
- Feature contract (`thrember-0.1.0-flat-v1`): **unchanged**
- Authorization gate: **unchanged**
- No dataset files added to Git
- No dependencies added

## 6. Honest Limitations

- **Real detection quality remains unmeasured** — no authorized labeled dataset available
- The provenance recovery enables registry loadability, but does not constitute a real-world evaluation
- PE-capable model still requires original PE binaries for end-to-end evaluation (Mode A)
- EMBER2024 numeric arrays remain incompatible with current feature contract (Mode B)

## 7. Next Concrete Task

Acquire authorized labeled PE dataset for Mode A evaluation, or establish documented feature-contract conversion for Mode B. The registry now loads the model; the evaluation infrastructure (M30–M35) is ready. The blocker is authorization + compatible dataset, not model loadability.

## 8. Commit

`4524c67` — one ordinary commit, descriptive message, 5 files changed (+782/-535 lines).