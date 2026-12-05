# TESTING STRATEGY — MalGuard AI

**Audit date:** 2026-09-25
**Command executed:** `python -m pytest -q --cov=malguard --cov-report=term`
**Result:** **98 passed, 2 warnings, 4.78 s** — measured for this audit, not copied from a report.

---

## 1. Current State (measured)

### 1.1 Coverage

```
TOTAL   3366 stmts   1593 missed   53%
```

Coverage by area (selected, from this run):

| Module | Stmts | Miss | Cover |
| --- | --- | --- | --- |
| `api/routes/health.py` | 6 | 0 | **100 %** |
| `analyzers/{apk,archive,pdf,pe,script}/analyzer.py` | 36–37 | 1 | **97 %** |
| `security/upload_sanitizer.py` | 33 | 2 | **94 %** |
| `api/server.py` | 48 | 4 | 92 % |
| `analyzers/script/features.py` | 109 | 12 | 89 % |
| `api/analysis_store.py` | 60 | 8 | 87 % |
| `ml/engine.py` | 34 | 5 | 85 % |
| `api/routes/analyze.py` | 106 | 17 | 84 % |
| `dashboard/routes.py` | 83 | 15 | 82 % |
| `risk/engine.py` | 86 | 16 | 81 % |
| `analyzers/pdf/features.py` | 64 | 2 | 97 % |
| `core/file_type_detector.py` | 70 | 16 | 77 % |
| `ml/registry/model_registry.py` | 110 | 46 | 58 % |
| `analyzers/archive/features.py` | 159 | 99 | **38 %** |
| `analyzers/pe/features.py` | 103 | 67 | **35 %** |
| `analyzers/apk/features.py` | 79 | 57 | **28 %** |
| `analyzers/pe/validator.py` | 18 | 13 | **28 %** |
| `report/generator.py` | 83 | 64 | **23 %** |
| `api/routes/reports.py` | 37 | 24 | **35 %** |
| `core/events.py` | 38 | 22 | 42 % |
| `datasets/pipeline/*` (5 modules) | 151 | 151 | **0 %** |
| `ml/ensemble.py` | 59 | 59 | **0 %** |
| `ml/explainability/*` | 37 | 37 | **0 %** |
| `ml/benchmarking/benchmark_framework.py` | 46 | 46 | **0 %** |
| `ml/models/{lightgbm,svm,xgboost}_model.py` | 116 | 116 | **0 %** |
| `security/quarantine.py` | 30 | 30 | **0 %** |
| `db/**` (11 modules) | 217 | 217 | **0 %** |

**Reading:** the *dispatcher* layer is well covered (every `analyzer.py` at 97 %) while the *risky parsers* behind them — PE, APK, archive — sit at 28–38 %. The tests exercise the happy path through the router and assert on return types, not on feature correctness.

### 1.2 Test inventory (98 tests)

| File | Tests |
| --- | --- |
| `tests/integration/test_all_analyzers_api.py` | 11 |
| `tests/integration/test_analysis_workflow.py` | 6 |
| `tests/integration/test_analyze_endpoint.py` | 6 |
| `tests/unit/test_analyzers/test_script_analyzer.py` | 11 |
| `tests/unit/test_analyzers/test_archive_analyzer.py` | 11 |
| `tests/unit/test_analyzers/test_pdf_analyzer.py` | 9 |
| `tests/unit/test_analyzers/test_pe_analyzer.py` | 9 |
| `tests/unit/test_analyzers/test_apk_analyzer.py` | 7 |
| `tests/unit/test_analyzers/test_risk_engine.py` | 7 |
| `tests/unit/test_analyzers/test_analyzer_router.py` | 6 |
| `tests/unit/test_analyzers/test_file_type_detector.py` | 6 |
| `tests/unit/test_security/test_upload_sanitizer.py` | 6 |
| `tests/unit/test_ml/test_models.py` | 2 |
| `tests/unit/test_ml/test_training_pipeline.py` | 1 |

### 1.3 Fixtures

`tests/conftest.py` provides `client` (TestClient) and five synthetic byte blobs:

| Fixture | Actual content |
| --- | --- |
| `sample_pe_bytes` | `b"MZ" + b"\x00"*100` — **102 bytes**, not a valid PE |
| `sample_pdf_bytes` | `b"%PDF-1.4" + b"\x00"*100` |
| `sample_apk_bytes` | `b"PK\x03\x04" + b"\x00"*100` — a bare ZIP local header |
| `sample_script_bytes` | `b'Write-Host "test"'` |
| `sample_archive_bytes` | a real in-memory ZIP containing `test.txt` |

`test_samples_dir` points at `tests/fixtures/samples`, which is **empty** (alongside `fixtures/models` and `fixtures/datasets`).

---

## 2. What the Suite Actually Protects

| Capability | Protected? | Evidence |
| --- | --- | --- |
| Extension allow-list / path traversal / size limit | **Yes** | `test_upload_sanitizer.py` — 6 tests, 94 % cover |
| File-type dispatch to the right analyzer | **Yes** | `test_analyzer_router.py`, `test_file_type_detector.py` |
| Script feature extraction | **Partially** — 89 % cover with real-looking payloads | `test_script_analyzer.py` |
| PDF feature extraction | **Partially** — 97 % cover | `test_pdf_analyzer.py` |
| Archive metadata | **Partially** | `test_archive_analyzer.py` |
| PE feature extraction | **Weakly** — only MZ prefix, entropy edge cases, histogram buckets; 35 % cover | `test_pe_analyzer.py` |
| APK feature extraction | **Weakly** — 28 % cover; no real APK fixture | `test_apk_analyzer.py` |
| Risk scoring arithmetic | **Yes** | `test_risk_engine.py` — 7 tests including ML contribution |
| API upload → response contract | **Yes** | 3 integration files, 23 tests |
| Model training wrappers (synthetic) | **Minimally** — 2 tests, 3 ML tests total | `test_models.py`, `test_training_pipeline.py` |
| Reports / PDF generation | **No** | 35 % cover, zero report tests in the inventory |
| SSE / event bus | **No** | `core/events.py` 42 % |
| Dashboard templates & routes | **No dedicated tests** | 82 % cover comes incidentally from `TestClient(app)` startup |
| Dataset adapters / pipeline | **No** | 5 pipeline modules at 0 % |
| Quarantine, ensemble, SHAP, benchmark | **No** | all 0 % — and all dead code |

---

## 3. Critical Test Gaps

### T-1 — No feature-schema contract test (CRITICAL)

Nothing asserts that `set(analyzer.feature_names) ⊇ set(model.feature_names)`. This single assertion is the one that would have caught the project's most severe defect (GAP C1: 1–7 of 231 model features populated).

**Proposed test:**

```python
def test_feature_schema_matches_active_model():
    model = ModelRegistry().get_active_for_analyzer("universal")
    for extractor in (extract_pe_features, extract_script_features, ...):
        produced = extractor(some_valid_sample)
        missing = set(model.feature_names) - set(produced)
        assert not missing, f"{extractor.__name__} cannot feed the model: {sorted(missing)[:10]}"
```

### T-2 — No test covers the reported metrics (HIGH)

`models/*.json` claim accuracy 0.96218 / AUC 0.99447 on 1,212,000 samples. **No test, script, or log in the repository reproduces those numbers** (GAP H9). There is no golden-metric regression test and no evaluation entry point.

### T-3 — The `NameError` in the risk engine is not caught (HIGH)

`risk/engine.py:93` raises `NameError: name 'dangerous_permissions' is not defined`. `test_risk_engine.py` has 7 tests and **none supplies a `dangerous_permissions` key**, so the suite passes green over a reproducible crash (GAP C3).

### T-4 — The 404-while-queued behaviour is asserted *around*, not *at* (HIGH)

Integration tests upload and then read the result; none asserts the intermediate `queued`/`processing` state is retrievable. GAP C4 (404 while queued) is therefore invisible to CI.

### T-5 — No negative / malformed-input tests for the heavy parsers (HIGH)

`pe/validator.py` (28 %), `pe/features.py` (35 %), `archive/features.py` (38 %), `apk/features.py` (28 %) parse attacker-controlled input. There are no tests for: truncated PE headers, LIEF returning `None`, oversized/malformed ZIP central directories, non-APK ZIPs labelled `.apk`, deeply nested archives, or `rarfile` without `unrar`.

### T-6 — No performance or concurrency regression test (MEDIUM)

The measured 12.61 s / 90.4 MB PE extraction and 50.1 ms inference are unguarded. A perf test asserting an upper bound (e.g. "a 5 MB PE extracts in < 2 s") would have prevented the event-loop starvation finding (GAP C6).

### T-7 — No security regression tests beyond the sanitizer (MEDIUM)

Missing: rate limiting, auth rejection, CORS origin handling, filename XSS (`<img src=x onerror=...>.exe` must round-trip escaped), `joblib` artifact integrity, oversized-body rejection.

### T-8 — No frontend tests at all (MEDIUM)

No Playwright/Selenium/`pytest-playwright`. The XSS sink (FE-01) and the fake progress bar (FE-02) are client-side and would not be caught by any current test.

### T-9 — Fixtures are degenerate (MEDIUM)

`sample_pe_bytes` is 102 bytes of `MZ\0...`. Any test asserting "PE analysis works" on it passes trivially because `extract_pe_features` falls through to its zero-default. `tests/fixtures/{samples,models,datasets}` are empty directories.

### T-10 — No CI (MEDIUM)

No `.github/workflows`, no pre-commit config, no git repository at all. `ruff` and `mypy` are declared in `pyproject.toml` but **not installed** (verified: `python -m ruff` → no module), so neither has ever been run.

### T-11 — Untested by area (MEDIUM)

Zero tests for: `report/` (PDF output, 23 %), `api/routes/reports.py` (35 %), `core/events.py` (42 %), `common/utils/file_utils.py` (49 %), `datasets/**` pipeline, `ml/registry` beyond incidental use (58 %), `security/quarantine.py`.

---

## 4. Recommended Testing Strategy

### Layer 1 — Contract tests (highest value per line of code)

| Test | Would catch |
| --- | --- |
| Analyzer feature names ⊇ active model feature names | **C1, ML-1, M25** |
| `target_analyzer` compatibility matrix (file type → model exists?) | **C2, ML-2** |
| Every risk factor key accepted by `risk_engine.compute` | **C3** |
| `analysis_store.get()` returns a non-`None` status object for queued/processing IDs | **C4** |
| Active model's sidecar metrics are reproducible from a recorded evaluation command | **H9** |

### Layer 2 — Unit tests to add

1. `test_risk_engine.py`: a case with `dangerous_permissions` in features (regression for C3).
2. `test_analysis_store.py`: create → status retrievable; save → reload round-trip; corrupted JSON handled loudly.
3. `test_model_registry.py`: version sorting (v10 vs v2), activation flips `is_active` for *all* siblings, `joblib` integrity hash verification.
4. `test_report_generator.py`: PDF is non-empty, contains the SHA-256, does not leak absolute paths.
5. `test_events.py`: publish → subscriber receives; subscriber attached **after** publish still receives the current state (M29).
6. Parser fuzz/negative suite for PE/APK/ARCHIVE using **real** truncated/mutated fixtures in `tests/fixtures/samples/`.

### Layer 3 — Integration tests to add

1. Full `POST /upload` → poll → `GET /{id}` returns `queued` → `completed`, asserting the intermediate states are observable.
2. SSE: subscribe before completion, receive `started`/`progress`/`done`.
3. Concurrent uploads: N parallel requests must not deadlock and must respect the concurrency cap.
4. Timeout: an analysis exceeding `analysis_timeout_seconds` fails with a typed error, not a hang.
5. Rejection paths: unsupported extension → 422; oversize → 413; traversal filename → 422.

### Layer 4 — Non-functional

| Check | Proposed gate |
| --- | --- |
| Coverage | `--cov-fail-under=70` (today: 53 %) with **per-file floors** for `risk/`, `ml/`, `security/`, `api/` |
| Lint | install `ruff`; `ruff check .` in CI |
| Types | install `mypy`; start with `malguard/risk`, `malguard/ml` only |
| Performance | extraction time and peak RSS bounded per format |
| Frontend | Playwright: XSS filename rendered as text; progress bar reflects real status |

### Layer 5 — ML evaluation as a test (not a script)

A reproducible command:

```
python -m malguard.ml.evaluate --model xgboost --data <hash-verified test set> --out reports/benchmark/xgboost.json
```

whose output is diffed against the metrics recorded in `models/xgboost_v1.0.json`. Fails if either the data hash or the metric drifts.

---

## 5. Sequencing (aligned to `RECOVERY_ROADMAP.md`)

| Milestone | Testing work |
| --- | --- |
| M1 Stabilise | Add C3 regression test, C4 status test, `--cov` in the default test command |
| M2 Contract | Layer 1 schema + compatibility tests as a CI gate |
| M3 Isolation | Concurrency, timeout and SSE tests |
| M4 Security | Rate limit, auth, XSS round-trip tests |
| M5 ML | Layer 5 evaluation-as-test; fixture overhaul with real samples |
| M6 Quality | `ruff` + `mypy` installed and green; coverage floor 70 % |
| M7 Frontend | Playwright smoke suite |

---

## 6. Testing Findings Summary

| ID | Severity | Finding |
| --- | --- | --- |
| TST-1 | CRITICAL | No feature-schema contract test — the top defect (C1) is invisible to the suite |
| TST-2 | HIGH | Published metrics are unreproducible and untested |
| TST-3 | HIGH | Reproducible `NameError` in `risk/engine.py` passes all 98 tests |
| TST-4 | HIGH | Queued/processing state never asserted → C4 invisible |
| TST-5 | HIGH | Heavy parsers at 28–38 % coverage with no malformed-input tests |
| TST-6 | MEDIUM | No performance/concurrency regression test for the 12.61 s extraction |
| TST-7 | MEDIUM | Security tests limited to the upload sanitizer |
| TST-8 | MEDIUM | No frontend tests; XSS and fake progress unguarded |
| TST-9 | MEDIUM | Degenerate fixtures (`MZ` + 100 nulls); `tests/fixtures/*` empty |
| TST-10 | MEDIUM | No CI; `ruff`/`mypy` declared but never installed |
| TST-11 | MEDIUM | Reports, SSE, datasets pipeline, quarantine all untested (0–42 %) |
| TST-12 | LOW | Overall coverage 53 % with no gate enforced |
| TST-13 | LOW | Two `StarletteDeprecationWarning`s from `fastapi/testclient` on every run |
