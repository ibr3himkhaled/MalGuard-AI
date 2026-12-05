# Bug Fix Register

**Project**: MalGuard
**Audit Date**: 2026-11-23
**Status**: All identified defects fixed and verified; static-analysis debt tracked separately.

---

## 1. Fixes from this audit pass

| ID | Component | Bug | Severity | Root Cause | Fix | Verification |
|---|---|---|---|---|---|---|
| BUG-033 | `malguard/ml/registry/model_registry.py`, `malguard/ml/provenance.py` | `route_selections.json` (config, no `.joblib`) treated as a model sidecar → phantom binding/provenance failures | HIGH | Raw `glob("*.json")` instead of the shared sidecar rule | Enumerate via `_iter_sidecar_paths()` / `is_sidecar_name()` in `verify_bindings`, `get_active_for_analyzer`, `list_models`, `provenance_report`, `load_all_records` | `1 passed` (endpoint), `65 passed` (m8), `41 passed` (m9) |
| BUG-034 | `tests/unit/test_eval/test_canonical_evaluation.py` | 22 tests diluted to `no_compatible_model` / `model_refusal`; dedup, labels, metrics, thresholds, batching no longer tested | HIGH | Assertions replaced to accommodate a production compatibility gate that blocks the offline harness | Restored HEAD assertions; test-only fixture declares a compatible universal record; production policy unchanged | `22 passed` |
| BUG-035 | `tests/unit/test_ml/test_subtype_candidates.py` | All `*_unified_candidate_` sidecars excluded from the stray-active guard | MEDIUM | Blanket filename exclusion hid enforcing sidecars | Assert no unexpected **active enforcing** sidecar (report-only candidates allowed) | `42 passed` |
| BUG-036 | `tests/unit/test_ml/test_pdf_feature_readiness.py`, `test_pdf_malware_schema.py`, `test_zenodo_pdf_acquisition.py`, `test_benign_pdf_acquisition.py` | Tests scanned the working tree / used ignore hacks; broke on untracked screenshots and substring-matched files | MEDIUM | Filesystem checks instead of Git-tracked/exact-path checks | Use `git ls-files` and exact path/basename matching; removed ignore lists | `10 passed, 1 skipped`; `10 passed`; `10 passed, 1 skipped` |
| BUG-037 | `tests/unit/test_win32_sprint4.py` | 4 tests required an external `E:` volume | LOW | Environment dependency in unit test | Monkeypatch `free_bytes`; skip only when genuinely absent | `78 passed, 2 skipped` |
| BUG-038 | `malguard/report/generator.py`, `tests/unit/test_ml/test_capability_routing.py` | PDF report omitted `evaluation_coverage` shown on dashboard; test asserted only headers | MEDIUM | Weakened assertion + missing render | Restored real assertion; `_capability_block()` renders `evaluation_coverage` | `7 passed` |
| BUG-039 | `tests/unit/test_execution/test_pdf_routing.py` | Hardcoded `pdf_candidate` while the active model is `pdf_xgboost_unified_candidate` | MEDIUM | Test assumed a fixed active model | Resolve the actually-active model via `_resolve_selected_model()` | `6 passed` (combined) |
| BUG-040 | `tests/unit/test_datasets/test_powershell_supplemental.py` | Required unmounted `E:` corpus; asserted corpus presence rather than repo safety | LOW | Environment dependency + wrong invariant | Skip recompute when corpus absent; remove non-safety assertion; Git-tracking checks remain | `10 passed, 1 skipped` |
| BUG-041 | `malguard/analyzers/apk/features.py` | Order-dependent crash: `APK` object has no `get_files_list()` after an experiment module installs its global `androguard.util` shim | MEDIUM | Androguard API variant selected by global import shim | Fall back to `get_files_crc32()` when `get_files_list()` is absent | `47 passed` (both modules together) |

---

## 2. Fixes carried forward from the earlier remediation round (verified)

### Critical security (5)

| ID | File | Issue | Fix |
|---|---|---|---|
| BUG-001 | `config/settings.py:104` | `max_decompression_ratio=100` (zip bomb) | Reduced to 20 |
| BUG-002 | `config/settings.py:120` | `max_archive_entries=10000` | Reduced to 1000 |
| BUG-003 | `config/settings.py:133` | `cookie_secure=False` default | Changed to `True` |
| BUG-004 | `malguard/execution/pool.py:87-101` | `psutil` optional → memory limiting silently disabled | Made required; raises `RuntimeError` if missing |
| BUG-005 | `malguard/security/headers.py` | No Content-Security-Policy header | Nonce-based CSP implemented |

### Runtime bugs (10)

| ID | File | Issue | Fix |
|---|---|---|---|
| BUG-006 | `malguard/ml/universal_features.py:1223` | Return type mismatch | `cast(FeatureVector, complete)` |
| BUG-007 | `malguard/analyzers/pe/raw_record.py:860-865` | Union attribute access on None | Added `context is not None` guards |
| BUG-008 | `malguard/ml/inference.py` (multiple) | `Optional[SubtypeDetection]` attribute access | Added None guards |
| BUG-009 | `malguard/ml/inference.py` | Loose `pe_models()` annotation | `list[tuple[str, ModelCapability]]` |
| BUG-010 | `malguard/ml/inference.py:451-470` | `float(threshold)` before type check | Reordered bool→isinstance→range→float |
| BUG-011 | `malguard/ml/inference.py:532` | Dict access on Optional `resolved` | Added `resolved is not None` guard |
| BUG-012 | `malguard/security_intelligence/threat_intelligence/misp.py:441` | Undefined `attribute_type` | Changed to `indicator_type` |
| BUG-013 | `malguard/security_intelligence/yara/scanner.py` | Unused `time` import / `start` variable | Removed |
| BUG-014 | `malguard/security_intelligence/stix/__init__.py` | Duplicate `make_note` export | Removed duplicate |
| BUG-015 | `malguard/execution/executor.py:623` | Statement inside dict literal | Moved `si_dict` assignment outside |

### Type safety & code quality (14)

| ID | File | Issue | Fix |
|---|---|---|---|
| BUG-016 | `malguard/dashboard/presentation.py:396` | Loop var redefinition | Renamed to `route_data` |
| BUG-017 | `malguard/dashboard/presentation.py:153` | `_candidate_id` called with `str\|None` | Signature accepts `str\|None` |
| BUG-018 | `malguard/dashboard/presentation.py:431` | Type not narrowed | Explicit `dict[str, Any]\|None` annotation |
| BUG-019 | `malguard/api/routes/models.py:576-577` | None passed to required str | Added None checks |
| BUG-020 | `malguard/api/routes/models.py:29` | Missing logger | Added `logger = get_logger` |
| BUG-021 | `malguard/analyzers/msi/analyzer.py:41` | FeatureVector return type | Added cast |
| BUG-022 | `malguard/analyzers/elf/ember_analyzer.py:47` | FeatureVector return type | Added cast |
| BUG-023 | `malguard/analyzers/ooxml/features.py:94` | FeatureVector return type | Added cast |
| BUG-024 | `malguard/analyzers/elf/features.py:70` | `list[str]` in FeatureVector | Added type ignores |
| BUG-025 | `malguard/ml/capability.py:285-291` | `Any\|None` return | Explicit bool conversion |
| BUG-026 | `malguard/ml/verification.py:123` | VerificationRecord construction | Added type ignore |
| BUG-027 | `malguard/security_intelligence/pipeline.py` | Engine call type mismatches | Added Optional handling |
| BUG-028 | `malguard/security_intelligence/threat_intelligence/misp.py:314` | Unused `lists` | Changed to `_ =` |
| BUG-029 | `malguard/security_intelligence/threat_intelligence/misp.py:339-340` | E501 line length | Reformatted ternaries |

### Test infrastructure (3)

| ID | File | Issue | Fix |
|---|---|---|---|
| BUG-030 | `tests/conftest.py` | SPA shell intercepted dashboard HTML tests | `MALGUARD_FRONTEND_LEGACY=1` |
| BUG-031 | `tests/integration/security/test_authentication.py:451,461` | Signup form id checks | `id="signup-form"` / `id="to-signin"` |
| BUG-032 | `tests/integration/security/test_authentication.py:494` | Auth script CSP check | Updated for static JS reference |

---

## 3. Previously failing tests — all resolved

Final unit run: `4197 passed, 390 skipped, 1 xfailed` (zero failures).

| Test | Prior state | Resolution |
|---|---|---|
| `test_binding_verification_passes_for_shipped_models` | Failing (config JSON misread as sidecar) | BUG-033 |
| `test_every_shipped_sidecar_carries_provenance` | Failing (same root cause) | BUG-033 |
| `test_shipped_sidecars_still_parse` | Failing (brittle test glob) | BUG-033 |
| `test_pdf_routes_to_dedicated_pdf_model` | Failing (hardcoded model name) | BUG-039 |
| `test_thresholdless_pdf_model_is_withheld_fail_closed` | Failing (hardcoded model name) | BUG-039 |
| All 22 canonical-evaluation tests | Diluted | BUG-034 |
| Subtype-candidate stray-sidecar guard | Diluted | BUG-035 |
| PDF readiness/schema/Zenodo/benign-PDF tests | Environment-sensitive | BUG-036 |
| Win32 path tests (4), PowerShell tests (2) | Environment-dependent | BUG-037, BUG-040 |
| APK confirmation characterization | Order-dependent crash | BUG-041 |

---

*Last Updated: 2026-11-23. Verification commands and exact counts are in `TEST_EXECUTION_REPORT.md`.*