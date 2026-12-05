# Model Naming Standardization — Evidence Directory

Mission: **Unified AI/ML model naming and artifact refactoring** (2026-11-16),
authorized by the project owner. Naming/organization only — no model behavior,
bytes, thresholds, schemas or activation states changed.

## Convention

`<file_type>_candidate_v<major>.<minor>.<patch>`

## Canonical renames executed (artifact bytes verified identical)

| Route | Old identifier | New identifier |
|---|---|---|
| Managed .NET | candidate_c2 v0.1.0 | **dotnet_candidate v0.1.0** |
| PDF | pdf_malware_candidate v0.3.0 | **pdf_candidate v0.3.0** |
| Legacy Excel (.xls) | legacy_excel_macro_robust_candidate v0.3.0 | **excel_candidate v0.3.0** |
| Legacy Word (.doc) | legacy_word_macro_robust_candidate v0.3.0 | **word_candidate v0.3.0** |
| ELF | ember_elf_candidate v0.2.0 | **elf_candidate v0.2.0** |
| SCRIPT/PowerShell | script_candidate v0.1.0 | **powershell_candidate v0.1.0** |

Already conforming (no change): win32_candidate v0.3.0, win64_candidate
v0.3.0, apk_candidate v0.3.0.

Intentionally preserved archived names: ember_elf_candidate v0.1.0 (inactive),
universal xgboost/lightgbm/random_forest v1.0 (retired; m9 overlay + m11
checkpoint digests bound to them), all `experiments/` research artifacts and
training records, unit-test fixture models, APK preserved originals,
exp-009 `provenance.json` + `independent_audit/`.

## Files

| File | Content |
|---|---|
| `pre_naming_snapshot.json` | Full pre-change state (sidecars copied out-of-tree) |
| `naming_map.json` | Complete old→new map + preserved-name rationale + scope |
| `rename_results.json` | Per-rename verification (artifact hash + sidecar name) |
| `reference_inventory_raw.json` | Reference counts per identifier per area |
| `reference_update_inventory.json` | Every file edited + what was intentionally not updated |
| `post_rename_verification.json` | 30/30 checks: hashes, registry, routing, loaders, labels |
| `sha_verification.json` | Before/after SHA-256 verification summary |
| `registry_and_routing_results.json` | Registry + routing + dedicated serving + app smoke results |
| `test_results.json` | Full unit+integration regression diff (no new failures; honest ledger) |
| `git_delta.json` | Final git-delta reconciliation vs the pre-naming baseline |
| `coverage_audit.json` + `coverage_probe.py` / `coverage_probe2.py` | AI/ML coverage audit: route inventory, live router/loader probes, counts (16 routes, 9 ML-active, 56.25 %) |
| `edit_*.py`, `execute_renames.py`, `verify_post_rename.py`, `check_stale.py` | Reproducible scripts |

Out-of-tree backup: `D:\MalGuard-ResearchData\model_naming_backup\`.

Full report: `docs/reports/MALGUARD_MODEL_NAMING_STANDARDIZATION_REPORT.md`.
