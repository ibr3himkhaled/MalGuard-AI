# Rollback Instructions — AI/ML Production Activation Mission (2026-11-15)

This mission made **exactly one production change**: the promotion of
`script_candidate v0.1.0` (PowerShell AI) to active, via a sidecar flip in its
dedicated serving family. The generic model registry, every model artifact, the
APK serving pair, and all thresholds were verified byte-identical before and
after (`production_integrity.json`, `artifact_integrity.json`).

## Rollback A — disable the promoted SCRIPT model (route-specific)

1. Flip the sidecar back to inactive:
   ```
   D:\MalGuard\.venv\Scripts\python.exe -X utf8 -u D:\MalGuard\experiments\ai_ml_production_activation\flip_script_active.py false
   ```
   (or restore the pristine pre-activation copy:
   `D:\MalGuard-ResearchData\ai_ml_activation_backup\dedicated_script_v010_sidecar.json`
   → copy over `experiments\exp-009-script-model\script_candidate.sidecar.json`).
2. Verify read-back: `is_active` is `false` in the sidecar.
3. Verify the route: a PowerShell upload returns the static/inconclusive
   behavior (`test_pe_inference.py::test_script_is_inconclusive_and_says_why`
   passes again).
4. Verify unrelated routes still work: dotnet → C2, native → win32/win64, PDF,
   ELF, Excel, Word, APK (dedicated loader).

The artifact bytes (`exp-009-script-model.joblib`, SHA-256
`c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2`) were never
modified; no artifact rollback is required or possible.

## Rollback B — restore any other production route

No other route was changed by this mission, so no rollback is needed. If a
route must still be restored, use the pre-activation snapshot:

- Backup directory: `D:\MalGuard-ResearchData\ai_ml_activation_backup\`
  (all 11 production sidecars as `sidecar_*.json`, artifact hash files,
  git head/status, `pre_activation_snapshot.json`).
- Restore a sidecar by copying the corresponding `sidecar_<name>.json` back to
  `models\<name>.json`, then verify `model_registry_integrity.json` checks
  (hash-bound, loadable) and rerun the routing checks in
  `integrity_and_routing.py`.
- **Never** restore by copying artifacts: the `.joblib` bytes were and must
  remain unchanged; only sidecar activation state is reversible state.

## Rules

- Roll back only the affected route; do not touch unrelated successful routes.
- No git operations are required or permitted (no commits/pushes).
- Keep all experimental candidates, evidence and this evidence directory intact.
