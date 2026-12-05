# AI/ML Production Activation — Evidence Directory

Mission: **Complete AI/ML model promotion to active production** (2026-11-15),
explicitly authorized by the project owner. Scope: inventory every trained
AI/ML candidate across all analyzer routes, promote eligible champions, run
comprehensive regression testing, and record evidence.

## Outcome

- **9 of 10 routes already had their verified champion active** (Win32 v0.3.0,
  Win64 v0.3.0, .NET candidate_c2 v0.1.0, PDF v0.3.0, Excel v0.3.0, Word v0.3.0,
  ELF v0.2.0, APK v0.3.0 dedicated) — preserved unchanged.
- **One genuine promotion: SCRIPT/PowerShell** (`script_candidate v0.1.0`).
  Trained and evaluated (test MCC 0.94361, recall 0.9594, FPR 0.0169,
  AUC 0.99493), complete hash-verified serving path, activation previously
  withheld only pending authority → **activated** via the family-appropriate
  mechanism (atomic sidecar `is_active` flip + read-back). Artifact bytes
  untouched (SHA-256 `c362608873cf754d…` verified before and after).
- Routes without deployable ML remain **honestly static-only** (Python/JS/
  Batch/VBScript scripts, OOXML/MSI/RTF/ODF/archives); no model was fabricated.
- Universal PE fallback was **not** reintroduced (deliberate retirement kept).
- No commits, no pushes, no deletions; no retraining, thresholds unchanged.

## Files

| File | Content |
|---|---|
| `pre_activation_snapshot.json` | Full pre-change state (11 registry sidecars + hashes, APK/SCRIPT dedicated artifacts, git head/status) |
| `model_inventory.json` | Inventory of all production-registry models + dedicated serving models |
| `route_inventory.json` | Route → model mapping |
| `candidate_selection_report.json` | Per-route candidate assessment and champion selection |
| `artifact_integrity.json` | Live byte-level integrity of all artifacts vs snapshot |
| `registration_results.json` | Registrations (none needed) and activations performed |
| `activation_results.json` | Final activation results + verification checks |
| `routing_regression_tests.json` | Routing isolation checks (dotnet/native/win64/universal) |
| `model_registry_integrity.json` | Registry integrity: 11 models hash-bound, loadable, states verified |
| `feature_contract_validation.json` | Feature schemas/dims/thresholds per serving path |
| `application_smoke_tests.json` | FastAPI app smoke tests (TestClient, isolated storage) |
| `full_test_results.json` | Complete unit+integration regression record with A/B-verified failure attribution |
| `production_integrity.json` | Final integrity recheck: zero unauthorized changes |
| `final_activation_matrix.json` | The final per-route activation matrix |
| `rollback_instructions.md` | Recoverable rollback for the promoted route |
| `script_activation_result.json` | SCRIPT activation record (read-back verified) |
| `script_route_validation.json` | SCRIPT route validation 11/11 PASS |

Helper scripts (`scan_models.py`, `make_pre_activation_snapshot.py`,
`build_inventory.py`, `activate_script_model.py`, `script_route_validation.py`,
`integrity_and_routing.py`, `flip_script_active.py`,
`feature_contract_validation.py`, `production_integrity_check.py`,
`regen_artifact_integrity.py`) document exactly how each JSON was produced and
are reproducible.

Out-of-tree backup: `D:\MalGuard-ResearchData\ai_ml_activation_backup\`.

Full report: `docs/reports/MALGUARD_COMPLETE_AI_ML_PRODUCTION_ACTIVATION_REPORT.md`.
