# PowerShell central-route integration report

**Date:** 2026-12-13
**Branch:** `feat/powershell-central-route`
**Verdict:** **the reviewed PowerShell candidate is a first-class central route.**
Discovery, static verification, the unified matrix, `ModelSelectionManager`
selection, and executor inference now all use the same selected candidate.
Operational selection is not quality approval: the candidate stays
experimental and report-only.

## 1. Route and artifact identity

| Item | Value |
|---|---|
| Public format | `PowerShell` (`.ps1`) |
| Route / ML route | `powershell` (`FileFormat.SCRIPT`) |
| Candidate | `powershell_candidate` v0.1.0 |
| Algorithm | XGBoost (`XGBClassifier`) |
| Artifact | `experiments/exp-009-script-model/powershell_candidate_v0.1.0.joblib` |
| Artifact SHA-256 | `c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2` |
| Sidecar | `experiments/exp-009-script-model/powershell_candidate_v0.1.0.sidecar.json` |
| Sidecar SHA-256 | `0ffdeef939190f41fefa41672e4c30b0bc09f3a12cb3167053a2f523c704b21b` |
| Feature contract | 55 features, schema `26869606c400d673` (`2bfc86a9e821a27d`) |
| Threshold | 0.4617879934803036 (validation-selected) |
| Dataset | `wwe123/Benign_and_malicious_PowerShell_scripts`, 30,595 rows; 26,242 after deduplication/label-conflict exclusion |
| Validation | 3,937 rows: accuracy 0.9716, precision 0.9878, recall 0.9519, F1 0.9695, MCC 0.9434, FPR 0.0106 |
| Test (recorded, not used for selection) | 3,936 rows: accuracy 0.9718, recall 0.9594, MCC 0.9436, FPR 0.0169 |
| State | `experimental`, active; operational selection `quality_pass` / `active`; effective enforcement **report_only** |

The reviewed sidecar records `target_analyzer: "script"` and
`supported_script_types: ["powershell"]`. That value is preserved as the
source fact; the discovery adapter presents the public route as `powershell`
because PowerShell is the candidate's entire training population. Nothing in
the sidecar is rewritten.

**Observed inconsistency (reported, not hidden):**
`experiments/exp-009-script-model/provenance.json` records
`activated: false` while the sidecar records `is_active: true` with an
activation authority dated 2026-11-15. The central route follows the reviewed
sidecar; the discrepancy is left visible rather than silently normalized.

## 2. Discovery and registration

`malguard/ml/powershell_candidate.py` discovers only a pair that satisfies all
of:

- source analyzer is `script` or `powershell`;
- `supported_script_types` contains `powershell`;
- candidate name is exactly `powershell_candidate` (the inactive
  `script_candidate` sidecar is the historical alias of the same bytes, not a
  second candidate);
- the recorded feature list equals `FEATURE_NAMES` **in order**;
- `schema_id` is `26869606c400d673`;
- the artifact's SHA-256 is the pinned
  `c3626088…6e7fc2`.

A clean checkout carries the same artifact under the tracked experiment name
`experiments/exp-009-script-model/exp-009-script-model.joblib`. Discovery
accepts that byte-identical file only because the pinned digest proves identity;
any other artifact is ignored. No artifact, sidecar, or model state is mutated
or fabricated.

`powershell` is now in `PRODUCTION_ROUTES`, `ROUTE_FILE_TYPES`, and
`MODEL_COMPATIBILITY` (`script` file type, schema version `0.1.0`). The legacy
`script` analyzer family remains a compatibility record and is still excluded
from automatic route discovery; non-PowerShell script content is unchanged.

## 3. Verification (static only)

`malguard/ml/verification.py::_verify_powershell_cell` loads the selected pair
without executing the uploaded script and proves:

1. artifact file exists and matches the digest recorded in the matrix;
2. the sidecar's feature list is the 55-feature contract in order;
3. the sidecar/artifact schema id is `26869606c400d673`;
4. the estimator consumes exactly 55 features;
5. one real `predict_proba` smoke inference over a zero vector succeeds.

Live result for the XGBoost cell:

```
route=powershell algorithm=XGBoost candidate=powershell/XGBoost/powershell_candidate@v0.1.0
artifact_sha256=c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2
schema_id=26869606c400d673
load_success=True schema_match=True inference_success=True
```

Random Forest and LightGBM have no PowerShell candidate; those cells stay empty
and are never filled with another format's model.

## 4. Unified matrix and central selection

`build_matrix()` now reports **20 routes × 3 algorithms = 60 cells**: 56 carry
a registered/discovered candidate and 4 are honestly empty (APK and PowerShell
each have only an XGBoost candidate). The regenerated manifest
`docs/reports/ROUTE_ALGORITHM_VERIFICATION_MANIFEST.json` records 56 verified,
0 failed, 4 empty.

`ModelSelectionManager` evaluates the `powershell` route through the same tiered
policy and unchanged quality gates (`MIN_SELECTION_RECALL = 0.50`,
`MAX_SELECTION_FALSE_POSITIVE_RATE = 0.20`). Live resolution:

```
model=powershell_candidate v0.1.0 algorithm=XGBoost
schema_id=26869606c400d673
artifact_sha256=c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2
status=active effective_enforcement_mode=report_only enforcement_eligible=False
```

The selection persists to `models/route_selections.json` under route
`powershell`, together with the artifact digest, schema id, evidence class,
tier, status, and quality-gate result. Operational selection and quality
approval remain distinct states; the candidate is experimental, so the
effective mode is report-only.

## 5. Executor inference

`AnalysisExecutor._predict_script` no longer names a model. It calls
`resolve_for_inference("powershell")` and serves exactly that candidate:

- no selection → ML withheld with an explicit reason;
- selected candidate inactive → withheld;
- selected artifact missing → withheld;
- loaded sidecar identity differs from the selection → withheld as an identity
  mismatch, never reported under the selected name;
- no fallback to the `script` service default, the universal model, or another
  route's artifact.

The loaded identity, digest, schema id `26869606c400d673`, 55-feature count,
threshold and governance state are recorded in the `MLResult`. A changed
central selection changes the loaded service (the cache key includes identity,
path and digest). Language gating is unchanged: only content-detected PowerShell
is scored; JavaScript, Batch, Python and VBScript remain static-analysis only.

The obsolete PowerShell dedicated overlay was retired from
`malguard/ml/dedicated_inference.py`; `dedicated_capabilities()` now returns APK
only. The dashboard/API derive the Scripts state from the central route:
`ml_state=selected`, `ml_candidate=powershell_candidate`,
`ml_route=powershell`, and the note names PowerShell explicitly while other
script extensions stay static-only. Frontend dead copy for the removed
`partial` state was deleted; no other Script behaviour changed.

## 6. Tests

Focused suites: **145 passed** across route lifecycle, compatibility matrix,
unified matrix, verification manifest, dedicated inference, automatic champion,
automatic workflow, presentation, frontend presentation, and script-language
routing.

New `tests/unit/test_ml/test_powershell_central_route.py` covers:

- first-class route registration and the `/api/v1/models/routes` contract;
- discovery of the reviewed pair and rejection of a wrong-digest artifact;
- acceptance of the tracked byte-identical experiment artifact;
- selection persistence and report-only/experimental resolution;
- matrix + manifest cell proof (`load`, `schema`, `inference`);
- executor scoring with the selected identity;
- withholding with no selection;
- withholding on a mismatched identity;
- service binding to the selection rather than a global default.

Broader local run: 51 failures remain in `models/`-dependent PE/MSI/registry and
embedded-artifact tests. These also fail with this branch's tracked changes
stashed (spot-checked across five classes) and match the known local `models/`
junction drift; they are not PowerShell regressions and no test was weakened.

Docker build/compose was not run: this host has no Docker command or daemon.

## 7. Reproduction

```powershell
$env:PYTHONPATH = (Get-Location).Path
& C:\Users\Ibrahim\MalGuard\.venv\Scripts\python.exe -m pytest `
  tests/unit/test_ml/test_powershell_central_route.py -q
& C:\Users\Ibrahim\MalGuard\.venv\Scripts\python.exe `
  scripts/verify_route_algorithm_execution.py
```

The verification manifest is generated evidence and is not tracked; the
sidecar is the committed source fact. The `.joblib` is not committed: the
tracked `exp-009-script-model.joblib` is byte-identical and accepted by the
pinned digest.

## 8. Remaining blockers

1. **Docker verification unavailable** on this host; image/compose behaviour is
   unverified.
2. **Local `models/` drift** keeps registry/artifact tests red; it is
   environment state, not this branch. Do not repair it by editing `models/`.
3. **Artifact publication decision:** the reviewed `.joblib` is not tracked.
   A deployment must stage it (or the byte-identical tracked experiment file);
   discovery fails closed if neither is present.
4. **Provenance mismatch** (`provenance.json.activated=false` versus
   sidecar `is_active=true`) remains for the model owner to reconcile; the
   route reports the sidecar state and stays report-only.
