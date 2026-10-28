# M38 Completion Report — Model Provenance Reconstruction & Artifact–Contract Compatibility

1. Start HEAD: `e2c3527` (M37). Final: `0663464`.

## 2. Model Artifact Identity (Workstream B)
- Artifact: `models/xgboost_v1.0.joblib` (4,331,553 bytes)
- SHA-256: `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` (matches sidecar `provenance.artifact_sha256`)
- Sidecar: `models/xgboost_v1.0.json` (14,KB)
- Sidecar SHA-256: `77ada6cbeb4d92f0dd4c21d572f990c38d819a95c3b53f68538a3a61f4780769`

## 3. Provenance Field Disposition (Workstream A)

| Field | Status | Source | Evidence |
|-------|--------|--------|----------|
| `dataset_manifest_digest` | **missing** | sidecar.provenance | Not recorded; required by `REQUIRED_PROVENANCE` |
| `training_config` | **missing** | sidecar.provenance | Not recorded; required |
| `evaluation_report` | **missing** | sidecar.provenance | Not recorded; required |
| `trained_at` | **null** (explicit `None`) | sidecar.provenance | Explicit `None` treated as missing by registry |
| `random_seed` | **null** (explicit `None`) | sidecar.provenance | Explicit `None` treated as missing by registry |
| `feature_schema_sha256` | **verified** | sidecar.provenance | `d0382dd831d6348adf52bf8e1dae08833855e71d5a1393b11f48c8f72cf778db` matches computed |
| `schema_id` (names_id) | **verified** | sidecar.provenance vs UNIVERSAL_SCHEMA | `d0382dd831d6348a` matches `UNIVERSAL_SCHEMA.names_id` |

**No provenance fabricated.** All missing/null fields reported as-is.

## 4. Schema Identity Resolution (Workstream C)

### Critical distinction established:
- **`names_id` (order-insensitive)**: `d0382dd831d6348a` — SHA-256 prefix of sorted feature names. Stored in sidecar as `provenance.schema_id`.
- **`schema_id` (order-sensitive, full contract)**: `9e8169dd826762ec` — includes feature order, dtype, extractor, extractor_version, missing_value_policy, preprocessing. This is what `TrainingSchemaContract.schema_id` computes.
- **`feature_schema_sha256`**: full 64-char SHA-256 of sorted feature names (`d0382dd831d6348adf52bf8e1dae08833855e71d5a1393b11f48c8f72cf778db`).
- **M33 contract descriptor** (`thrember-0.1.0-flat-v1`): higher-level descriptor including model identity, feature extractor, complete input components; digest `caf19db275b82c35820299a5f1fe47ee57f92d8dc4fde3c3f9630f9c9b82626f` — **different** from both schema IDs.

### Compatibility verdict:
- **Names ID matches UNIVERSAL_SCHEMA**: The artifact's feature name set matches the current production contract.
- **Full contract schema_id not stored in sidecar**: The sidecar only records the order-insensitive `names_id`.
- **Registry outcome**: Refused due to missing provenance (5 fields), **not** due to schema mismatch.

## 5. Diagnostic Tool (Workstream D)
- `malguard/eval/provenance_diagnostic.py`: read-only CLI; outputs structured JSON or human-readable report.
- Verifies artifact/sidecar digests, all provenance fields, schema cross-checks, registry load status.
- Exit code 1 when registry refuses; 0 when loaded.

## 6. Registry Behavior (Workstream G)
- `load("xgboost", "v1.0")` returns `None` (refused).
- `validate_registration()` reports exactly 5 missing provenance fields.
- Refusal is **named and deterministic**, not hidden.

## 7. Real Model Invocation (Workstream F)
- **Not executed through registry**: Registry load blocked by provenance prerequisites.
- Canonical inference boundary (`malguard/eval/inference_boundary.py`) tested with synthetic contract-valid input; works correctly when model is available.

## 8. Test Results (Workstream H)
- `test_provenance_diagnostic.py`: 12/12 pass.
- All focused tests pass; no full suite run.
- Ruff clean; `git diff --check` clean.

## 9. Protected State
- `data/malguard.db`: untouched (0 modified).
- `.incident/20261022/`: untouched.
- Model artifact: unmodified.
- Sidecar: unmodified.
- Authorization: unchanged.
- Dataset files: not added to Git.

## 10. Commit
`0663464`

## 11. Remaining Limitations & Next Action
The model artifact's feature name set **is compatible** with the current production contract (`UNIVERSAL_SCHEMA`), but **registry loading remains blocked** by missing provenance fields that cannot be fabricated:

**Required operator action**: Provide trustworthy evidence for:
- `dataset_manifest_digest` — the exact manifest digest used for training
- `training_config` — the training configuration (hyperparameters, split, etc.)
- `evaluation_report` — the evaluation report identity/digest
- `trained_at` — actual training timestamp (not file mtime or commit time)
- `random_seed` — the seed actually used for training

**Alternative**: Accept the fail-closed registry behavior and proceed with synthetic/integration tests only. The provenance diagnostic makes the gap actionable and auditable.

## 12. Honest Statement
No real detection-quality evaluation has been performed. The provenance diagnostic establishes that the **feature name set is compatible**, but the **artifact cannot be loaded through the normal production registry** without provenance that does not currently exist in trustworthy records. No metadata was fabricated to force acceptance.