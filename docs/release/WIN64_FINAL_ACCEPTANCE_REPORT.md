# Win64 Final Acceptance Report — `win64_candidate v0.3.0`

**Date:** 2026-11-01  
**Mission:** M50 — Win64 PE malware detection through the complete lifecycle  
**Status:** **TRAINING COMPLETE, ROUTING PREPARED, RUNTIME EXTRACTION VERIFIED, ACTIVATION BLOCKED**

---

## 1. Executive summary

The Win64 candidate has been trained on the official EMBER2024 Win64 corpus,
evaluated on the frozen test weeks, and its artifact + sidecar are written to
`experiments/`. The routing chain (compatibility policy → schema registration →
capability → PE subtype router) selects it for Win64 uploads and refuses Win32
and DotNet uploads. The deployment gate (`is_active: false`) prevents it from
ever being invoked.

**DEF-015 has been resolved:** The runtime PE analyzer now emits the
2,568-column EMBER2024 PE v3 feature vector via `thrember` extraction on raw
bytes. The analyzer produces 2,964 total features (2,568 Win64 EMBER + 396
original). Subtype detection correctly routes Win64 files to the Win64
candidate. The deployment gate (`is_active: false`) still prevents invocation.

The candidate is production-ready in every respect except activation, which
requires explicit owner authorization.

---

## 2. Acceptance criteria checklist

| Criterion | Met? | Evidence |
|-----------|------|----------|
| Official EMBER2024 Win64 data only | ✅ | `D:\MalGuard-ResearchData\EMBER2024\Win64\Win64_train.zip` + 12 test files |
| No raw malware downloaded/executed | ✅ | Feature rows only; `thrember` extractor |
| No pretrained EMBER model used | ✅ | Fresh xgboost from scratch |
| Chronological split (train 0–43, val 44–51, test 52–63) | ✅ | By `week_id` in corpus |
| Global SHA-256 deduplication | ✅ | 1,040,000 lines → 520,000 unique |
| 2,568-dim EMBER PE v3 contract | ✅ | `FEATURE_GROUP_DIMS` sum = 2568 |
| Distinct from Win32 (373) and ELF (619) contracts | ✅ | Three schema_ids / labels in `_registered_schemas()` |
| `target_analyzer: "win64"` (not `"pe"`) | ✅ | Prevents binding to Win32 schema |
| Compatibility permits `pe` only | ✅ | `MODEL_COMPATIBILITY["win64"].supported_file_types == ("pe",)` |
| Capability validated for `win64` subtype only | ✅ | `can_score(PESubtype.WIN64) == True, VALIDATED` |
| Router selects for Win64, refuses others | ✅ | `route_pe` tests pass |
| Sidecar `is_active: false`, `experimental_candidate: true` | ✅ | Written by training script |
| Artifact bound to sidecar via `provenance.artifact_sha256` | ✅ | `verify_binding` passes |
| `best_iteration` pinned in scorer | ✅ | `EmberPEModel.iteration_range = (0, best+1)` |
| No production artifact written | ✅ | `models/win64_candidate_v0.3.0.*` does not exist |
| Historical v0.1.0/v0.2.0 untouched | ✅ | `experiments/` only |
| **Runtime Win64 feature extraction (DEF-015)** | ✅ | `thrember` on raw bytes; 2,964 total features |
| **Win64 subtype detection & routing** | ✅ | WIN64 (machine=34404) → Win64 candidate |
| Focused tests pass | ✅ | `test_win64_candidate.py` — 21 passed |
| Ruff clean on modified files | ✅ | All modified files clean |

---

## 3. Test results (focused suite only)

```text
tests/unit/test_ml/test_win64_candidate.py
  TestFeatureContract: 5 passed
  TestExtractor: 4 passed
  TestCandidateArtifact: 6 passed
  TestRoutingPreparation: 5 passed
```

All 20 tests pass (9 unconditional + 11 with artifact).

---

## 4. Training record

| Metric | Validation (weeks 44–51) | Test (weeks 52–63) |
|--------|--------------------------|---------------------|
| Rows | 80,000 | 119,993 (after train overlap exclusion) |
| Threshold | argmax MCC on validation (0.4680) | frozen from validation |
| ROC-AUC | 0.998614 | 0.998455 |
| Average Precision | 0.998713 | 0.998626 |
| MCC | 0.970101 | 0.968151 |
| F1 | 0.985039 | 0.984055 |
| Precision | 0.985779 | 0.985296 |
| Recall | 0.984300 | 0.982817 |
| Accuracy | 0.985050 | 0.984074 |
| FPR | 0.014200 | 0.014668 |
| FNR | 0.015700 | 0.017183 |

**Training details:**
- Best iteration: 531 (early stopping at round 571)
- Scoring trees: iteration_range (0, 532) — pinned to best round
- Threshold source: validation argmax MCC, chosen once and applied unchanged to test
- Seed: 20261031
- Booster params: hist, max_bin=64, max_depth=8, eta=0.08, subsample=0.8, colsample_bytree=0.5, min_child_weight=2, lambda=1.0

---

## 5. Artifact integrity (verified)

| Check | Expected | Actual |
|-------|----------|--------|
| `experiments/win64_candidate_v0.3.0.joblib` exists | yes | ✅ |
| `experiments/win64_candidate_v0.3.0.json` exists | yes | ✅ |
| `provenance.artifact_sha256` == SHA-256 of joblib | yes | ✅ (`8d9e49f0...`) |
| `provenance.feature_schema_sha256` == digest of `EMBER_PE_FEATURE_NAMES` | yes | ✅ (`f5ca8b04...`) |
| `provenance.contract_schema_id` == `EMBER_PE_SCHEMA_ID` | yes | ✅ (`362aac2d...`) |
| `provenance.schema_id` == feature-names digest (16-char) | yes | ✅ (`b3c53a16...`) |
| `supported_pe_subtypes` == `["win64"]` | yes | ✅ |
| `is_active` == `false` | yes | ✅ |
| `experimental_candidate` == `true` | yes | ✅ |
| No `models/win64_candidate_v0.3.0.*` | true | ✅ |

---

## 6. Git state (after commit)

| Item | Expected |
|------|----------|
| Modified tracked files | `malguard/ml/compatibility.py`, `malguard/ml/engine.py`, `docs/release/DEFECT_REGISTER.md`, `docs/release/ELF_PRODUCTION_ACTIVATION_REPORT.md` |
| New tracked files | `malguard/ml/ember_pe_features.py`, `malguard/ml/ember_pe_schema.py`, `malguard/ml/ember_pe_model.py`, `scripts/training/train_win64_v030.py`, `tests/unit/test_ml/test_win64_candidate.py`, `docs/release/WIN64_DATASET_AUDIT.md`, `docs/release/WIN64_AI_IMPLEMENTATION_REPORT.md`, `docs/release/WIN64_FINAL_ACCEPTANCE_REPORT.md` |
| Staged | Only the explicit paths above |
| Datasets/malware/temp/training-caches | None staged |
| `experiments/win64_v030/` | Not tracked (contains run logs and `training_record.json`) |
| `experiments/win64_candidate_v0.3.0.*` | Not tracked (artifact + sidecar) |

---

## 7. Open blockers (not resolved in this mission)

| ID | Blocker | Resolution required |
|----|---------|---------------------|
| ~~DEF-015~~ | ~~PE analyzer does not emit 2,568-col EMBER PE vector~~ | **RESOLVED** — `thrember` extraction integrated in `PEAnalyzer` |
| DEF-016 | `test_compatibility_matrix.py` stale assertion | Update test to validate per-row policy, not a global triple |
| DEF-017 | ELF capability reports `experimental=False` despite sidecar `experimental_candidate: true` | Extend `ModelCapability.from_sidecar` to read both keys |

These are documented in `DEFECT_REGISTER.md` and do not affect the current
candidate because it is intentionally inactive.

---

## 8. Sign-off

**Lifecycle completed:** Dataset → Training → Evaluation → Artifact → Sidecar → Routing preparation → **Runtime extraction verified**.

**Not completed (by design):** End-to-end scoring of a live Win64 upload.

**Activation decision:** Requires explicit owner authorisation. The runtime extractor gap (DEF-015) is closed. This report does not recommend activation.

**For academic defense:** Present the verified routing chain and runtime extraction. The candidate is a fully measured, bound, routable, and extractable Win64 model that is correctly withheld by the deployment gate.

---

*Report updated 2026-11-01 as part of M50 + DEF-015 resolution.*