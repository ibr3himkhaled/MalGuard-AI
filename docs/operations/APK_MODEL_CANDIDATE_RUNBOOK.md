# APK Candidate Runbook

**Model:** APK Candidate v0.1.0 (XGBoost)  
**Status:** Experimental — NOT ACTIVE  
**Candidate SHA-256:** `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570`  
**Sidecar SHA-256:** `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7`  
**Feature count:** 4,561 (LAMDA Baseline)  
**Threshold:** 0.21490493416786194 (Youden's J)

---

## 1. Model Artifacts

| File | Path | SHA-256 |
|---|---|---|
| Model | `experiments/apk_candidate/apk_candidate_v0.1.0.joblib` | `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570` |
| Sidecar | `experiments/apk_candidate/apk_candidate_v0.1.0.json` | `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7` |

---

## 2. Feature Extraction Pipeline

The candidate uses the LAMDA Baseline static feature extraction pipeline:

1. **APK decompilation:** apktool 2.9.3
2. **Token extraction:** Official LAMDA `SmaliFeatures` extractor (from `iqsec-lab/lamda` commit `7728bfaf`)
3. **Metadata:** AndroZoo/VirusTotal metadata (label, family, vt_count, year_month)
4. **Vectorization:** LAMDA `feature_mapping.csv` maps tokens to `feat_0` through `feat_4560`
5. **Vector:** 4,561-dim binary sparse vector

---

## 3. Activation Checklist (DO NOT EXECUTE — Candidate is Experimental)

Before any activation, the following must be verified:

- [ ] Independent external validation on non-LAMDA APK samples
- [ ] Concept drift mitigation strategy validated
- <|open|>argument key="thought" type="string"<|sep|>Owner approval for activation
- [ ] Production integration testing in staging environment
- [ ] Rollback plan documented and tested
- [ ] Performance SLA approved

## 4. Rollback Procedure

If activation causes issues:

1. Set `is_active: false` in sidecar
2. Restart inference service
3. Verify production APK route falls back to Universal APK model
4. Investigate root cause before re-attempting activation

---

## 5. Known Limitations

- Temporal generalization: Recall drops from 0.9519 (2022) to 0.0000 (2025)
- Low malware prevalence in recent years (0.05% in 2025)
- No independent external validation (no raw APK binaries available from external sources)
- Family turnover between training and test periods

---

## 6. Do Not Modify

- Do not modify `is_active` field
- Do not modify `threshold` value
- Do not modify `feature_count`
- Do not modify `target_analyzer`
- Do not modify production models or routing