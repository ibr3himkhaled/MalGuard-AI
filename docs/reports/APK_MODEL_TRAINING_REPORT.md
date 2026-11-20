# APK Model Training Report

**Status:** experimental candidate trained  
**Date:** 2026-11-06  
**Seed:** 20261104  

## Dataset

- **Dataset:** LAMDA Baseline (Baseline config)
- **Features:** 4561 (VarianceThreshold=0.001)
- **Temporal splits:** Train=2013-2020, Val=2021, Test=2022-2025
- **Samples:** Train=240377858295, Val=59563144165, Test=208474613930

## Models Trained

- Logistic Regression
- LightGBM  
- XGBoost

## Best Model: XGBoost

- Threshold: 0.2149 (Youden's J)
- Val MCC: 0.9338

## Test Metrics

| Metric | Value |
|---|---|
| MCC | 0.9210 |
| F1 | 0.9374 |
| Precision | 0.9573 |
| Recall | 0.9184 |
| FPR | 0.0113 |
| FNR | 0.0816 |
| ROC-AUC | 0.9813 |
| PR-AUC | 0.9679 |

## Artifacts

- Model: experiments\apk_candidate\apk_candidate_v0.1.0.joblib (SHA-256: 38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570)
- Sidecar: experiments\apk_candidate\apk_candidate_v0.1.0.json (SHA-256: 7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7)

## Limitations

- Test set (2022-2025) previously inspected in baseline experiment
- No independent unseen test set available
- Future independently acquired temporal dataset needed for final confirmation
- No production model modified or activated
