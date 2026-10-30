# Paired candidate comparison

- Corpus cache key: `56a00b1c8d49aade`
- Split manifest: `experiments\exp-012-win32-v03\split_manifest.json` (`a4df67c97ece4a35...`)
- Split manifest binding: **VERIFIED**
- Test rows: 346,553 (175,015 malicious / 171,538 benign)
- Test identity digest: `ae2c7ba1afee5d9cda4eff75b38b20095bab31abcd12412ebadb2d50bd989d0d`
- Paired bootstrap: 1000 resamples, seed 20261030

| Operating point | Model | Threshold | FPR | FNR | MCC | ROC AUC |
| --- | --- | --- | --- | --- | --- | --- |
| each_artifact_recorded | baseline | 0.417382 | 0.01593 | 0.03300 | 0.9510 | 0.9974 |
| each_artifact_recorded | candidate | 0.417382 | 0.01593 | 0.03300 | 0.9510 | 0.9974 |
| common_production_threshold | baseline | 0.410000 | 0.01629 | 0.03264 | 0.9510 | 0.9974 |
| common_production_threshold | candidate | 0.410000 | 0.01629 | 0.03264 | 0.9510 | 0.9974 |
| equal_validation_fpr | baseline | 0.000567 | 0.41991 | 0.00031 | 0.6406 | 0.9974 |
| equal_validation_fpr | candidate | 0.000567 | 0.41991 | 0.00031 | 0.6406 | 0.9974 |

## Paired differences (candidate - baseline)

| Operating point | ΔFPR (95% CI) | ΔFNR (95% CI) | ΔMCC (95% CI) | McNemar p |
| --- | --- | --- | --- | --- |
| each_artifact_recorded | +0.00000 (+0.00000, +0.00000) | +0.00000 (+0.00000, +0.00000) | +0.00000 (+0.00000, +0.00000) | undefined |
| common_production_threshold | +0.00000 (+0.00000, +0.00000) | +0.00000 (+0.00000, +0.00000) | +0.00000 (+0.00000, +0.00000) | undefined |
| equal_validation_fpr | +0.00000 (+0.00000, +0.00000) | +0.00000 (+0.00000, +0.00000) | +0.00000 (+0.00000, +0.00000) | undefined |

Differences are defined as candidate minus baseline. A negative ΔFPR or
ΔFNR favours the candidate; a positive ΔMCC favours it. `null` means the
metric is undefined on these rows, not that it is zero.
