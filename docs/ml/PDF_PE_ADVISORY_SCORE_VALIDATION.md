# PDF & PE Advisory ML Score Validation

**Status:** point-in-time validation of the PDF and PE inference paths, recorded after the 2026-12-09 Windows acceptance run.
**Scope:** why a benign PDF and a benign PE showed high malicious-class scores, and what the scores do and do not mean.

## Observed result

During Windows acceptance on 2026-12-09, two benign fixtures received high
positive-class (malicious-class) scores while the static risk stayed low:

| Fixture | Format | Model | P(malicious class) | Static risk | Final verdict |
|---|---|---|---:|---:|---|
| `benign_document.pdf` (1,085 B) | pdf | `pdf_xgboost_unified_candidate v1.0.0` | 0.7757 | 0.5 / 100 | low risk |
| `benign_native.exe` (1,024 B) | pe | `win32_candidate v0.3.0` | 0.9891 | 0.0 / 100 | low risk |

## What the value is

- `ml_confidence` is the estimator's **positive-class score**,
  `predict_proba[:, 1]`. Class `1` is the malicious class (training label map
  `{"benign": 0, "malicious": 1}`); both artifacts expose `classes_ = [0, 1]`.
  The displayed value therefore **is** the malicious-class output — it is not an
  inverted benign score.
- It is **uncalibrated**. No shipped sidecar records a calibration procedure
  (`calibration_status = "not_recorded"`), so the value is not a real-world
  likelihood. The API (`ml_confidence_semantics`), the PDF report and the console
  state this explicitly.
- The predicted class follows the artifact's declared threshold:
  `pdf_… v1.0.0` at 0.5; `win32_candidate v0.3.0` at 0.4173818315437171
  (validation Youden-J, frozen). `malguard/ml/threshold.py` is the single reader.

## Why it does not change the verdict

Both routes are **report-only**: `pdf` is declared `report_only`; `win32_candidate`
is experimental and carries no enforcement approval, so governance downgrades it
to `report_only` (`enforcement_eligible = False`). The risk engine adds **no**
points from a report-only prediction (`malguard/risk/engine.py`). The final
verdict is driven by static analysis, and the advisory prediction is shown beside
it with its own class, score, model identity and advisory status.

## Why the scores were high

The models are correct; the fixtures are not representative. Both are synthetic
and tiny (1,085 B PDF, 1,024 B PE with one section and no imports), far outside
the training populations (EMBER2024 Win32; the PDF route dataset). A single benign
file that lands in a model's false-positive tail is a false-positive example, not
a false-positive rate: two examples cannot establish population behaviour.

## Reproducing the check

The audit harness and raw logs live outside the repository under
`MalGuard-sync-backup-2026-12-08\ml-score-reliability-audit-2026-12-09\`. The
repository regression tests that pin these invariants are
`tests/unit/test_ml/test_pdf_pe_advisory_score_contract.py` and
`tests/unit/test_ml/test_calibration_status_semantics.py`.

## Limitations retained

- Effectiveness and calibration of both models remain **insufficiently
  established** in-repo; the recorded training metrics are not independently
  reproduced here, and no independent external holdout was measured for either.
- A screening evaluation would need ≥300 representative benign and ≥300
  representative malicious files per format across independent cohorts, with a
  separate calibration partition. That data is not in this checkout.
- The PE serving extractor has declared, measured deviations from the training
  record (`malguard/analyzers/pe/raw_record.py:PARITY_NOTES`); they moved the
  fixture's score by 0.6 percentage points without changing the class.
- Static analysis is not proof; a low static risk score is not a clean verdict.

## Update 2026-12-09 — the two fixtures are now withheld

Following an independent evaluation (PE: **0.25% real benign FPR, 1/400**, 95%
Wilson CI 0.044%–1.40% on 400 real Windows binaries — the two synthetic fixtures
are counted separately, giving a 3/402 ≈ 0.746% diagnostic rate that is *not* the
real-world FPR; PDF: 1.10% FPR on 1,001 real documents) both fixtures were
confirmed to be out-of-distribution synthetic inputs. An applicability-domain
gate now withholds their score with an explicit reason instead of presenting it.
See [PDF_PE_APPLICABILITY_DOMAIN.md](PDF_PE_APPLICABILITY_DOMAIN.md). Both models
remain report-only and enforcement stays disabled.
