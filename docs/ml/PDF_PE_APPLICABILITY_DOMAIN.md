# PDF & PE Applicability Domain (Out-of-Distribution Abstention)

**Status:** implemented 2026-12-09. Reliability remediation for the two benign
fixtures that the Windows acceptance run showed scoring high.
**Code:** `malguard/ml/applicability.py`, applied in `malguard/execution/executor.py`.

## Problem

`pdf_xgboost_unified_candidate v1.0.0` scored a 1,085-byte synthetic PDF at
`p=0.7757` and `win32_candidate v0.3.0` scored a 1,024-byte synthetic PE at
`p=0.9891`. Both values are genuine positive-class outputs (the class mapping is
correct and the models are report-only), but the inputs are far outside the
population the models were trained on, so the scores are not defensible evidence.

## Evidence

Independent evaluation on real files, this machine, static extraction only:

| Model | Reference set | Result |
|---|---|---|
| PE `win32_candidate v0.3.0` | **400 real 32-bit Windows binaries** (`SysWOW64`) | FPR **0.25%** (1/400; 95% Wilson CI 0.044%–1.40%) at the declared threshold 0.4174 |
| PE synthetic fixtures | 2 tiny OOD PEs | 2/2 positive before the gate; both now withheld |
| PE combined diagnostic set | 400 real + 2 synthetic = 402 | 3/402 ≈ 0.746% — a fixture-inclusive diagnostic rate, **not** the real-world FPR |
| PDF `pdf_xgboost_unified_candidate v1.0.0` | 1,001 real documents (NapierOne) | FPR **1.10%** at threshold 0.5 |
| PDF (in-domain sanity) | 2,000 EMBER2024 PDF test rows | benign FPR 2.2%, malicious recall 97.2% |

Both models behave well on representative data. The two fixtures are the only
outliers, and they are structurally degenerate.

## The gate

A file is outside the validated domain when its model-input vector is too sparse
and/or its size is too small. The rule is **model-specific**: it is bound to the
model identity and subtype it was validated for (`win32_candidate`/Win32) and is
never applied to a different model or subtype by inheritance. The non-zero count
is taken over the **selected model's own feature contract**, so unrelated
analyzer metadata cannot inflate it; the file size comes from the real on-disk
size (or the analyzer's recorded size). If the size is unavailable the rule
cannot be evaluated and the result is a documented abstention, never an assumed
pass. The gate runs **before** inference, in
`InferenceService._score_with` (PE) and `AnalysisExecutor._predict_pdf` (PDF).

Thresholds sit below the minimum observed over the independent reference sets,
with margin:

| Constant | Reference minimum | Gate | Margin |
|---|---|---|---|
| PE non-zero model features | 143 / 400 binaries | 100 | +43 |
| PE file size | 2,560 B | 2,048 B | +512 B |
| PDF non-zero model features | 86 / 1,001 PDFs | 70 | +16 |
| PDF file size | 7,624 B | 2,048 B | +5,576 B |

An all-zero model vector is **not** a free pass: for a real upload (known size) a
degenerate vector is out of domain and withheld, exactly like any other sparse
input. Only `pe` and `pdf` are gated; every other format is unchanged.

## Validated behaviour

| Input set | Sampled | Withheld (out of domain) |
|---|---:|---:|
| Real benign 32-bit Windows binaries | 400 | **0** |
| Real benign documents (NapierOne) | 1,001 | **0** |
| Acceptance fixture `benign_native.exe` | 1 | yes |
| Acceptance fixture `benign_document.pdf` | 1 | yes |
| Malformed (`random` bytes, `MZ` stub) | 2 | yes |
| EMBER2024 PDF test, benign | 1,000 | 2 (0.2%) |
| EMBER2024 PDF test, malicious | 1,000 | 10 (1.0%) |

The gate is deliberately conservative: it never fires on a real file in the
reference sets, catches the synthetic fixtures and malformed inputs, and abstains
on ~1% of in-domain malicious PDFs (those inputs are equally sparse). Abstention
removes the advisory score only; it never becomes a benign class and never
changes enforcement.

## Result semantics

An out-of-domain input returns `withheld` with a reason naming the validated
domain, e.g.:

> PE input is outside the Win32 model's validated domain: 78 non-zero model
> features and 1024 bytes, below the validated minimum (100 features, 2048
> bytes). The model was not validated on inputs this sparse, so its
> malicious-class score is withheld rather than presented as evidence.

The API exposes it as `ml_error`; the console renders it as **“Out of validated
domain”** (not “Inference error”) and the PDF report prints the same reason. No
numeric score is shown, and the analysis completes with an honest `inconclusive`
verdict — never a fabricated malicious or benign result.

## Governance

Both models remain **report-only and not enforcement-eligible**. The gate does
not change that, and no model, threshold or feature schema was modified.

## Limitations

- Malicious recall for these two routes is not independently re-measured here:
  the local Contagio malicious PDFs are AES-encrypted with no available password,
  and no independent malicious PE corpus is present. Detection effectiveness
  therefore remains unproven in-repo and enforcement stays disabled.
- The gate is a structural-domain rule, not a per-feature density model; it is
  conservative by construction and validated on the sets above.
