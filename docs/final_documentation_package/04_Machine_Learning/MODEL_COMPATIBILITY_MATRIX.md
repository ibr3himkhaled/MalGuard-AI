# Model ↔ file-type compatibility matrix

**Status:** active
**Machine-readable source:** `malguard/ml/compatibility.py`
**Exposed at:** `GET /api/v1/models/compatibility`, `/dashboard/models`

Where this document and `malguard/ml/compatibility.py` disagree, the Python
module wins.

---

## 1. Why this matrix exists

`train_universal.py` read a fixed slice of EMBER2024:

```python
FILE_TYPES = ["Win32", "Win64", "Dot_Net", "APK", "PDF", "ELF"]
```

Every file in that slice went through the byte-level `thrember` extractor.
A PowerShell script, a ZIP archive or an arbitrary blob never did: the
extractor has no meaningful notion of them, so the feature distribution the
model was fitted on does not apply.

Before milestone M3, `analyzer_router` handed *every* file type to the
`universal` model. Any file that could not be parsed produced a partial
feature vector, which was then scored and reported as a probability. That is a
fabricated measurement.

The matrix makes the routing rule explicit and checkable. It is the single
source of truth used by `InferenceService`, the API and the dashboard.

## 2. The matrix

| Model family | Schema | `pe` | `apk` | `pdf` | `script` | `archive` | `unknown` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `universal` | `1.0.0` | ✅ supported | ✅ supported | ✅ supported | ❌ unsupported | ❌ unsupported | ❌ unsupported |

Rationale (verbatim from `UNIVERSAL_RATIONALE`):

> `train_universal.py` read EMBER2024 Win32/Win64/.NET, APK, PDF and ELF rows
> through the byte-level thrember extractor, so pe, apk and pdf map onto that
> population. `script` was never part of the training set, and an archive is
> not an ELF, so neither may be scored.

### 2.1 Notes on individual types

| Type | Why it is routed this way |
| --- | --- |
| `pe` | `Win32` + `Win64` + `Dot_Net` rows of the training slice. Native target of the extractor. |
| `apk` | `APK` rows of the training slice; `thrember` produces the same EMBER2024 raw structure. |
| `pdf` | `PDF` rows of the training slice; same extractor output structure. |
| `script` | Never in `FILE_TYPES`. Static-analysis features (`has_iex`, `dangerous_cmdlets`, …) are not part of the 231-feature contract at all. |
| `archive` | An archive is a container, not an ELF/PE/APK/PDF. `FILE_TYPES` has no archive entry. |
| `unknown` | File type could not be determined; nothing can be claimed about the distribution. |

### 2.2 What refusal means

When a type is refused, `InferenceService.check()` raises `UnsupportedFileType`
**before any feature vector is built**. The analysis still completes:

* verdict: `inconclusive`
* `ml_confidence`, `ml_prediction`, `model_name`, `schema_id`: `null`
* `ml_error`: the refusal reason, e.g.

  ```
  model 'universal' (schema 1.0.0) was not trained on 'script' files;
  supported file types: pe, apk, pdf
  ```
* static-analysis findings, risk score and breakdown: **preserved unchanged**

A refusal is never reported as `benign`, never reported as `failed` for a
reason unrelated to the file, and never carries a probability.

## 3. Adding a file type later

1. Confirm the training population actually contains that type (or retrain).
2. Add the type to `KNOWN_FILE_TYPES` if `FileType` already knows it.
3. Add it to `MODEL_COMPATIBILITY[<family>].supported_file_types`.
4. Extend `tests/unit/test_ml/test_compatibility_matrix.py` with both the
   supported and the not-yet-supported case.
5. Bump the rationale string if the reason changed.

Adding a type to the matrix without a matching training population is exactly
the defect this file exists to prevent.

## 4. Where the matrix is enforced

| Layer | Enforcement |
| --- | --- |
| `malguard/ml/inference.py` | `InferenceService.check()` — the only gate, called before `MLEngine.predict()` |
| `malguard/api/routes/analyze.py` | catches `UnsupportedFileType`, stores it as `ml_error`, continues the analysis |
| `malguard/api/routes/models.py` | `GET /api/v1/models/compatibility` returns `compatibility_matrix()` |
| `malguard/dashboard/routes.py` | `/dashboard/models` renders the same record |
| `tests/unit/test_ml/test_compatibility_matrix.py` | matrix shape + supported/refused behaviour |
| `tests/unit/test_ml/test_inference_service.py` | the model is never reached for a refused type |
| `tests/integration/test_pe_inference.py` | end-to-end refusal with static findings preserved |

`grep -rn "MLEngine().predict\|engine.predict\|ml_engine"` should only ever
find `malguard/ml/inference.py` (plus tests). If it finds another caller, the
"single authoritative inference path" rule has been broken.
