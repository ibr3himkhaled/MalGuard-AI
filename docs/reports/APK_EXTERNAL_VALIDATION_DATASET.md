# APK External Validation Dataset — `APK_EXTERNAL_VALIDATION_DATASET.md`

**Status:** COMPLETE — benign corpus only (malware access blocked)
**Date:** 2026-11-07
**Freeze manifest SHA-256:** `3eeb2aa2a5636bafe551ec65dfc65d8686882e5827a5e59e1ea998e9d5ac94f9`

---

## 1. Corpus Summary

| Property | Value |
|---|---|
| Source | F-Droid official repository (`https://f-droid.org/repo/`) |
| Selection criterion | Latest version of each package published **≥ 2026-01-01** (epoch ms ≥ 1767225600000) |
| Label | Benign (official open-source releases with published source code) |
| Sample count | 250 APKs (250 unique package names, 0 multi-version packages) |
| Collection dates | 2026-01-02 … 2026-10-26 (all 2026) |
| APK binaries | Direct HTTPS download, hash-verified against F-Droid index `hash` (SHA-256) |
| Feature extraction | Official LAMDA 4,561 binary features via `ApktoolLamdaExtractor` (apktool 2.9.3 backend) |
| Matrix format | `scipy.sparse.csr_matrix` — absent features stay missing (never dense) |

---

## 2. Integrity & Independence Verification

| Check | Result |
|---|---|
| Exact SHA-256 match with LAMDA training | **0** |
| Exact SHA-256 match with LAMDA validation | **0** |
| Exact SHA-256 match with LAMDA test | **0** |
| Exact SHA-256 match with 10 reference APKs | **0** |
| Package-name overlap with LAMDA | **0** (no package-level metadata available in F-Droid index beyond `packageName`; LAMDA inventory has only hash/year) |
| Duplicate SHA-256 within corpus | **0** |
| Extraction failures | **0** |
| Features per sample | 4,561 (verified) |

All 250 samples have **no identified overlap** with any LAMDA split. The manifest was frozen **before any model scoring**; no sample was removed or relabeled based on predictions.

---

## 3. Dataset Manifest

Machine-readable outputs:
- `experiments/apk_candidate/external_validation/manifests/final_manifest.json` — full per-sample metadata (SHA-256, package, version, published year, signer, size, source URL, license, overlap flags, extraction status, active-feature counts)
- `experiments/apk_candidate/external_validation/manifests/manifest_sha256.txt` — SHA-256 of the manifest
- `experiments/apk_candidate/external_validation/features/fdroid_features.npz` — CSR feature matrix (250 × 4561, nnz=8087)
- `experiments/apk_candidate/external_validation/results/dataset_integrity.json` — structured integrity report

---

## 4. Model Artifact Hashes (recorded at freeze time)

| Model | Artifact SHA-256 | Sidecar SHA-256 | Threshold (from sidecar) |
|---|---|---|---|
| `apk_candidate_v0.1.0` | `38235f887ad84c9b1abc3d944d994d8d88e2d77773ed25e5c54baba23a013570` | `7bcb80e94fc9b76ce65c8896184077da05e054f346a3d1c7fcd581ced49899f7` | 0.21490493416786194 |
| `apk_candidate_v0.2.0` | `7b8a64311ff1884897ee53d9259c14dcfc5d1d724e2d59fcf425846250951c0d` | `645d143454390af197e1c9691fbc5f7feb1ffd3ff96ef4d2827996cac22ae988` | 0.22638675570487996 |

Both models: `is_active: false`, `experimental: true` — production artifacts untouched.

---

## 5. Malware-Side Status

| Dataset | APK binaries available? | Access status |
|---|---|---|
| CCCS-CIC-AndMal-2020 | Yes (gated) | **BLOCKED** — form submission requires owner authorization |
| CICMalDroid (CIC) | Yes (gated) | **BLOCKED** |
| Drebin | Yes | **BLOCKED** — email request to `drebin@mlsec.org` requires owner authorization |
| AndroZoo | Yes | **NOT AUTHORIZED** — no API key in environment; application requires owner authorization |
| KronoDroid / Heriot-Watt / AndroOBFS / MaDroid-1Mobile | No / unknown | **INCOMPATIBLE / NOT FOUND** |

No authorized malware APK binaries could be obtained. The malware-side evaluation is therefore **blocked**. Any claim of external malware-recall validation would be invalid. The benign-only evaluation below is a **false-positive sanity check only**.

---

## 6. Limitations

- **Benign-only corpus** — no malware samples; FPR is the only meaningful metric.
- **Sample size 250** — Wilson 95% CIs reported; FPR point estimates have non-negligible uncertainty.
- **All samples from 2026** — measures generalization to *current-era* benign apps; drift from LAMDA training era (2013–2022) is expected.
- **F-Droid selection bias** — curated open-source apps; not representative of Play Store / wild benign distribution.
- **No package-level LAMDA overlap metadata** — LAMDA inventory contains only SHA-256 + year; package-name crosscheck not possible beyond exact-hash overlap.