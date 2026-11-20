# APK LAMDA APKTool Adapter Report

**Status:** complete  
**Date:** 2026-11-04  
**Phase:** Android APK dedicated candidate program — LAMDA feature parity spike  

---

## 1. Objective

Replace the experimental Androguard-based token extraction backend with an isolated
implementation based on the original LAMDA extraction pipeline (apktool 2.9.3 +
official `SmaliFeatures` extractor). No model training, no production integration.

---

## 2. Pinned Tooling

| Tool | Version | SHA-256 | Source |
|---|---|---|---|
| apktool | 2.9.3 | `7956eb04194300ce0d0a84ad18771eebc94b89fb8d1ddcce8ea4c056818646f4` | https://github.com/iBotPeaches/Apktool/releases/tag/v2.9.3 |
| Java | 1.8.0_503 | N/A | Java SE Runtime Environment (build 1.8.0_503-b01) |
| PScout mapping | N/A | N/A | `SmallCasePScoutPermApiDict.json` from LAMDA GitHub |

Verification:
- `java -jar apktool.jar --version` → `2.9.3`
- `sha256sum apktool.jar` → `7956eb04...`
- `java -version` → `1.8.0_503`

Apktool JAR is stored under `experiments/apk_lamda_parity/tools/apktool.jar`
(isolated from production dependencies).

---

## 3. Adapter Architecture

**New backend:** `experiments/apk_lamda_parity/extractors/apktool_lamda_extractor.py`

**Existing backend (preserved):** `experiments/apk_lamda_parity/extractors/apk_token_extractor.py`

Both adapters share the same `LamdaVectorizer` (4,561-dim binary vector from
`feature_mapping.csv`). Neither modifies production code.

### Extraction Flow (Apktool Backend)

```
APK → Security Validation → apktool decode (2.9.3) →
AndroidManifest.xml + Smali dirs → Official LAMDA SmaliFeatures →
Tokens → LamdaVectorizer → 4,561-dim binary vector
```

### Stages

1. **Security validation** — APK size ≤ 50 MB, ZIP entries ≤ 10,000, decompressed
   size ≤ 200 MB, single entry ≤ 100 MB, path traversal rejection, nested archive
   rejection.
2. **APKTool decode** — `java -jar apktool.jar d <apk> -o <out> --force -q` via
   `subprocess.run()` with argument array (no `shell=True`), 300 s timeout.
3. **Manifest parsing** — `xml.dom.minidom` on decoded `AndroidManifest.xml`
   (permissions, activities, services, receivers, providers, hardware components,
   intent filter actions).
4. **Smali analysis** — Walk all `.smali` files (including `smali_classes2/`,
   `smali_classes3/` for multidex), extract invoked APIs, URLs/domains, suspicious
   APIs via the official `SmaliFeatures` class.
5. **PScout mapping** — API class/method → permission via
   `SmallCasePScoutPermApiDict.json`.
6. **Token assembly** — Official LAMDA category order
   (`RequestedPermissionList`, `ActivityList`, `ServiceList`,
   `BroadcastReceiverList`, `HardwareComponentsList`, `IntentFilterList`,
   `UsedPermissionsList`, `RestrictedApiList`, `SuspiciousApiList`,
   `URLDomainList`).
7. **Vectorization** — `LamdaVectorizer.tokens_to_vector()` → 4,561-dim binary
   vector in `feat_0..feat_4560` order.
8. **Cleanup** — Temporary directory removed after success and failure.

---

## 4. Security Safeguards

| Safeguard | Implementation |
|---|---|
| Max APK size | 50 MB |
| Max ZIP entries | 10,000 |
| Max decompressed size | 200 MB |
| Max single entry | 100 MB |
| Parser timeout | 300 s |
| Max tokens per APK | 100,000 |
| Path traversal | Reject `..`, `\`, `//` in ZIP entry names |
| Nested archives | Reject `.zip/.apk/.jar` inside APK |
| Subprocess | `shell=False`, argument array, `capture_output=True` |
| Timeout handling | `subprocess.TimeoutExpired` caught and reported |
| Child cleanup | `subprocess.run()` with timeout kills child on expiry |
| Temp cleanup | `shutil.rmtree()` in `finally` block |
| No execution | No APK installation or runtime execution |
| No network | No network requests initiated by APK content |

---

## 5. Deviations from Official Extractor

| Aspect | Official | Adapter | Reason |
|---|---|---|---|
| `PScoutMapping.__init__` | Hardcoded `./PScount/...` path | Accepts `pscout_path` parameter | Avoid CWD dependency |
| `SmaliFeatures.__init__` | Creates `PScoutMapping()` internally | Bypassed via `__new__`, inject `PMap` | Avoid hardcoded path failure |
| `decompile_apk` | `shell=True`, `subprocess.run()` | `shell=False`, argument array | Security: no shell injection |
| `extract_features_from_apk` | Cleans up decompiled dir | Cleans up via `finally` block | Guaranteed cleanup |

---

## 6. Files Created

- `experiments/apk_lamda_parity/extractors/apktool_lamda_extractor.py` —
  Apktool-based LAMDA extraction backend
- `experiments/apk_lamda_parity/tools/apktool.jar` — Official apktool 2.9.3
- `scripts/ml/apktool_differential_verify.py` — Differential verification script
- `scripts/ml/summarize_results.py` — Results summary script
- `scripts/ml/final_verify.py` — Production state verification script

---

## 7. Relationship to Production

- **No production code modified.** The adapter is isolated under
  `experiments/apk_lamda_parity/`.
- **No production routing changed.** The existing APK Universal route
  (`xgboost_v1.0`) remains the active serving model.
- **No production models touched.** Win32, Win64, ELF, Universal sidecars all
  unchanged.
- **No Git commits or pushes.**
