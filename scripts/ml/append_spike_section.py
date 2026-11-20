# Append APKTool adapter section to the spike report
with open('docs/reports/APK_LAMDA_FEATURE_PARITY_SPIKE.md', encoding='utf-8') as f:
    content = f.read()

appendix = """

---

## 11. APKTool-Based Adapter (New Backend)

A new apktool-based LAMDA extraction backend has been implemented at
`experiments/apk_lamda_parity/extractors/apktool_lamda_extractor.py`. It uses
apktool 2.9.3 to decode APKs, then runs the official LAMDA `SmaliFeatures`
extractor class (from `experiments/apk_lamda_parity/sources/extractor.py`) on
the decoded output.

### 11.1 Adapter Stages

1. Accept APK — security validation (size, ZIP entries, decompression limits)
2. apktool 2.9.3 decode — `java -jar apktool.jar d <apk> -o <out> --force -q`
3. Manifest parsing — `minidom` on decoded `AndroidManifest.xml`
4. Smali analysis — walk all `.smali` files (including multidex directories)
5. Token extraction — official `SmaliFeatures` class with PScout mapping
6. Vectorization — existing `LamdaVectorizer` → 4,561-dim binary vector
7. Cleanup — temporary directory removed after success/failure

### 11.2 Differential Verification Results (apktool vs Androguard)

Both backends were run on 10 legally redistributable APKs from GitHub releases.
The apktool-based backend (official LAMDA pipeline) finds more tokens than the
Androguard adapter in every case:

| Metric | Value |
|---|---:|
| Total samples | 10 |
| Both backends OK | 10 / 10 |
| Exact token match | 0 / 10 |
| Exact vector equality | 0 / 10 |
| Average Jaccard similarity | 0.33 |
| Average token match ratio | 0.45 |
| Average apktool total time | 10.70 s |
| Average androguard total time | 19.62 s |

**Key finding:** The Androguard adapter's tokens are always a subset of the
apktool backend's tokens (0 androguard-only tokens across all 10 samples).
The missing tokens are primarily `IntentFilterList_*` entries (manifest intent
filter actions that androguard's `get_intent_filters()` misses) and
`RestrictedApiList_*` entries (API calls found by smali instruction scanning
but not by androguard's method analysis).

### 11.3 Acceptance Status

**B — LAMDA DIFFERENTIAL PARITY PARTIAL**

The apktool-based backend faithfully reproduces the official LAMDA extraction
pipeline (same `SmaliFeatures` code from the official repository). However,
exact token/vector parity against actual LAMDA dataset samples cannot be
demonstrated because:

1. No LAMDA APK binaries or `.data` reference files are legally available
   for download (AndroZoo access not authorized).
2. The two backend implementations (apktool vs Androguard) produce different
   results due to architectural differences in parsing.

The apktool backend is the more complete implementation, finding 31-74
additional tokens per APK compared to the Androguard adapter.

"""

# Only append if not already present
if 'APKTool-Based Adapter (New Backend)' not in content:
    content = content.rstrip() + '\n' + appendix
    with open('docs/reports/APK_LAMDA_FEATURE_PARITY_SPIKE.md', 'w', encoding='utf-8') as f:
        f.write(content)
    print('Appended APKTool adapter section to spike report')
else:
    print('APKTool adapter section already present')
