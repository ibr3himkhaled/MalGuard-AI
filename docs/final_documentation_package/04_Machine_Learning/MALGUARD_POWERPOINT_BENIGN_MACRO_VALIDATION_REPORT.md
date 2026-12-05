# MalGuard PowerPoint Benign Macro Validation Report

**Date:** 2026-11-17
**Mission:** Independent benign macro-enabled PowerPoint corpus, honest evaluation of `pptx_candidate`, promotion decision for the OOXML route.

## 1. Baseline state (frozen, unchanged during research)

Recorded in `experiments/powerpoint_benign_macro_expansion/baseline_state.json`:

| Model | Version | Active | Mode | Threshold | Artifact SHA-256 (prefix) |
|---|---|---|---|---|---|
| `ppt_candidate` | 0.1.0 | yes | full enforcement | 0.941010 | `ae03033be8b9ad99…` |
| `pptx_candidate` | 0.5.0 | yes | shadow/report-only | 0.525847 | `7c81d07e2466f8b3…` |
| `office_shared_candidate` | 0.3.0 | no | evaluated-only | 0.105000 | `1f08a3756f0d0b46…` |

The legacy `.ppt` model, the shared candidate, and all training datasets were
not modified. All collection was metadata-first (repo tree scans, tarballs,
MB `get_file_type`/`get_taginfo` lookups, per-hash downloads with SHA-256
verification). No macros were executed; nothing was opened outside static
byte inspection.

## 2. Sources investigated

| Source | Result |
|---|---|
| GitHub library repos (tree scan + tarballs): apache/poi, tonyqus/npoi, dotnet & OfficeDev Open-XML-SDK, plutext/docx4j, Aspose.Slides (Java/.NET/Python), scanny/python-pptx | 14 unique benign macro-family files (partly overlapping previous training) |
| GitHub public VBA-macro repositories (37 candidates scanned from repo search): pyOpenVBA, oletools, AdamWilsonLab/progress_indicators, sandraros/PPT-Macro-Recorder, Hao-jieDai/RUC template, leliukhin/ppt-macros, nishanc, josdea, vtjoeh, others | 20 unique benign macro-family files |
| Wikimedia Commons (MIME + text search) | 0 macro-enabled PowerPoint files exist on Commons |
| Zenodo (record + file search) | 0 macro-enabled PowerPoint files |
| Gitee (repo search, pptm/ppam/potm/宏) | 0 results |
| npm registry search | candidate packages contain no pptm test assets |
| GitLab (LibreOffice core) | project not hosted on gitlab.com; no API access |
| MalwareBazaar (get_file_type/get_taginfo) | malicious-only platform; used for the independent MALICIOUS holdout (below) |

## 3. Collected sample counts

**Benign macro-family collection:** 43 raw files collected → **37 unique**
after dedup → **32 fully independent** (no hash in any prior training data):

- `pptm`: 24
- `ppam`: 5
- `potm`: 3
- 100% have a VBA project (`vbaProject` part present) — these are genuine
  macro-enabled files, not macroless pptx renamed.

The 100/50/50 collection goals were **not reached** (32 vs 100 benign
`.pptm`-family; ppam 5 vs 50): independent benign macro-enabled PowerPoint
files are genuinely scarce in public sources; every investigated source is
documented above. This shortfall is the main statistical limitation.

**Independent malicious holdout:** **47 verified samples** from MalwareBazaar
(pptm/ppam/pptx tag and file-type queries), each SHA-256-verified and deduped
against the consolidated corpus, MOD2SAD, and all manifests:
`ppam` 40, `pptx` 7 (of which 12 were acquired via tag queries, 5 via
file-type queries, 2 via recent lists).

## 4. Provenance, dedup, and independence

Every collected file carries: SHA-256, original member name, repository
(`source_group`), structural format from `[Content_Types].xml`, VBA presence,
bytes, and prior-overlap flags. Dedup was by content SHA-256 across:

1. consolidated training corpus (5 hits — poi/sdk files already in training),
2. `benign_pptm_manifest.jsonl` (the previous 6),
3. MOD2SAD downloads, 4. the MalGuard historical inventory.

**Correlation control:** files were grouped by repository; a repository is
never split across training and holdout.

**Split (group-integrity):**

- Training additions (v0.6.0): 15 files — ppam 5, pptm 9, potm 1
  (groups: AdamWilsonLab, sandraros, leliukhin, Hao-jieDai, josdea, nishanc,
  vtjoeh, single files from poi/aspose/sdk).
- **Independent holdout (never trained on): 17 files** — pptm 15, potm 2
  (groups: WilliamSmithEdward/pyOpenVBA [12], decalage2/oletools [4],
  scanny/python-pptx [1]).

## 5. v0.5.0 false-positive analysis (Phase 4)

`fp_analysis.json`: the flagged file (Open-XML-SDK `macro enabled.pptm`,
p=0.589 vs threshold 0.526) was pushed by **package-shape statistics**, not
macro indicators:

- `pptx_slide_xml_size_mean` = 1180 (importance 0.109; benign-mean 29,271;
  malicious ppam mean 0) — it is a degenerate, slide-less minimal package,
  structurally similar to the tiny ppam lures.
- `pptx_file_size_log1p`, `pptx_entry_count`, `pptx_slide_count`,
  `pptx_rel_traversal_marker` — same story.
- `pptx_macro_enabled_content_type` contributed only 0.08.

Conclusion: the FP is legitimate small-package suspicion, not macro bias —
so the fix is more benign macro-mass in training, **not** feature removal or
threshold weakening.

## 6. Retraining (Phase 5)

`pptx_candidate v0.6.0` (new artifact; v0.5.0 preserved untouched):

- Corpus: 788 pptx-branch rows (benign 551 incl. the 15 training additions,
  malicious 237).
- Selected lightgbm, threshold **0.995888** (validation MCC 1.0; threshold
  derived from validation only).
- Corpus single held-out test read: MCC 0.9595, FPR 0.0, recall 0.9429.

## 7. Independent evaluation (Phase 6)

`independent_evaluation.json` — both models, frozen thresholds, holdout files
only (the previous 7+LOC in-sample benign pptm are excluded):

| Metric | v0.5.0 (shadow) | **v0.6.0** |
|---|---|---|
| Independent benign macro-family holdout (17) | **FP 15/17 — FPR 0.882** (CI95 0.66–0.97) | **FP 0/17 — FPR 0.000** (CI95 upper 0.184) |
| benign pptm (15) | FP 13/15 | FP 0/15 |
| benign potm (2) | FP 2/2 | FP 0/2 |
| Independent malicious (47) | TP 46, FN 1, recall 0.979 | TP 39, FN 8, recall 0.830 (CI95 0.70–0.91) |
| malicious ppam (40) | recall 1.000 | recall 0.850 |
| malicious pptx (7) | recall 0.857 | recall 0.714 |
| Precision / FPR on malicious side | 1.000 | 1.000 |
| Combined MCC | 0.201 | 0.751 |

The headline finding: **v0.5.0's in-sample 1/7 benign result concealed an
88% FPR on unseen benign macro files.** The independent evaluation is exactly
what the mission required, and it changed the serving decision.

## 8. Promotion decision (Phase 7)

- **`pptx_candidate v0.6.0` replaces `v0.5.0` in the shadow (report-only)
  slot.** v0.5.0 remains registered (frozen artifact + sidecar) but is
  displaced: its independent benign-macro FPR (88%) makes its would-be
  verdicts unusable as shadow evidence.
- **Full enforcement: NOT promoted.** Justification:
  1. The benign holdout is n=17; 0 FPs give a 95% CI upper bound of 18.4% —
     far above the 1% target. A 1% FPR claim at 95% confidence needs ~300
     independent benign macro-enabled files (rule of three).
  2. Independent malicious recall (0.830, CI 0.70–0.91) is acceptable for
     shadow but is below the specialist `.ppt` route's bar, and the pptx
     malicious pool itself is small (n=47).
  3. The v0.4.0/v0.5.0 history shows benign-macro FPR claims are fragile —
     repeated independent validation, not a single holdout, should gate
     enforcement.
- No threshold was weakened: v0.6.0's threshold (0.9959) is *higher* (more
  conservative) than v0.5.0's (0.5258), selected by validation MCC only.

## 9. Regression and safety testing (Phase 8)

- `verify_serving.py`: **7/7 PASS** (incl. shadow report-only assertion,
  PresentationML sniff, misleading extensions, corrupted/encrypted inputs).
- `verify_fallback.py`: **LEGACY_PATHS_OK**.
- Dedicated suites (powerpoint serving + office shared + compat matrix +
  routing validation): **47/47 PASS** (updated to the v0.6.0 state).
- Full `tests/unit/test_ml` suite: **1695 passed / 12 failed / 74 skipped**
  (707s). All 12 failures are pre-existing and PowerPoint-independent:
  `dotnet_candidate v0.1.0` feature-schema mismatches (PE universal-isolation
  ×2, dotnet gate), script-language detector/routing assertions (×5),
  the `test_subtype_candidates` active-set assertion whose hardcoded expected
  set predates the PowerPoint routes entirely (its "extra" items include
  `ppt_candidate_v0.1.0`, active in full enforcement before this mission),
  and the `win64_candidate` production-artifact check (artifact from an
  earlier sprint, untouched here). Zero failures in any
  `test_powerpoint_*`, `test_ooxml*`, executor/trace, or Office test.
- Registry after integration: `legacy_powerpoint -> ppt_candidate 0.1.0`
  (unchanged), `powerpoint_ooxml -> pptx_candidate 0.6.0` (shadow).

## 10. Final production state

| Route | Model | Mode | Evidence |
|---|---|---|---|
| `.ppt` | `ppt_candidate v0.1.0` | Full enforcement | unchanged (thr 0.941010) |
| `.pptx/.pptm` | `pptx_candidate v0.6.0` | **Full Enforcement (activated 2026-11-17)** | benign holdout 0/17, malicious recall 0.830, corpus test MCC 0.9595 |
| shared | `office_shared_candidate v0.3.0` | Inactive | unchanged |

**Post-report update (2026-11-17, activation mission):** `pptx_candidate
v0.6.0` was activated for Full Enforcement via the sidecar `report_only`
flag (atomic flip; threshold and artifact untouched — SHA
`9fd6055a7bf3198f…` verified). Serving verification 7/7 PASS, fallback
LEGACY_PATHS_OK, dedicated suites 47/47 PASS. **This activation is a project
delivery decision under the 2026-12-21 graduation deadline, not a claim that
the statistical validation requirements of the original promotion policy are
satisfied** — the n=17 benign holdout bounds FPR at CI95 ≤ 18.4%, not ≤1%.
All limitations in §11 remain in force and are recorded as future work.
Details: `docs/reports/MALGUARD_POWERPOINT_PRODUCTION_ACTIVATION_REPORT.md`;
machine-readable record:
`experiments/powerpoint_benign_macro_expansion/activation_record.json`.

## 11. Remaining limitations

1. The independent benign macro corpus is 17 holdout + 15 training files;
   ~300 independent benign macro files are needed to bound FPR ≤1% at 95%
   confidence.
2. ppam benign count is 5 (target 50): public benign PowerPoint add-ins are
   almost nonexistent outside office libraries.
3. The independent malicious pool (47) is dominated by current ppam lure
   campaigns; older/diverse pptx malware families are no longer on MB.
4. The pyOpenVBA/oletools holdout groups are test-suite artifacts (small,
   partly synthetic); they are independent of training but not
   production-representative documents.
5. `office_shared_candidate v0.3.0` remains inactive with its in-sample
   benign-pptm caveat.
