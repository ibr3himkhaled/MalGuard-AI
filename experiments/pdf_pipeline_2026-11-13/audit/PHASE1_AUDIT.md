# Phase 1 — Internal Audit: Existing PDF Model, Architecture & Datasets

Mission: Dedicated PDF Detection Pipeline & Model Enhancement
Date: 2026-11-13
Scope: architecture audit (read-only) + dataset revalidation. No production changes made in this phase.

## 1. Existing detection architecture (verified by direct inspection)

### 1.1 What handles PDF today

| Item | Value |
|---|---|
| Model | `xgboost` v1.0, artifact `models/xgboost_v1.0.joblib`, SHA-256 `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` |
| `target_analyzer` | `universal` |
| Feature contract | EMBER2024 (thrember) **231-feature** universal schema, schema id `d0382dd831d6348a` (`malguard/ml/universal_schema.py`) |
| Sidecar threshold | `0.46` (validation argmax MCC) — **recorded only**; the serving decision boundary is sklearn's default `model.predict` = 0.5 (`malguard/ml/engine.py:130–142`); the sidecar threshold is only applied on the legacy-office path (`executor.py:_legacy_threshold`) |
| Compatibility | `malguard/ml/compatibility.py:162–171` — `"universal"` supports **`(pe, pdf)`** |
| Active | yes |

### 1.2 The Universal model is NOT exclusively a PDF model

It is a **pooled PE+PDF** model trained by `scripts/ml/rebaseline_universal.py` on EMBER2024
Win32/Win64/.NET/**PDF** rows through the byte-level thrember extractor (temporal split,
seed 42). Its PE responsibilities must be preserved:

- PE uploads (`file_type="pe"`) route through `executor._predict` → PE subtype routing
  (`InferenceService.predict_pe`, active PE models `win32_candidate v0.3.0`, `win64_candidate v0.3.0`)
  and the universal model remains part of the PE surface. PDF files never enter PE subtype
  routing (`inference.py` invokes PE routing only when `target_analyzer == "pe"`).
- The static `PDFAnalyzer.extract_features` (`malguard/analyzers/pdf/analyzer.py:22–43`)
  returns `{**extract_pdf_features(path), **extract_universal_features_complete(...)}` —
  static PDF markers (~17 keys, informational) merged into the 231-feature vector the model consumes.

### 1.3 PDF upload flow end-to-end (production)

1. Upload gate (`malguard/api/routes/analyze.py`): 200 MB cap; signature-first validation
   (`%PDF` magic, `file_type_detector.py:471–474`) — a `.pdf` name without a `%PDF` header is refused.
2. Per-analyzer cap 50 MiB (`malguard/security/limits.py:11`).
3. Worker (`malguard/execution/worker.py`): analyzer router → `PDFAnalyzer`; structural
   validator `malguard.validation.pdf:validate_pdf` (bounded xref validation, resource limits;
   never executes scripts/attachments).
4. `executor._predict` (executor.py:639–698): for `file_type="pdf"` no special case applies →
   `target = "universal"` → `InferenceService.predict(..., target_analyzer="universal")` →
   `MLEngine.predict` → `registry.get_active_for_analyzer("universal")` → `xgboost_v1.0`.
5. Failures become **withheld** (`ml_result=None`) or **unavailable** — never a silent benign.
6. `MLResult` (prediction, confidence, model_name, model_version, schema_id) → analysis store →
   API (`presentation.py`) → dashboard `analysis_detail.html` (shows model identity).
7. Risk engine: `prediction==1` contributes `confidence × ML_SIGNAL_MAX_WEIGHT × 100`; model
   refusal falls back to static indicators only.

### 1.4 Existing PDF training data, scripts, and experiments

| Asset | Location | Notes |
|---|---|---|
| EMBER2024 PDF raw JSONL | `datasets/ember2024/pdf/raw/` (64 weekly files) | **128,000 rows → 64,000 unique SHA-256** (every sample duplicated exactly 2×: 104,000 train-role + 24,000 test-role rows); 32,000 benign / 32,000 malicious unique; `sha256`, `label`, `week_id`, raw thrember dict per row; **0 hash overlap with CIC** (verified `features/ember2024_pdf_scan.json`) |
| Flat caches | `datasets/ember2024/pdf/flat/` | pre-vectorized X_train (416,000×231), X_test (96,000×231) — duplicates included |
| Production training script | `scripts/ml/rebaseline_universal.py` | temporal split, SHA-256 dedup, validation-only selection; produced the current sidecar |
| Held-out reproduction | `scripts/evaluation/eval_heldout_split.py` | evidence class A PDF metrics: held-out test (24k EMBER PDF rows) acc 0.9423 / AUC 0.9801 / MCC 0.8869; external holdout PDF (6k) MCC 0.8753, FPR 2.27%, FNR 10.5% |
| Malicious-PDF acquisition | Zenodo 3464032, `E:/MalGuard-data/zenodo_3464032/extracted` (10,485 malicious PDFs, **zero benign**) | spawned the PDF-only 50-feature contract `malguard/ml/pdf_malware_schema.py` + `pdf_malware_features.py` (built, **not wired into serving**) |
| Prior CIC experiment | `experiments/cic_trap4phish_2025/` | a *document_malware*-contract (88+1 features) CIC candidate (test MCC 0.9865 on CIC-only test, threshold 0.1293) exists but was **never integrated or activated**; it used a different feature contract (OLE/Office-oriented; 41/88 features permanently zero on PDFs) |

### 1.5 CIC-Trap4Phish 2025 dataset (PDF-only; Word/Excel/HTML excluded)

- Source: `I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files\PDF` — `PDF_Benign` (9,997
  actual `.pdf` files + 3 metadata/readme files) and `Malicious_PDF` (10,000 `.pdf` files).
- Labels from directory membership; `Final CSV\PDF\PDF_All_features.csv` mirrors labels
  (0 = benign, 1 = malicious).
- License: **CC BY-NC 4.0** (non-commercial). Citation: Nejati, N. et al., "A Comprehensive
  Multi-Format Malicious Attachment Dataset for Email Threat Detection," CIC, UNB, 2025.
- The dataset ships its own ~30-feature extraction (object counts, JS indicators, entropy);
  we do **not** use those features — the production extractor is re-run over the raw PDFs so
  training and serving features are identical.

### 1.6 Revalidation of historical audit figures

Historical figures (≈80,197 rows; 70,987 unique SHA-256; 9,210 duplicates; 5 cross-label
conflicts; 19 failed extractions) were checked against the on-disk artifacts
(`experiments/cic_trap4phish_2025/manifest/dataset_manifest.csv` = exactly **80,197 rows**;
`audit/final_reconciliation/feature_extraction_accounting.json`; fresh counts of `Source Files\PDF`):

| Historical claim | Revalidated | Finding |
|---|---|---|
| 80,197 rows | ✅ exact | manifest has 80,197 rows across all four formats |
| 70,987 unique SHA-256 | ✅ consistent | 70,973 successful feature vectors; 70,987 unique hashes; difference = failed extractions |
| 9,210 duplicate rows | ✅ consistent | 80,197 − 70,987 = 9,210 |
| 5 cross-label conflicts | ✅ exact | 5 conflict hashes recorded and previously excluded |
| 19 failed extractions | ≈ | measured 21 non-OK rows total across all formats (14 unsupported/corrupt, 3 empty, 2 skipped-oversized, 2 HTML signature); PDF-specific OK rows: 9,994 benign + 10,000 malicious = 17,821 unique PDF vectors |

**PDF-specific accounting (all formats PDF-only; Word/Excel/HTML excluded from this mission):**
20,000 PDF files listed (9,997 benign PDFs on disk vs. 9,994 benign rows in the prior
manifest = the 3 metadata files difference) → **17,821 unique extracted** → ~2,176 duplicate
rows, 5 conflict hashes excluded, a handful of extraction failures. Production-contract
extraction for all CIC PDFs was re-run fresh for this mission
(`features/cic_pdf_universal_features.npz` + `features/cic_pdf_extraction_report.json`).

### 1.7 Label provenance & limitations

- **CIC labels are benchmark-derived, not AV-confirmed ground truth.** Directory-based
  labels; the benign set is collected email attachments. Metrics on CIC must not be
  presented as real-world performance.
- **EMBER2024 labels are VirusTotal-derived provider labels** (5/76-style detection ratios);
  also not court-grade ground truth, and the benign half is historical.
- Label semantics differ between sources (email-attachment malicious vs. VT-detected
  malicious); source-aware evaluation is therefore mandatory (§2.4 of the plan).
- The existing Zenodo malicious-PDF corpus (10,485) has **zero benign** — unusable for
  supervised integration without a benign complement; recorded, not used.

### 1.8 Integration risks

1. **Feature-contract drift**: EMBER rows carry precomputed thrember dicts (training-side
   flattener) while CIC requires fresh extraction (production-side extractor). Mitigation:
   both produce the identical 231-feature contract (`flatten_features` mirrors the inference
   path statement-for-statement; parity asserted by `tests/unit/test_ml/test_universal_features.py`).
2. **Duplicate inflation**: EMBER raw JSONL is 50% duplicates (train+test roles for the same
   hash) — dedup before any split, hashes must never straddle splits.
3. **Threshold honesty**: the current universal sidecar threshold (0.46) is not applied at
   serving time (effective boundary 0.5). The dedicated pipeline must apply its recorded
   threshold post-hoc (legacy-office pattern) so the validation-selected boundary is real.
4. **Class/source imbalance**: CIC ≈ 50/50; EMBER unique ≈ 50/50 — mild, handled by
   stratified splitting; EMBER train volume dominates (~85k) vs CIC (~14k train).
5. **PE regression risk**: removing `pdf` from the universal compatibility record must not
   touch PE behavior (features, artifact, threshold, activation, API). The universal model
   artifact is preserved and PE keeps its own routing.

### 1.9 Recommended training strategy

- Feature contract: keep the **production 231-feature universal schema** (the actual
  production PDF feature extraction pipeline). The alternative 50-feature PDF-only contract
  has no benign counterpart data in EMBER and cannot form the integrated dataset.
- Dataset: EMBER2024 PDF unique rows (temporal roles preserved) + CIC PDF unique rows
  (stratified 70/15/15, seed `20261113`), globally deduplicated, conflict hashes excluded,
  external holdout (EMBER test weeks 7–12) kept for evaluation only.
- Candidates: XGBoost / LightGBM / RandomForest with a few regularized configs; select on
  **combined validation** (EMBER val weeks 47–52 + CIC val) by MCC; threshold by validation
  MCC; final evaluation once on test (EMBER test weeks 1–6 + CIC test), reporting
  per-source metrics.
- Fair old-vs-new baseline: score the existing `xgboost_v1.0` on the identical test set
  with its recorded threshold 0.46 (and note the 0.5 serving reality).
- Explicit disclosure: CIC labels are benchmark labels; results are not real-world
  generalization claims.
