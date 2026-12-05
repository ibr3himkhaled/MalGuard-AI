# MalGuard Complete Technical Guide / Floorplan

> **Purpose (English):** Defense-preparation, code-grounded floorplan of MalGuard as implemented in this repository. This is for understanding, explaining, and defending the real system.
> 
> **الغرض (عربي مصري بسيط):** ده دليل تجهيز للمناقشة. بيشرح MalGuard زي ما هو متكتب في الكود فعليًا: كل جزء بيعمل إيه، بياخد إيه، يطلع إيه، وليه موجود.

## Evidence scope and honesty

- **Code-grounded:** Claims below are tied to repository code read in this pass: API/server/routes, detector/router/analyzers, execution contracts/pool/worker/executor, risk engine, ML schemas/inference/selection/engine/registry/capability, security intelligence pipeline/engines, DB base/session/models/migrations, frontend routes/api/pages, report generator.
- **Not run now:** No full test suite, no comprehensive audit, no dataset/model download, no malware execution, no DB reset/recreate.
- **Latest authoritative test state (from conversation checkpoint):** integration `pytest tests/integration -q --tb=short` => **1095 passed, 141 skipped**. Full unit rerun before a test-stub fix => **4204 passed, 391 skipped, 1 xfailed, 1 failed**; sole failure `tests/unit/test_ml/test_win32_sprint4.py::TestWin32Adapter::test_download_would_request_exactly_the_win32_archives` due to test stub incompatibility with `safe_extract_zip`; stub fixed and targeted rerun passed **78 passed, 2 skipped**. Full unit suite was **not** rerun after that stub fix.
- **Labels:** **Implemented** = wired in code. **Experimental** = present but gated/limited/not a default production claim. **Provisional/Report-only** = produced/selected but policy limits enforcement. **Retired/Unsupported** = explicitly refused or not a production scoring path. **Not verified here** = cannot prove by current read/run.

## Editable diagrams

- [01 System architecture](diagrams/01_system_architecture.svg)
- [02 Upload-to-report flow](diagrams/02_upload_to_report_flow.svg)
- [03 File type routing](diagrams/03_file_type_routing.svg)
- [04 Extraction by file type](diagrams/04_extraction_by_filetype.svg)
- [05 Risk scoring](diagrams/05_risk_scoring.svg)
- [06 ML pipeline](diagrams/06_ml_pipeline.svg)
- [07 Security intelligence pipeline](diagrams/07_security_intelligence_pipeline.svg)
- [08 Database flow](diagrams/08_database_flow.svg)
- [09 Frontend-backend mapping](diagrams/09_frontend_backend_mapping.svg)

---

## 1) High-Level System Overview

### Simple explanation
**English:** MalGuard is a file-analysis platform. A user uploads a file, MalGuard detects what the file really is, extracts safe static features, runs ML only where a compatible/gated model exists, computes risk from static indicators plus a bounded ML signal, enriches with security-intelligence evidence, stores the result, and shows it in the React dashboard/API/report.

**عربي بسيط:** MalGuard بياخد ملف، يتأكد هو نوعه إيه من محتواه مش من الامتداد بس، يطلع منه معلومات ثابتة من غير ما يشغله، وبعدها لو فيه موديل مناسب ومسموح يستخدمه في التقييم، يحسب درجة الخطورة، يضيف أدلة أمان إضافية، ويحفظ النتيجة ويعرضها في الواجهة والتقرير.

### Technical explanation
- **Frontend:** React/Vite SPA (`frontend/src/App.tsx`, pages/components/lib/api.ts). Uses cookie auth + CSRF for unsafe requests.
- **API:** FastAPI app (`malguard/api/server.py`) with centralized security middleware, CORS, security headers, API routers, SPA/legacy dashboard registration.
- **Core analysis:** content-first file detection (`core/file_type_detector.py`), analyzer dispatch (`core/analyzer_router.py`), static analyzers (`analyzers/*`).
- **Execution:** bounded async orchestration in API process (`execution/executor.py`) delegates extraction/provenance to supervised worker process (`execution/worker.py`) via contracts (`execution/contracts.py`).
- **ML:** single inference authority (`ml/inference.py`) with compatibility, schema, PE subtype routing, model selection and registry (`ml/model_selection.py`, `ml/engine.py`, `ml/registry/model_registry.py`).
- **Risk:** `risk/engine.py` scores static indicators and can add one bounded model signal; benign ML never reduces score.
- **Security Intelligence:** `security_intelligence/pipeline.py` runs best-effort engines (YARA, IOC, capa, ATT&CK, optional MISP, STIX helpers) and produces extended evidence/risk/explanations.
- **Persistence:** SQLAlchemy models + session/bootstrap/migrations (`malguard/db/*`), API store (`api/analysis_store.py`).
- **Reporting:** PDF/detail generation (`report/generator.py`) and frontend report downloads.

### Main modules/folders
| Area | Key paths | Role |
|---|---|---|
| API | `malguard/api/server.py`, `routes/analyze.py`, `routes/ui.py`, `presentation.py` | HTTP entrypoints, orchestration trigger, response shaping |
| Core | `core/file_type_detector.py`, `core/analyzer_router.py`, `common/types.py` | Detection, dispatch, contracts/types |
| Execution | `execution/executor.py`, `worker.py`, `contracts.py`, `pool.py` | Bounded worker isolation, stage/progress, parent-owned inference |
| Analyzers | `analyzers/pe|apk|pdf|script|archive|elf|ooxml|legacy_office|msi` | Static feature extraction and validation |
| ML | `ml/inference.py`, `engine.py`, `model_selection.py`, `compatibility.py`, `schemas/*` | Model gating, prediction, selection, artifacts |
| Risk | `risk/engine.py`, `risk/explainer.py` | Risk score/breakdown/explanation |
| SI | `security_intelligence/*` | Evidence engines, correlation, ATT&CK/MISP/STIX, extended risk |
| DB | `db/base.py`, `session.py`, `bootstrap.py`, `models/*`, `migrations/*` | Persistence, schema, ownership/history |
| Frontend | `frontend/src/*` | UI workflow, polling, visualization, downloads |
| Reports | `report/generator.py`, `api/routes/reports.py` | PDF/summary report generation |

### End-to-end flow
1. Upload arrives at `POST /api/v1/analyze/upload` (`routes/analyze.py`).
2. File saved, hashed, size/type validated; analysis row created as queued.
3. Background task `_run_analysis` invokes `analysis_executor.run(AnalysisJob...)`.
4. Worker detects/validates/extracts static features and provenance; returns outcome frame.
5. Executor runs ML inference (if eligible), risk scoring, SI pipeline, persistence, events.
6. Frontend polls status/SSE or fetches analysis workspace; report endpoint generates PDF.

### Key design idea
**Separation of duties:** worker extracts untrusted-file evidence; API process owns model inference, scoring, DB writes, and final verdict assembly. **No fake certainty:** unsupported/inconclusive/failed states are explicit.

---

## 2) Architecture Diagram

See [01_system_architecture.svg](diagrams/01_system_architecture.svg).

```mermaid
flowchart LR
  U[User/Browser\nfrontend React SPA] -->|HTTPS + cookie/CSRF| API[FastAPI\nserver.py + security middleware]
  API --> R[analyze routes]
  R --> S[analysis_store + DB]
  R --> EX[execution.executor]
  EX --> W[execution.worker process]
  W --> D[file_type_detector + analyzer_router]
  D --> A[static analyzers]
  W -->|features/validation/provenance| EX
  EX --> ML[ml.inference + engine + selection]
  EX --> RK[risk.engine]
  EX --> SI[security_intelligence.pipeline]
  ML --> S
  RK --> S
  SI --> S
  API --> REP[report generator]
  S --> API
  REP --> U
```

---

## 3) Main Analysis Pipeline

See [02_upload_to_report_flow.svg](diagrams/02_upload_to_report_flow.svg).

### Detailed stage table
| Stage | Input | Output | Main module/file | Notes |
|---|---|---|---|---|
| Upload receive | multipart file | temp file, sha256, size, metadata | `api/routes/analyze.py::_save_upload`, `upload_file` | Extension extracted, but detection is content-first later |
| Validation/record create | file bytes/path, principal | Analysis row/status queued | `analyze.py`, `analysis_store.py` | Ownership recorded; external analysis ID returned |
| Background dispatch | AnalysisJob | async task + SSE events | `analyze.py::_run_analysis`, `core/events.py` | queued/processing/completed/failed events |
| Worker extraction | AnalysisJob, storage path | AnalysisOutcome/features/validation/provenance | `execution/executor.py`, `execution/worker.py`, `contracts.py` | Worker has limits; no inference/DB writes |
| ML inference | features, file_type, subtype/context | MLResult or withheld reason | `ml/inference.py`, `ml/engine.py`, `ml/model_selection.py` | Single authority; schema/compatibility gates |
| Risk scoring | features + optional MLResult | RiskResult + explanation | `risk/engine.py`, `risk/explainer.py` | Static indicators + at most one bounded ML signal |
| SI enrichment | file/features/ml/risk context | SI result/evidence/verdicts | `security_intelligence/pipeline.py` | Best-effort; engine failure isolated |
| Persistence/finalization | assembled AnalysisResult | stored completed/failed/inconclusive record | `api/analysis_store.py`, `malguard/db/models/analysis.py` | Status lifecycle separate from verdict; confirm exact store method names in `analysis_store.py` when presenting |
| Presentation/report | stored result | API workspace/JSON/PDF | `api/presentation.py`, `report/generator.py`, frontend | Same response builder used for UI/API consistency |

---

## 4) Supported File Types

Evidence: `common/constants.py` defines `FileType` values: PE, APK, PDF, SCRIPT, ARCHIVE, OOXML, LEGACY_OFFICE, ELF, MSI, UNKNOWN. `core/analyzer_router.py` registers analyzers for these types. `file_type_detector.py` performs content-first detection/structural confirmation and refusal reasons.

| File type | Implemented status | Analyzer | ML scoring status (code-grounded) | Notes |
|---|---|---|---|---|
| PE (`.exe/.dll/.sys/.scr/.drv/.ocx/.cpl/.efi`) | Implemented | `analyzers/pe/analyzer.py` | Implemented but gated by subtype/capability/model selection (`ml/pe_routing.py`, `ml/inference.py`) | PE subtype affects ML route; not universal fallback |
| APK (`.apk`) | Implemented | `analyzers/apk/analyzer.py` | Implemented via dedicated APK path/service in ML layer (separate from universal PE) | Static manifest/DEX/signing/features |
| PDF (`.pdf`) | Implemented | `analyzers/pdf/analyzer.py` | Implemented route exists; selection/evidence policy in `route_selections.json`/model selection | Static PDF structure/JS/actions/features |
| Script (`.js/.ps1/.vbs/.bat/.cmd/.sh/.py`) | Implemented | `analyzers/script/analyzer.py` | Dedicated script schema/model path exists; route handling is separate from universal registry flow | No script execution |
| Archive (`.zip/.tar/.gz/.7z/.rar`) | Implemented | `analyzers/archive/analyzer.py` | Per-format archive ML routes/schemas exist (`zip/rar/sevenzip/tar/gzip`) | Also bounded extraction safety checks |
| ELF (`.elf/.so`) | Implemented static | `analyzers/elf/analyzer.py` | Experimental/candidate-gated; not default production verdict claim | Static-only, no execution/loading |
| OOXML (`.docx/.docm/.xlsx/.xlsm/.pptx/.pptm`) | Implemented static | `analyzers/ooxml/analyzer.py` | Route-specific model selection exists; enforcement may be report-only/provisional by route | Package/macro/active-content indicators, no opening macros |
| Legacy Office (`.doc/.xls/.ppt`) | Implemented static | `analyzers/legacy_office/analyzer.py` | Route-specific selections exist; report-only in current selection file for selected routes | OLE/CFB static inspection |
| MSI (`.msi`) | Implemented static | `analyzers/msi/analyzer.py` | Route exists; report-only/provisional in current selection file | No msiexec/custom action execution |
| Unknown/unsupported | Implemented refusal | detector/router | Unsupported/refused | Explicit refusal reason; no fake benign verdict |

---

## 5) File Detection & Routing

See [03_file_type_routing.svg](diagrams/03_file_type_routing.svg).

### Detection logic
- `core/file_type_detector.py` inspects bytes/magic/structure and confirms high-risk container formats.
- APK must look like ZIP and contain Android-specific structural markers (e.g., manifest/classes) before being treated as APK.
- OOXML/Legacy Office/MSI use container structure (ZIP/CFB/OLE indicators) rather than extension trust.
- Mismatches/ambiguity produce refusal reasons (e.g., extension mismatch, ambiguous, unsupported signature).

### Routing logic
- `core/analyzer_router.py` maps `FileType` to analyzer instance.
- `execution/worker.py`/executor use detector+router result; unsupported types fail as unsupported/inconclusive path as appropriate, not as benign.

### Why this matters
**English:** Attackers can rename files. Content-first detection prevents simple masquerade from sending a file down the wrong analyzer/model path.

**عربي بسيط:** لو حد غيّر امتداد الملف، النظام ما يصدقوش على طول؛ هو يبص جوه الملف نفسه عشان ما يدخلش ملف في مسار تحليل غلط.

---

## 6) Per-File-Type Extraction / Feature Process

See [04_extraction_by_filetype.svg](diagrams/04_extraction_by_filetype.svg).

### Generic analyzer contract
- `analyzers/base.py` defines static analyzer behavior: `validate`, `extract_features`, no in-analyzer model inference.
- Output includes `features`, `structural_validation`, `extraction_provenance`; worker/executor carry these into `AnalysisResult`.

### 6.1 PE
| Item | Details |
|---|---|
| Input | PE bytes/path (`.exe`, `.dll`, etc.) |
| Main extraction | `analyzers/pe/features.py`, `pe/analyzer.py`: headers, sections, imports/exports, entropy, resources, strings, suspicious APIs/DLLs, signature/debug/tls characteristics, .NET hints |
| Feature families | File/header/optional-header, section stats, import/export, directory presence, string/entropy, suspicious indicators, .NET metadata where present |
| Output | `FeatureVector` + validation/provenance; PE subtype recorded for ML routing |
| ML use | **Gated.** `ml/inference.py` + `ml/pe_routing.py` decide if subtype/capability/model can score; no universal PE fallback |
| Limits | Static parse only; malformed/unsupported structures can degrade/withhold ML; no execution |

### 6.2 APK
| Item | Details |
|---|---|
| Input | APK package |
| Main extraction | `analyzers/apk/features.py`: manifest properties, permissions, components, intents, SDK versions, signing/cert indicators, DEX/native hints, archive structure |
| Output | Feature vector with Android-specific indicators |
| ML use | Dedicated APK ML path/contract (separate from PE universal path) |
| Limits | Static only; no dynamic emulation, no APK install/run |

### 6.3 PDF
| Item | Details |
|---|---|
| Input | PDF file |
| Main extraction | `analyzers/pdf/features.py`: objects/streams, JavaScript/actions, embedded files, auto-action indicators, suspicious keywords, encoding/obfuscation cues, metadata/structure counts |
| Output | PDF static feature vector + provenance |
| ML use | Dedicated PDF model route/selection; current selected route in `route_selections.json` is report-only/provisional by policy fields |
| Limits | No PDF rendering/JS execution |

### 6.4 Script
| Item | Details |
|---|---|
| Input | script source/text file |
| Main extraction | `analyzers/script/features.py`: lexical/structural features, dangerous commands/APIs, obfuscation patterns, string/entropy/encoding indicators, language-specific cues |
| Output | Script feature vector; detected language/context can be carried |
| ML use | Dedicated script schema/model path (`ml/script_schema.py`, script model artifacts/services) |
| Limits | No script execution; obfuscation can reduce confidence/visibility |

### 6.5 Archive
| Item | Details |
|---|---|
| Input | ZIP/TAR/GZ/7z/RAR |
| Main extraction | `analyzers/archive/features.py` and per-format ML extractors/schemas: member counts, sizes, compression ratio, nesting, encrypted entries, path traversal, suspicious extensions/names |
| Output | Archive structural features/provenance; archive safety checks |
| ML use | Per-format archive routes (`zip`, `rar`, `sevenzip`, `tar`, `gzip`) with dedicated schemas and selected candidates in `route_selections.json` |
| Limits | Bounded extraction/safe path handling; no unbounded unpacking; no executing contained files |

### 6.6 ELF
| Item | Details |
|---|---|
| Input | Linux ELF binary/shared object |
| Main extraction | `analyzers/elf/features.py`: header/segments/sections/symbols/dynamic/import/export/hardening/packing indicators |
| Output | Static ELF features and provenance |
| ML use | ELF route/candidates exist in model selection artifacts; treat as **experimental/candidate-gated** unless route is explicitly validated/enforced. Current selection file marks selected ELF candidate as provisional/report-only |
| Limits | No execution, loading, linking, emulation, disassembly-as-execution |

### 6.7 OOXML
| Item | Details |
|---|---|
| Input | `.docx/.docm/.xlsx/.xlsm/.pptx/.pptm` |
| Main extraction | `analyzers/ooxml/features.py`: OPC parts, relationships, macros/VBA presence indicators, embedded objects/ActiveX/external links, content types, suspicious package structure |
| Output | Static OOXML features/provenance |
| ML use | Route-specific OOXML selections exist (`docx_ooxml`, `docm_ooxml`, `xlsx_ooxml`, `xlsm_ooxml`, `powerpoint_ooxml`); enforcement varies by route in selection file. `docm_ooxml` is degraded/provisional with quality gate failure. |
| Limits | No macro execution, no Office app launch |

### 6.8 Legacy Office
| Item | Details |
|---|---|
| Input | `.doc/.xls/.ppt` OLE/CFB |
| Main extraction | `analyzers/legacy_office/features.py`: OLE streams, macro indicators, embedded/object markers, suspicious metadata/structure |
| Output | Static legacy-office features/provenance |
| ML use | Route selections exist (`legacy_office`, `legacy_word`, `legacy_powerpoint`), currently report-only/provisional in selection file |
| Limits | No OLE macro execution/content activation |

### 6.9 MSI
| Item | Details |
|---|---|
| Input | Windows Installer `.msi` |
| Main extraction | `analyzers/msi/features.py`: CFB/MSI structural markers, tables/streams, CustomAction/script indicators, embedded binaries/cab references, suspicious install-time cues |
| Output | Static MSI features/provenance |
| ML use | MSI route selected in `route_selections.json` as XGBoost `msi_candidate v0.2.0`, provisional/report-only |
| Limits | No `msiexec`, no custom action execution, no cabinet execution |

---

## 7) Risk Scoring

See [05_risk_scoring.svg](diagrams/05_risk_scoring.svg).

### Inputs
- Static `FeatureVector` from analyzer.
- Optional `MLResult` from `InferenceService` (only when model route/capability/schema gates pass).

### How score is formed
- `risk/engine.py` builds static indicator findings (`RiskFinding` with severity/category/evidence provenance).
- ML can contribute at most one bounded signal (`EVIDENCE_MODEL_SIGNAL`) when prediction is malicious/positive per engine logic; **benign ML does not reduce score**.
- Score basis and explanation are included in `RiskResult`.
- `is_scored`/`NOT_SCORED` semantics: absent score is not a low-risk score.

### Outputs
- `score`, `level`, `breakdown`, `explanation`, `score_basis`.
- Verdict is separate lifecycle/security conclusion; `failed`/`inconclusive` are not rendered as benign.

### Egyptian Arabic + English
**English:** Risk score is a transparent weighted assessment: observed static indicators first, optional model signal second. Model confidence is not severity.

**عربي بسيط:** درجة الخطورة بتتحسب من علامات ثابتة شفناها في الملف، ولو فيه موديل مناسب ممكن يزود إشارة واحدة بس. ثقة الموديل مش معناها قد إيه الضرر كبير، والملف اللي ما اتقاسش ما ينفعش يتقال عليه آمن.

---

## 8) ML Pipeline

See [06_ml_pipeline.svg](diagrams/06_ml_pipeline.svg).

### Dataset / manifest / training / evaluation
- Dataset and eval manifests/utilities exist under `malguard/ml/` (`dataset_manifest.py`, `evaluation.py`, eval subpackages, verification/quality modules).
- Training/evaluation code is present in ML modules/scripts; this guide does not execute training.
- Artifact sidecars and model registry/discovery provide provenance, schema, metrics and selection evidence.

### Feature extraction and schema
- Schema modules: `schema.py`, `universal_schema.py`, `script_schema.py`, `archive_schemas.py`, `document_schema.py`, etc.
- `check_feature_schema` / `FeatureSchemaMismatch` enforce required keys, coercibility, finiteness; no silent zero-fill for required missing features.

### Model selection
- `model_selection.py` is authoritative per-route selection manager.
- Uses validation evidence, quality gates, comparability/tier/status; persists to `models/route_selections.json` and history.
- Routes can be `full_enforcement` or `report_only`; degraded/provisional selections are explicit.

### Inference
- `ml/inference.py` is the single inference authority. Analyzers must not call `MLEngine.predict` directly.
- Compatibility matrix (`ml/compatibility.py`) and PE routing (`ml/pe_routing.py`, `ml/routing.py`) gate scoring.
- Unsupported/inconclusive/refusal outcomes are first-class; no invented probability.

### Current route selections (from `models/route_selections.json`)
| Route | Selected candidate | Algorithm | Version | Evidence | Enforcement | Tier/Status |
|---|---|---|---:|---|---|---|
| pdf | pdf_xgboost_unified_candidate | XGBoost | 1.0.0 | provisional | report_only | quality_pass/active |
| zip | zip_random_forest_unified_candidate | Random Forest | 1.0.0 | provisional | report_only | quality_pass/active |
| pe | win32_candidate | XGBoost | 0.3.0 | validated | full_enforcement | quality_pass/active |
| win64 | win64_candidate | XGBoost | 0.3.0 | validated | full_enforcement | quality_pass/active |
| legacy_office | legacy_office_lightgbm_unified_candidate | LightGBM | 1.0.0 | provisional | report_only | quality_pass/active |
| elf | elf_random_forest_unified_candidate | Random Forest | 1.0.0 | provisional | report_only | quality_pass/active |
| msi | msi_candidate | XGBoost | 0.2.0 | provisional | report_only | quality_pass/active |
| legacy_word | legacy_word_lightgbm_unified_candidate | LightGBM | 1.0.0 | provisional | report_only | quality_pass/active |
| legacy_powerpoint | legacy_powerpoint_xgboost_unified_candidate | XGBoost | 1.0.0 | provisional | report_only | quality_pass/active |
| powerpoint_ooxml | pptx_candidate | LightGBM | 0.6.0 | provisional | full_enforcement | quality_pass/active |
| docx_ooxml | docx_ooxml_lightgbm_unified_candidate | LightGBM | 1.0.0 | provisional | report_only | quality_pass/active |
| docm_ooxml | docm_ooxml_lightgbm_unified_candidate | LightGBM | 1.0.0 | provisional | report_only | provisional/degraded |
| xlsx_ooxml | xlsx_ooxml_lightgbm_unified_candidate | LightGBM | 1.0.0 | provisional | report_only | quality_pass/active |
| xlsm_ooxml | xlsm_candidate | XGBoost | 0.1.0 | provisional | report_only | quality_pass/active |
| rar | rar_lightgbm_unified_candidate | LightGBM | 1.0.0 | provisional | report_only | quality_pass/active |
| sevenzip | sevenzip_lightgbm_unified_candidate | LightGBM | 1.0.0 | provisional | report_only | quality_pass/active |
| tar | tar_random_forest_unified_candidate | Random Forest | 1.0.0 | provisional | report_only | quality_pass/active |
| gzip | gzip_random_forest_unified_candidate | Random Forest | 1.0.0 | provisional | report_only | quality_pass/active |

### Notes
- **No PE universal fallback:** `ml/inference.py` explicitly retires PE universal scoring path.
- **Model score != risk score:** risk engine keeps them separate; explanation states model certainty vs severity.
- **Report-only/provisional:** many routes are selected but report-only/provisional; this is visible in selection file and should be stated honestly in defense.

---

## 9) Security Intelligence Layer

See [07_security_intelligence_pipeline.svg](diagrams/07_security_intelligence_pipeline.svg).

### Components
| Component | File(s) | Status | Role |
|---|---|---|---|
| Pipeline orchestrator | `security_intelligence/pipeline.py` | Implemented | Runs engines best-effort, aggregates evidence/verdicts |
| Evidence model/store/collector | `models.py`, `evidence.py` | Implemented | Normalized evidence with provenance; dedupe groups without deleting originals |
| Correlation/confidence | `correlation.py`, `confidence.py` | Implemented | Links related evidence, assesses confidence |
| YARA | `yara/engine.py`, `yara/scanner.py`, `yara/rules.py` | Implemented, optional dependency/runtime | Signature matches; unavailable engine reported honestly |
| IOC extraction | `ioc/extractor.py`, `normalizer.py`, `validator.py` | Implemented | Bounded indicator extraction/normalization |
| capa | `capa/runner.py` | Implemented, tool-dependent | Capability extraction on supported inputs; unsupported/unavailable is not failure |
| ATT&CK mapping | `attack/attack.py` | Implemented | Evidence-based technique mapping; dataset version/digest tracked |
| MISP | `threat_intelligence/misp.py` | Implemented but optional/offline-first | Read-only lookups; disabled/unconfigured means no negative evidence |
| STIX | `stix/stix.py` | Implemented | STIX 2.1 object/bundle helpers/import-export validation |
| Provenance/custody | `provenance.py` | Implemented | Hash-chained chain-of-custody ledger, integrity records |
| Extended risk/explanations | `risk_engine.py`, `explanations.py` | Implemented | Wraps base risk, adds correlated evidence; Layer A model + Layer B evidence explanations |

### Key rule
**English:** SI is additive and best-effort. Engine unavailable/error/unsupported is recorded; it must not crash core analysis or be interpreted as “clean”.

**عربي بسيط:** طبقة الـ Security Intelligence بتزود أدلة، بس لو محرك منها مش متاح أو فشل ده ما يوقعش التحليل الأساسي، وبرضه ما معناهش إن الملف سليم.

---

## 10) Database / Persistence Flow

See [08_database_flow.svg](diagrams/08_database_flow.svg).

### Main DB pieces
- `db/base.py`: declarative base, naming convention, UUID/timestamp mixins, UTC.
- `db/session.py`: lazy engine/session, SQLite pragmas, test/prod guardrails, `use_database/reset/dispose`.
- `db/bootstrap.py`/init: schema bootstrap and migration-aware startup (see `server.py` lifespan calling bootstrap in threadpool).
- `migrations/`: Alembic versions from initial normalized schema through PE subtype and later changes.

### Main models
| Model | Purpose |
|---|---|
| `users.py` | user identity/role/disabled flags |
| `file_samples.py` | file metadata by sha256, detected type, upload/quarantine metadata |
| `analyses.py` | analysis lifecycle, verdict, external ID, owner, timestamps, errors |
| `risk_results.py`, `risk_findings.py` | persisted risk score and finding breakdown |
| `ml_predictions.py`, `model_metadata.py` | ML outputs/model metadata records |
| `feature_schemas.py`, `feature_vectors.py`, `feature_importance.py` | schema/vector/importance persistence |
| `dataset_versions.py`, `validation_results.py`, `benchmark_results.py` | dataset/validation/benchmark records |
| `report_records.py` | report metadata, kind, hash/size; path not API-exposed |
| `audit_events.py` | audit trail |
| `legacy_imports.py` | legacy import tracking/rollback metadata |

### Persistence flow
1. Upload creates/updates file sample and analysis row (queued).
2. Execution updates processing/completed/failed.
3. Risk/ML/SI/report artifacts persisted through store/models.
4. History/detail endpoints read by external analysis ID with ownership checks.

---

## 11) Frontend <-> Backend Mapping

See [09_frontend_backend_mapping.svg](diagrams/09_frontend_backend_mapping.svg).

| Frontend page/component | Main API calls | Backend route/module | Data shown |
|---|---|---|---|
| `Login.tsx` / `Signup.tsx` | `api.auth.*` | `api/routes/auth.py`, security middleware | session/user/auth state |
| `Dashboard.tsx` | `api.dashboard()` | `api/routes/ui.py` | stats, recent analyses, trend/risk charts |
| `Upload.tsx` | `api.upload`, `api.analysisStatus`, `api.analysis` | `api/routes/analyze.py` | upload state, polling, decision/fallback/report-only labels |
| `AnalysisDetail.tsx` | `api.analysis(id)`, report URL | `ui.py` workspace + `presentation.py` + `reports.py` | verdict, risk, ML status, explanation, findings, evidence |
| `Reports.tsx`/`History.tsx` | `api.history`, report URLs | `analyze.py` list/history, `reports.py` | paginated/filterable history and report downloads |
| `Models.tsx` | `api.bootstrap`/models endpoints | `models.py`, `model_selection.py` | routes, candidates, matrix, selection quality/enforcement |
| `About.tsx` | static/bootstrap content | frontend + bootstrap | product/capability info |

### Frontend behavior notes
- `lib/api.ts` adds `Accept`, JSON content type, CSRF token for unsafe methods, `credentials: same-origin`, no-store.
- 401 triggers unauthorized event except auth probe.
- Upload page polls every 700ms up to 180 attempts; handles complete/failed/still running.

---

## 12) Feature Schema / Feature Contract

### What it is
A feature schema/contract defines exact feature names/order/types/meaning and required keys for a model. It prevents training-serving skew and silent feature mismatch.

### Where enforced
- `ml/schema.py`: `FeatureSchema`, `check_feature_schema`, `FeatureSchemaMismatch`, required coverage, finite/coercible checks.
- `ml/universal_schema.py`, `script_schema.py`, `archive_schemas.py`, `document_schema.py`, etc.: fixed feature names/order, extractor, version, preprocessing, missing-value policy.
- `ml/engine.py` and `ml/inference.py`: refuse or error when schema incompatible/missing required features.

### Why important
**English:** If the model expects feature X at position N and receives a different vector, the probability is meaningless. MalGuard treats that as incompatibility/refusal, not a guess.

**عربي بسيط:** الموديل متدرب على شكل بيانات معين. لو البيانات اللي دخلتله شكلها مختلف، النتيجة هتبقى مضللة، عشان كده النظام بيرفض أو يوقف التقييم بدل ما يخمن.

---

## 13) Model Selection / Registry / Routing

### Registry and artifacts
- `ml/registry/model_registry.py` loads model records/sidecars/artifacts; supports schema/metadata, active flags, provenance.
- `models/` contains `.joblib` artifacts and `.json` sidecars. Selection persisted in `models/route_selections.json`.

### Selection
- `ml/model_selection.py` evaluates candidates by route using validation evidence, quality gates, comparability, tier/status, enforcement mode.
- Primary families: Random Forest, XGBoost, LightGBM (per module constants). Selection is deterministic and persisted.

### Routing
- `ml/routing.py`/`ml/pe_routing.py`: route by format/subtype/capability, not by filename.
- PE has explicit outcomes: predict, unsupported subtype, inconclusive subtype, no PE capability.
- Universal model is not a PE fallback (`ml/inference.py`).

### Inference refusal conditions
- Unsupported file type for model.
- Missing/incompatible feature schema.
- PE subtype undetermined or no capable model.
- Model load/verification failure; may fallback only under documented/verified route rules, otherwise withheld.

---

## 14) Explainability / Evidence / Provenance

### Model explainability (Layer A)
- `ml/engine.py` can produce local SHAP-style explanation payloads where available; `api/schemas` has `LocalExplanationSchema`.
- `security_intelligence/explanations.py` has `ModelExplainer` for model-level explanation formatting.

### Security evidence explainability (Layer B)
- `SecurityExplainer` builds evidence-focused explanation from engine observations, confidence, provenance.

### Provenance/evidence
- `common/types.py` and analyzers produce `extraction_provenance`, `structural_validation`, `feature_diagnostics`.
- SI `provenance.py` keeps hash-chained chain-of-custody events and evidence integrity records.
- `report_records.py` stores report metadata/hash; report path is internal, not exposed.

### Why it matters in defense
You can explain not only “what score”, but “which static indicator/model signal/evidence engine produced it, how confident it is, and what was unavailable”.

---

## 15) Security Controls

| Control | Implementation evidence | Status |
|---|---|---|
| Content-first detection | `core/file_type_detector.py` | Implemented |
| Safe path/archive handling | `common/utils/file_utils.py` safe extract/path utilities; archive analyzers bounded | Implemented |
| Upload validation & limits | `api/routes/analyze.py`, `config/settings.py`, limits/contracts | Implemented |
| AuthN/AuthZ | `security/middleware.py`, `access_control.py`, `authorization.py`, `routes/auth.py` | Implemented |
| CSRF for unsafe cookie requests | `security/middleware.py`, `frontend/lib/api.ts` | Implemented |
| Security headers + CSP nonce | `security/headers.py` | Implemented |
| Rate limiting | `security/rate_limit.py`, middleware | Implemented (in-memory, single-process caveat) |
| Ownership checks | `routes/analyze.py::_authorized_get`, `analysis_store.py` | Implemented |
| Quarantine opt-in copy-only | settings + executor/quarantine wiring (`MALGUARD_QUARANTINE_MALICIOUS`) | Implemented, opt-in |
| No in-analyzer inference | analyzer contract + executor/inference separation | Implemented by design |
| No execution of uploaded samples | static analyzers; worker boundary; SI engines best-effort static | Implemented by design |
| Production secret/cookie checks | `config/settings.py` validators | Implemented |

---

## 16) Limitations / Non-Claims

- **Not a sandbox/dynamic malware detonator.** No sample execution.
- **No claim of perfect detection.** ML/static indicators can miss or overflag.
- **Unsupported/inconclusive != benign.** Explicit in risk/verdict logic.
- **Many ML routes are report-only/provisional** per current `route_selections.json`; do not claim full enforcement where policy says report-only/degraded.
- **MISP is optional/read-only/offline-first**; unconfigured means no TI enrichment, not negative evidence.
- **YARA/capa depend on rules/tools availability**; unavailable is reported.
- **In-memory rate limiting and single-instance JSON sessions caveats** remain infra/product constraints (documented in prior pass).
- **Quarantine has no expiry/retention reaper** by design/current scope.
- **M11 artifact hash drift** remains unresolved owner decision (do not restamp).

**عربي بسيط:** MalGuard قوي في التحليل الساكن والتنظيم، بس مش بديل للـ sandbox، ومش بيقول "أنا متأكد 100%"، ولو حاجة مش مدعومة بيقول مش مدعومة بدل ما يدعي إنها سليمة.

---

## 17) Final End-to-End Summary

1. **Receive:** frontend uploads file with CSRF/cookie auth.
2. **Detect:** content-first detector identifies real file type or refuses.
3. **Extract:** selected static analyzer produces features/validation/provenance.
4. **Gate ML:** inference service checks compatibility/schema/PE subtype/model selection; may predict or withhold.
5. **Score:** risk engine combines static findings + bounded ML signal.
6. **Enrich:** SI pipeline adds YARA/IOC/capa/ATT&CK/MISP/STIX evidence where available.
7. **Persist:** analysis store/DB save lifecycle, verdict, risk, ML, evidence, reports.
8. **Present:** UI/API/report show same grounded result, with explicit limits.

---

## 18) Diagrams / Visuals

All required diagrams were generated as editable SVGs in `docs/defense_preparation/diagrams/`.

| Diagram | File | What it shows |
|---|---|---|
| System architecture | `01_system_architecture.svg` | Frontend, API, execution, analyzers, ML, risk, SI, DB, reports |
| Upload-to-report flow | `02_upload_to_report_flow.svg` | End-to-end lifecycle and status/verdict separation |
| File-type routing | `03_file_type_routing.svg` | Content-first detection, confirmation, analyzer dispatch |
| Extraction by file type | `04_extraction_by_filetype.svg` | Per-family static extraction responsibilities |
| Risk scoring | `05_risk_scoring.svg` | Static indicators + bounded ML signal |
| ML pipeline | `06_ml_pipeline.svg` | Data/schema/train/eval/select/infer/refuse |
| SI pipeline | `07_security_intelligence_pipeline.svg` | Best-effort engines, correlation, extended risk/explain |
| DB flow | `08_database_flow.svg` | Models/session/migrations/store/API response |
| Frontend-backend mapping | `09_frontend_backend_mapping.svg` | Pages to endpoints to services |

---

## 19) Defense Q&A

**Q1. What is MalGuard?**  
A: A static-first malware/risk analysis platform with content-first detection, gated ML inference, explainable risk scoring, security-intelligence enrichment, and auditable persistence/UI reporting.

**Q2. Why content-first detection, not extension?**  
A: Extensions can be spoofed. `file_type_detector.py` confirms structure/magic and can refuse ambiguous/mismatched files.

**Q3. Does MalGuard execute malware?**  
A: No. Analyzers are static; worker extracts/provenance; no sandbox detonation.

**Q4. Where does ML run?**  
A: In API process after worker extraction, through `ml/inference.py` single authority. Worker does not run inference or write DB.

**Q5. Can benign ML lower risk?**  
A: No. `risk/engine.py` states benign model predictions never reduce score.

**Q6. What is the difference between model confidence and risk score?**  
A: Confidence is model probability/certainty; risk score is MalGuard’s severity-oriented assessment from static findings plus bounded model signal.

**Q7. What happens when no model is compatible?**  
A: Inference is withheld/refused with explicit reason; analysis can still complete with static findings or be inconclusive depending on path. No fake probability.

**Q8. How is PE handled specially?**  
A: PE subtype/capability routing gates ML; universal model is not PE production fallback.

**Q9. Are all selected ML routes fully enforced?**  
A: No. Check `route_selections.json`: some are `report_only`/`provisional` or degraded (`docm_ooxml` has FPR gate failure).

**Q10. What does Security Intelligence add?**  
A: Independent evidence engines (YARA/IOC/capa/ATT&CK/MISP/STIX helpers) with correlation, confidence, provenance, and extended explanations.

**Q11. If MISP or YARA is unavailable, is file clean?**  
A: No. Unavailable engine is recorded as limitation/status; absence of external signal is not negative evidence.

**Q12. How does frontend know analysis finished?**  
A: Upload flow polls `api.analysisStatus` and can use SSE stream endpoint; final workspace fetched via `api.analysis(id)`.

**Q13. How is ownership enforced?**  
A: `_authorized_get` checks owner identity; missing/foreign records return 404 to avoid existence leak.

**Q14. What is stored in DB?**  
A: Users, file samples, analyses, risk findings/results, ML predictions/model metadata, schemas/vectors, reports, audit events, dataset/validation/benchmark records.

**Q15. What are major limitations?**  
A: Static-only, no sandbox, possible false positives/negatives, some report-only/provisional models, optional SI dependencies, in-memory rate limit/single-instance caveats.

---

## 20) Short Technical Cheat Sheet

- **Content-first detection:** detect by bytes/structure, not extension.
- **Worker boundary:** worker extracts; API owns ML/risk/DB.
- **Single inference authority:** `ml/inference.py`.
- **No PE universal fallback:** PE needs subtype/capability-safe route.
- **Schema gate:** incompatible/missing required features => refuse.
- **Risk score:** static indicators + at most one bounded ML signal.
- **Benign ML:** never lowers risk.
- **Not scored != low risk:** missing score is explicit.
- **Verdict != status:** lifecycle and security conclusion are separate.
- **SI best-effort:** engine down != clean file.
- **Report-only:** selected model may be visible but not fully enforced.
- **Ownership:** unauthorized read returns 404.
- **CSP nonce:** no unsafe-inline scripts for dashboard.

**عربي سريع:** النظام بيشوف جوه الملف، بيحلل static، الموديل ليه بوابة، درجة الخطورة مش ثقة الموديل، ولو حاجة مش متأكد منها بيقولها بوضوح.

---

## 21) Consistency / Accuracy Check

| Check | Result | Evidence |
|---|---|---|
| Detector is content-first | Pass | `core/file_type_detector.py`, analyzer routing tests references in repo behavior |
| Worker does not own inference/DB | Pass | `execution/worker.py` doc/contracts, `executor.py` ML/risk/SI/persist in parent |
| ML has single authority and gates | Pass | `ml/inference.py`, `ml/schema.py`, `ml/pe_routing.py` |
| Risk benign ML does not reduce score | Pass | `risk/engine.py` doc/comments/logic |
| Inconclusive/failed not benign | Pass | `common/constants.py`, risk/executor/presentation semantics |
| SI failures isolated | Pass | `security_intelligence/pipeline.py` best-effort engine verdicts |
| Quarantine opt-in | Pass (checkpoint/prior pass) | `MALGUARD_QUARANTINE_MALICIOUS` default false in hardened config; checkpoint states quarantine wiring added |
| Full test suite run now | Not performed | Explicitly not run by instruction |
| M11 hash drift | Unresolved | Checkpoint: owner decision required |

**Potential documentation risk:** `docs/final_documentation_package/05_Security_and_Analysis/SECURITY_LIMITATIONS.md` has old quarantine wording per checkpoint; this guide does not edit graduation package.

---

## 22) Final Notes for Defense

- Say “**static-first, evidence-grounded**”, not “**fully dynamic sandbox**”.
- Say “**model confidence is not severity**”.
- Say “**unsupported/inconclusive means not enough trusted evidence to claim malicious/benign**”.
- Mention **PE subtype/capability gating** as a safety design.
- Mention **report-only/provisional routes** honestly; it shows maturity, not weakness.
- If asked about YARA/MISP/capa, say “integrated where available, best-effort, optional dependencies; unavailable is reported”.
- If asked about tests, give the exact authoritative numbers from the checkpoint and state what was/wasn’t rerun.

---

## 23) File-Type Feature Tables (Defense Detail)

### PE feature table (representative)
| Feature family | Examples | Why it matters | Source |
|---|---|---|---|
| Header/metadata | machine, timestamp, characteristics, subsystem | basic PE identity/anomalies | `analyzers/pe/features.py` |
| Sections | count, entropy, RWX, virtual/raw sizes | packing/encryption/suspicious layout | PE features |
| Imports/exports | suspicious APIs/DLLs, import count | capability hints (network/process/injection) | PE features/constants |
| Resources/signature/debug | resource entropy, cert/debug presence | tampering/packing/legitimacy cues | PE features |
| Strings/entropy | printable strings, high entropy | obfuscation/embedded payload cues | PE features |
| .NET hints | CLR metadata indicators | drives subtype routing/compatibility | PE features + `ml/pe_subtypes.py` |

### APK feature table
| Feature family | Examples | Why it matters | Source |
|---|---|---|---|
| Manifest | package, SDK, components, exported flags | attack surface/exposure | `analyzers/apk/features.py` |
| Permissions | dangerous permissions count/classes | privacy/abuse capability | APK features |
| DEX/native | dex count, native libs, reflection hints | code complexity/evasion/loading | APK features |
| Signing/cert | cert/debug signing indicators | authenticity/repurpose cues | APK features |

### PDF feature table
| Feature family | Examples | Why it matters | Source |
|---|---|---|---|
| Structure | objects, streams, xref/trailer | malformed/complex document structure | `analyzers/pdf/features.py` |
| Active content | JS, OpenAction, AA, Launch | common malicious PDF vectors | PDF features |
| Embedded content | embedded files, rich media | payload delivery | PDF features |
| Obfuscation | encoded streams, suspicious keywords | evasion | PDF features |

### Script feature table
| Feature family | Examples | Why it matters | Source |
|---|---|---|---|
| Lexical/size | line length, entropy, tokens | obfuscation/packed script | `analyzers/script/features.py` |
| Dangerous commands | PowerShell/cmd/shell APIs | execution/download/persistence cues | script features |
| Encoding/obfuscation | base64/hex/char building | hidden payload | script features |
| Language cues | shebang, cmdlets, JS DOM patterns | route/model relevance | script features/schema |

### Archive feature table
| Feature family | Examples | Why it matters | Source |
|---|---|---|---|
| Container metadata | member count, total/uncompressed size | archive bomb/resource abuse | `analyzers/archive/features.py` |
| Paths/names | traversal, absolute paths, suspicious extensions | extraction attacks/payload staging | archive features + file_utils |
| Encryption/nesting | encrypted members, nested archives | analysis evasion | archive features |
| Per-format structure | ZIP central dir, TAR pax, 7z headers, GZIP members | format-specific risk cues | `ml/archive_*_features.py` |

### ELF feature table
| Feature family | Examples | Why it matters | Source |
|---|---|---|---|
| Header | type, machine, entry, class | binary identity/validity | `analyzers/elf/features.py` |
| Sections/segments | flags, entropy, RWX | packing/injection surface | ELF features |
| Dynamic/symbols | imports/exports, PIE/NX/RELRO hints | capabilities/hardening | ELF features |
| Strings/indicators | suspicious paths/commands | behavioral hints, static-only | ELF features |

### OOXML feature table
| Feature family | Examples | Why it matters | Source |
|---|---|---|---|
| Package parts | content types, relationships, part counts | structure anomalies | `analyzers/ooxml/features.py` |
| Macros/active content | VBA project, macro-enabled indicators | macro abuse risk | OOXML features |
| External/embedded | external rels, embedded objects, ActiveX | remote/template/object abuse | OOXML features |
| Format subtype | docx/docm/xlsx/xlsm/pptx/pptm | route/model selection | detector + OOXML analyzers/schemas |

### Legacy Office feature table
| Feature family | Examples | Why it matters | Source |
|---|---|---|---|
| OLE streams | known stream names, directory entries | document structure/macro containers | `analyzers/legacy_office/features.py` |
| Macro indicators | VBA/macros/auto-exec hints | classic Office malware vector | legacy office features |
| Embedded objects | OLE objects, suspicious streams | payload staging | legacy office features |
| Metadata | summary info/anomalies | tampering/context | legacy office features |

### MSI feature table
| Feature family | Examples | Why it matters | Source |
|---|---|---|---|
| CFB/MSI structure | MSI tables/streams, SummaryInformation | valid installer identity | `analyzers/msi/features.py` |
| Custom actions/scripts | JScript/VBScript/dll/exe custom actions | install-time execution risk | MSI features |
| Embedded content | cab/binary/streams references | dropped payload risk | MSI features |
| External refs/properties | URLs, properties, suspicious command lines | download/lateral behavior cues | MSI features |

---

## 24) Code Reference Appendix (Key Files)

| Area | File | Key functions/classes |
|---|---|---|
| App startup | `malguard/api/server.py` | `lifespan`, `create_app`, middleware order, router registration |
| Upload/analyze API | `malguard/api/routes/analyze.py` | `_save_upload`, `upload_file`, `get_analysis`, `stream_analysis`, `_authorized_get`, `_run_analysis` |
| Presentation contract | `malguard/api/presentation.py` | `build_analysis_response` |
| Detection | `malguard/core/file_type_detector.py` | `detect`, structural confirmations, refusal reasons |
| Routing | `malguard/core/analyzer_router.py` | analyzer registry/dispatch |
| Worker contract | `malguard/execution/contracts.py` | `AnalysisJob`, `AnalysisOutcome`, limits/frames |
| Executor | `malguard/execution/executor.py` | `run`, worker submission, ML/risk/SI orchestration, persistence |
| Worker | `malguard/execution/worker.py` | extraction/validation/provenance, no inference/DB |
| Risk | `malguard/risk/engine.py` | `assess`, static indicators, bounded ML signal |
| Inference | `malguard/ml/inference.py` | `predict`, compatibility/PE gating, refusal reasons |
| Selection | `malguard/ml/model_selection.py` | `evaluate_candidates`, selection persistence/history |
| Schema | `ml/schema.py`, `ml/universal_schema.py`, `ml/archive_schemas.py` | schema validation, contract ids |
| SI pipeline | `security_intelligence/pipeline.py` | `analyze`, per-engine verdicts, extended risk/explanations |
| SI evidence/provenance | `security_intelligence/evidence.py`, `provenance.py` | evidence store, chain-of-custody |
| DB | `db/base.py`, `db/session.py`, `db/models/analysis.py` | Base/mixins, engine/session guards, Analysis model |
| Frontend API | `frontend/src/lib/api.ts` | CSRF/bootstrap/upload/poll/report/model calls |
| Frontend upload | `frontend/src/pages/Upload.tsx` | upload, poll, stage/result handling |

---

## 25) Synthetic Examples (Safe, Non-Malicious)

> These are synthetic explanations for defense. They are not malware samples.

### Example A: Benign PDF invoice
- **Input:** `invoice.pdf` with normal objects, no JS/OpenAction/embedded files.
- **Detection:** content-first PDF.
- **Extraction:** low suspicious PDF indicators.
- **ML:** PDF route may run only if selected model gate allows; result treated per selection policy.
- **Risk:** low/static-clean; if model benign, score not reduced by model.
- **Verdict:** benign/completed only if evidence supports; otherwise inconclusive with reason.

### Example B: Renamed EXE (`report.pdf` actually PE)
- **Input:** filename says PDF but bytes are MZ/PE.
- **Detection:** extension mismatch/refusal or PE detection by content rule (depending detector path). 
- **Outcome:** refused/unsupported/mismatch reason; never blindly processed as PDF.

### Example C: OOXML with macro indicators
- **Input:** `.docm` package containing VBA indicators.
- **Extraction:** OOXML static features record macro presence/active content markers; no macro execution.
- **ML:** `docm_ooxml` route selected but currently degraded/provisional/report-only in `route_selections.json` (FPR gate failure) — must be stated as such.
- **Risk:** static indicators can raise risk; ML signal handling follows report-only/enforcement policy.

### Example D: Archive with path traversal names
- **Input:** ZIP containing `../evil.exe` entry names.
- **Extraction:** archive analyzer records traversal/suspicious name indicators; safe extraction utilities prevent unsafe writes.
- **ML:** per-format archive route may apply if eligible.
- **Verdict:** depends on combined evidence; traversal indicator contributes to risk explanation.

