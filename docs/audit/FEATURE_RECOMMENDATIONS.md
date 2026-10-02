# FEATURE RECOMMENDATIONS — MalGuard AI

**Audit date:** 2026-09-25
**Purpose:** prioritised list of capabilities to add, complete, or deliberately drop — after the defects in `GAP_ANALYSIS.md` are fixed.

**Guiding constraint:** the project is a graduation deliverable. Nothing below should be started before the CRITICAL and HIGH findings are closed. A smaller system that is *honest and correct* is worth far more than a larger one that misreports verdicts.

---

## 1. Baseline: What the Original Plan Promised vs What Exists

From `REFACTORING_PLAN.md` (the in-repo design document):

| Promised | Status | Notes |
| --- | --- | --- |
| `api/deps.py` dependency injection | **Absent** | `ml_engine = MLEngine()` at module import (`analyze.py:40`); `registry = ModelRegistry()` at import (`models.py:9`) |
| Split routes: `upload.py` / `analyze.py` / `analyses.py` | **Partial** | `upload` + `analyze` are duplicate handlers in one file; no list endpoint |
| Status tracking queued → processing → completed/failed | **Partial** | `task_queue` exists but is unreachable (C4) |
| SSE real-time progress | **Built, unused** | `core/events.py` + `/stream`; no client subscribes |
| Risk engine key mismatches fixed | **Partially fixed, one remains** | `dangerous_permissions` → `NameError` (C3) |
| `imblearn` dependency | **Still missing** | `datasets/pipeline/balancer.py` unimportable |
| Hardcoded paths removed | **Not done** | `E:/EMBER2024`, `D:/MalGuard/...` in `train_universal.py` |
| Quarantine wired into analyze flow | **Not done** | `security/quarantine.py` unused |
| SHAP wired into analyze flow | **Not done** | `ml/explainability/shap_explainer.py` unused; UI mislabels importance as SHAP |
| Ensemble classifier (RF + XGB + LGBM) | **Code exists, never called** | `ml/ensemble.py` 0 % coverage; UI claims it anyway |
| Single `schemas.py` | **Done** | `api/schemas.py` |
| Remove dead code (`train_full_apk.py`, `_debug_labels.py`) | **Not done** | `train_full_apk.py` still at repo root |
| HTMX templates | **Not done** | HTMX loaded, zero `hx-*` attributes |
| History: search + pagination + CSV export | **Not done** | no pagination anywhere; no export |
| Model comparison side-by-side | **Partial** | cards render; no comparison view |
| Dark mode / loading skeletons / toasts | **Not done** | light theme only; `alert()` for errors |
| DB integration (`analysis_store` → SQLAlchemy) | **Not done** | JSON file store; `malguard/db/**` dead |

**Reading:** roughly a third of the documented plan shipped; the parts that shipped are mostly the *surface* (pages, cards, endpoints) while the parts that did not are the *correctness* parts (status, quarantine, SHAP, deps, real progress).

---

## 2. Recommended Features — Prioritised

### P0 — Not features; prerequisites. Do these first.

These are covered in `GAP_ANALYSIS.md`. Listed here only to make the sequencing explicit:

1. C1/C2 — ML schema contract and per-format routing.
2. C3 — risk engine `NameError`.
3. C4 — status endpoint returning `queued`/`processing`.
4. C6/C7 — move analysis off the event loop with a concurrency cap.
5. FE-01 — XSS via filename.
6. FE-06/07/08 — remove every false claim from the UI.

---

### P1 — High value, moderate effort (the core credibility layer)

#### F-1. Honest verdict state machine
- **What:** replace the binary `is_malicious` with an explicit result: `malicious` / `benign` / `suspicious` / **`inconclusive`**, where `inconclusive` is returned whenever the feature schema does not match, the model is missing for that format, or feature extraction degraded (MSI, broken androguard, empty archive).
- **Why:** the single biggest honesty problem today is that every upload yields a confident-looking badge. Making "we cannot classify this" a first-class, UI-visible state removes the entire class of false confidence.
- **Evidence:** GAP C1, C2, H5, H8; FE-24.
- **Effort:** M.

#### F-2. Real-time analysis progress end-to-end
- **What:** wire the already-built SSE bus to the upload page; show actual stage events (`started` / `feature_extraction` / `ml_prediction` / `risk_assessment` / `done`) and a genuine elapsed timer; show a real "queued" state while waiting.
- **Why:** the server already publishes these events; the client already has a progress UI. Only the connection is missing — and it is blocked on C4.
- **Evidence:** FE-02, FE-03; `analyze.py:61,74,82`; `core/events.py`.
- **Effort:** M (after C4).

#### F-3. Analysis history that works
- **What:** dedicated `/dashboard/history` view with **server-side** pagination, search by filename/hash, filters on type/risk/date/result, and CSV/JSON export.
- **Why:** it is in the original plan, the page currently duplicates Reports, and pagination is required before any filter can work at scale.
- **Evidence:** FE-09, FE-10, FE-12; `REFACTORING_PLAN.md` §3.4.
- **Effort:** M.

#### F-4. Per-format ML availability and honest model page
- **What:** a compatibility matrix shown in the UI — which formats the active model supports, which analyzers provide features, which are rule-only. Models page shows real metrics read from sidecars and labels them as *recorded, not reproduced* until F-6 lands.
- **Why:** makes C2 visible instead of hidden.
- **Evidence:** FE-08, ML-2.
- **Effort:** S–M.

#### F-5. Quarantine and retention
- **What:** on a confirmed malicious verdict, move the original upload into `quarantine/` with metadata; add a startup sweep that deletes orphaned `uploads/` older than a TTL; document the retention policy in the UI (replacing the false "24 hours" claim).
- **Why:** `security/quarantine.py` already exists and has never run; one 37.5 MB upload is still on disk today.
- **Evidence:** H13, SEC-21, FE-07.
- **Effort:** S (only meaningful after C1 is fixed).

#### F-6. Reproducible evaluation as a first-class artefact
- **What:** `python -m malguard.ml.evaluate --model <name> --data <manifest>` producing `reports/benchmark/<model>_<dataset>.json` containing the data SHA-256, code commit, dependency versions, and full metric set (accuracy, precision, recall, F1, MCC, ROC-AUC, PR-AUC, confusion matrix, latency).
- **Why:** today's headline numbers cannot be regenerated. For a graduation project this is the difference between a claim and a result.
- **Evidence:** H9, ML-6, TST-2, `DATASET_STRATEGY.md` §7.
- **Effort:** M.

---

### P2 — Genuinely new capability

#### F-7. A real SHAP (or drop the word entirely)
- **Option A (M):** wire `shap_explainer.py` with `TreeExplainer` for XGBoost/LightGBM, cache per model+hash, and render a true signed waterfall — which is what the current panel *looks* like it is showing.
- **Option B (S):** keep impurity importance and rename every occurrence of "SHAP" in templates, PDF reports and the About page.
- **Why:** the current state is the worst of both — the claim without the capability.
- **Evidence:** H1, FE-04, `about.html:31,75`.
- **Effort:** M (A) / S (B).

#### F-8. Office document support (or an explicit rejection)
- **Two acceptable answers:**
  - **S:** accept `.doc/.docx/.xls/.xlsx/.ppt/.pptx` in `ALL_EXTENSIONS` and return a clear *"Office analysis not implemented"* result — or keep rejecting them and say so on the upload page.
  - **L:** implement an office analyzer: OLE/OPCF structure, macro presence (`vbaProject.bin`), external relationship targets, DDE fields, embedded object counts.
- **Evidence:** H7; currently a 422 that the UI never warns about.
- **Effort:** S or L.

#### F-9. Cross-format / multi-model support
- **What:** register per-`target_analyzer` models (PE, APK, PDF, script, archive) and route accordingly; surface which model served each result.
- **Why:** the registry already keys on `target_analyzer`, the analyzers already pass `self.file_type` — the mechanism exists and has never been populated with more than one model.
- **Evidence:** C2, ML-3.
- **Effort:** L (requires data — see `DATASET_STRATEGY.md` D2/D3).

#### F-10. Batching and file-set upload
- **What:** accept a zip of samples, analyse sequentially under the concurrency cap, return a summary table.
- **Why:** high demonstration value for a graduation defence; low risk once isolation (C7) is in place.
- **Effort:** M.

#### F-11. Dataset management page
- **What:** real health per adapter (call `validate()`), sample counts, last-verified timestamp, download instructions for the absent datasets.
- **Why:** the API already has `healthy=True` hardcoded — this feature *is* the fix for H2, presented in the UI.
- **Evidence:** H2, DS-2, DS-3; `REFACTORING_PLAN.md` §3.
- **Effort:** S–M.

#### F-12. System health page
- **What:** live `/api/v1/health` extension: model loaded + active name, disk space, uploads directory size, dataset statuses, queue depth, last analysis outcome.
- **Why:** the current health endpoint is static; a security tool that cannot show its own state is hard to trust or demo.
- **Evidence:** M24.
- **Effort:** S–M.

---

### P3 — Nice to have (only after P0–P2)

| ID | Feature | Notes | Effort |
| --- | --- | --- | --- |
| F-13 | Dark mode + loading skeletons + toast notifications | in the original plan; cosmetic | M |
| F-14 | Model comparison view | registry already returns all metrics | S |
| F-15 | Shadow / A/B mode — run two models, record both, decide later | needs C7 isolation first | L |
| F-16 | Optuna hyperparameter search | needs reproducible training data first (D2) | L |
| F-17 | Time-based cross-validation reporting | `BenchmarkFramework` would need its `X_test`→`X_val` bug fixed first | M |
| F-18 | CSV export of reports | trivial once F-3 exists | S |
| F-19 | API key + role split (viewer/analyst/admin) | replaces the current no-auth state | M |
| F-20 | Actual ensemble (`ml/ensemble.py`) — or delete it and remove every UI claim | must not ship as a claim without a wiring | S (delete) / M (wire) |

---

## 3. Features Explicitly Recommended *Against*

| Idea | Why not |
| --- | --- |
| **Adding more datasets before the schema contract exists** | More data does not fix C1; it multiplies the mismatch |
| **Training a larger ensemble for the demo** | The 1.4 GB RF already strains the host; accuracy is not the current bottleneck — correctness is |
| **Celery/Redis workers** | Both are installed and unused; a bounded `ProcessPoolExecutor` solves C6/C7 with far less operational surface. Revisit only if multi-host scale is genuinely required |
| **SQLAlchemy/Postgres migration** | Currently dead code. Adopt it only if cross-restart history is a real requirement; otherwise delete `malguard/db/**` and the Postgres service. Do not keep both |
| **Deep learning / image-based models** | Out of scope, unverifiable here, and unfixable in the available time |
| **Unzipping archives for deeper analysis** | Tempting but raises the zip-bomb risk materially; the current metadata-only design is the safer property. Only revisit behind a hard size/ratio/depth cap with process isolation |
| **Live malware sample acquisition** | Never automate this in-repo |

---

## 4. Recommended Sequencing Summary

```
P0  C1 C2 C3 C4 C6 C7 FE-01 FE-06/07/08     ← correctness + honesty
P1  F-1 verdict states
    F-2 real progress (needs C4)
    F-6 reproducible evaluation
    F-3 history + pagination
    F-4 honest model page
    F-5 quarantine + retention
P2  F-7 SHAP (or rename)
    F-11 dataset page (fixes H2)
    F-12 health page
    F-8 Office (or explicit rejection)
    F-9 multi-model (needs D2/D3 data)
    F-10 batch upload (needs C7)
P3  F-13..F-20
```

---

## 5. Feature Recommendation Findings

| ID | Severity | Finding |
| --- | --- | --- |
| FR-1 | HIGH | Roughly one third of the documented plan shipped, and the missing parts are concentrated in correctness rather than presentation |
| FR-2 | HIGH | The most valuable *new* capability is an explicit `inconclusive` verdict state — it neutralises the entire false-confidence class |
| FR-3 | HIGH | SSE, quarantine, SHAP, ensemble and dataset-health are all **already written and unwired**; finishing them is cheaper than writing anything new |
| FR-4 | MEDIUM | Multi-format ML support is blocked on data, not code (`DATASET_STRATEGY.md` D2/D3) |
| FR-5 | MEDIUM | Adopting Celery/Redis/SQLAlchemy without a stated requirement would add operational risk while the DB layer is already dead |
| FR-6 | LOW | UI polish items (dark mode, toasts, skeletons) are in the plan but should be last |
