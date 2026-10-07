# ML Capability Registry & Safe Routing Readiness Report

**Sprint:** Final MalGuard ML Capability Readiness
**Date:** 2026-10-07
**Baseline commit:** `5c50a121827c5cf14a82681a57597b709ff42901`
**Status of this report:** final, no placeholders

Machine-readable mirror: `experiments/ml_capability_readiness.json`.

---

## 1. Final decision

```
ML_CAPABILITY_READY_FOR_INTEGRATION
```

The capability inventory is complete and artifact-grounded; every ML invocation
in the shipped deployment is either an **explicitly active** production model or
a **safe fallback**; the one safety gap found this sprint (an inactive
experimental PE candidate being invoked for a verdict) was closed with the
smallest possible change; and the UI already presents experimental capability as
non-production-active. No training, no activation, no new datasets, and no
router/schema/analyzer redesign were performed.

---

## 2. Scope and ground rules

| ground rule | this sprint |
|---|---|
| inventory source | **live `malguard.ml.discovery.discover()` run** (status `2026-10-07`) plus sidecar reads; no model artifact was unpickled |
| production changes | exactly one: the **deployment gate** in `malguard/ml/inference.py` (single inference entry). Nothing else in `malguard/` was modified |
| not touched | production routers (`routing.py`, `pe_routing.py`), schemas (`universal_schema.py`, `pe_schema.py`, `schema.py`), analyzers, risk engine, UI, sidecars, `MLEngine`, registry, discovery rules |
| no | training, activation, new datasets, Docker/CI changes, full regression |
| verification | focused tests only: this sprint's matrix plus the directly-affected existing tests |
| lint | Ruff on touched files only |

---

## 3. Inventory source and method

The inventory was produced two ways that must agree:

1. **Live discovery** — `discover([models/, experiments/], verify_digests=True)` accepts a file only if it is `<name>_v<version>.json` beside the bound `.joblib`, passes shape checks, has a real artifact with a matching digest, and — for a `pe`-scoped sidecar — declares parseable `supported_pe_subtypes`.
2. **Sidecar reads** — per-record deployment fields (`is_active`, `provenance`, `experimental`, nested schema ids, `supported_pe_subtypes`) were read directly from the accepted sidecars.

The registry the inference service actually serves from is the same pair of
directories (`engine.registry.model_dir` = `models/`, experimental registry
rooted at `experiments/`), so the answer to "what could this deployment serve?"
is the answer to "what does discovery accept?" — verified, not assumed.

### 3.1 What lives in the model directories

- `models/` — 3 sidecars, all on the 231-feature universal contract.
- `experiments/` — 4 accepted top-level sidecars (PE win32/win64/dotnet + ELF).
- 8 more `*.sidecar.json` files exist **inside** experiment subdirectories
  (`exp-004`…`exp-011`). They are **not discoverable** by the naming rule
  (`<name>_v<version>`), which is evaluated before the file is opened, and are
  therefore **not servable**. They are experimental records, not deployed models.
- 4 name-shaped JSON files are **rejected** by discovery with recorded reasons.

### 3.2 Schema lineage cross-check (the records are joinable to the runtime)

| contract | runtime schema | runtime id (order-sensitive) | names id (order-insensitive) | sidecar-recorded id | verdict |
|---|---|---|---|---|---|
| universal (231 features, v1.2.0 lineage) | `UNIVERSAL_SCHEMA` | `9e8169dd826762ec` | `d0382dd831d6348a` | `provenance.schema_id = d0382dd831d6348a` (all three) | **names set matches exactly**; this is the id `check_feature_schema` evaluates |
| pe (373 features, schema v1.2.0) | `PE_SCHEMA` | `4e90a866324b0758` | `112d6d7bb041e796` | `feature_contract_id`/`contract_schema_id = 4e90a866324b0758` (all three PE candidates) | **contract match** |
| elf (93 features) | none exists in production | — | — | `contract_schema_id = d849b72940ed7c78` | no FileType/analyzer ships for ELF |

---

## 4. Capability inventory

Every record carries the contract fields: `capability_id`, `input_type`,
`format/family`, `analyzer`, `model`, `model_version`, `schema_id`, `status`,
`is_active`, `supports_ml`, `fallback_behavior`. Statuses are limited to
`production`, `experimental_candidate`, `heuristic`, `unsupported`,
`inconclusive`.

### 4.1 Accepted, servable (discoverable) records

| capability_id | input_type | format / family | analyzer | model | version | schema_id (recorded) | status | is_active | supports_ml | fallback_behavior |
|---|---|---|---|---|---|---|---|---|---|---|
| `universal.xgboost_v1.0` | pe · apk · pdf | universal, 231 feats | universal contract (fed by pe/apk/pdf analyzers) | `xgboost` | `1.0` | `d0382dd831d6348a` (names) / `9e8169dd826762ec` (contract) | production | **true** | **true** | APK/PDF: scored. PE: subtype route → gate (below) |
| `universal.lightgbm_v1.0` | pe · apk · pdf | universal, 231 feats | universal contract | `lightgbm` | `1.0` | `d0382dd831d6348a` | production | false | false (inactive) | never selected; active `xgboost` answers APK/PDF |
| `universal.random_forest_v1.0` | pe · apk · pdf | universal, 231 feats | universal contract | `random_forest` | `1.0` | `d0382dd831d6348a` | production | false | false (inactive) | never selected; active `xgboost` answers APK/PDF |
| `pe.win32_v0.1.0` | pe (win32 subtype) | pe, 373 feats (schema v1.2.0) | pe contract | `win32_candidate` | `0.1.0` | `4e90a866324b0758` | experimental_candidate | false | false (inactive) | selector names it for Win32; **gate withholds invocation** |
| `pe.win64_v0.1.0` | pe (win64 subtype) | pe, 373 feats | pe contract | `win64_candidate` | `0.1.0` | `4e90a866324b0758` | experimental_candidate | false | false (inactive) | selector names it for Win64; **gate withholds invocation** |
| `pe.dotnet_v0.1.0` | pe (dotnet subtype) | pe, 373 feats | pe contract | `dotnet_candidate` | `0.1.0` | `4e90a866324b0758` | experimental_candidate | false | false (inactive) | selector names it for .NET; **gate withholds invocation** |
| `elf.elf_malware_v0.1.0` | elf (none servable) | elf, 93 feats | elf contract (none ships) | `elf_malware_candidate` | `0.1.0` | `d849b72940ed7c78` | experimental_candidate | false | false (inactive) | no ELF FileType/analyzer/service path; never invoked |

### 4.2 Non-discoverable experimental records (on disk, never servable)

These are the experiment-pipeline artifacts. They are listed so the inventory is
complete; none of them can be reached by routing, and none is invoked.

| capability_id | input_type | format / family | analyzer | model | version | schema_id | status | is_active | supports_ml | fallback_behavior |
|---|---|---|---|---|---|---|---|---|---|---|
| `apk.apk_candidate_v0.1.0` | apk | apk, 231 feats | apk | `apk_candidate` (exp-007) | `0.1.0` | recorded in exp-007 | experimental_candidate | false | false | not discoverable; production APK served by active universal |
| `apk.apk_candidate_v0.2.0` | apk | apk, 231 feats | apk | `apk_candidate` (exp-008) | `0.2.0` | recorded in exp-008 | experimental_candidate | false | false | not discoverable |
| `script.script_candidate_v0.1.0` | script | script, 55 feats | script | `script_candidate` (exp-009) | `0.1.0` | recorded in exp-009 | experimental_candidate | false | false | not discoverable; scripts unsupported by compat matrix |
| `document.document_type_v0.1.0` | document | 53 feats, no contract | none | `document_type_candidate` (exp-010) | `0.1.0` | recorded in exp-010 | experimental_candidate | false | false | **document chain never connected to production** |
| `document.document_malware_v0.1.0` | document | 89 feats, no contract | none | `document_malware_candidate` (exp-011) | `0.1.0` | recorded in exp-011 | experimental_candidate | false | false | **document chain never connected to production** |

### 4.3 Rejected sidecar-shaped records (excluded with a reason)

Discovery rejects these and records why; none is servable.

| file | rejection | reason |
|---|---|---|
| `apk_model_expansion_v02.json` | invalid-sidecar-shape | missing registry keys; `feature_names` not a list; artifact does not exist |
| `pe_opt_v1.json` | invalid-capability-declaration | pe-scoped model declares no `supported_pe_subtypes` (unmeasured stub) |
| `pe_partial_v1.json` | invalid-capability-declaration | pe-scoped model declares no `supported_pe_subtypes` (unmeasured stub) |
| `pe_unit_v1.1.0.json` | invalid-capability-declaration | pe-scoped model declares no `supported_pe_subtypes` (unmeasured stub) |

---

## 5. Active production capability

Exactly one record is both discoverable **and** `is_active=true`:

- `universal.xgboost_v1.0` — universal 231-feature contract; the compatibility
  matrix (`MODEL_COMPATIBILITY[universal]`) permits `pe`, `apk`, `pdf`.
  - APK and PDF uploads are scored by this model. Per-format evidence is class
    **A** for APK and PDF (in-repo reproduction, `docs/audit/evidence/m3/`); the
    pooled numbers remain class C/D with recorded defects.
  - PE uploads enter the subtype-aware path (`predict_pe`); this model carries
    no PE capability record, so it never answers PE by the subtype selector
    (fallout below when no PE model is registered is the pre-existing
    `NO_PE_CAPABILITY` universal answer).

Everything else — inactive experimental candidates, archives, scripts,
documents, ELF, unknown types — does **not** reach this model or any other.

---

## 6. Experimental candidates and non-servable records

None of the experimental candidates is active, so none can be invoked under the
gate (§7). The registry still reports them because reporting capability is not
activation: `route_pe` can select `win32_candidate v0.1.0` for a Win32 upload as
the model the evidence says *should* answer, while invocation refuses.

- **PE candidates (`win32`/`win64`/`dotnet`, `is_active=false`)** carry a
  validated subtype capability (evidence class B), a declared subset, and the
  runtime PE schema id. They are routable-but-inactive by construction.
- **ELF candidate (`is_active=false`)** — the repository ships no ELF `FileType`
  branch and no ELF analyzer; there is no production path that could reach it.
- **Document chain (exp-010 → exp-011)** — a two-stage experiment
  (real-format detection → document type classifier → document malware
  capability). It is **not discoverable**, has **no analyzer**, its sidecars
  carry **no `target_analyzer`**, and `.docx` uploads are rejected by the
  upload sanitizer's extension whitelist before any analysis. The chain is
  neither bypassed nor connected to production; it is structurally unreachable
  (§8.3).
- **Archives** are `heuristic`/`inconclusive` by contract — the compat matrix
  has no archive row; `ml_error` states the model "was not trained on 'archive'
  files" (matrix H).

---

## 7. Safe routing and the deployment gate

### 7.1 Routing is capability-aware and explicit

`InferenceService.route()` / `route()` + `route_pe()` / `pe_routing.py` are the
single selection decisions. A file reaches an ML model **only when every
condition holds**:

1. the file type is **known** (detector + sanitizer whitelist),
2. a **capability** exists for that type/subtype,
3. a **model** exists that carries it,
4. the feature **schema** is compatible (national coverage rule
   `REQUIRED_COVERAGE = 1.0`, or explicit required keys),
5. the candidate is **explicitly active** (`is_active=true`).

If any condition fails, the outcome is a refusal (`UnsupportedFileType` /
`FeatureSchemaMismatch`) or a non-ML verdict — never a probability invented to
satisfy a caller. This is the contract the pure router has always enforced; the
gate (§7.2) added the **invocation** half of condition 5.

### 7.2 The deployment gate (the one production change)

**Why:** `route_pe` selects on measured capability and deliberately ignores
`is_active` so the inventory can still answer "what would serve this subtype if
activated?". But the live PE path (`predict_pe`) previously invoked whichever
model selection returned — including an inactive experimental candidate when it
was the only eligible model. That violates the readiness rule ("inactive
candidates are never invoked"), so invocation is now gated at the single
inference entry.

**The change (all in `malguard/ml/inference.py`):**

- `EXPERIMENTAL_INACTIVE_HEADLINE` — the refusal headline, asserted in tests and
  shown verbatim in `ml_error`.
- `class ExperimentalCandidateInactive(UnsupportedFileType)` — the gate refusal.
  Subclassing `UnsupportedFileType` means the analysis path's existing catch
  maps it to `ml_result=None` + `ml_error` unchanged: risk engine falls back to
  static indicators, verdict `inconclusive`, `is_scored` stays true.
- `InferenceService.predict_pe` — after `route_pe` returns `PREDICT`, the
  selected label is checked with `_is_active_pe_model`; inactive ⇒ the
  `ExperimentalCandidateInactive` refusal.
- `_score_with(…)` — same check again, defence in depth: this is the only place
  a model is loaded by name for a verdict, so the gate also lives here and
  cannot be reached around.
- `_is_active_pe_model(label)` — resolves `is_active` from the capability
  record built by `_candidate_capability` (sidecar + registry kind).

**What did **not** change:** `routing.py`, `pe_routing.py`, `capability.py`,
`compatibility.py`, `schema.py`, the registries, the sidecars, the analyzers,
the risk engine, and the executor (beyond the unchanged catch). Selection still
reports capability-based selection; only the verdict path is gated.

**Resulting production behaviour for real Win32/64/.NET uploads:** completed as
`inconclusive` with `ml_error` containing "withheld", `ml_prediction` /
`model_name` / `ml_confidence` all `None`, `is_scored` true, static findings
intact. APK/PDF are unchanged and still scored by active `xgboost`.

---

## 8. Routing verification

### 8.1 Non-PE path (apk/pdf/script/archive/unknown)

Verified against `MLEngine`, `MODEL_COMPATIBILITY`, and the executor call site
(`target = "pe" if file_type == "pe" else "universal"`):

| upload | known? | capability | model | result |
|---|---|---|---|---|
| apk | yes | universal → apk | active `xgboost` | scored (evidence A) |
| pdf | yes | universal → pdf | active `xgboost` | scored (evidence A) |
| script | yes | no row | — | refused (`UnsupportedFileType`), no ML |
| archive | yes | no row | — | refused → `ml_error` "was not trained on 'archive' files", verdict `inconclusive` (heuristic) |
| unknown | no | — | — | rejected before analysis (matrix D2) |

The universal selector resolves the **active** production model
(`get_active_name("universal")`), so the two inactive universal records are
never invoked even though they are registered.

### 8.2 PE subtype-aware path

| upload subtype | selector (`route_pe`) | invocation (gate) | operator-visible result |
|---|---|---|---|
| win32 | `win32_candidate v0.1.0` (PREDICT) | **withheld** (`is_active=false`) | `inconclusive`, static findings, `ml_error` "withheld… is_active=false" |
| win64 | `win64_candidate v0.1.0` (PREDICT) | **withheld** | `inconclusive` + `ml_error` withheld |
| dotnet | `dotnet_candidate v0.1.0` (PREDICT) | **withheld** | `inconclusive` + `ml_error` withheld |
| malformed / undeterminable subtype | `INCONCLUSIVE_SUBTYPE` | never considered | `inconclusive`, no model (matrix J/J2) |
| unrecognised machine | `INCONCLUSIVE_SUBTYPE` | never considered | `inconclusive` (matrix J) |

### 8.3 The document chain cannot be bypassed or connected

The readiness requirement is that the experiment chain (real-format detection →
document type classifier → document malware capability) must not bypass
production routing and must not be connected to production. Verified by three
independent, structural facts:

1. **Discovery** — both document sidecars are named `*.sidecar.json` inside
   `exp-010`/`exp-011`; the `<name>_v<version>` rule rejects them before the
   file is opened, so no registry entry exists to route to.
2. **Analyzer/schema** — no document analyzer is registered, both sidecars
   carry `target_analyzer: null`, and there is no `document_*` contract in
   `MODEL_COMPATIBILITY`.
3. **Sanitizer/entry** — `.docx` fails `validate_file_extension` and is rejected
   at upload (matrix E). There is no `document` `FileType` in production.

### 8.4 ELF cannot reach a PE model

The repository ships no ELF FileType branch and no analyzer; at the pure-router
layer an ELF feature vector handed to `route` for `pe` returns
`inconclusive_subtype` and `may_predict=False` (matrix F), and the E2E path has
no way to reach it.

---

## 9. Negative test matrix and focused test results

### 9.1 Matrix A–J — `tests/integration/test_ml_capability_readiness.py` (15 tests)

| id | negative requirement | test(s) | layer |
|---|---|---|---|
| A | known type + **active** production capability ⇒ the production route; inactive experimental never invoked | `test_a_known_type_with_an_active_production_capability_is_the_production_route`, `test_a2_an_active_production_model_still_scores_apk_and_pdf` | pure + gate |
| B | inactive experimental candidate **not invoked**; safe fallback | `test_b_an_inactive_experimental_candidate_is_never_invoked`, `test_b2_the_deployment_gate_refusal_is_a_safe_unsupported_file_type`, `test_b3_a_pe_upload_is_withheld_by_the_deployment_gate` | gate + E2E |
| C | incompatible model rejected before any probability | `test_c_a_known_type_with_an_incompatible_model_is_rejected` | pure |
| D | unknown / ambiguous type ⇒ no ML | `test_d_an_unknown_file_type_runs_no_ml`, `test_d2_an_unknown_file_is_rejected_before_any_analysis` | gate + E2E |
| E | document inputs ⇒ no document model ever connected | `test_e_a_document_upload_is_rejected_before_any_document_model` | E2E |
| F | ELF signals handed to a PE model ⇒ rejected / inconclusive | `test_f_elf_signals_never_route_to_a_pe_model` | pure |
| G | APK handed to a document model ⇒ rejected | `test_g_a_document_candidate_cannot_score_apk` | pure |
| H | archive with no ML candidate ⇒ heuristic / inconclusive | `test_h_an_archive_with_no_ml_candidate_is_inconclusive` | E2E |
| I | feature-schema mismatch ⇒ rejected before model call | `test_i_a_schema_mismatch_is_rejected_before_any_model_call` | gate |
| J | malformed input ⇒ safe failure, never a fabricated verdict | `test_j_a_malformed_pe_with_an_unknown_machine_is_inconclusive`, `test_j2_a_malformed_pe_never_produces_a_model_verdict` | pure + E2E |

**Result: 15 passed, 0 failed.**

### 9.2 Directly-affected existing tests, re-run under the gate

| file / test | result |
|---|---|
| `tests/unit/test_ml/test_win32_model_routing.py` (win32 routing + feature-schema compatibility) | **54 passed** |
| `tests/integration/test_pe_inference.py` (PE uploads reach the active model or the gate) | **15 passed** |
| `tests/integration/test_m4_isolation.py::TestSafetySafeguardsSurviveIsolation::test_feature_schema_contract_is_untouched_by_isolation` (schema contract survives isolation) | **1 passed** |
| `tests/unit/test_ml/test_capability_routing.py::{test_an_experimental_model_is_marked_not_production_active, test_the_detail_page_marks_the_experimental_model_inactive}` (UI honesty) | **2 passed** |

**Focused total: 87 passed, 0 failed.** No other tests were run.

---

## 10. Production safety, UI honesty, and lint

### 10.1 No drift in production artifacts

`git diff --stat` against baseline `5c50a12`:

```
 malguard/ml/inference.py                       | 72 ++++++++++++++++++++-
 tests/integration/test_m4_isolation.py         | 36 +++++++----
 tests/integration/test_pe_inference.py         | 60 +++++++-------
 tests/unit/test_ml/test_win32_model_routing.py | 89 ++++++++++++++++++------
 tests/integration/test_ml_capability_readiness.py (new)
```

- **No `.json` sidecar changed** — every `is_active`, `model_version`,
  `schema_id`, `feature_names` and subtype declaration is byte-identical to the
  baseline. No model was activated, and none was deactivated.
- **No router or schema file changed** (`routing.py`, `pe_routing.py`,
  `capability.py`, `compatibility.py`, `schema.py`, `universal_schema.py`,
  `pe_schema.py`, registries, analyzers, risk engine: all untouched).
- The only production change is the invocational gate in `inference.py`; it
  turns previously-invalid invocation into an explicit safe refusal, which is
  the smallest change that satisfies the readiness rule.

### 10.2 The UI is already honest — no UI change was needed

- The dashboard detail page renders the three capability axes (trained on /
  evaluated on / supported for inference) and marks an experimental record as
  **"Experimental capability … not production-active"**
  (`test_the_detail_page_marks_the_experimental_model_inactive`, passed).
- The capability view exposes `is_experimental=True` and
  `deployment_status == "registered - not active"` for an inactive candidate
  (`test_an_experimental_model_is_marked_not_production_active`, passed).
- The models list enumerates registry state directly; a withheld PE upload's
  `ml_error` carries the gate headline verbatim, so operators see the refusal
  rather than a silent abstention.

### 10.3 Ruff

`ruff check` on the five touched Python files: **All checks passed** (one
auto-fixable trailing-newline warning in the new matrix file was fixed with
`ruff check --fix`).

---

## 11. Evidence trail and next steps

### 11.1 Artifacts produced this sprint

| artifact | path |
|---|---|
| this report | `docs/ml/ML_CAPABILITY_READINESS_REPORT.md` |
| machine-readable inventory + decision | `experiments/ml_capability_readiness.json` |
| negative test matrix | `tests/integration/test_ml_capability_readiness.py` |
| deployment gate + gate caveat in PE safe-routing doc | `malguard/ml/inference.py`, `docs/ml/PE_SAFE_ROUTING.md` |

### 11.2 What readiness does **not** mean

`ML_CAPABILITY_READY_FOR_INTEGRATION` means the integration boundary is safe and
fully described: every ML invocation is accounted for, experimental candidates
are reportable and routable but never invoked, and the UI states all of this.
It does **not** mean the PE candidates were activated or that their evidence is
reproduced to class A — both are deliberately out of scope and remain flagged in
their own reports (`PE_SUBTYPE_ROLLOUT.md`, `PE_EVALUATION_STATUS.md`).

### 11.3 Next steps (each requires its own sprint)

1. **Activate a PE candidate** — reproduce its evaluation in-repo
   (`scripts/evaluation/evaluate_model.py` on the recorded split) to promote
   evidence, then flip `is_active` and add the activation regression tests; the
   gate then lets it serve its declared subtype.
2. **ELF/document/script** — no production path exists; integration would need
   new FileType branches, analyzers, contracts, and a servable evaluation.
3. **Nested-selection rerun of the universal model** — the recorded defects
   (test-set model selection, mislabelled latency) remain open for the active
   production model.