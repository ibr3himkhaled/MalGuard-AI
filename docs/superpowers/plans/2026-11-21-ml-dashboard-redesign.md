# ML Dashboard Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the raw ML registry dump with a persistent, honest system-wide Models dashboard and add a file-specific automatic-decision explanation to the Upload workflow.

**Architecture:** Extend the existing `/api/v1/ui/bootstrap` data contract with the few manifest/sidecar facts it does not yet carry, derive presentation metadata and selection-quality counts in the backend, then render a six-section read-only React page from that single source. Upload consumes the already-present `ml_fallback` field; no new endpoint, dependency or enforcement change.

**Tech Stack:** Python 3.12 / pytest; React + TypeScript + TanStack Query + Tailwind + Vitest; existing `mg-*` design system.

**Spec:** `docs/superpowers/specs/2026-11-21-ml-dashboard-redesign-design.md`

## Global Constraints

- Do NOT commit, stage, reset, revert, stash, clean or discard; preserve the pre-existing dirty tree.
- Do NOT use subagents.
- Do NOT change selection policy, quality thresholds, training data, artifacts, inference routing or enforcement behaviour.
- Do NOT add, remove, merge, rename or retire any production route or algorithm candidate. Canonical route IDs stay byte-identical.
- Do NOT hardcode counters or metrics; every displayed number derives from backend data.
- Do NOT hide failures: verification, compatibility and quality-gate failures stay visible.
- Do NOT add an upload control or file dependency to the Models tab.
- Reuse `PageHeader`, `Panel`, `StatusBadge`, `Disclosure`, `Table*`, `DefinitionList`, `EmptyState`, `ErrorState`, `LoadingBlock` and existing `mg-*` CSS. No new dependency or palette.
- Windows PowerShell environment; use `D:\MalGuard\.venv\Scripts\python.exe` and `npm --prefix frontend ...`.

## Review Focus

- **No upload yet:** opening Models must still show 18 routes / 54 cells / 18 winners. Test: Task 5 live bootstrap check with no file uploaded.
- **Failed gate but selected (`docm_ooxml`):** wording must never say "winner"/"proven best". Test: Task 3 `selectionSentence` unit test for degraded + comparable/incomparable.
- **Incomparable cohorts (MSI/PE):** must say provisional, insufficient comparable evidence. Test: Task 3 `selectionSentence` unit test for `comparison_status !== 'comparable'`.
- **Verification components independent:** a failed route contract must not still read "technically available", and load/schema/inference must be separate columns. Test: Task 1 matrix-field test and Task 5 bootstrap assertion.
- **Report-only enforcement:** must be explicit on both Models and the file result; model signal must not be described as affecting the verdict. Test: Task 4 `fallbackSummary` test and Task 5 response check.

---

### Task 1: Extend the matrix contract with verification components and evidence provenance

**Files:**
- Modify `malguard/ml/unified_matrix.py`
- Test: `tests/unit/test_ml/test_unified_matrix.py`

**Interfaces:**
- Consumes: `VerificationManifest.record(route, algorithm) -> VerificationRecord | None`; sidecar `provenance.evaluation_report.split.validation`.
- Produces: `MatrixCell.artifact_load_success`, `.schema_match_success`, `.inference_success` (`bool | None`); `.validation_class_distribution` (`dict[str, int]`); `.dataset_identity`, `.split_description` (`str`). Later tasks render these.

- [ ] **Step 1: Write failing tests** in `tests/unit/test_ml/test_unified_matrix.py`

```python
def test_matrix_exposes_separate_verification_components(tmp_path, monkeypatch):
    _sidecar(tmp_path, name="demo_candidate", version="0.1.0",
             route="pdf", model_type="random_forest", accuracy=0.9)
    rec = VerificationRecord(
        route="pdf", algorithm="Random Forest",
        candidate_id="pdf/Random Forest/demo_candidate@v0.1.0",
        candidate_version="0.1.0", artifact_sha256="0" * 64,
        schema_id="f" * 64, feature_count=2,
        schema_match=False, load_success=True, inference_success=False,
        verified_at="2026-11-21T00:00:00+00:00", failure_reason="schema mismatch",
    )
    monkeypatch.setattr(unified_matrix, "load_manifest",
                        lambda: VerificationManifest(
                            records=[rec], generated_at="2026-11-21T00:00:00+00:00"))
    cell = next(c for c in build_matrix(model_dir=tmp_path, routes=("pdf",))
                if c.algorithm == "Random Forest")
    assert cell.artifact_load_success is True
    assert cell.schema_match_success is False
    assert cell.inference_success is False
    assert cell.technical_availability is False


def test_matrix_exposes_validation_class_distribution_and_split(tmp_path):
    _sidecar(tmp_path, name="demo_candidate", version="0.1.0",
             route="pdf", model_type="random_forest", accuracy=0.9)
    cell = next(c for c in build_matrix(model_dir=tmp_path, routes=("pdf",))
                if c.algorithm == "Random Forest")
    assert cell.dataset_identity == "test-dataset"
    assert cell.split_description == "one recorded grouped split"
```

For the second test, add `"split_description": "one recorded grouped split"` and
`"evaluation_report": {"split": {"validation": {"benign": 15, "malicious": 5, "total": 20}}}`
to the `provenance` dict of the `_sidecar` helper, then assert
`cell.validation_class_distribution == {"benign": 15, "malicious": 5, "total": 20}`.
Use `VerificationRecord`/`VerificationManifest` field names exactly as defined in
`malguard/ml/verification.py`; if the constructor differs, adapt only the test fixture.

- [ ] **Step 2: Run the tests to confirm they fail**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_ml/test_unified_matrix.py -q --tb=short`
Expected: FAIL with missing `MatrixCell` fields.

- [ ] **Step 3: Implement the fields**

In `malguard/ml/unified_matrix.py`: add the five fields to `MatrixCell` with safe
defaults (`bool | None = None`, `dict[str, int] = field(default_factory=dict)`, `str = ""`).
Add a private `_validation_class_distribution(meta) -> dict[str, int]` that reads
`provenance.evaluation_report.split.validation`, keeping only `benign`, `malicious`
and `total` int values. In `build_matrix()`, set the three verification booleans
from the already-loaded `proof` (all `None` when no record), set
`dataset_identity=dataset_fp`, `split_description=split_fp` (already computed), and
`validation_class_distribution=_validation_class_distribution(current)`. Do not alter
`proof_ok`, `technical_availability`, `verification_status` or any counter.

- [ ] **Step 4: Run the tests to confirm they pass**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_ml/test_unified_matrix.py -q --tb=short`
Expected: PASS, including all pre-existing tests in that file.

- [ ] **Step 5: Verify the real manifest still matches**

Run: `.venv\Scripts\python.exe -X utf8 -c "from malguard.ml.verification import load_manifest; from malguard.ml.unified_matrix import build_matrix; m=load_manifest(); print(m.is_stale(build_matrix()), len(m.records))"`
Expected: `False 54`. If `True`, stop and report — do not regenerate silently.

---

### Task 2: Add derived selection quality and route display metadata to the capability contract

**Files:**
- Modify `malguard/dashboard/presentation.py`
- Test: `tests/unit/test_presentation.py`

**Interfaces:**
- Consumes: `routes` records built in `_build_capabilities_uncached()`; `get_compatibility(route).supported_file_types`.
- Produces: `capabilities["selection_quality"]` and `route["display"]`. Later tasks render these.

- [ ] **Step 1: Write failing tests** in `tests/unit/test_presentation.py`

```python
def test_selection_quality_is_derived_and_covers_every_route(capabilities):
    q = capabilities["selection_quality"]
    assert set(q) == {"quality_approved", "provisional",
                      "insufficient_evidence", "with_problems", "total"}
    assert q["total"] == len(capabilities["routes"]) == 18
    assert all(isinstance(v, int) and v >= 0 for v in q.values())


def test_every_route_has_presentation_metadata_without_renaming(capabilities):
    for route in capabilities["routes"]:
        assert route["display"]["canonical"] == route["route"]
        assert route["display"]["name"]
        assert route["display"]["file_types"]
        assert route["display"]["family"]
    names = [r["route"] for r in capabilities["routes"]]
    assert names  # no route was filtered out
```

- [ ] **Step 2: Run the tests to confirm they fail**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_presentation.py -q --tb=short`
Expected: FAIL with `KeyError`.

- [ ] **Step 3: Implement the derivation**

In `malguard/dashboard/presentation.py`: define a module-level
`ROUTE_DISPLAY: dict[str, tuple[str, str]]` mapping all 18 canonical routes to
`(clear display name, family label)`, covering `docx_ooxml`/`docm_ooxml`/
`powerpoint_ooxml`, the three `legacy_*` routes, `win64` vs `pe`, and the archive
routes. Add `_route_display(route) -> dict` returning
`{"canonical": route, "name": ..., "file_types": list(...), "family": ...}`,
using `get_compatibility(route).supported_file_types` and falling back to
`ROUTE_FILE_TYPES` (never an empty list, never a renamed canonical id).
Add `_selection_quality(routes) -> dict` counting independent flags:
`quality_approved` = tier `quality_pass` and no gate failures and comparison
`comparable`; `provisional` = tier `provisional` or status `degraded`;
`insufficient_evidence` = comparison not `comparable`;
`with_problems` = gate failures or status `unavailable` or any candidate
verification failure; `total` = `len(routes)`. These are overlapping flags, not a
partition — document that in a one-line comment. Add both keys to the returned dict
and `display` to each route record. Do not change existing keys or counters.

- [ ] **Step 4: Run the tests to confirm they pass**

Run: `.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_presentation.py -q --tb=short`
Expected: PASS, including all pre-existing tests.

---

### Task 3: Rewrite the Models tab into six progressive-disclosure sections

**Files:**
- Create: `frontend/src/lib/mlDashboard.ts`
- Create: `frontend/src/lib/mlDashboard.test.ts`
- Modify: `frontend/src/lib/types.ts`
- Rewrite: `frontend/src/pages/Models.tsx`

**Interfaces:**
- Consumes: `capabilities.routes`, `.matrix`, `.matrix_algorithms`, `.selection_quality`, `.algorithms`, `.policy_version`, `.legacy_baselines`; new `MatrixCell` and `CapabilityRoute` fields from Tasks 1–2.
- Produces: exported `selectionLabel(route)`, `selectionSentence(route, cells)`, `familyTotals(routes)`, `overviewCounts(capabilities)`; rendered Models page.

- [ ] **Step 1: Add frontend type fields** to `frontend/src/lib/types.ts`

Extend `MatrixCell` with `artifact_load_success: boolean | null`,
`schema_match_success: boolean | null`, `inference_success: boolean | null`,
`validation_class_distribution: Record<string, number>`,
`dataset_identity: string`, `split_description: string`.
Extend `CapabilityRoute` with `display: { canonical: string; name: string; file_types: string[]; family: string }`.
Extend `Capabilities` with `selection_quality: { quality_approved: number; provisional: number; insufficient_evidence: number; with_problems: number; total: number }`.

- [ ] **Step 2: Write failing frontend helper tests** in `frontend/src/lib/mlDashboard.test.ts`

```ts
import { describe, expect, it } from 'vitest'
import { selectionLabel, selectionSentence, familyTotals } from './mlDashboard'

const base = {
  route: 'docm_ooxml', algorithm: 'LightGBM', selection_status: 'degraded',
  selection_tier: 'provisional', comparison_status: 'incomparable',
  quality_gate_failures: ['false_positive_rate 1.0 exceeds cap'],
  enforcement_mode: 'report_only', selection_reason: 'provisional executable candidate',
}

describe('selection wording', () => {
  it('uses plain language for degraded selections', () => {
    expect(selectionLabel(base)).toMatch(/provisional/i)
  })
  it('never claims a proven winner for incomparable evidence', () => {
    const text = selectionSentence(base, [])
    expect(text).toMatch(/insufficient comparable evidence/i)
    expect(text).not.toMatch(/proven|outperform/i)
  })
  it('marks failed quality gates on a selected candidate', () => {
    expect(selectionSentence(base, [])).toMatch(/no candidate passed/i)
  })
  it('sums family wins to 18', () => {
    const routes = ['Random Forest', 'XGBoost', 'LightGBM', 'Random Forest'].map(
      (algorithm) => ({ ...base, algorithm }),
    )
    expect(familyTotals(routes)['Random Forest']).toBe(2)
    expect(Object.values(familyTotals(routes)).reduce((a, b) => a + b, 0)).toBe(4)
  })
})
```

Use `as unknown as CapabilityRoute` casts on fixtures so the tests compile before
the helper exists.

- [ ] **Step 3: Run the test to confirm it fails**

Run: `npm --prefix frontend test -- --run src/lib/mlDashboard.test.ts`
Expected: FAIL — cannot resolve `./mlDashboard`.

- [ ] **Step 4: Implement the helpers** in `frontend/src/lib/mlDashboard.ts`

Export the four functions named above with these exact behaviours:

- `selectionLabel(route)` returns one of `Quality-approved`, `Provisional`,
  `Degraded`, `Insufficient evaluation evidence`, `Technically unavailable`,
  derived from `selection_status`, `selection_tier`, `quality_gate_failures` and
  `comparison_status` (in that precedence). Never return the raw `active`.
- `selectionSentence(route, cells)` returns a short honest sentence. When gates
  failed, start with "No candidate passed the quality requirements. This is the
  best available executable provisional candidate, not a quality-approved winner."
  When `comparison_status !== 'comparable'`, append "Provisional operational
  selection — insufficient comparable evidence to establish a genuine performance
  winner." Both clauses can appear together (the `docm_ooxml` case). When neither
  applies, name the selected algorithm and say it passed the required quality
  gates using comparable validation evidence. Include an enforcement note when
  `report_only`. Never use "proven", "best" or "outperform" unless both gates pass
  and evidence is `comparable`.
- `familyTotals(routes)` counts selected routes by `algorithm`, including all
  three families with zero defaults.
- `overviewCounts(capabilities)` returns production/model-route/selection totals
  from `matrix_algorithms` and `selection_quality` with no hardcoded numbers.

- [ ] **Step 5: Run the tests to confirm they pass**

Run: `npm --prefix frontend test -- --run src/lib/mlDashboard.test.ts`
Expected: PASS (4 tests).

- [ ] **Step 6: Rewrite `frontend/src/pages/Models.tsx`**

Replace the file entirely. Structure with `PageHeader` + `Stagger` and exactly six
`<section>` blocks in this order, each with a short lede and no repeated reason or
metric:

1. **ML Overview** — five summary cards (Production Route Coverage
   `production_routes`/`production_routes` of 18; Model-Route Coverage
   `model_route_combinations`/54; Automatic Route Selection
   winners/routes; Selection Distribution via `familyTotals`; Selection Quality
   via `capabilities.selection_quality`), plus a one-line six-step workflow explainer
   (upload → detect → route → selected algorithm → execute → explain).
2. **Automatic Route Selection** — one `<Table>` row per `capabilities.routes`
   entry with columns Route (display name + canonical id), Supported file types,
   Automatically selected algorithm (+ version), Selection status
   (`selectionLabel`), Explanation (`selectionSentence`, clipped), and a small
   "Compare" button. The button sets a single `openRoute` state; it does not render
   comparison content here.
3. **Route Model Comparison** — one `<details>` per route, with `open` bound to
   `openRoute` so the Section 2 button opens exactly one panel. Each panel shows a
   three-column family view built from `capabilities.matrix` cells for that route:
   candidate version, training status, artifact, load, schema, inference,
   validation, MCC, recall, FPR, precision, AUC, samples + class distribution,
   dataset identity + split, quality gates, and `selectionSentence`. Mark the
   selected cell. Show `—` for genuinely missing metrics; never calculate
   substitutes. No selection sentence or metric is repeated in Section 2.
4. **Verification & Health** — one row per route × algorithm from `matrix`, with
   separate Load / Schema / Inference / Artifact columns and the recorded
   verification status/failure. No quality column here.
5. **Advanced Model Details** — collapsed `<details>` for full candidate ids,
   artifact hashes, provenance, `historical_version_count`, raw gate messages
   and diagnostic text.
6. **Legacy Models** — `legacy_baselines` and `other_algorithms` in a clearly
   separated section labelled reference only, never a fourth family.

No `<input type="file">`, no upload button, no select/verify mutation, no hardcoded
route count or algorithm name in visible counters. Use `emptyFallback` states for
zero rows. Keep the existing `mg-*` classes and `StatusBadge` tones.

- [ ] **Step 7: Verify the whole frontend**

Run: `npm --prefix frontend run typecheck && npm --prefix frontend run lint && npm --prefix frontend test -- --run && npm --prefix frontend run build`
Expected: all exit 0; Vitest reports both test files passing; build succeeds.

---

### Task 4: Add the file-specific Automatic ML Decision and correct the analysis ML panel

**Files:**
- Modify: `frontend/src/lib/types.ts`
- Modify: `frontend/src/lib/mlDashboard.ts` and `frontend/src/lib/mlDashboard.test.ts`
- Modify: `frontend/src/pages/Upload.tsx`
- Modify: `frontend/src/components/analysis/MlStatusPanel.tsx`

**Interfaces:**
- Consumes: `AnalysisResult.ml_fallback` (already in API `AnalysisResponse`), `.model_name`, `.model_version`, `.ml_confidence`, `.ml_error`, `.file_type`, `.breakdown`, `.risk_score_basis`.
- Produces: rendered Upload success card and MlStatusPanel rows; exported `fallbackSummary(result)` and `enforcementSummary(result)`.

- [ ] **Step 1: Add the API field to `AnalysisResult`** in `frontend/src/lib/types.ts`

```ts
ml_fallback: {
  original_algorithm?: string
  original_candidate?: string
  executed_algorithm?: string
  executed_candidate?: string
  failure_reason?: string
} | null
```

Match the keys actually present in `malguard/common/types.py::MLResult.fallback` and
the API schema; keep optional fields optional so older results still parse.

- [ ] **Step 2: Write a failing fallback helper test** in `frontend/src/lib/mlDashboard.test.ts`

```ts
it('names original and executed candidate when a fallback occurred', () => {
  const f = fallbackSummary({
    model_name: 'rf_candidate', model_version: '2.0.0',
    ml_fallback: {
      original_algorithm: 'Random Forest', original_candidate: 'rf_candidate@v1.0.0',
      executed_algorithm: 'XGBoost', executed_candidate: 'xgb_candidate@v1.0.0',
      failure_reason: 'model load failed',
    },
  })
  expect(f).toMatch(/Random Forest/)
  expect(f).toMatch(/XGBoost/)
  expect(f).toMatch(/model load failed/)
})
it('is silent when no fallback occurred', () => {
  expect(fallbackSummary({ model_name: 'rf_candidate' })).toBeNull()
})
it('states report-only explicitly', () => {
  const text = enforcementSummary({
    risk_score_basis: 'static analysis indicators only; the model score is report-only and was not enforced',
    breakdown: [],
  })
  expect(text).toMatch(/report-only/i)
  expect(text).toMatch(/not enforced/i)
})
```

- [ ] **Step 3: Run the test to confirm it fails**

Run: `npm --prefix frontend test -- --run src/lib/mlDashboard.test.ts`
Expected: FAIL — `fallbackSummary` is not exported.

- [ ] **Step 4: Implement the two helpers** in `frontend/src/lib/mlDashboard.ts`

`fallbackSummary(result)` returns `null` when `ml_fallback` is absent; otherwise a
short sentence naming original and executed algorithm/candidate and the exact
failure reason. Never relabel the executed model and never omit the reason.

`enforcementSummary(result)` returns "Report-only — score recorded, not enforced"
when `risk_score_basis` contains `report-only` or no `breakdown` finding has
`evidence === 'model_signal'`; otherwise "Enforced — model signal contributes to
the risk score". Never infer enforcement from model presence alone.

- [ ] **Step 5: Implement the Upload decision card**

In `frontend/src/pages/Upload.tsx`, inside the `analysisResult?.kind === 'complete'`
branch, add a compact `<Panel eyebrow="Automatic ML Decision" title="How this file was analysed">`
above the "Open analysis" link. Fetch the completed analysis with `useQuery` keyed
`['analysis', analysisResult.analysisId]` (enabled only when complete) and render
`DefinitionList` rows: detected file type, selected route (match
`result.file_type` against each bootstrap route's `display.file_types`, else show
the raw `file_type`), selected algorithm + version (`model_name`, `model_version`),
selection status via `selectionLabel` when a matching route record exists
(otherwise omit), execution status from `ml_error`/presence of a model, actual
algorithm executed (`model_name`), brief reason and limitations only when present,
and a prominent warning row from `fallbackSummary`. No matrix, no route selector,
no algorithm selector. While the detail query is pending, render `LoadingBlock`
inside the panel only.

- [ ] **Step 6: Correct `MlStatusPanel`**

In `frontend/src/components/analysis/MlStatusPanel.tsx`, add rows for execution
status (Scored / Inference error / Declined / Not available), actual model +
version, enforcement (Enforced vs Report-only) computed from
`enforcementSummary(result)`, and the `fallbackSummary` disclosure when
`ml_fallback` is present. Keep
the existing Candidate identity, Capability and Confidence rows. Do not change any
backend verdict or score.

- [ ] **Step 7: Verify**

Run: `npm --prefix frontend run typecheck && npm --prefix frontend run lint && npm --prefix frontend test -- --run && npm --prefix frontend run build`
Expected: all exit 0; every frontend test file passes.

---

### Task 5: Full regression and live-s contract verification

**Files:**
- No source changes unless a failure is found; fix at the root cause and re-run.

**Interfaces:**
- Consumes: all four earlier tasks.

- [ ] **Step 1: Backend focused suite**

Run with `MALGUARD_DATA_DIR` set to an isolated temp dir and `PYTHONPATH=D:\MalGuard`:
`.venv\Scripts\python.exe -X utf8 -m pytest tests/unit/test_model_selection tests/unit/test_ml/test_verification_manifest.py tests/unit/test_ml/test_unified_matrix.py tests/unit/test_ml/test_ooxml_dedicated_candidates.py tests/unit/test_execution/test_automatic_fallback.py tests/unit/test_api/test_automatic_workflow_e2e.py tests/unit/test_presentation.py -q --tb=short`
Expected: 0 failures.

- [ ] **Step 2: Frontend checks**

Run: `npm --prefix frontend run typecheck && npm --prefix frontend run lint && npm --prefix frontend test -- --run && npm --prefix frontend run build`
Expected: all exit 0.

- [ ] **Step 3: Live server contract with no upload**

Start `.venv\Scripts\python.exe -X utf8 -m malguard.api.server_entry --host 127.0.0.1 --port 8000` with the isolated data dir. Then check
`GET /api/v1/ui/bootstrap`:
- `capabilities.routes` length 18, `capabilities.matrix` length 54
- one `selected_candidate` per route, 18 total
- each of the three families reports `18/18/18` for production/technical/combinations
- family win counts from `capabilities.algorithms` sum to 18
- `selection_quality.total == 18`, every route has non-empty `display.file_types`
- at least one matrix cell has all three verification booleans present
- `GET /login` returns 200
Expected: all true; no upload performed.

- [ ] **Step 4: GUI source and bundle audit**

Confirm `frontend/src/pages/Models.tsx` has no file input, select mutation or verify
mutation; confirm the rebuilt `frontend/dist/assets/Models-*.js` contains
`Automatic Route Selection` and `Provisional` and no `Verify candidate` control.
Expected: true.

- [ ] **Step 5: Report**

Summarise changed files, exact commands and results, and any genuine limitation.
Do not claim validation or proven superiority that the data does not support.
