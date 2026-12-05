# ML Dashboard Redesign — Design

Date: 2026-11-21
Status: awaiting approval

## Problem

The Models tab is a raw registry dump: eight overlapping sections repeat the same
selection reason and metrics, mix independent concepts (coverage vs quality vs
verification vs enforcement), and bury the automatic decision in dense text.
The Upload tab has no file-specific decision explanation, and `ml_fallback` is
returned by the API but never rendered.

The existing "Intelligence Workstation" design system already supplies the
professional cybersecurity visual language, typography, spacing and badges. No
new palette, component library or animation system is introduced.

## Goals

1. Models tab is a persistent, system-wide dashboard. It loads from
   `/api/v1/ui/bootstrap` on open and never needs an upload.
2. One clear main route table (18 rows) and progressive disclosure for detail.
3. Technical availability, model quality, validation, selection and enforcement
   are separate, explicitly labelled properties.
4. Provisional/incomparable selections never read as proven winners.
5. Upload tab shows a compact, file-specific "Automatic ML Decision"; the
   analysis detail panel is corrected to show fallback and enforcement truth.
6. All numbers derive from backend data. No hardcoded counters, no fabricated
   metrics, no selection-policy or enforcement changes.

## Non-goals

- No changes to training data, artifacts, quality thresholds, selection policy,
  inference routing or enforcement behaviour.
- No route/candidate additions, removals, renames or merges.
- No upload control on the Models tab; no system-wide data on the Upload result.
- No browser screenshot tooling is added; verification is via tests, typecheck,
  lint, build and live API/HTML contract checks.

## Backend contract changes (extend existing bootstrap payload)

All additions are derived from registries/manifest already read by
`build_capabilities()`; nothing is synthesised.

### `MatrixCell` (`malguard/ml/unified_matrix.py`)

Add fields, populated from the already-loaded verification manifest record and
sidecar provenance:

- `artifact_load_success: bool | None` — manifest `load_success`.
- `schema_match_success: bool | None` — manifest `schema_match`.
- `inference_success: bool | None` — manifest `inference_success`.
- `validation_class_distribution: dict[str, int]` — from
  `provenance.evaluation_report.split.validation` (`benign`, `malicious`, `total`).
- `dataset_identity: str` and `split_description: str` — existing provenance text
  already used to build fingerprints, now exposed for display.

`verification_status` remains the aggregate verdict; the three new booleans make
its components independently visible. `technical_availability` keeps its current
meaning (all three checks plus identity match) and is never used as a quality
claim.

### `Capabilities` (`malguard/dashboard/presentation.py`)

Add a derived `selection_quality` summary computed from the 18 route records:

```
{
  quality_approved: int,       # tier=validated, gates pass, comparable evidence
  provisional: int,            # tier=provisional OR selection_status=degraded
  insufficient_evidence: int,  # comparison_status != comparable
  with_problems: int,          # any gate failure / unverified / unavailable
  total: int                   # len(routes), must be 18
}
```

Categories are independent flags, not a partition; the UI says so.

Add `route_display` metadata to each route record (never replacing `route`):

```
display_name: str, file_types: list[str], family: str
```

Derived from `ROUTE_FILE_TYPES`, the compatibility registry's
`supported_file_types`, and an explicit route→family label map covering the
confusing pairs (`docx_ooxml`/`docm_ooxml`/`powerpoint_ooxml`, `legacy_*`,
`pe`/`win64`). Canonical identifiers are untouched.

### Upload result (`malguard/api/presentation.py`)

`ml_fallback` is already in `AnalysisResponse`. No backend change needed; the
frontend consumes it as-is.

## Frontend changes

### `frontend/src/lib/types.ts`

Extend `MatrixCell`, `CapabilityRoute` and `Capabilities` with the fields above;
add `ml_fallback` to `AnalysisResult`.

### `frontend/src/pages/Models.tsx` — rewrite with six sections

1. **ML Overview** — summary cards: Production routes `18/18`; Model-route
   coverage `54/54`; Automatic selections `18/18`; selection distribution
   (RF/XGB/LGBM, sum 18); selection-quality breakdown. All from backend.
   A short workflow explainer: upload → detect format → resolve route → use
   selected algorithm → execute → explain.
2. **Automatic Route Selection** — one row per route: display name + canonical
   id, supported file types, selected algorithm/version, plain-language status
   (Quality-approved / Provisional / Degraded / Insufficient evidence /
   Technically unavailable), and a short explanation. Expandable per row.
3. **Route Model Comparison** — inside the expanded route: the three family
   candidates side by side with version, training, artifact, load, schema,
   inference, validation, MCC/recall/FPR/precision/AUC, samples and class
   distribution, dataset/split, quality gates, and an honest selection sentence.
   Selected candidate is visually marked. Sentence template is conditional on
   `comparison_status` and `selection_tier`, never on a hardcoded route.
4. **Verification & Health** — aggregate technical state table from the
   manifest-derived fields; load/schema/inference are separate columns.
5. **Advanced Model Details** — `<details>` blocks for full candidate ids,
   hashes, provenance, historical versions, raw gate messages and diagnostics.
6. **Legacy Models** — non-primary algorithms in a clearly separated section.

The current eight-section page is replaced, not appended to, so no reason or
metric is shown twice.

### `frontend/src/pages/Upload.tsx`

After a completed analysis, show a compact "Automatic ML Decision" card:
detected file type, selected route, selected algorithm + version, selection
status, execution status, actual algorithm executed, brief reason, limitations,
and a prominent fallback row when `ml_fallback` is present. Values come from the
analysis response; where a field is not in that response it is omitted rather
than guessed. This card does not load or display the system-wide matrix.

### `frontend/src/components/analysis/MlStatusPanel.tsx`

Add: execution status, actual algorithm/model version, enforcement verdict
(Enforced vs Report-only with the concrete effect on score/verdict), and the
fallback disclosure. Keep existing identity/confidence/capability fields.

## Reused components

`PageHeader`, `Panel`, `StatusBadge`, `Disclosure`, `Table*`, `EmptyState`,
`ErrorState`, `LoadingBlock`, `DefinitionList` and existing `mg-*` CSS classes.
No new dependency.

## Verification plan

1. Backend unit tests for the new contract fields (values, no fabrication,
   no change to counters/selection).
2. Frontend typecheck, lint, unit tests, production build.
3. Fresh live-server check: `/api/v1/ui/bootstrap` has 18 routes, 54 cells,
   one winner per route, 18/18/18 per family, distribution summing to 18,
   and the new fields; `/login` 200; built bundle contains no manual
   Select/Verify workflow and no upload control in the Models page.
4. Targeted regression suite: model selection, verification manifest, unified
   matrix, automatic fallback, workflow e2e, presentation, API schemas.

## Risks

- Exposing more manifest data makes a stale manifest visible in more places.
  Mitigation: the existing `is_stale()` check and regeneration script stay the
  single source of truth; UI shows verification status, never a hidden fallback.
- Display-name mapping is presentation-only; a new canonical route would need a
  map entry. Fallback shows the raw id plus supported file types, so no route is
  hidden.
