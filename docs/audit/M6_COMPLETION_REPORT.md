# M6 — Explainability & Verdicts: Completion Report

**Gate G6: PASS (3/3 criteria)**
**Date:** 2026-09-26
**Milestone:** M6 — Explainability & Verdicts
**Findings addressed:** H1, H4, F-1, F-7, FE-04, FE-05

---

## 1. Verdict

M6 is complete. Every surface now distinguishes a genuine per-prediction
explanation from a model-wide importance ranking, labels each with the
derivation it actually used, and treats "we could not classify this" as a
first-class state rather than a quiet `False`.

Gate G6 has three clauses. All three are verified against a live `uvicorn`
server with the real registered model, not against mocks:

| # | G6 clause | Result |
|---|---|---|
| 1 | A benign file's explanation no longer reads "predicted malware" | **PASS** |
| 2 | Every panel label matches the quantity it displays | **PASS** |
| 3 | Signed contributions are genuinely signed | **PASS** |

**Evidence:** 40/40 live checks (`g6_live_checks.json`), 568 passed / 5 warnings
in the full suite, coverage 72 %.

---

## 2. What was actually wrong

The audit recorded H1 as "UI advertises SHAP; only unsigned impurity importance
exists". That understated it. Three separate defects sat underneath:

1. **A dead, unsafe explainer.** `ml/explainability/shap_explainer.py` existed
   and was never called. It selected the SHAP class blindly, converted a scalar
   base value unconditionally, and fell back to `KernelExplainer` — an
   approximate, O(n²)-cost method that would have been silently wrong for a tree
   model and ruinous on a 231-feature vector.

2. **The word SHAP was load-bearing with nothing behind it.** The detail page's
   first panel was already honest (renamed in M2), but the API published
   `feature_importance` unlabelled, and the second panel ("Entropy Analysis")
   displayed model weights while claiming to show measured file properties
   (FE-05). A consumer of the API could not tell which was which.

3. **`is_malicious` was a hard `False` wherever no model ran.** Not just in the
   UI: `analyzers/base.py` constructed `AnalysisResult(is_malicious=False)`
   while its own docstring promised `inconclusive`. F-1 asked for a four-state
   machine; the field could not represent it.

The M2 rename had hidden the problem rather than fixed it, which is why the
roadmap deferred the wiring to M6.

---

## 3. What was built

### 3.1 Genuine per-prediction SHAP

`ml/explainability/local_explanation.py` is new. It produces a `LocalExplanation`
that carries its own provenance and can refuse.

**Perturbation.** The registered models are XGBoost and LightGBM over 231
features. The only reference available at inference time is a single zero row,
which is not a distribution, so interventional perturbation is not available.
`feature_perturbation="tree_path_dependent"` is used instead: it needs no
background dataset and is additive on the raw-margin (log-odds) scale. XGBoost's
categorical splits make this a requirement, not a preference.

**Additivity is checked, not assumed.** Every explanation is validated against
the model's own output:

```
base_value + Σ contributions == model raw margin
```

Measured on the real registered model: `3.15e-07`. A prediction whose
explanation fails this check is **refused**, and the refusal reason is published
rather than papered over. A malformed contribution vector cannot reach a user.

**Shape normalisation.** SHAP returns list, 2-D and 3-D arrays depending on
model type and version. All three are handled by selecting the positive class,
so the explanation cannot silently describe the wrong class.

**Cache.** A `TreeExplainer` costs ~0.3–1.2 s to build. It is cached per
process, keyed by `(kind, model identity, version)`, so it is built once per
worker and reused for every later file. Warm cost measured at ~2.9–7.6 ms.
`TestExplanationCostStaysBounded` asserts the reuse contract and fails if the
explainer is rebuilt per prediction.

**No `KernelExplainer`.** If a model exposes neither `feature_importances_` nor
`coef_`, the explainer raises rather than degrading to an approximation.

### 3.2 Four verdict states that actually exist

`AnalysisResult.is_malicious` is now `bool | None`, and `AnalysisResult.verdict`
is the authoritative field:

| State | When |
|---|---|
| `malicious` | a compatible model predicted 1 |
| `benign` | a compatible model predicted 0 |
| `inconclusive` | no model ran, schema mismatch, unsupported type, degraded extraction, or still in flight |
| `failed` | the analysis itself failed |

Fixed in this milestone: `analyzers/base.py`, `execution/executor.py`,
`api/analysis_store.py`, `api/routes/analyze.py`. Legacy records that stored
`false` for a failed analysis deserialise to `None`.

A source-level guard test asserts that **no** production module hardcodes
`is_malicious = False`, so this cannot silently regress.

### 3.3 Provenance is part of the contract

`MLResult` now carries `feature_importance_kind` (`impurity` / `coefficient` /
`unknown`), `feature_importance_scope` (`global`), and `local_explanation`.
`RiskFinding` carries `evidence` (`static_indicator` / `model_signal` /
`feature_contribution`). `RiskResult` carries `score_basis`.

Every number a user sees can now be traced to its origin.

### 3.4 One presentation builder

`api/presentation.py::build_analysis_response` is now the single source for both
the API and the dashboard. They had already drifted: the dashboard's private
copy omitted `schema_id`, `score_basis` and the explanation provenance, so the
same analysis rendered differently depending on which route served it. With one
builder, divergence is structurally impossible rather than a review item.

### 3.5 Scoring: a model opinion is no longer a severity

The 1.5× malware / 0.5× benign multipliers were removed. They let a confident
prediction inflate every static finding and let a benign prediction suppress
them — an unattributable second channel for the model to dominate the score.

Now: static indicators sum as before, plus **one** bounded model term capped at
30 points. The model factor's severity is always `MEDIUM`; confidence weights
how much of the model's own fixed allowance is used, never how alarming the
finding is. A benign prediction adds nothing and suppresses nothing.

The `model_confidence` docstring previously claimed confidence was "deliberately
kept out of `score`" while the code did use it. Reworded to state what actually
happens.

### 3.6 Surfaces

- **Dashboard** (`analysis_detail.html`): verified SHAP panel with unit,
  baseline, additivity error and omitted-feature count; an explicit refusal /
  absence state; global importance labelled "model-wide … not SHAP values";
  score basis and evidence provenance; a "missing score is not a low score"
  empty state.
- **PDF** (`report/generator.py`): the same sections and disclosures, with
  `_text()` escaping retained (M5's markup-injection fix).
- **Summary PDF**: averages only *scored* analyses. An unscored file prints
  `-- not scored --` rather than `0`, and the exclusion is disclosed. Reporting
  `0.0/100` for a crashed analysis asserted a measured clean result.

---

## 4. Verification

### 4.1 Automated

| Suite | Result |
|---|---|
| Full suite | **568 passed**, 5 warnings, ~112 s |
| Coverage | **72 %** (5 894 statements, 1 675 missed) |
| Security suite (M5) | **237 passed** |
| M4 isolation + security | **261 passed** — no regression |
| M6 regression tests | **53 passed** across 2 new files |
| Lint (M6 scope) | **clean** |

New tests:

- `tests/integration/test_m6_explainability.py` (42 tests) — explanation
  contract, SHAP shape normalisation, additivity enforcement, refusal paths,
  global-is-not-SHAP, the four-state verdict matrix, store round-trip and legacy
  compatibility, scoring rules, cross-surface agreement, cost bounds.
- `tests/integration/test_m6_report.py` (11 tests) — the PDF contract.

Both extract the rendered PDF text from ReportLab's ASCII85+Flate content
streams and compare whitespace-free, so assertions are about the words a human
reads rather than ReportLab's line wrapping.

### 4.2 Live, against `uvicorn`

40/40 checks over a real socket, real worker pool, real XGBoost model, real
SHAP, real PDF (`g6_live_checks.json`). Highlights, from an actual run:

```
verdict=benign  is_malicious=False  ml=0
additivity_error = 3.150798875140026e-07
contributions = [-1.0636, -0.7600, -0.7450, -0.7162, +0.4747, -0.4254, ...]
risk_score_basis = "static analysis indicators only; the model produced no
                    malicious signal"
```

PDF, verbatim from the rendered document:

> Signed contributions that reconstruct this prediction only, in log-odds
> units, measured against a zero-feature reference row. … These are model
> attributions, not a measure of threat severity.
>
> Base value 0.0001 plus -1.5460 from all features equals -1.5459, the model's
> own output for this file (additivity verified, error 3.15e-07). 207 further
> contributing feature(s) are not listed individually.
>
> Global Feature Importance (model-wide) … impurity-based gains assigned during
> training … They are unsigned, carry no direction, and are not SHAP values.

And the no-verdict case, from a real schema mismatch (`empty.exe`, 7/231
features matched):

```
verdict=inconclusive   is_malicious=null   ml_prediction=null
ml_error="feature schema mismatch: model xgboost v1.0 expects 231 features
          (schema d0382dd831d6348a); analyzer supplied 30; 7 matched (3.0%)"
dashboard: "No model verdict for this file." / badge-benign occurrences = 1
           (the stylesheet rule only — no benign badge rendered)
```

This is M3's D2 contract intact: an out-of-schema input refuses to be scored
rather than guessing.

### 4.3 Production state

- `data/analyses.json` — SHA-256 `74DBD433…01EA`, 285 782 bytes, **byte-identical**.
- `uploads/` — empty.
- No orphan Python or worker processes.
- All evidence runs used an isolated `MALGUARD_DATA_DIR` under the temp
  directory, never the live store.

### 4.4 One intermittent failure, investigated

One full-suite run under load failed four security tests with
`FileNotFoundError: upload no longer exists`. It is **not** an M6 regression,
and it is recorded here rather than quietly dropped:

- Root cause is a pre-existing test-isolation gap. `cleanup_orphaned_uploads()`
  runs on app startup and deletes *every* file in the upload directory. A test
  that uploads without awaiting terminal status leaves a job running; the next
  test's app lifespan startup then deletes that job's upload, and the leaked job
  fails on read. `_drain_in_flight_analyses()` only runs at session teardown,
  not between tests.
- Proven pre-existing by running the identical selection against the M5
  checkpoint tree (`m5_complete_20260926_103637.zip`): 237 passed, 3/3 runs.
- Not reproducible after the initial failure: 0/10 on the failing selection,
  237 passed 3/3 on the whole security suite, and 568 passed on two full-suite
  runs (with and without coverage instrumentation).
- M6 did not widen the window in any way it could be blamed for: the affected
  tests upload a 102-byte `.exe` that fails schema validation, so they never
  reach the model and never pay SHAP cost.
- Left unfixed deliberately. The robust fix is per-test draining rather than
  clearing the whole directory at startup, which is M4 test-infrastructure
  work and outside M6's scope. Worth doing before the suite is trusted at
  higher parallelism.

---

## 5. Defects found and fixed during M6

Beyond the three known findings, verification surfaced nine more:

1. `generate_summary_pdf` averaged `risk_result.score` across **all** results,
   counting a crashed analysis's `0.0` as a low score — the exact confusion the
   four-state contract exists to prevent, and the only place it happened (the
   detail page already handled it correctly).
2. The summary table printed `0` in the Risk Score column for unscored rows.
3. `analyzers/base.py` hardcoded `is_malicious=False`, contradicting its own
   docstring.
4. `RiskResult.model_confidence`'s docstring stated the opposite of what the
   scoring code did.
5. `ml/explainability/feature_importance.py` was **entirely dead code** (0
   imports, 0 callers, 0 % coverage) that duplicated `get_feature_importance()`
   while returning *signed* coefficients and computing a percentage that could
   go negative — a trap for the next reader. Removed.
6. The legacy `SHAPExplainer` adapter returns only the top 15 named
   contributions where it previously returned the full vector. No production
   caller exists, so nothing regressed, but the "backwards compatible" claim was
   inaccurate and is documented rather than asserted.
7. The API exposed `feature_importance` with no `kind`, so a consumer could not
   distinguish impurity gains from coefficients.
8. `AnalysisStore` did not round-trip `feature_schema_id` / `schema_id` on the
   ML record, so M3's schema continuity was lost on reload.
9. The dashboard's global-importance bar widths divide by `max(importance)`.
   Safe today because coefficients are stored via `abs()`, but the template had
   no guard of its own.

### Refuted suspicions

Worth recording, since each looked like a live bug:

- **Signed coefficients breaking the bar chart.** `ensemble.py` applies
  `abs()` to coefficients, so all values are non-negative. The copy already
  says "They are unsigned, they carry no direction."
- **Templates rendering `False` as benign.** Every template branches on
  `verdict`, never on `is_malicious`. The `badge-benign` string appears once, as
  the stylesheet rule.
- **SHAP blocking the event loop.** It runs inside the analysis worker
  subprocess. M4's responsiveness test still passes, and the structural
  guarantee is now asserted directly.

---

## 6. Limitations and deliberate deferrals

1. **`SEC-20` (automatic quarantine) remains open**, as at M5. It needs a
   decided trigger policy.
2. **D3 (persistence) remains deferred to M7.** `analyses.json` is still a
   single JSON file; feature vectors are still not persisted across restarts.
3. **SHAP is computed for every prediction.** For a model where an explanation
   is never going to be read, that is wasted work. Batching or lazy generation
   belongs with M7/M8.
4. **`'unsafe-inline'` remains in `style-src`**, pending FE-14 vendoring in M10.
5. **The baseline is a zero-feature reference row**, not a representative
   background distribution. This is stated in the UI and the PDF. A
   distributionally-referenced SHAP would need persisted training background
   data (M7/M19) and would not be comparable across versions.
6. **Only 15 contributions are shown** of 231, largest-magnitude first. The
   omitted count is always displayed; the total still sums over all features.
7. **83 pre-existing lint errors remain** elsewhere in the repository (69 in
   `malguard/`, 14 in `tests/`). All predate M6 and none are in the M6 scope,
   which is lint-clean. Left alone to keep this milestone's diff reviewable.

---

## 7. Reproducing this

```powershell
# Full suite
D:\MalGuard\.venv\Scripts\python.exe -m pytest -q --no-header -p no:cacheprovider

# M6 regression tests
D:\MalGuard\.venv\Scripts\python.exe -m pytest tests\integration\test_m6_explainability.py `
    tests\integration\test_m6_report.py -q --no-header -p no:cacheprovider

# M5 security suite (must stay green)
D:\MalGuard\.venv\Scripts\python.exe -m pytest tests\integration\security -q --no-header

# Coverage
D:\MalGuard\.venv\Scripts\python.exe -m pytest -q --no-header --cov=malguard --cov-report=term
```

Live evidence scripts (temp directory, isolated data dir):

```
C:\Users\Ibrahim\AppData\Local\Temp\opencode\m6_evidence\collect_g6.py
C:\Users\Ibrahim\AppData\Local\Temp\opencode\m6_evidence\live_checks.py
C:\Users\Ibrahim\AppData\Local\Temp\opencode\m6_evidence\g6_evidence.json
C:\Users\Ibrahim\AppData\Local\Temp\opencode\m6_evidence\g6_live_checks.json
```

Note: the live checks log in repeatedly and will hit the M5 login rate limiter
(5/minute) if re-run in quick succession. Wait ~70 s between runs.

---

## 8. Files changed

**New**
- `malguard/ml/explainability/local_explanation.py`
- `malguard/api/presentation.py`
- `tests/integration/test_m6_explainability.py`
- `tests/integration/test_m6_report.py`

**Rewritten**
- `malguard/ml/explainability/shap_explainer.py`
- `malguard/ml/explainability/__init__.py`

**Modified**
- `malguard/common/types.py`, `malguard/common/constants.py`
- `malguard/ml/engine.py`
- `malguard/risk/engine.py`
- `malguard/analyzers/base.py`
- `malguard/execution/executor.py`
- `malguard/api/analysis_store.py`, `malguard/api/schemas/__init__.py`,
  `malguard/api/routes/analyze.py`
- `malguard/dashboard/routes.py`,
  `malguard/dashboard/templates/analysis_detail.html`
- `malguard/report/generator.py`
- `tests/unit/test_analyzers/test_risk_engine.py`

**Deleted**
- `malguard/ml/explainability/feature_importance.py` (dead, 0 % coverage)

---

## 9. Recommendation

M6 is complete and G6 passes. The ordering constraint in the milestone map is
satisfied: M6 landed before concurrent production uploads were enabled.

M7 (persistence decision) should be next. It now blocks one thing M6 exposed:
the missing feature vector, which would let the zero-feature SHAP baseline be
replaced with a real background distribution and make explanations comparable
across model versions. It also carries D3 and SEC-15, both still open.

The unscored-risk-score display is **not** an M7 blocker: it was verified to
already be correct on the detail page, and fixed in the summary PDF. An earlier
draft of this report wrongly listed it as an open M7 item.
