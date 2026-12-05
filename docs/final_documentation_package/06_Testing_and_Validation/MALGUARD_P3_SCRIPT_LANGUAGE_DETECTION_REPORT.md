# MalGuard P3 Script Language Detection Report

**Date:** 2026-11-17 · **Scope:** P3 only · Deadline 2026-12-21
**Predecessors:** P1 (PE/.NET routing), P2 (test-baseline cleanup)

## 1. The five baseline failures — root causes

### 1.1 `test_script_language_quality.py::TestAIRouting::test_powershell_eligible` — STALE TEST EXPECTATION (pre-activation contract)

- **Previous assertion:** `ai_scored is False`, `ai_model_active is False`,
  `inference_status == "model_inactive"` — the module docstring said the
  PowerShell model "is currently inactive (is_active=false)".
- **Actual state:** `powershell_candidate v0.1.0`
  (`experiments/exp-009-script-model/`) is **intentionally active** — the
  sidecar's activation reason records the champion promotion (trained,
  hash-verified, MCC 0.94361, recall 0.9594, FPR 0.0169, AUC 0.99493;
  threshold 0.4617879934803036; artifact SHA-256 `c3626088…` matches the
  module's `SCRIPT_MODEL_SHA256` pin). The sibling module
  (`test_script_language_routing.py`) already asserted the active contract
  (`ai_scored is True`, estimator called once) and passed — the two modules
  disagreed with each other.
- **Correction:** the test was updated to the active-model contract:
  `ai_scored is True`, `inference_status == RESULT_COMPLETED`, prediction in
  {suspicious, likely_benign}, probability present, frozen threshold
  asserted. The eligible/blocked semantics for all other languages are
  unchanged and still asserted.

### 1.2 `test_script_language_quality.py::TestModelNotCalled::test_model_is_called_for_powershell` — STALE TEST EXPECTATION (same root cause)

- Same pre-activation assumption ("model is inactive, so it should NOT be
  called"). Updated to assert the estimator IS called exactly once for
  eligible PowerShell content with the active model (spy on
  `predict_proba`, `count == 1`). The `test_model_not_called_for_*` spy
  tests for python/javascript/batch remain unchanged and pass.

### 1.3–1.5 Detector misclassification (`test_script_language_routing.py`: `test_javascript_in_ps1_name_is_blocked`, `test_batch_in_ps1_name_is_blocked`, `test_detector_identifies_batch_content`) — GENUINE DETECTOR DEFECT

**Root cause (one bug, three failures):** in
`malguard/ml/script_features.py::detect_script_type`, the extension hint
(`.ps1 → powershell`, +0.1) was applied **unconditionally** — including when
the hinted language had **zero content-marker evidence** — contradicting the
module's own documented contract ("the extension is only consulted when the
bytes already contain *some* language evidence… A name alone is not
detection"). Measured cases:

| Content in a `.ps1` name | batch | powershell | old result |
|---|---|---|---|
| `@echo off / del /f /s /q / shutdown` | 0.077 | 0.0 → hinted **0.1** | "powershell" |
| short JS (`eval(atob…)` / `document.location`) | — | 0.0 → hinted **0.1** vs JS 0.095 | "powershell" |

With the filename deciding, the static-only-language gate
(`SCRIPT_AI_ELIGIBLE_LANGUAGES = {"powershell"}`) then saw "powershell" —
exactly the "JS/Batch become ML-eligible because of the filename" failure
the tests were written to catch.

**Secondary defect found and fixed:** the `_TYPE_MARKERS` dict contained a
**duplicate `vbscript` key** — the second literal silently overwrote the
first at module load. The two marker lists are now merged (deduplicated)
and assigned once.

**Tertiary hardening (false-positive protection):** the generic verb-noun
cmdlet marker could make ordinary hyphenated prose ("set-up",
"start-work") PowerShell in a `.ps1` file (2 generic matches → 0.2 ≥ the
0.15 ambiguity threshold → ML-eligible). Both generic verb-noun-shape
markers are now disqualified as *sole* evidence inside
`detect_script_type`: at least one specific PowerShell indicator
(variable, `param(`, `[CmdletBinding`, an explicit cmdlet, `#requires`,
…) is required for a detection. Prose content now returns `unknown` and
fails closed.

## 2. Corrected detection behavior

`detect_script_type(raw, filename)` (the eligibility-decision path):

1. **Extension is a tie-breaker, never a vote:** the +0.1 hint is applied
   only when the hinted language already has content evidence AND is at
   least tied for the content-best score. A language with zero content
   markers can never be lifted into first place by its name.
2. **Generic-only PowerShell evidence is not detection:** PowerShell needs
   ≥ 1 specific indicator; generic verb-noun matches alone → score 0.
3. **Evidence string is honest:** the "extension hint broke a content
   tie" clause is reported only when the hint actually decided.

**Model-input stability guarantee:** `extract_script_features` computes its
`detect_*_score` features from `_scores_for(scan)` directly (line ~532,
before the hint and without the generic-only correction). The frozen
v0.1.0 feature contract is untouched — every model input vector is
byte-identical to before P3. The corrections live only in the
`detect_script_type` decision path that feeds the eligibility gate.

## 3. Language eligibility / routing contract (unchanged, now correctly enforced)

| Detected language | ML eligibility | Behavior |
|---|---|---|
| PowerShell (specific indicators) | Eligible → `powershell_candidate v0.1.0` (active) | scored, frozen threshold 0.4618 |
| JavaScript | Static analysis only | `unsupported_language`, no model call |
| Batch / CMD | Static analysis only | `unsupported_language`, no model call |
| Python | Static analysis only | `unsupported_language`, no model call |
| VBScript | Static analysis only | `unsupported_language`, no model call |
| Unknown / ambiguous (score < 0.15) | Fail closed | no model call, inconclusive |

Detection remains content-first for all five supported languages
(PowerShell, Batch, JavaScript, Python, VBScript) plus shell; the
`SCRIPT_AI_ELIGIBLE_LANGUAGES` frozenset was not widened.

## 4. Files changed

**Production (1 file):**
- `malguard/ml/script_features.py` — hint-tie-breaker fix, generic-only
  PowerShell disqualification, duplicate-`vbscript` merge. No feature
  extraction, schema, threshold, model, or analyzer changes.

**Tests (2 files):**
- `tests/unit/test_ml/test_script_language_quality.py` — the two stale
  pre-activation tests updated to the active-model contract with rationale.
- `tests/unit/test_ml/test_script_language_routing.py` — new
  `TestDetectorExtensionContract` class (13 tests): batch under
  `.bat`/`.cmd`, batch/JS content beating a `.ps1` name, JS/Python/VBScript
  under their own extensions, comments-only → unknown, hyphenated prose →
  not PowerShell and fail-closed, malformed binary → not PowerShell,
  estimator-invocation spy for batch/JS/Python in `.ps1` names (must NOT
  run), empty file fails closed.

**Evidence:** `experiments/p3_script_detection/` — `probe_detector.py`,
`probe_prose.py` (before/after detection probes),
`artifact_hashes_before.json` (recorded before verification; artifacts
byte-identical after).

No samples were executed at any point; all analysis is static byte/text
parsing on synthetic fixtures.

## 5. Focused test results

- `test_script_language_quality.py` + `test_script_language_routing.py` +
  `test_script_javascript_batch_detection.py`: **102/102 pass**.
- `test_script_candidate.py` + the three above: **112/112 pass**.
- `-k "script or schema or extractor"`: **274/274 pass** (extractor/schema
  contract intact).
- `test_pe_universal_isolation.py` + `test_pe_dotnet_routing.py`: **24/24**.
- PowerPoint: serving **7/7**, fallback **LEGACY_PATHS_OK**.

## 6. Full-suite result (actual)

Two full `tests/unit/test_ml` runs on the final P3 code, compared by exact
failure name against the P2 baseline:

| Run | Passed | Failed | Skipped | xfailed | Notes |
|---|---|---|---|---|---|
| A (first post-P3 run) | 1731 | 1 | 74 | 1 | the 5 script failures fixed; 1 new name |
| B (identical code, re-run) | **1732** | **0** | 74 | 1 | **zero failures** |

- **Resolved by P3 (5/5):** all five baseline script failures, by correct
  detection and routing behavior — no assertion was weakened to hide a
  defect (the two stale activation tests were updated to the verified
  intentional active-model contract with documented rationale).
- **Newly introduced by P3: 0.** Run A's single failure,
  `test_shared_byte_stats.py::test_concurrent_analyses_compute_their_own_statistics`,
  was **not** in the P2 baseline and did **not** reproduce in run B on
  identical code (it also passes 4/4 in isolation: twice alone, twice as a
  module). It is a pre-existing timing sensitivity in the test's own
  design — it monkeypatches `np.bincount` process-globally and asserts an
  exact call count within a two-thread window, so any same-shaped
  `bincount` call from elsewhere in the process during that window breaks
  the count. It lives in the PE byte-statistics caching area, which P3
  does not touch (`malguard/ml/script_features.py` shares no code path
  with it; no threads, no numpy in the P3 diff). Documented as a
  pre-existing flake recommendation for P4+ hardening, not claimed fixed.

## 7. Limitations

1. Detection strength is proportional to the marker sets; a *minimal*
   legitimate PowerShell script consisting only of lowercase verb-noun
   commands with no variables/`param`/explicit-cmdlet nouns is rejected as
   prose (fail-closed for ML; static analysis still applies). The
   ambiguity threshold (0.15) is the designed gate.
2. The generic-only disqualification reduces — but does not eliminate —
   prose false positives: prose with a real variable-like token
   (`$word`) plus hyphenations could still score PowerShell. The ML model
   then decides; risk accepted and documented rather than hidden.
3. VBScript/JS/Batch/Python detection remains heuristic marker counting,
   not a language-identification framework; heavily obfuscated or
   encoded-only payloads may return unknown (fail closed).
4. `detect_vbscript_score` is not a model feature, so the vbscript marker
   merge affects detection only.
5. Pre-existing flake (outside P3 scope, observed once in two full-suite
   runs): `test_shared_byte_stats.py::test_concurrent_analyses_
   compute_their_own_statistics` asserts an exact global `np.bincount`
   call count inside a two-thread window; a same-shaped call from any
   other code in the process during the window breaks it. It passed the
   isolation and module runs (4/4) and the second full-suite run. A
   future hardening pass could scope the patch or relax to a lower bound
   assertion.

## 8. Production state verification

All six production artifacts byte-identical (win32 `2b7faaf7…`, win64
`8d9e49f0…`, dotnet `6c1f6f39…`, ppt `ae03033b…`, pptx `9fd6055a…`, shared
`1f08a375…` — full digests in `experiments/p3_script_detection/`), the
SCRIPT candidate artifact unchanged (`c3626088…`, still active — its
activation is pre-existing intentional state, not a P3 change), PowerPoint
Full Enforcement intact. No retraining, threshold, schema, or activation
changes of any kind.
