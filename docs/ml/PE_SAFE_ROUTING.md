# PE Safe Routing — Capability Metadata and Experimental Subtype Routing

**Sprint 3 · experimental path · production routing unchanged**

| module | role |
|---|---|
| `malguard/ml/capability.py` | evidence-backed capability records |
| `malguard/ml/pe_routing.py` | experimental subtype-aware router (pure function) |
| `malguard/ml/pe_subtypes.py` | subtype detection (production, unchanged except one fix — §7) |
| `malguard/ml/engine.py` | **production routing — not modified** |

> **Status note (capability-readiness sprint, 2026-10):** the table in §6 predates
> the registration of the Win32/Win64/.NET candidates. Since then the selector
> names a candidate for its validated subtype (`PREDICT`), but a **deployment
> gate** in `malguard/ml/inference.py` never invokes a candidate with
> `is_active=false`: the refusal is `ExperimentalCandidateInactive` (a subclass
> of `UnsupportedFileType`, so the analysis path maps it to `ml_result=None` +
> `ml_error`), the verdict is `inconclusive`, and static findings stand.
> Selection (`route`/`route_pe`) reports capability-based selection; the verdict
> path runs only explicitly active models. See
> `ML_CAPABILITY_READINESS_REPORT.md` §7.

---

## 1. What this change is, and what it is not

This is a capability audit. It adds a vocabulary for saying what a model was actually
measured on, populates it honestly for the three shipped models, and builds a router that uses
it. It does **not** change what production does with an upload.

Nothing was activated. No production model was modified. `models/*.json` is byte-identical to
what it was before this sprint, and `MLEngine` resolves models exactly as it did. The router
lives in its own module precisely so that the comparison in §6 can be made without the comparison
being a behaviour change.

## 2. The conflation this exists to undo

`target_analyzer` names the **feature contract** a model was fitted against. `universal` means
"the 231-feature contract shared by every format". It does not mean "measured on every format",
and it says nothing whatever about PE subtypes.

All three production sidecars record `target_analyzer: "universal"`, which reads as a capability
claim. Their own `split_description` says what happened:

> `pooled 6-format test split, 1,212,000 rows; per-format reproduction covers pdf and apk only`

PE was *present* in a pooled number and never *reproduced* per format. A pooled AUC over six
formats is dominated by whichever formats are easiest to separate, so the pooled figure cannot be
attributed to PE at all. Treating `universal` as "supports everything" is not a small
overstatement — the measured consequence is in `PE_CHALLENGE_ANALYSIS.md` §3.2:

**the active production model misses 88.9% of Win64 challenge samples.**

`ModelCapability` keeps the two apart by construction: `supported_format` is the contract,
`supported_subtypes` carries an `EvidenceState`, and `can_score()` requires *both* a membership
and a `VALIDATED` state.

## 3. Capability metadata

`malguard/ml/capability.py`. Five fields, each with a three-state evidence marker:

| field | meaning |
|---|---|
| `supported_format` | the **contract** label (`pe`, `universal`, …) |
| `supported_subtypes` + `supported_subtypes_state` | PE subtypes measured, and how well evidenced |
| `training_datasets` + `training_datasets_state` | corpora actually trained on |
| `evaluation_subtypes` + `evaluation_subtypes_state` | subtypes actually evaluated — **recorded separately from what is claimed** |
| `evaluation_provenance` | evidence class, split description, row count, seed, training date |

### 3.1 Why three states and not a boolean

```
VALIDATED     measured under a recorded protocol, and the result supports it
UNVALIDATED   checked, and the evidence does not support the claim
UNKNOWN       not recorded — absence of evidence, not evidence of absence
```

Collapsing these is how an unmeasured model acquires a claim. "We checked and it failed" and "we
never checked" lead to opposite decisions and must not share a value. `can_score()` returns
`False` unless the state is `VALIDATED` *and* the subtype is a member — a subtype can be listed
while being unvalidated, and a listing is an intention, not a measurement.

### 3.2 Why an empty declaration refuses rather than permits

`can_score()` on an empty `supported_subtypes` returns `False` for every subtype, matching the
rule `parse_supported_subtypes(None) → ()` already applies. A model with no declaration is an
*unmeasured* model; the safe default is the one that refuses.

### 3.3 Claimed vs evaluated

`for_pe_model()` takes `supported_subtypes` and `evaluation_subtypes` as separate arguments, and
`unevaluated_claims()` names any subtype claimed but not evaluated. This exists because a model
that claims Win32 and was evaluated on .NET and Win64 is a normal intermediate state — one
decision away from either being right — and the file should say which state it is in rather than
requiring a reader to diff two lists.

## 4. The three shipped models, honestly

`ModelCapability.from_sidecar()` reads what a sidecar records and marks everything it does not
record as `UNKNOWN`. It never infers a value from the contract, the model family, or the artifact's
existence. Applied to `models/*.json`:

| | `xgboost_v1.0` | `lightgbm_v1.0` | `random_forest_v1.0` |
|---|---|---|---|
| `supported_format` (contract) | `universal` | `universal` | `universal` |
| `supported_subtypes` | — | — | — |
| `supported_subtypes_state` | `unknown` | `unknown` | `unknown` |
| `training_datasets` | — | — | — |
| `training_datasets_state` | `unknown` | `unknown` | `unknown` |
| `evaluation_subtypes` | — | — | — |
| `evaluation_subtypes_state` | `unknown` | `unknown` | `unknown` |
| `can_score(any subtype)` | **False** | **False** | **False** |
| evidence class | `D` | `D` | `D` |
| `random_seed` / `trained_at` / `test_row_count` | `null` | `null` | `null` |

Three sidecars, three identical records, and every one of them says **the same thing: these models
have no recorded PE subtype capability.**

This is not a demotion invented for Sprint 3. It is the absence of any evidence that a demotion
could be based on: the sidecars record no `training_datasets`, no `evaluation_subtypes`, no seed
and no training date. The only evidence-bearing field they hold is the `split_description` quote
in §2, and it explicitly excludes PE from per-format reproduction. It is carried through verbatim
rather than summarised, because it is the one real thing known about these artifacts.

**What was deliberately not done:** no `supported_pe_subtypes` key was added to any sidecar. A
helpful-looking edit filling in `["dotnet", "win64"]` from the corpus those models were *probably*
trained on would produce a file indistinguishable from one built from measurement. The absence is
recorded instead, and a test (`test_shipped_sidecars_claim_no_pe_subtype`) fails if a future edit
gives one of these artifacts a subtype claim it has not earned.

### 4.1 A cross-era inconsistency worth noting

The sidecars record `provenance.schema_id = "d0382dd831d6348a"` — 16 hex characters — while the
universal contract's schema id is `9e8169dd826762ec` — 64. These are different digest schemes from
different eras, so `schema_id` in these files is **not** comparable to `schema_id` elsewhere in the
repository. Nothing in this sprint depends on it, and nothing was rewritten, but it means the
production artifacts cannot be joined to the current schema lineage by that field.

## 5. The experimental router

`malguard/ml/pe_routing.py`. `route_pe(features, models)` is a pure function over a feature
mapping and a sequence of `(label, ModelCapability)` pairs. It performs no I/O, mutates no
registry, loads no model, and returns a decision plus its reasons.

Four outcomes, and the distinction between the last three is the point:

| outcome | when | ML layer | static findings |
|---|---|---|---|
| `PREDICT` | a model is validated for the detected subtype | predicts | unaffected |
| `UNSUPPORTED_SUBTYPE` | a real PE subtype with no validated model — Win32 today | abstains, and says the gap is coverage that data could close | unaffected |
| `INCONCLUSIVE_SUBTYPE` | the subtype cannot be determined — malformed PE, unrecognised machine code | abstains, and says the input was unreadable | unaffected |
| `NO_PE_CAPABILITY` | PE detected, no model carries a PE capability record — **today's production situation** | abstains | unaffected |

`unsupported_subtype` and `inconclusive_subtype` are deliberately distinct. A Win32 file is a
recognised subtype that simply lacks a model; acquiring Win32 training data would close that gap.
A malformed file is not a gap in the taxonomy — it is an input nobody could read. A caller that
told these apart as the same outcome would report "we need Win32 data" when the actual answer was
"we could not parse this file".

`detection.subtype is UNKNOWN` short-circuits to `INCONCLUSIVE_SUBTYPE` **before** any model is
considered, so a model that lists `unknown` still cannot answer for an unclassifiable file.
Listing `unknown` is not evidence: a file is unclassifiable for a reason the model never saw.

### 5.1 Selection order is not a ranking

With more than one eligible model the **first in declaration order** wins, and the ambiguity is
reported rather than resolved. Picking "the best" would mean ranking on a metric whose protocol
differs per model — the incumbent's operating point is an untuned 0.5 while the candidate's was
chosen on validation — so no cross-model ranking exists to rank by.

### 5.2 ML capability and static-analysis capability are separate

`BaseAnalyzer.analyze` is static-only by construction: it sets `ml_result=None`, computes the
risk result and explanation, and returns `is_malicious=None`. It has no path to the router and the
router has no path to it.

This is what makes ML abstention harmless. The worst outcome of an abstention is a **missing ML
score**, not a missed detection and not a clean bill of health — `is_malicious` stays `None` in
both the predicting and the abstaining case, so no consumer can read abstention as benign. Every
static finding the analyzer produced is still reported. `RoutingDecision.to_dict()` carries an
explicit `ml_scope_note` saying so, and has no `verdict` or `score` field for a caller to misuse.

## 6. What the router would do, versus what production does

Measured, on the same 6,315 challenge rows (`PE_CHALLENGE_ANALYSIS.md`):

| upload subtype | production behaviour | experimental router | measured truth |
|---|---|---|---|
| `.NET` | ML predicts | `NO_PE_CAPABILITY` → abstain | incumbent FNR 0.27197 |
| Win64 | ML predicts | `NO_PE_CAPABILITY` → abstain | **incumbent FNR 0.88943** |
| Win32 | ML predicts | `NO_PE_CAPABILITY` → abstain | incumbent FNR 0.34029 |
| malformed | ML predicts | `NO_PE_CAPABILITY` → abstain | incumbent FNR 0.52315 |

Production scores all four. The router would score none of them, because the production models
carry no PE capability record.

That is a defensible refusal and it is also **not** the finished answer. Abstaining on `.NET`
throws away a model that gets that subtype right 73% of the time on the hardest data available,
and abstaining on Win64 costs 724 detections per 814 rows in exchange for not being confidently
wrong. A router that refuses everything is no more useful than one that claims everything.

The way out is not to loosen the gate. It is to **earn capability records**: train and evaluate
PE models on a corpus where the measured per-subtype results justify the claim, register them
with `supported_subtypes` and `evaluation_subtypes` stating what was measured, and let the router
predict for those subtypes and abstain for the rest. §5's router already produces the right answer
for such a registry — `extended` is validated on .NET and Win64, so a registry containing it would
return `PREDICT` for those two and abstain for Win32 and malformed.

### 6.1 What activating this would require

1. A PE model with a recorded, evidence-backed capability record. None exists yet.
2. `MLEngine`'s `target_analyzer`-only resolution replaced by a capability-aware one. That is an
   activation decision and is out of scope for a capability audit.
3. A regression test proving the three shipped models' behaviour is unchanged until step 1 is done.

Until then `route_pe` is a measurement tool, and the correct production summary remains: the
active model routes on its feature contract and reports no per-subtype limitation whatsoever.

## 7. One production fix, and why it was in scope

`detect_pe_subtype` returned `WIN64`/`WIN32` for a file whose `dd_15_size` was present but
**null** — it treated a null reading as "no CLR header", which files a managed assembly as native.

This contradicts the module's own stated principle, quoted from its docstring: *"A **missing**
signal is not a **negative** one."* A key that is present with no value carries no reading, so
managed code can be neither confirmed nor ruled out. The fix routes it to `UNKNOWN`, which is
strictly more conservative and matches how the absent-key case was already handled.

Scope: the fix changes `detect_pe_subtype`, which production calls from the engine gate. The change
is one-directional — from *classifying* to *refusing* — and the engine zero-fills optional features
before vectorising, so real inference never supplies a null. `is_malicious` stays `None` for
anything that newly lands in `UNKNOWN`, so nothing newly escapes detection. The full Sprint 2
subtype-routing suite passes unchanged (591 tests in `tests/unit/test_ml/`).

## 8. Tests

`tests/unit/test_ml/test_pe_sprint3.py` — 56 tests over nine classes:

1. **a contract is not a capability** — `universal` yields no PE subtype claim; a PE-bound contract
   alone yields none either
2. **an absent capability means "nothing"** — empty, `UNKNOWN` and `UNVALIDATED` all refuse, and
   `UNVALIDATED` refuses even a *listed* subtype
3. **historical metadata is honest** — parametrized over all shipped sidecars: none claims a
   subtype, unrecorded provenance is reported missing, the `split_description` and evidence class
   are carried through unmodified, `from_sidecar` invents no training datasets
4. **claimed-but-not-evaluated is reportable** — and a fully evaluated model reports none
5. **routing outcomes** — supported predicts; .NET beats machine width; a Win64 file is not sent to
   a .NET-only model; `unknown` is never scored even if listed; multiple eligible models are
   reported, not silently ranked; an unvalidated model never wins over a validated one
6. **malformed handling** — six malformed shapes, each `INCONCLUSIVE_SUBTYPE` and each with
   reasons; `inconclusive` provably distinct from `unsupported`; a zero-filled CLR size is a
   legitimate native reading while an *absent* one is not
7. **static analysis is separate** — the router is pure, does not mutate its inputs, returns a
   decision with no `verdict` or `score` field, and the three production sidecars route to
   `NO_PE_CAPABILITY` for every subtype (so the experimental path cannot become the production
   path by accident)
8. **every refusal explains itself**
9. **no PE capability at all is its own outcome** — distinct from a registry that has PE models
   but not this one

`tests/unit/test_ml/test_pe_sprint3_analysis.py` — 34 tests over the analysis protocol: phase
separation between selection and evaluation, each objective honoured on validation (Youden's J
checked against brute force), absent denominators reported absent rather than zero,
feature-derived grouping, and static analysis surviving ML abstention.

No test asserts a particular AUC, FNR or MCC. Those are measured from real corpora and reported
in `docs/ml/`; re-asserting them would produce a test that fails when the data changes and passes
when it does not.

The full-suite result is recorded in `PE_SPRINT_3_REPORT.md` §9: **1,866 passed, 1 xfailed**,
the Sprint 2 baseline of 1,776 plus exactly these 90.