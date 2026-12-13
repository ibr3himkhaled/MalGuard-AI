# ML capability and routing

What MalGuard's models can actually do, how a file reaches one of them, and what
happens when the honest answer is *none*.

The short version: **one model serves APK and PDF, one experimental model serves Win32
PE, and everything else is refused out loud.** Nothing in this system routes a model
by feature-vector length, by filename, by filesystem order or by a headline metric.

---

## 1. The shipped models, audited

Every field below is read from the artifact's own sidecar by
`malguard.ml.discovery.discover`. Nothing in this table is inferred from the model's
name, its directory, or what it would be convenient to assume.

| Model | Registry | Active | Contract | Formats served | Formats measured | PE subtypes | Datasets | Worst evidence class |
|---|---|---|---|---|---|---|---|---|
| `xgboost v1.0` | production | **yes** | `universal` | apk, pdf, pe | **apk, pdf** | none recorded | unknown | D |
| `lightgbm v1.0` | production | no | `universal` | apk, pdf, pe | none recorded | none recorded | unknown | D |
| `random_forest v1.0` | production | no | `universal` | apk, pdf, pe | none recorded | none recorded | unknown | D |
| `win32_candidate v0.1.0` | experimental | no | `pe` | pe | none recorded | **win32 (validated)** | validated | B |

Three facts in that table are load-bearing, and each one is a finding rather than a
property anyone chose:

**`evaluated_on.formats` is derived from metric keys, not from prose.** The
`xgboost` sidecar records `pdf_test_*` and `apk_test_*` metrics, so APK and PDF are
measured. Its `split_description` says *"per-format reproduction covers pdf and apk
only"* — that sentence describes the **evaluation harness**, not the model. Reading it
as a coverage claim would have been reading the wrong field. `PE` is served by the
compatibility policy but has no per-format measurement, and the capability object
reports it as `unknown`, not as `all` and not as `none`.

**`win32_candidate` is validated for Win32 and for nothing else.** It declares
`supported_pe_subtypes: ["win32"]` with state `validated`, and `evaluation_subtypes`
matching. It is `is_active: false` and lives in `experiments/`. Both stay. Routing to
it is *selection*, not activation — the selection rule (§4) prefers active models, and
the Win32 candidate wins a Win32 PE only because no active model is eligible at all.

**The three production models record no PE subtypes, no training datasets, no random
seed and a worst evidence class of D.** That is recorded as `unknown` on every axis.
It is not upgraded to a negative, and it is not upgraded to a positive. `xgboost` is
the only shipped artifact with *structured* per-format evidence — `apk_test_*` and
`pdf_test_*` metrics exist as keys — which is why its two measured formats are derived
from metric keys at all. `lightgbm` and `random_forest` have only pooled `test_*`
metrics, so their per-format coverage is genuinely unknown rather than "the same as
xgboost's".

**`win32_candidate` records what the others do not**: a training dataset digest, a
random seed (`20261004`), an `evaluation_subtypes` list matching its declaration, and a
nested `{validation, test}` metric structure — a real selection split, which is what
lifts its worst evidence class to B. That is a better *training record*. It is not a
better *deployment claim*: it remains inactive and experimental, validated for exactly
one subtype.

### Rejected at discovery

Three early-sprint PE stubs are present in `experiments/` and are **refused**, with a
reason:

```
pe_opt_v1.json      invalid-capability-declaration
pe_partial_v1.json  invalid-capability-declaration
pe_unit_v1.1.0.json invalid-capability-declaration
    a pe-scoped model must declare supported_pe_subtypes; undeclared means unmeasured
```

They are well-formed, hash-bound sidecars whose artifacts are a few hundred bytes, and
`pe_opt` is marked `is_active: true`. A shape check passed all three, which is how they
became routing candidates and appeared in the `considered` list of every refusal.
Discovery now refuses them, which is the whole point of doing discovery as a separate
step rather than as a shape check.

---

## 2. The capability contract

`malguard/ml/capability.py`. One object per model, with **three independent axes**.
They are not interchangeable, and conflating any two of them is how a "universal model"
label turns into a coverage claim:

| Axis | Question | Absent declaration means |
|---|---|---|
| `trained_on` | What was the model fitted on? | unknown |
| `evaluated_on` | What was a measurement actually taken on? | unknown |
| `supported_for_inference` | What may this model be asked at serve time? | the contract policy record only |

Each axis carries a list *and* a `state`: `validated`, `unvalidated`, or `unknown`.
`unknown` is a real value and is rendered as such. `covers_format()` and
`covers_subtype()` require `validated` — the weaker states exist to be reported, not
to gate on.

### FORMAT and SUBTYPE are different questions

**Format** is PE, APK or PDF. **Subtype** applies only to PE, and is one of `win32`,
`win64`, `dotnet`, or `unknown`.

`ModelCapability.can_score_format("pe")` returns `is_pe_scoped` — deliberately *not*
`permitted_formats`. `MODEL_COMPATIBILITY` has no `"pe"` row, so a universal contract
resolves its permitted formats to `apk, pdf, pe` from the policy record alone; letting
that answer stand would mean every universal model silently answers every PE subtype.
That fall-through is exactly what this sprint removed. The consequence, stated plainly:

> **A `universal`-contract model never answers a PE request.**

The format axis records what the policy *permits*. The subtype axis records what was
*measured*. Routing gates on the second. `declared_formats` flags
`derived_formats=True` so a reader can tell "APK, PDF, PE, named by the feature
contract" from a recorded list.

---

## 3. One routing decision

`malguard/ml/routing.py`. One function, `route(file_type, candidates, *, features)`,
returns one `RoutingDecision`.

```
(detected format, detected subtype, available capabilities) ──► eligible model
                                                              └─► honest refusal
```

**Five outcomes**, and the refusal is a first-class result with reasons, not an error:

| Outcome | Meaning |
|---|---|
| `predict` | an eligible model was selected |
| `unsupported_subtype` | subtype is known, no model is validated for it |
| `unsupported_format` | no registered model may score this format |
| `inconclusive_subtype` | the subtype could not be determined at all |
| `no_capability` | no model is available |

`unsupported_subtype` and `inconclusive_subtype` are deliberately distinct. The first
says *the model set has a gap that training data could close*. The second says *we do
not know what this file is*. Collapsing them would report a file the analyzer could not
classify as a modelling shortfall, which is a different and much more actionable thing.

### Live behaviour

```
input                            outcome                model
--------------------------------------------------------------------------
Win32 (machine 332)              predict                win32_candidate v0.1.0
Win64 (machine 34404)            unsupported_subtype    -
.NET (machine 332 + CLR dir)     unsupported_subtype    -
malformed (machine 99999)        inconclusive_subtype   -
no machine field                 inconclusive_subtype   -
APK                              predict                xgboost v1.0
PDF                              predict                xgboost v1.0
PowerShell                       unsupported_format     -
```

Static analysis is untouched by any of this. A Win64 PE still gets its full static
report, its heuristic risk score and its indicators; only the ML verdict is absent, and
the UI says why. An ML score is never withheld because routing was inconclusive, and
routing is never the reason static analysis is skipped.

---

## 4. The selection rule

When more than one model is eligible, this is the entire rule, in order:

```
SELECTION_RULE = (
    "capability, then deployment (active before inactive), then evaluated evidence, "
    "then production-before-experimental, then highest semantic version, then model "
    "name; never by metric, filename or directory order"
)
```

It is an explicit comparator (`functools.cmp_to_key` over `compare_candidates`), not a
sort key, so a new candidate is added to the argument list rather than to a priority
number nobody re-reads.

Clause by clause, with the reason each is where it is:

1. **Capability gate.** Not a ranking. An ineligible model never reaches the comparator.
2. **Deployment: active before inactive.** This sits *above* evidence on purpose. The
   three production models resolve to `xgboost`, the one actually serving traffic, which
   preserves APK/PDF behaviour exactly. Putting evidence first would have promoted an
   inactive model on the strength of a measurement and changed live behaviour.
3. **Evaluated evidence.** Among equals, prefer the one with a measurement behind it.
4. **Production before experimental.** A lab model does not take traffic from a
   production model that is equally capable.
5. **Highest semantic version.** `version_key` parses semver; `1.10.0` beats `1.9.0`,
   which string comparison gets wrong.
6. **Model name.** The final, total tiebreak, so the outcome is a function of the
   registry and not of arrival order.

Explicitly **not** the rule: highest `auc_roc`, filename order, directory order, dict
iteration order. Metrics from different protocols are not comparable — the incumbents'
operating point is an untuned `0.5`, the Win32 candidate's was chosen on validation —
so ranking on a metric would mean the winner changes whenever anyone retrains, which is
not a rule at all.

Determinism is verified over repeated runs in shuffled and reversed candidate orders:
same format + subtype + registry ⇒ same model, every time.

One subtlety worth recording: `ModelCandidate.version` must **not** fall back to the
whole label. Doing so fabricated a version out of a name and made `"b"` beat `"a"` by
string order. A candidate with no recorded version falls through to the name clause.

---

## 5. Discovery is not a glob

`malguard/ml/discovery.py`. The previous behaviour — read every `*.json` in a model
directory — is replaced by an explicit sidecar rule.

A file is a sidecar only if its **name** matches:

```
^[A-Za-z][A-Za-z0-9_]*_v[0-9][0-9A-Za-z.]*$
```

Underscores are legal (otherwise `win32_candidate_v0.1.0` is rejected); hyphens are not.
Everything else — `metrics.json`, `MANIFEST.json`, `dataset_census.json`, a config
file — is ignored silently at debug level, because it is not a model.

Then six rejection codes, each with a reason:

| Code | Refuses |
|---|---|
| `not-a-sidecar-name` | the filename is not a sidecar name (never reaches the shape check) |
| `invalid-sidecar-shape` | a required key is missing or mistyped |
| `missing-artifact` | no artifact beside the sidecar |
| `artifact-hash-mismatch` | the artifact's digest does not match |
| `artifact-not-bound` | no `artifact_sha256` recorded, so nothing binds the record to the file |
| `invalid-capability-declaration` | a capability claim that cannot be honoured |

Discovery never loads a model. Results are sorted by `(name, version)`, and a label
claimed twice is refused with the name of the file holding it — the label is the
routing identity, so it cannot be ambiguous.

An **explicitly empty** subtype list is refused on the same grounds as an absent one.
`"covers no subtype"` and `"declares nothing"` are the same claim, and distinguishing
them would let a stub join the routing path by writing `supported_pe_subtypes: []`
instead of leaving the key out.

On the inference path discovery runs with `verify_digests=False`. Re-hashing the
1.44 GB random forest on every upload would cost more than the check is worth; digest
verification belongs to the audit entry point, where it runs on every artifact.

---

## 6. One renderer, two surfaces

`malguard/ml/capability_view.py`. The dashboard and the PDF report build their
capability text from the same functions, so they cannot drift:

- `capability_view(capability)` — the three-axis table, deployment status, evaluation
  coverage, limitations
- `contract_description(contract, formats)` — resolves `universal` to *"multi-format
  contract covering APK, PDF, PE"*, and the PE contract to *"single-format PE
  contract"*. Printing the raw label beside a model name reads as a coverage claim; and
  "multi-format contract covering PE" would be nonsense, since one format is not
  multi-format.
- `unsupported_ml_message(file_type, subtype)` — the single refusal sentence
- `assert_no_paths` / `assert_no_universal_claims` — run over `generated_claims()` only

The refusal sentence is exactly:

> ML classification is not currently validated for this format/subtype.

It appears with the format and subtype named, and **carries no probability, no risk
score and no model name** — there is no model and no number, and printing either would
be borrowing a claim from an analysis that never happened.

The guards deliberately exclude verbatim `limitations`. Two shipped models name
`train_universal.py` in their own recorded limitations; that is provenance a reader can
follow, not a coverage claim, and scrubbing a filename out of quoted provenance would
make the page less honest. The assertion is therefore on the *claim* — no "universal
model", no "universally" — not on the substring.

**No internal filesystem path reaches either surface.** That is what `assert_no_paths`
is for.

---

## 7. Explanations, or the absence of them

Three honest states, rendered by `_explanation_state`:

| State | When | What it says |
|---|---|---|
| `local` | a per-prediction explanation exists | shows it |
| `global` | only global feature importance exists | shows it, labelled as **not per-prediction** |
| `unavailable` | `get_feature_importance()` returns `{}` | says so, and says it is not a finding |

The `{}` case is the one that used to produce an empty table. An empty table reads as
*"this model has no influential features"*, which is a finding, and it is not true —
it means the model's artifact exposes no importance vector. That sentence now reads:

> No global feature importance is available for this model, so a per-prediction
> explanation could not be answered. This is not a finding that the model has no
> influential features.

An explanation is never fabricated. If a model cannot explain itself, the UI says it
cannot explain itself.

---

## 8. Registry integrity

`ModelRegistry.register` computes the artifact digest itself. A caller-supplied
`provenance.artifact_sha256` that disagrees is now a `ModelRegistrationError`, not a
silent overwrite.

This was a live defect. `scripts/ml/register_win32_candidate.py` re-registers a
*training bundle* as a servable wrapper, so it legitimately carries the **source**
artifact's digest. Because `artifact_sha256` was not excluded from the caller's
provenance, that stale digest overwrote the freshly computed one and the candidate
failed `verify_binding` — the one check that makes a sidecar trustworthy. Two digests
that disagree, with no complaint, means nobody can tell which one is the truth.

The supported spelling is `source_artifact_sha256`. The candidate's sidecar has been
rebound accordingly and `verify_binding` returns `True`.

---

## 9. Schema ids

Two different ids were both called `schema_id`:

- `schema_id` — a digest of the **feature-name list**. `d0382dd831d6348a` for the
  231-name universal contract, `92971803014c27c0` for the 373-name PE contract.
- `contract_schema_id` — the **feature-schema contract** id, which folds in the schema
  version and the required/optional split: `9e8169dd826762ec` (universal),
  `4e90a866324b0758` (PE).

`feature_contract_id` is kept as an alias. `schema_id_kind` states which kind a value
is, because a reader given a 16-hex digest cannot otherwise tell whether it identifies
a feature list or a schema contract — and those two answer different questions.

---

## 10. What is not claimed

- No model is described as universal in any user-facing surface.
- No PE subtype coverage is invented for a model that declares none.
- No metric is compared across models trained under different protocols.
- No explanation is synthesised when the artifact provides none.
- The Win32 candidate is experimental, inactive, and validated for one subtype.

The gaps are stated instead: Win64 and .NET PEs get a full static analysis and an ML
refusal that names the missing coverage, and the refusal says acquiring training data
for that subtype could close it.

---

## 11. One authority for PE architecture (2026-12)

The capability router and the central selection manager used to resolve PE uploads
independently. The manager picked a candidate for the generic `pe` route (which held the
Win32 candidate), while `predict_pe` picked one from the header-derived subtype. A Win64
upload could therefore be *selected* as `win32_candidate` and *executed* as
`win64_candidate`, with the UI reporting both.

The resolution contract is now:

```
detected subtype (DOS/COFF/optional-header evidence)
        │
        ├─► central route            win32 → pe, dotnet → pe, win64 → win64
        │       └─► selected candidate (persisted per route/subtype)
        │
        └─► capability router        mandatory gate: the candidate must cover the subtype
                └─► executed candidate
```

- `ModelSelectionManager.evaluate_candidates(route, subtype=...)` narrows the pool to
  candidates that declare the detected subtype and persists the winner under
  `route/subtype`. A Win64 upload can never resolve the generic route's Win32 default.
- The central selection owns the chosen candidate; the capability router remains a
  mandatory gate (schema, subtype declaration, deployment). When the two name different
  candidates the run is **withheld** (`PEArchitectureSelectionDisagreement`), never
  resolved by picking a side. When the central selection has no candidate for the
  detected subtype the run is withheld with the subtype and route named
  (`PEArchitectureSelectionUnavailable`).
- Selected and executed identities are persisted separately. `ml_governance.selection`
  records what selection named even when no prediction followed; `model_name`/`model_version`
  record what actually executed. Selection evidence (quality gates, comparison status)
  and execution status are separate facts and are rendered separately.
- The generic `pe` format is labelled **Windows PE**, never "Win32". Architecture comes
  only from a detected subtype: `win32 → Win32`, `win64 → Win64`, `dotnet → .NET`,
  absent or `unknown → Not determined`. Legacy records without provenance show
  `Not recorded` rather than a guessed architecture.
- `machine` and the optional-header magic (`0x10B` PE32 / `0x20B` PE32+) are two
  independent descriptions of the architecture. A contradiction between them is
  `unknown` with a diagnostic reason, not a choice of either field.
