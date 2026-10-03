# PE Subtype Support and Routing Safety

**Status:** implemented, tested. No production model is changed or activated by
this work.
**Scope:** `malguard/ml/pe_subtypes.py`, `malguard/ml/registry/model_registry.py`,
`malguard/ml/engine.py`.
**Tests:** `tests/unit/test_ml/test_pe_subtype_routing.py` (85 tests).

---

## 1. The problem this solves

MalGuard had one PE model, trained and evaluated on .NET. Nothing recorded that
fact anywhere the request path could read it, so nothing stopped that model from
being asked about a 64-bit native executable. It would have returned a confident
number derived from a validation set that never contained one.

Three cases were reachable and none of them was safe:

| Input | What the pre-Sprint-2 path did | Why that is wrong |
| --- | --- | --- |
| Native Win64 PE | Scored by the .NET-only model | No Win64 evidence exists; the number is unsupported |
| Win32 PE | Scored by the .NET-only model | Same, plus Win32 is not a declared target at all |
| PE whose subtype cannot be determined | Scored by the .NET-only model | Indistinguishable from a supported input |

## 2. The rule

> A PE model may only be asked about a PE subtype it was trained **and**
> evaluated on. Every other case returns an honest "I do not know", never a
> number.

Two halves, both required:

- **Declaration** — a PE model states its coverage at registration time. A PE
  model with no declaration cannot be registered at all.
- **Enforcement** — every prediction path through `MLEngine.predict` checks the
  input's subtype against that declaration before the model is called.

## 3. Detection

### 3.1 Order matters, and it is CLR-first

```
CLR header present (dd_15_size >= 1)  ->  dotnet
else machine code is a known 64-bit    ->  win64
else machine code is a known 32-bit    ->  win32
else                                    ->  unknown
```

CLR is checked **before** the machine code because machine type alone cannot
separate the two common cases. An AnyCPU managed assembly and a native AMD64
executable are both `IMAGE_FILE_MACHINE_AMD64` (0x8664). A machine-first
detector files the first as Win64, and a .NET-only model then refuses it — the
gate would be "working", but for the wrong reason, and the operator's log would
say "win64" for a .NET file. Checking CLR first is what makes the diagnostic and
the routing decision agree.

`test_a_dotnet_image_is_scored_by_a_dotnet_only_model` pins this end to end.

### 3.2 The `dd_*` offset is off by one, and that is deliberate

`flatten_pe_features` computes `dd_N_*` from `enumerate(datadirectories[:16])`,
and `thrember`'s `datadirectories[0]` is a **metadata dict**
(`has_relocs`, `has_dynamic_relocs`), not a data directory. So feature `dd_N_*`
reads PE data directory **N-1**:

| Feature | Reads | Notes |
| --- | --- | --- |
| `dd_0_size` | metadata dict | Not a data directory; carries no `size` |
| `dd_1_size` | EXPORT | |
| ... | ... | |
| `dd_14_size` | DELAY_IMPORT | |
| `dd_15_size` | **CLR / COM_DESCRIPTOR** | The .NET discriminator |

This is inherited naming, not a new defect: renaming the columns would break the
byte-identical shared prefix that makes the ablation's control arm a paired
comparison against the full contract. The offset is therefore **documented and
pinned by a test** rather than renamed.

It matters more than it looks. `dd_15_size` is the CLR header size, 72 bytes, and
it is present in 99.97% of .NET rows. If the offset were wrong in the other
direction — say `dd_15_size` really read DELAY_IMPORT — every .NET sample would
be classified Win64, a .NET-only model would refuse all of them, and the only
symptom would be a routing error that reads plausible.

`subtype_capability_provenance()` publishes `clr_header_feature` into the
model's provenance block so a reader can check this assumption without reading
the extractor.

### 3.3 Missing signal is not negative signal

`detect_pe_subtype` returns `UNKNOWN` when `dd_15_size` is **absent** from the
feature mapping, rather than falling through to machine-only classification.

`MLEngine._vectorize` zero-fills optional features. A caller that supplies only
required keys therefore arrives with `dd_15_size = 0.0` — indistinguishable from
a native image with genuinely no CLR header — and every .NET assembly would be
filed as Win64. Treating an absent key as a measured zero converts "I could not
check" into "I checked and it was negative", which is exactly the failure mode
item 6 of the brief asks to prevent.

The same rule applies to `machine`. A non-numeric value (`"not a number"`, a
dict from a malformed record) is also `UNKNOWN`, not an exception: detection runs
on unvalidated caller input, and raising would turn a routing decision into a
crash the caller cannot recover a subtype from.

## 4. Declaration and the empty-set rule

`ModelRecord` gains `supported_pe_subtypes: tuple[str, ...]` and
`declares_pe_capability`. `ModelRegistry.register` accepts
`supported_pe_subtypes=`, and normalises it **before any file is written**:

```python
subtype_values: tuple[str, ...] = ()
if supported_pe_subtypes is not None or target_analyzer == "pe":
    parsed = parse_supported_subtypes(supported_pe_subtypes)   # raises on typos
    if target_analyzer == "pe" and not parsed:
        raise ModelRegistrationError(...)                      # PE needs coverage
    subtype_values = tuple(s.value for s in parsed)
```

Three properties this gives:

1. **A typo fails at registration**, not at inference. `("dotnet", "Win64")` is
   accepted and normalised; `("dotnet", "mainframes")` raises before a byte is
   written.
2. **An undeclared PE model cannot be registered.** The alternative was a
   `.NET`-only model with no declaration being the exact case that answers for
   Win64.
3. **Non-PE models are exempt.** The three shipped production models use the
   universal contract (v1.0.0, 231 features) and make no PE-subtype claim.

### 4.1 An empty declaration means "supports nothing"

This is the single most important line in the routing layer, and it is the
inverse of the intuitive default:

```python
if not supported:
    raise SubtypeRoutingError(
        f"model {label} declares no supported PE subtypes, so it cannot be used "
        f"to score any PE. It was most likely registered without a "
        f"training_corpus record."
    )
```

`load()` reads a missing `supported_pe_subtypes` field as `()`, not as a
permissive default. A sidecar written before this sprint therefore produces a
model that **refuses every PE**, which is the intended behaviour: an unmeasured
model is one that declines, not one that guesses.

`PESubtype.UNKNOWN` must also be declared explicitly. Declaring it is a claim
that the model was evaluated on inputs it could not classify; a model evaluated
only on .NET and Win64 has no such evidence.

## 5. Enforcement on the prediction path

```python
def predict(self, features, *, model_name=None, model_version="latest",
            target_analyzer=None, enforce_pe_subtypes=True):
    ...
    check_feature_schema(features, model.feature_names, ...)   # 1
    self._check_pe_subtype_capability(model, features)        # 2
    feature_vector = self._vectorize(...)                     # 3
    prediction = model.predict(feature_vector)                # 4
```

### 5.1 Ordering: schema first, then subtype

Schema validation runs **before** the subtype gate. Two reasons:

- It preserves an existing error contract. Callers that catch
  `FeatureSchemaMismatch` for a missing key must keep getting that, not a routing
  error.
- A missing-key bug and an unsupported-subtype upload are different problems
  with different fixes. Swapping the order would send an integrator looking in
  the wrong place.

### 5.2 Scope: `target_analyzer == "pe"` only

`PE_TARGET_ANALYZER = "pe"`. The gate applies when the model's declared contract
is the PE contract.

Worth being precise, because it is easy to misread: **the universal contract does
carry `machine` and `dd_15_size`**, so subtype detection on a universal vector
returns a real answer. The exemption is not technical — it is a decision about
the model's declared contract. The three shipped models were fitted and
evaluated across a broad PE population under v1.0.0 and never claimed per-subtype
coverage; gating them would refuse every PE upload on the active production model
to no safety gain. `test_the_shipped_contract_carries_the_detection_signals_anyway`
exists so this exemption can never later be mistaken for "the signals are
missing".

### 5.3 The escape hatch

`predict(..., enforce_pe_subtypes=False)` skips the gate. It defaults to `True`,
it is the only such parameter, and no call site in the request path uses it. It
exists so an operator reproducing pre-Sprint-2 behaviour can. The guarantee that
it is unused is what keeps it from becoming the rule.

## 6. Supported matrix

| Model / contract | Contract | Declared subtypes | Win64 upload | Win32 upload | Subtype unknown |
| --- | --- | --- | --- | --- | --- |
| PE Sprint 2 candidate (exp-002) | PE 1.2.0, `4e90a866324b0758`, 373 feats | `dotnet`, `win64` | scored | **refused** | **refused** |
| PE Sprint 2 candidate, .NET-only variant | PE 1.2.0 | `dotnet` | **refused** | **refused** | **refused** |
| M12.1 baseline (`exp-001`) | PE 1.1.0 | `dotnet` | **refused** | **refused** | **refused** |
| Shipped production models | Universal 1.0.0, `9e8169dd826762ec`, 231 feats | n/a (not PE-bound) | scored, **unmeasured per subtype** | scored | scored |

**Win32 is not declared supported by anything, and the corpus audit says it could
not have been.** See §6.1.

### 6.1 The evidence behind the declaration

A declaration is a claim about evidence, so here is the evidence. Detected from
the **features** (`detect_pe_subtype`, the same function the gate uses), not from
filenames — because EMBER2024's PE side has no `Win32_*` files, so a
filename-derived label can only ever say "unknown" for Win32:

| Detected subtype | Train rows | Train distinct | Test rows | Challenge rows | Coverage verdict |
| --- | ---: | ---: | ---: | ---: | --- |
| win64 | 1,026,214 | **513,107** | 238,996 | 814 | trained and evaluated |
| dotnet | 533,638 | **266,819** | 120,980 | 842 | trained and evaluated |
| unknown | 140 | **70** | 18 | 1,447 | not trained, not evaluated |
| win32 | 8 | **4** | 6 | 3,212 | **not trained, not evaluated** |

Two consequences, both load-bearing:

1. **`win64` and `dotnet` are declared supported** because there are hundreds of
   thousands of distinct samples behind each, and per-subtype test metrics exist
   for both. `.NET` test AUC 0.99667, Win64 0.99814.

2. **`win32` and `unknown` are declared unsupported** because they have 4 and 70
   distinct training samples between them. Four.

### 6.2 The challenge set is 74% unsupported subtypes

The EMBER2024 challenge files are named `<week>_challenge_malicious.jsonl` with
**no subtype token**, so preparation labels every row `unknown` and the set slices
into one meaningless bucket. Feature detection gives the real composition:

| Subtype | Challenge rows | Share |
| --- | ---: | ---: |
| win32 | 3,212 | **50.86%** |
| unknown | 1,447 | **22.91%** |
| dotnet | 842 | 13.33% |
| win64 | 814 | 12.89% |

**73.77% of the challenge set is made of subtypes this model was not trained on.**
Any single challenge-set number is therefore mostly a measurement of
untrained-subtype behaviour and should never be quoted alone. Restricted to the
two supported subtypes, the exp-002 candidate's challenge FNR is **0.29288**
rather than the aggregate 0.37530 — and that is still 13.4× its own test Win64 FNR
of 0.02105, so coverage explains part of the gap and not all of it.

`PE_ABLATION_STUDY.md` §6 has the per-subtype intervals.

### 6.3 A live exposure, reported not fixed

All three shipped models declare `target_analyzer: "universal"` and are therefore
**exempt from this gate**. Today, a Win64 PE upload is scored by the active
production model with no per-subtype check at all. Measured on the same rows: the
incumbent's Win64 challenge FNR is **0.88943** — it misses 89% of Win64 evasive
samples.

That exemption is deliberate (§5.2) and is not changed here, but leaving it
unreported would be the wrong call. It is a finding, not a defect introduced by
this sprint.

## 7. What is *not* claimed

- No model is activated by this work. Every candidate lives under
  `experiments/`, and `resolve_output_dir` refuses any path under the production
  model directory.
- The M12.1 baseline is not retrofitted with a declaration in place. Its sidecar
  has no field, so it reads as undeclared and refuses — which is why the routing
  change does not silently alter its behaviour for existing callers who do not
  pass `enforce_pe_subtypes=False`.
- Win64 support is claimed **only** for the exp-002 candidate, and only for the
  rows it was trained and evaluated on. See `PE_ABLATION_STUDY.md` for the
  per-subtype numbers that support the claim and `PE_SPRINT_2_REPORT.md` for the
  full scope statement.
- **Win32 support is claimed by nothing, anywhere.** Not because no Win32 model
  could be built, but because this corpus cannot build one: 4 distinct training
  samples. A Win32 claim from this data would be false.
- **`unknown` is not claimed even though 1,447 challenge rows are `unknown`.**
  70 distinct training samples is not coverage.

## 8. Refusal message contract

```
SubtypeRoutingError: model pe_m v1 was asked to score a PE whose subtype is
'win64', which it does not support. Declared: ('dotnet',). Refusing rather
than scoring: a model evaluated on one subtype has no evidence about another.
The correct outcome for this upload is 'inconclusive', not a score.
```

The message is the only thing an operator gets — they cannot see the feature
vector. It therefore states what was detected, what the model covers, and that
the right answer is "do not classify this". A caller that catches
`SubtypeRoutingError` can map it to a 422 / inconclusive result rather than
treating it as a 500.

## 9. Test inventory

`tests/unit/test_ml/test_pe_subtype_routing.py`:

| Group | Count | What it protects |
| --- | --- | --- |
| `TestSubtypeDetection` | 13 | CLR-before-machine order; all 37 machine codes; missing-vs-zero; non-numeric input; CLR threshold of 1.0 not 72 |
| `TestCapabilityParsing` | 8 | Case normalisation; enum members accepted; `None` means unmeasured; canonical ordering; comma-separated sidecar strings; unknown names refused with the valid set |
| `TestRequireSupportedSubtype` | 5 | Empty declaration refuses; `UNKNOWN` needs explicit declaration; message names both sides and the honest outcome |
| `TestCapabilityProvenance` | 2 | The `dd_15_size` assumption is published |
| `TestEnumEncoding` | 12 | Canonical codes vs the PE spec; reserved band disjointness and width; birthday-bounded collision claim; `None` vs `"None"`; round-trip and one-way decode; the machine/subsystem code-space split |
| `TestRegistryCapabilityDeclaration` | 7 | Undeclared PE model refused; sidecar write; **save/load round trip**; legacy sidecar reads as undeclared; non-PE exempt; enum members accepted; refusal precedes any write |
| `TestEngineSubtypeGate` | 7 | Covered subtype scored; uncovered refused; intended .NET path; non-PE never gated; undeclared refuses everything; schema-before-subtype ordering; escape hatch |
| `TestProductionContractIsExempt` | 3 | Universal contract makes no PE claim; it *does* carry the signals anyway; a Win64-detected universal vector is still scored |

### A real bug these tests found

`ModelRegistry.register` wrote `supported_pe_subtypes` to the sidecar but did not
pass it to the in-memory `ModelRecord` it returned **and cached**. Since `load()`
returns the cached record in the same process, a freshly registered PE model had
an empty declaration for its entire lifetime in the registering process — the
engine refused every PE upload — and worked correctly in the next one.

It passed a naive test because the round-trip test built a *second* registry and
re-read from disk. Fixed at `model_registry.py:342` by passing
`supported_pe_subtypes=subtype_values`, and the round-trip test now also asserts
on the record returned by `register` itself.
