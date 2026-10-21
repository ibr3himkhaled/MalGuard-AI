# Universal / PE routing validation

**Date:** 2026-10-22 (M9.1 validation sprint)
**Question:** can a malformed or non-PE input reach a PE-specific model or PE
scoring path in violation of the actual routing contract? Everything below was
verified live on the shipped registry (`InferenceService()` on this HEAD) with
the tracked M9.2 fixtures (`artifacts/m9_2/fixtures/cases`) and synthetic MZ
variants. No binary was executed; fixtures only cross the static parser stack.

---

## 1. The verified routing matrix

| Layer | empty | 2-byte "MZ" / MZ header + garbage | truncated-64 fixture | truncated-300 / minimal PE fixture | plain text / any bytes | fake-manifest zip |
| --- | --- | --- | --- | --- | --- | --- |
| **L1 detect** (`_classify`, fastest first-match) | unknown → **422 at upload** | **`pe`, valid** (magic-only; no confirm step exists for PE) | `pe`, valid | `pe`, valid | unknown → refused at upload | `apk` (requires `AndroidManifest.xml` entry) |
| **L2 `PEAnalyzer.validate`** (LIEF) — *not invoked by the worker path* | n/a | **invalid** ("LIEF could not parse PE file") | invalid | valid | n/a | n/a |
| **L3 extraction** (universal + PE 1.2.0 + static layers) | — | **fabricates** 216-key dict, `is_pe=0.0`, `machine=0.0` | fabricates 216 keys, `is_pe=0.0` | real parse: 396 keys, `is_pe=1.0`, `machine=332` | — | — |
| **L4 routing** (`route_pe` + deployment gate) | — | `UNKNOWN` subtype → **`PESubtypeIndeterminate`** — refused | same → refused | `win32` → routed `PREDICT` to `win32_candidate v0.1.0` → **`ExperimentalCandidateInactive`** — refused | — | — |
| **End result** | refused at upload | **`inconclusive`** + `ml_error` | `inconclusive` + `ml_error` | `inconclusive` + `ml_error` | refused | (scored, see §3) |

## 2. Established intent (from code + docs, not names)

* The detector is the single authoritative decision and consumes a documented
  strong-signature policy (`file_type_detector.py` module docstring: "`MZ` is
  PE"). PE is the **only** strong-signature family without a structural
  `_confirm_*` step (ELF validates `e_ehsize`, APK requires
  `AndroidManifest.xml`, OOXML requires `[Content_Types].xml` + family root,
  legacy-Office requires a root stream, MSI requires database streams). So a
  bare `MZ`-magic garbage file is *accepted* to a `pe` route by design.
* `PEAnalyzer.validate` (type detection + LIEF parse) exists as an analyzer
  standalone validation, but the live worker path calls
  `analyzer_router.get_analyzer(file_type).extract_features` directly and never
  invokes `validate`. The layers are independent by construction; the real
  live barrier is the routing gate, and the tests pin that barrier.
* The universal feature contract is allowed to represent **non-PE inputs**:
  EMBER2024 constructs the universal population from pdf/apk/pe rows through
  the same vignette extractor, and `is_pe` is a normal *feature* (a real pdf
  row legitimately carries `is_pe=0.0`). It is not a routing invariant and
  routing must not read it as one; see §3 and the recommendation.
* The PE-specific model path (`route_pe` + capability records + activation
  gate) selects on measured capability and refuses: unlabelled candidates
  support nothing, undeterminable subtypes are refused via
  `PESubtypeIndeterminate`, and validated-but-inactive candidates are refused
  via `ExperimentalCandidateInactive` (deployment facts live in the sidecar,
  `_is_active_pe_model`).
* The universal fallback inside `predict_pe` (`NO_PE_CAPABILITY` →
  `engine.predict(target_analyzer='universal')`) is only reachable when the
  registry carries **no PE capability record at all** (`_scan_pe_models`
  empty). The shipped registry carries validated PE candidates
  (`win32_candidate v0.1.0`, `win64_candidate v0.1.0`, `dotnet_candidate
  v0.1.0`, `elf_malware_candidate v0.1.0`, non-PE universal models), so the
  fallback is structurally unreachable today. The test pins both sides.

## 3. Verdict on the previous sprint's finding

**The extractor behavior is an isolated contract property, not a demonstrated
routing vulnerability in the PE family.** A fabricated-from-garbage vector
(216 keys incl. direct universal bundle + PE 1.2.0 at parseable accuracies)
lands in routing only via the upload flow, and every branch ends in refusal:
`PESubtypeIndeterminate` for undeterminable subtype (garbage features carry no
`dd_15_size`, so the managed-code question cannot be resolved; the gate
refuses rather than filing as "not .NET"), `ExperimentalCandidateInactive` for
the parseable win32 case, and upload-refusal before routing for everything
without the `MZ` magic.

**One adjacent, reachable boundary was demonstrated and is characterized, not
fixed:** the universal target itself. A `%PDF` upload with a pure-garbage body
is valid at detection (magic-only policy), fabricates a 193/231-key universal
vector, passes the universal contract's required keys (the 38 absent keys are
identical for fabricated garbage and for genuine non-PE rows, because real
pdf/apk rows legitimately carry them empty), and **the shipped active
universal model returns a prediction for it** (observed: benign at ~0.14–0.42
confidence across four garbage payloads). The same holds for a fake-manifest
ZIP hand-typed `apk` (the structural confirm checks entry *presence*, not
content). `extract_raw_features`' own docstring promises "an empty dict makes
the downstream schema guard reject the vector instead of scoring a fabricated
one" — that holds only when the extractor raises; ``thrember``'s fabrication
of non-PE defaults for parseable-but-not-PE bytes bypasses it silently. The
repository's own ``ScriptAnalyzer`` docstring states the principle ("No
EMBER2024 features are extracted here on purpose … could only ever produce a
fabricated model verdict"), but the pdf/apk/PE analyzers cannot adopt it: real
pdf/apk rows legitimately require the thrember output.

**Why no fix was implemented:** no vector-level or static-level property
separates "thrember processed real pdf bytes" from "thrember processed a
garbage claim" (the fabricated defaults are exactly the training-time zeros
per key derivation), so any gate would change verdicts for the population the
universal model genuinely serves. Quantifying the rate of false verdicts on
real pdf/apk corpora (and whether a static-layer gate such as "PDF with zero
observed structure is refused" would misclassify real rows) requires an
authorized measurement on the labeled corpus; without it, changing production
behavior would violate the M9.1/M12 evidence standard. **Recommendation:**
run that measurement under `docs/ml/EVALUATION_PROTOCOL.md` governance before
proposing a gate; the characterization test
(`test_routing_validation.py::test_the_universal_target_accepts_and_scores_a_fabricated_pdf_vector`)
exists to be deliberately flipped by that future change.

## 4. Tests

`tests/unit/test_ml/test_routing_validation.py` (**8 passed, Ruff clean**):

* `test_mz_magic_claims_the_pe_family_without_structural_confirmation` (×3
  cases) — detection-layer characterization;
* `test_validation_refuses_what_the_extractor_fabricates` — analyzer validate
  vs extractor layer independence (and the note that the worker performs
  extraction without validate);
* `test_extraction_fabricates_but_routing_refuses_garbage_pseudope` — the
  headline extractor-vs-routing distinction, with the routing decision
  (`INCONCLUSIVE_SUBTYPE`, unknown subtype, refusal reason);
* `test_a_parseable_win32_pseudope_hits_the_deployment_gate_never_a_verdict` —
  selection (`PREDICT`, `win32_candidate v0.1.0`) vs deployment refusal;
* `test_the_history_fallback_needs_an_empty_pe_registry_and_this_one_is_not` —
  the universal fallback's structural unreachability;
* `test_the_universal_target_accepts_and_scores_a_fabricated_pdf_vector` — the
  characterized adjacent gap (see §3).
