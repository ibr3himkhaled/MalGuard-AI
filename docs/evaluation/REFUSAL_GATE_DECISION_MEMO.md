# Decision Memo: Refusal Gate for Structurally Invalid Non-PE Uploads (M9.2 WS-E)

**Date:** 2026-10-22
**Concern:** uploads carrying a pdf/apk signature claim but not a structurally
valid file produce contract-shaped feature vectors and are scored by the
active universal model (demonstrated synthetic-only; M9.1
`docs/ml/UNIVERSAL_PE_ROUTING_VALIDATION.md`, M9.2
`docs/ml/FABRICATED_VECTOR_CHARACTERIZATION.md`).

## Decision: **more authorized evaluation required — no change justified yet.**

Not "no change needed", and not "a change is justified": there is currently
no authorized evidence either way about real-world impact, while the core
prerequisite problem (structural validity is not measured anywhere in the
pdf/apk path) is fully verified. Nothing in this sprint recommends or
implements a production change.

---

## The ten questions, answered from evidence

1. **Can structural validity be determined reliably with existing parsers?**
   * PE — yes in principle: `PEAnalyzer.validate` (LIEF-parse) distinguishes
     parseable from unparseable, but it is not part of the worker path
     (`worker.py` calls `extract_features` only).
   * PDF — no. The analyzer's `validate` is the same magic-only detection the
     upload layer ran; no structural check exists.
   * APK — no. The detector confirms a manifest *entry's presence* in the ZIP
     central directory; the static parser fails closed to zeros when the
     package cannot be parsed and the output contract has no
     parser-completeness flag.
2. **Does the architecture distinguish valid-incomplete from
   structurally-invalid?** No — not through any public output in the pdf/apk
   path. The PDF static layer carries informal hints (`num_objects`
   counts), but they are outside the model contract and have no refusal
   semantics today.
3. **Which supported file types legitimately use the universal model?** The
   compatibility record declares exactly `pdf`, `apk` and `pe`
   (`get_compatibility('universal')`); every other confirmed family is
   refused before inference — the fabricated-vector path exists only inside
   the declared scope. `pe` is further gated by the M9.1-verified family
   routing, which already refuses malformed MZ inputs.
4. **Would a refusal gate reject legitimate PDF/APK inputs?** Unmeasured.
   Every candidate signal (minimum size, static object counts, entropy
   floors, section/table requires) lacks any authorized bound: the
   repository holds no raw samples, and the minimum-size/structure
   distribution of legitimate pdf/apk inputs is unknown here. Whatever
   happens, the gate must never use `is_pe=0` — a documented legitimate
   value for every non-PE row.
5. **Is feature-schema acceptance being confused with structural
   validation?** It must not be — and currently is nowhere asserted as
   structural. The accepted vector's "all 55 required keys present" is a
   property of the flattener (`required_feature_keys()`), demonstrated to
   hold for pure garbage as well as for real files (M9.2 characterization,
   tests 1–3).
6. **Does authorized evidence show a false-verdict or coverage problem?**
   No. The authorized real-data figures (class-A split metrics, model level,
   PDF accuracy 0.9423 / APK 0.8788 on verified splits) describe *valid
   rows*; they say nothing about structurally invalid inputs. No authorized
   malformed-input evaluation exists, so no claim either direction may be
   made (see the WS-A authorization document).
7. **What are the expected false-refusal risks?** Unmeasured, but of known
   kinds: legitimately tiny or minimal-but-valid pdfs (single object,
   xref-stream-only documents), minimal APK containers, and any archive the
   current heuristic confirms only weakly. A gate that over-refuses turns
   "score it" into "inconclusive coverage loss" — visible in coverage, but
   still a detection capability loss for the affected population.
8. **What additional labeled data or approval is needed?** Exactly the
   blocked list in `docs/evaluation/FABRICATED_VECTOR_EVALUATION_AUTHORIZATION.md`
   §4: an authorized raw-sample labeled corpus, a documented labeling rule
   for malformed derivatives, separation of policy-selection (validation)
   from final-evaluation roles, and the protocol amendment authorizing the
   experiment and the labeling flow.
9. **Can a proposal be tested without changing the model's input contract
   or the deployment gate?** Yes — the natural shape is a pre-inference
   refusal at the analyzer/worker layer, which routes to the existing
   `UnsupportedFileType` refusal semantics (executed verdict `inconclusive`,
   recorded with `ml_error`), with no artifact, schema or gate change. The
   M9.1 characterization test for pdf-scoring is designed to be flipped
   deliberately by such a change, which is the ready-made regression
   instrument.
10. **Should any implementation ever land, its acceptance criteria are:**
    1. refuses only inputs the gate's documented rule declares structurally
       invalid; every refusal carries a machine-readable reason;
    2. measured false-refusal rate **0.0** (or a team-approved bound) on an
       authorized corpus of legitimate pdf/apk samples, computed on a split
       that was *not* used to develop the rule;
    3. measured behavior on malformed claims documented (refusal rate, no
       fabricated-verdict metric);
    4. no change to feature contracts, artifacts, weights, thresholds,
       verdict values, or the PE deployment gate;
    5. the M9.1/M9.2 characterization tests flipped on purpose in the change
       commit, citing the measuring evidence;
    6. the readiness provenance fields (evidence class, scope) updated so no
       future reader can mistake the gate's data for model performance.

## How the classes of knowledge stack up here

| Kind | This sprint |
| --- | --- |
| Verified current behavior | stage matrix §1 of the characterization; universal declared scope; PE-routing refusals (M9.1) |
| Synthetic-only observations | all predictions on fabricated vectors; APK fail-closed statics in this environment |
| Authorized measurements performed | none on real data (explicitly out of authorization) |
| Hypothetical policy effects | the gate's shape in item 9; unmeasured |
| Unmeasured risks | false-refusal rate on legitimate inputs; real-world false-verdict impact of scoring fabricated vectors |
| Requiring approval | anything in the WS-A blocker list |

## What changes if a future sprint wants to revisit

The single highest-value enabling step is the authorized raw-sample labeled
corpus plus the labeling rule (WS-A blockers 1–2). With those, the gate
shapes under item 9 can be developed on a validation role and reported
against the final split without violating the develop-then-report rule.
