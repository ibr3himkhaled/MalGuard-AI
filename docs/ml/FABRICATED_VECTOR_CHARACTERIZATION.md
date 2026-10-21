# Fabricated-Vector Characterization (M9.2 WS-B)

**Date:** 2026-10-22
**Scope:** stage-by-stage, reproducible characterization of what happens to
structurally invalid PDF/APK inputs in the shipped pipeline. Every statement
below is verified live on this HEAD with small deterministic in-memory
fixtures; the pinned form is
`tests/unit/test_ml/test_fabricated_vector_characterization.py` (10 tests).
**These are synthetic behavior tests: no real-world performance or
false-verdict rate is claimed anywhere in this document** — real-data
evaluation is not authorized for this use (see the WS-A authorization
document in `docs/evaluation/FABRICATED_VECTOR_EVALUATION_AUTHORIZATION.md`).

---

## 1. The measured stage matrix

| Stage | empty | `%PDF` signature only | `%PDF` + garbage / truncated | structurally valid minimal PDF | ZIP with a manifest entry, malformed interior | ZIP without a manifest entry, renamed `.apk` | plain text / no signature | OOXML confirmed package (control) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1. Detection | **refused** (unknown) | `pdf` | `pdf` | `pdf` | `apk` (entry presence) | `archive` (confirm refuses) | **refused** | `ooxml` (structural confirm) |
| 2. Analyzer validate | n/a | valid | valid | valid | valid | n/a | n/a | valid |
| 3. Static layer | n/a | `num_objects=0` | `num_objects=0` | `num_objects=3`, `num_pages=1` | all defaults (parse degrades, see §4) | n/a | n/a | (its own stats) |
| 4. Raw extraction (`thrember`) | `{}` (empty promise) | **succeeds**: 13 blocks, PE-structural empty, honest byte stats | same | same | same | (unreachable) | (unreachable) | (unreachable: not a universal consumer) |
| 5. Flattened contract vector | — | 193 keys (55 required + 138 optional produced) | 193 keys | 193 keys | 193 keys | — | — | — |
| 6. Schema guard | — | **accept** (cov 0.835; 38 optional zero-filled at vectorisation) | accept | accept | accept | — | — | — |
| 7. Inference | — | **scored** (observed benign, conf 0.049–0.418) | **scored** | **scored** | **scored** | — | — | **refused** (`UnsupportedFileType`; universal scope is pdf/apk/pe) |

Row 7 observation: a fabricated vector's *prediction* (currently `benign` at
modest confidence in every synthetic case run) is still just a model output
on a synthetic input — it is not a detection result and not evidence about
malware or about the input's class.

## 2. The fabrication mechanism, made precise

1. ``extract_raw_features`` returns `{}` **only** for empty bytes or when the
   extractor raises. For any non-empty bytes it runs;
   ``thrember`` emits a fixed set of 13 raw blocks, even for bytes that are
   not PE at all.
2. The raw blocks are two different kinds of data:
   * **honest byte-level statistics**: `histogram`, `byteentropy`, `strings`
     (all computed from the actual bytes) and `general` (which honestly
     records `is_pe: 0` and the true leading bytes in `start_bytes` — a
     `%PDF` claim literally appears as `[37, 80, 68, 70]`);
   * **empty PE-structural blocks**: `header`, `section`, `imports`,
     `exports`, `datadirectories`, `richheader`, `authenticode` are `{}`/`[]`
     (a real pdf row also carries them empty, which is what makes the two
     indistinguishable downstream).
3. ``flatten_features`` maps those blocks into the flattened universal
   alphabet and **always** produces the 55 required keys (its own documented
   promise, `required_feature_keys()`), plus 138 optional keys it can derive
   — 193 total from garbage.
4. The schema guard accepts (required keys present, 0.835 coverage); the
   remaining 38 optional keys are zero-filled at vectorisation, exactly
   reproducing the training convention.
5. The compatibility record admits `pdf`/`apk`/`pe` for the universal model,
   so the vector is scored.

**Conclusion of the boundary:** the "never score a fabricated vector"
invariant in `extract_raw_features`' docstring holds only on the
extractor-refusal path (empty bytes / extractor exception). For any
non-empty non-PE body the extraction *succeeds* and every later stage accepts
it. Structural validity is enforced nowhere between detection and inference
for pdf/apk claims.

## 3. What distinguishes layers that know from layers that cannot

* The **detection layer** answers "does a claimed family's signature exist?"
  — never "is the file structurally valid" (the PDF family is magic-only;
  the APK family confirms manifest-entry *presence* only).
* The **static analyzer layers** do carry real structural facts where they
  exist: `extract_pdf_features` separates "no objects at all" from "a
  parseable document" (`num_objects`, `num_streams`, `num_pages`). But these
  are a *different feature set* from the model's contract, and any refusal
  gate built on them changes what legitimate inputs get scored — the risk
  exactly quantified-or-blocked in the WS-A authorization document.
* The **schema/compatibility layer** cannot carry that information: all four
  fabricated PDF shapes produce vectors of identical contract shape, and the
  schema guard's pass is a property of the flattener, not of the input.
* The **control shows the boundary is real**: a structurally *confirmed*
  OOXML package is refused pre-inference — by the compatibility record
  (declared universal scope: `pdf`, `apk`, `pe`), not because of its bytes.
  A structurally *unconfirmed* pdf/apk claim, by contrast, is scored.

## 4. Recordable measurement limitations

* **Per-key default provenance is not observable.** The pipeline cannot say
  which flattened value was measured versus defaulted at the thrember block
  level (blocks are measures aggregated internally); recorded as a limitation
  rather than guessed.
* **The APK static parser is not operational in this environment**
  (`androguard.misc` is importable at package level but fails at import), so
  `extract_apk_features` fails closed to its documented defaults for every
  APK here. "Incomplete parse" and "malformed input" are therefore not
  distinguishable through APK public output in this environment — and even
  with androguard working, a malformed interior would fail-`except` the same
  way. There is no parser-completeness flag in the output contract, and none
  was invented.
* **Analyzer `validate` re-runs detection** for pdf/apk (no independent
  structural check exists), and the worker path calls only `extract_features`
  (verified: `malguard/execution/worker.py:63`).

## 5. What this characterization does NOT claim

* Any real-world false-positive/false-negative rate — no authorized
  real-data evaluation exists for structurally invalid inputs.
* Whether a refusal gate would help or hurt — that requires the data,
  labeling rule and protocol authorization listed in the WS-A document.
* That predictions on fabricated vectors are wrong, malicious, or
  meaningful — the model's output on an off-distribution vector is an
  unexamined quantity until an authorized measurement says otherwise.
