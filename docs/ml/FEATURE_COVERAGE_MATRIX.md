# Feature Coverage Matrix — what the extractors actually produce and who consumes it

**Date:** 2026-10-21
**Scope:** verified inventory of the versioned feature-schema contracts and
their consumers. Counts were read live from the contract objects
(`python -c` over `malguard/ml/*_schema.py`); semantics were verified by
reading the extractors, not inferred from labels.

---

## 1. Versioned ML contracts (the exact vector a model may be scored with)

| Contract | Version | Features | Required / Optional | Extractor | Missing-value policy (verbatim from the contract) |
| --- | --- | --- | --- | --- | --- |
| `universal` | 1.0.0 | 231 | 55 / 176 | `thrember.PEFeatureExtractor` via `flatten_features` | required keys must be present and numeric or the vector is rejected; the 176 documented optional keys are zero-filled **exactly as the training pipeline zero-filled them** |
| `pe` | 1.2.0 | 373 | 158 / 215 | `thrember.PEFeatureExtractor` via `flatten_pe_features` | same required/optional split as above |
| `pdf_malware` | 0.1.0 | 51 | 50 / 1 | `extract_pdf_malware_features` | every key always present and finite; empty/undecodable input measures `0.0` for every measurement rather than an absent key, so a missing value can never be confused with a measured zero |
| `document_malware` | 0.1.0 | 89 | 88 / 1 | `extract_document_malware_features` | same always-present policy |
| `elf` | 0.1.0 | 93 | 93 / 0 | `malguard.ml.elf_features` | `must-predict` / `no-imputation` — no zero-fill path at all |
| `script` | 0.1.0 | 55 | 55 / 0 | `extract_script_features` | always-present policy; undecodable input is documented as measuring 0.0 |

Policy class observations (verified, not assumed):

* The **training-aligned zero-fill** policy (universal, pe) is the contract
  where zero-fill is *proven* valid for a documented key set: the training
  pipeline itself wrote `0.0` for those keys, so inference zero-filling the
  same keys reproduces — not fabricates — the training distribution. Required
  keys are never zero-filled; missing ones raise `FeatureSchemaMismatch`.
* The **always-present** policy (pdf_malware, document_malware, script) makes
  the absence-vs-zero distinction explicit *in the schema text* rather than in
  code: a parser failure yields the documented measure-of-nothing vector, and
  the risk engine's `inconclusive` level (no indicators) is the honest
  downstream representation.
* The **no-imputation** policy (elf, candidate-level) refuses to score when a
  required value cannot be measured.

## 2. Analyzer families → feature source → consumers

| Analyzer (file type) | Feature source | Consumed by ML | Consumed by heuristic risk | Output-only notes | Known limitations |
| --- | --- | --- | --- | --- | --- |
| PE (`pe`) | `analyzers/pe/features.py` + `ml/universal_features.py` (thrember raw_features) | **Yes** — `universal` models for the historical population; PE-subtype models via `route_pe` capability records (`pe` contract, v1.2.0 candidates exist but are inactive) | Yes | PE subtype is detected and carried separately (`AnalysisResult.pe_subtype`) | subtype-uncovered PE (`win32` today) refuses ML by name; per-format metrics verified only for pdf/apk (scope-C pooled figures withheld) |
| APK | `analyzers/apk/features.py` (byte + structure pass) | Yes — via the `universal` contract (APK rows are part of the EMBER2024 population; held-out evaluation exists, evidence class A for apk) | Yes | — | pdf/apk reproduction covers the split-level metrics, not app-store distribution |
| PDF | `analyzers/pdf/features.py` (bounded byte-regex inspection) | Only through `pdf_malware`-contract models — none are active in production; universal-model PDF scoring rests on EMBER2024 PDF rows through the *thrember* extractor path, not on this analyzer dict | Yes (JS/`OpenAction`/`Launch`/embedded-file indicators) | Analyzer dict is also surfaced in reports | the analyzer's own 17-key dict is **not** the model contract; conflating the two was the M3-era defect class, prevented by contract ids |
| Script (`script`) | `analyzers/script/features.py` (lexical/entropy/pattern) | **No** — `compatibility.py` refuses `script` with an explicit reason | Yes (dangerous cmdlet/function/exec indicators, obfuscation score) | flags surfaced in UI | none recorded; refusal is by design (script never in training population) |
| Archive (`archive`) | `analyzers/archive/features.py` (bounded budgets — entry counts + truncating budgets) | **No** — refused (`an archive is not an ELF`, by name) | Yes | truncation/budget boundaries disclosed | contents are bounded, never fully extracted (M4 budget policy) |
| MSI | `analyzers/msi/*` (installer DB static-metadata layer) | **No** — established refusal; structural consistency layer (M12.3-era cross-table checks) is static evidence only | Yes — MSI findings feed the shared risk engine as structural indicators | rich cross-table consistency diagnostics | ML for MSI has no measured training population; any such model would need independent verification before activation |
| OOXML / Legacy Office / RTF / ODF | per-family `analyzers/*/features.py` | No for these families (universal population covers pdf/apk/pe rows; document candidates are inactive) | Yes | — | — |
| ELF | `analyzers/elf/features.py` | Only via `elf` candidate contract (no inactive/active ELF model in production) | Yes | — | must-predict/no-imputation means parser gaps refuse scoring rather than estimate |

## 3. Where missing data is distinguishable from zero

By design, in three places (verified):

1. **Contract level** — `FeatureSchema.required_keys` vs `optional_keys`
   (`malguard/ml/schema.py`); `_vectorize` refuses missing required keys and
   zero-fills only declared optional keys.
2. **Risk level** — `risk_engine` reports `RiskLevel.INCONCLUSIVE` when no
   indicators could be measured, and `AnalysisResult.is_scored` excludes that
   artefact-0 from display/averaging.
3. **Verdict level** — no prediction ⇒ verdict `inconclusive`; a failed
   analysis is `failed`, never `benign`.

Out in the analyzer dictionaries themselves (raw extractor output before any
contract) a parser failure and a true zero are **not** distinguishable — that
is acceptable only because every ML consumer must pass the contract check
first, and every heuristic consumer treats "nothing measured" through the
inconclusive level, not as a low score.

## 4. Evidence of correctness (tests that verify each property)

| Property | Tests |
| --- | --- |
| Required-key refusal, optional-only zero-fill, order/dimension | `tests/unit/test_ml/test_schema_contract.py`, `test_schema_guard.py`, `test_universal_features.py` |
| Model↔file-type routing and refusals | `tests/unit/test_ml/test_compatibility_matrix.py`, `test_capability_routing.py` |
| Training-contract cannot silently drift | `tests/unit/test_ml/test_m9_1_training_safety.py` (AST-guarded training protocol) |
| Candidate PE contracts | `tests/unit/test_ml/test_pe_subtype_routing.py`, `test_pe_sprint*.py` |
| Per-analyzer feature semantics | `tests/unit/test_analyzers/test_{script,pdf,apk,pe,elf,archive,msi,ooxml,odf,rtf,legacy_office}_analyzer.py` |
| Honest no-indicator semantics | `tests/integration/test_honest_verdicts.py`, `tests/unit/test_common/test_verdict.py` |

## 5. Explicitly uncertain / unmeasured claims

* Whether the `pe`-contract candidates generalize beyond their recorded
  challenge sets is unmeasured (activation remains unauthorised; see the M12.x
  gate notes).
* The quality of `universal`-model outputs for formats other than pdf/apk is
  scope-C/pooled-only and withheld from display.
* Redundancy *between* contracts (e.g., keys shared by `universal` and `pe`)
  is unmeasured; both exist because their provenance and versioning differ —
  no removal was performed, so compatibility impact was never risked.
