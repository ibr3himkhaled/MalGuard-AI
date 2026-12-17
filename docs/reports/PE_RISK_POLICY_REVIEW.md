# PE Risk Policy Review

Date: 2026-12-16
Scope: what MalGuard may and may not conclude from PE structure, imports and
Authenticode evidence.

## 1. Policy statements

1. **Static evidence is authoritative.** Static findings set the risk score.
   ML output is a separate signal. A benign or advisory model answer never
   cancels a static finding and never forces a `Benign` verdict.
2. **A signature is provenance, not trust.** A verified Authenticode digest
   says the signature matches the file bytes. It says nothing about the
   certificate chain being trusted, the signer being currently valid, or the
   file being benign. There is no signed-file exemption and no point
   subtraction for a signature or a publisher, and no publisher allowlist.
3. **High entropy is a measurement, not a verdict.** Entropy is interpreted
   with the measured layout: file and section entropy, section names, overlay
   size/ratio/offset/entropy and a recognized container byte signature. A
   recognized installer/archive overlay is context; an unrecognized overlay
   stays unexplained. Neither lowers the score.
4. **Imports are presence, not behaviour.** A matched API in the import table
   means the module *can* call it. It is not a call site, not execution and not
   observed behaviour. Wording says "Suspicious API Imports" and states "import
   presence, not observed calls or execution".
5. **One module, one observation.** A DLL-level match is suppressed only when
   the same DLL also has API-level matches, so a single module cannot contribute
   twice. DLLs with no API-level match keep their module record.
6. **Indistinguishable states stay distinguishable.** `invalid`,
   `unverifiable`, `not_applicable` and missing are never rendered as a pass;
   chain trust, timestamp validation and certificate validity are reported as
   `not_evaluated` unless a component actually evaluated them.
7. **No global reweighting.** Factor weights, thresholds, level boundaries and
   score formulas are unchanged. The reference case still scores `32.2`
   (`High Entropy 19.7`, `Suspicious API Imports 12.5`) and extended risk `19.32`
   (Low). No model selection, metric, feature set or activation was changed.

## 2. Authenticode fields and meaning

| Field | Meaning |
|-------|---------|
| `signature_integrity` | `valid` / `invalid` / `unverifiable` / `not_applicable` from file-digest verification |
| `signature_reason` | stable reason code (`successful`, `invalid_digest`, `certificate_error`, …) |
| `signer_name` | signer certificate CN, raw metadata; never implies verification |
| `program_name` | SpcSpOpusInfo program description when present |
| `signature_verified` | `true` only for `valid`, `false` for `invalid`, `null` otherwise |
| `verified_publisher` | signer CN **only** when the digest verified; `null` otherwise. Presented as **Digest-verified signer**, never as a trusted publisher |
| `chain_validation` | `not_evaluated` (chain trust is not computed here) |
| `timestamp_present` | countersignature present (measured), `null` if never parsed |
| `timestamp_verification` | `not_evaluated` (presence is not validation) |
| `certificate_validity` | `not_evaluated` (current validity window is not evaluated) |

`signature_verified`/`verified_publisher` are display/context fields only; they
are not model features and do not enter any score. Digest verification is not
certificate-chain trust: the UI and PDF label the value **Digest-verified
signer** and state that chain trust and current certificate validity were not
evaluated.

## 3. Thirteen required scenarios

All fixtures are synthetic; no sample is executed. Each scenario is pinned by a
test in `tests/unit/test_analyzers/test_pe_risk_scenario_matrix.py` or
`tests/unit/test_analyzers/test_pe_risk_context.py`.

| # | Scenario | Expected behaviour |
|---|----------|--------------------|
| 1 | Legitimate signed installer, high entropy | Entropy finding keeps its points; description names the verified digest, signer, and a recognized compressed payload as context only |
| 2 | Legitimate signed app, generic Windows imports | Import finding keeps its points; wording says import presence, not observed calls |
| 3 | Signed PE with independent suspicious static evidence | Both factors score; signature never cancels them; score ≥ 30 |
| 4 | Unsigned PE, high entropy | Description states "No Authenticode signature is present"; no trust inference |
| 5 | Unsigned PE, suspicious imports | Scored as imports, > 0 points, no benign implication |
| 6 | Invalid signature / digest mismatch | "does NOT verify", never "signature verifies"; no verified publisher |
| 7 | Valid signature from a different trusted publisher | Context only; entropy contribution unchanged (19.0 for 7.9) |
| 8 | Compressed overlay with recognizable installer structure | Container named (e.g. `cab`) as context, no subtraction |
| 9 | Large overlay without reliable installer metadata | "no installer/archive container was recognized", stays unexplained |
| 10 | PE with CAPA execution failure | `error` stays `capa exited with code 2`; sanitized `diagnostics.exit_code`/`stderr_excerpt` present |
| 11 | PE with CAPA success and ATT&CK mapping | `completed_with_findings`, `attck_references` exposed, exit code recorded |
| 12 | Complete feature input and advisory ML output | Static score stands; basis names the advisory prediction; no model factor |
| 13 | Valid SHAP explanation under report-only governance | Explanation available; `report_only=true`; `prediction_status=advisory`; canonical class from shadow |

## 4. Backward compatibility

- Historical risk findings stored under the label `Suspicious API Calls` are
  not rewritten. They keep their recorded contribution and text; new analyses
  use `Suspicious API Imports`.
- Stored Authenticode records without the new context keys render as before;
  the report and GUI only add the new rows when the keys are present.
- No schema change was required: Authenticode and PE layout live inside the
  existing JSON evidence payload (`authenticode` in observability,
  `pe_indicators` in the PE evidence sidecar). The API schema already declares
  `authenticode: dict[str, Any] | None`.
