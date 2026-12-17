# PE Installer Risk Context Audit

Date: 2026-12-16
Scope: MalGuard PE static risk path, reference analysis `e3728b89-f042-4364-aae7-ad2382b6bffd`
(`Intel-Driver-and-Support-Assistant-Installer.exe`, SHA-256
`2fd7c01b67f8ef9d7c7687591cb651c80542f9c62fe9d41c3fae359c532bd59d`).

## 1. Reference record, as stored

| Field | Stored value |
|-------|--------------|
| Risk level / score | `medium`, `32.2` |
| Findings | `High Entropy +19.7`, `Suspicious API Calls +12.5` |
| Entropy | file `7.97`; section max `6.81` (`.reloc`), `.text 6.48`, `.rsrc 6.25`, `.rdata 5.03` |
| Import matches | `kernel32.dll!ConnectNamedPipe`, `kernel32.dll!GetProcAddress`, `kernel32.dll!IsDebuggerPresent`, `kernel32.dll!WriteFile`, plus `advapi32.dll` |
| Authenticode | `signature_integrity=valid`, `signer_name=Intel Corporation`, `num_certs=2`, `chain_max_depth=2`, countersignature present, `program_name` absent |
| Extended risk | `low`, `19.32`, zero evidence attributed |

The score itself was defensible: entropy 7.97 is a real measurement and the five
import-table matches are real records. The defect was interpretive. The finding
text could not distinguish an installer's compressed payload from an unexplained
packed body, could not say whether the signature actually verified for the file,
called import-table presence "Suspicious API Calls", and had no way to show that
the `advapi32.dll` module match was the *only* evidence for that module.

## 2. What the extractor stated before this change

- `raw_record._section_block` emitted section name/size/vsize/entropy/properties
  ratios only. It did **not** emit section byte offsets or overlay offset.
- The overlay block emitted `size`, `size_ratio`, `entropy` only. No container
  signature, so "recognizable installer payload" could not be substantiated.
- `PEAnalyzer.extract_features` forwarded only `authenticode` into the evidence
  sidecar. Section/overlay layout never reached the risk engine.
- Entropy wording ended at "compressed or encrypted installer payloads are
  expected to be high entropy" with no measured context and no statement of
  whether the signature verified.
- The import factor was named `"Suspicious API Calls"` with category
  `"behavioral"`, although no call site or execution is ever observed.

## 3. What is measured now

`malguard/analyzers/pe/raw_record.py`

- Every section entry carries `offset` (`PointerToRawData`) next to `size`,
  `vsize`, `entropy`, `props`, ratios.
- The overlay entry carries `offset`, `size`, `size_ratio`, `entropy` and
  `container`. `container` is a **byte signature only** (`_container_signature`:
  `7z`, `rar`, `zip`, `cab`, `msi`, `nsis`, `inno`, `installshield`). No vendor
  name, no filename, no allowlist, no trust decision.
- The Authenticode block keeps its historical numeric/digest fields and adds
  context fields described in `PE_RISK_POLICY_REVIEW.md`.

`malguard/analyzers/pe/analyzer.py`

- The PE evidence sidecar now carries `authenticode` and `pe_layout` (the
  measured section/overlay block) under `pe_indicators`, which the worker/pool/
  executor already forward to `RiskEngine.compute(..., pe_evidence=...)`.
  Model input is unchanged: these records are not vectorized.

`malguard/risk/engine.py`

- The entropy factor renders only measured facts: file/section entropy,
  highest section, section names, signature state, overlay size/ratio/offset/
  entropy and a recognized container. A recognized 7z/cab/MSI/NSIS/Inno/
  InstallShield/zip/rar overlay is labelled "consistent with a compressed
  installer payload; context only, no points are subtracted". An overlay with no
  recognized container and `size_ratio >= 0.25` is labelled "no installer/archive
  container was recognized" — it stays unexplained rather than being called
  packed or legitimate.
- Signature wording is derived from digest verification: `valid` → "Authenticode
  signature verifies for this file digest … provenance context, not proof of
  benign behaviour"; `invalid` → "does NOT verify … cannot explain the entropy";
  `unverifiable` → no trust claim; `not_applicable` → "No Authenticode signature
  is present".
- `verified_publisher` is displayed as **Digest-verified signer** (digest proof
  only, not chain trust); `signer_name` remains raw certificate metadata.
  Neither adds or subtracts points.

## 4. Score invariance

For the reference facts the engine still produces `19.7 + 12.5 = 32.2`:

- entropy: `min((7.97 - 6.0) / 2 * 20, 20) = 19.7`
- imports: five surviving records × `2.5 = 12.5`

`tests/unit/test_analyzers/test_pe_risk_context.py`
`::test_reference_installer_still_scores_the_pinned_static_total` pins exactly
this, including the `medium` level. No weight, threshold or formula changed, and
no branch subtracts points for a signature, a publisher, or a recognized
container.

## 5. Double counting

`features._suspicious_api_matches` used to emit one record for a matched DLL and
another for each matched API in that same DLL. A DLL whose APIs matched was
therefore counted twice. It now keeps the more specific API record and drops the
module-level record **only when that module has API-level matches**. The
reference case is unaffected because `advapi32.dll` has no API-level match; its
module record remains and the count stays five. `Suspicious API Imports` records
now carry category `static_indicator`, and the description states "this is
import presence, not observed calls or execution".

## 6. Residual limitations

- The reference binary is not present in this workspace, so section/overlay
  offsets and container bytes for that exact file could not be re-measured. The
  new tests use synthetic, never-executed fixtures and the stored record's own
  numbers.
- Container recognition is a short byte-signature prefix check. It identifies
  packaging format only; it must never be read as a trust signal. Files whose
  overlay is compressed with an unknown scheme remain "unexplained".
- Section entropy remains a heuristic. The wording now says so explicitly.
