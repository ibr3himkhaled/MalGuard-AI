# Win32 PE Feature Coverage Investigation

**Repository:** `ibr3himkhaled/MalGuard-AI` (`C:\Users\Ibrahim\MalGuard-apk-route`)
**Branch:** `fix/pe-feature-coverage-audit`
**Repository HEAD at audit start:** `47fdd0581b81a0551c576a96e46e90f96567a1ab` (`main`)
**Code-fix commit:** `64283ef1f620d7dfc8ec24168a88a4581e6a3721` (`fix(pe): restore byteentropy extraction and PE route labels`)
**Pull request:** https://github.com/ibr3himkhaled/MalGuard-AI/pull/113 (#113)
**Report path:** `docs/reports/WIN32_PE_FEATURE_COVERAGE_INVESTIGATION.md`
**Date:** 2026-12-15

Scope guardrails observed: no sample was executed, unpacked, uploaded or loaded; no model was retrained; no threshold, enforcement, schema, feature count or feature order was changed; no push was made to `main`. The reference analysis was read from the local SQLite database in read-only mode; cross-sample re-extraction used PE files already present under `C:\Windows\System32` and `C:\Windows\SysWOW64`.

---

## A. Verdict

**The 68 policy-filled features are not legitimate optional absence. They are one proven `extractor_mapping_defect`, now fixed.**

In the shipped pre-fix code, `malguard/analyzers/pe/raw_record.py::build_pe_raw_record` hardcoded `"byteentropy": []` instead of computing thrember's windowed byte/entropy histogram. Because schema `1.2.0` correctly classifies the 68 `bent_*` keys as optional (present only when the backing `byteentropy` section exists), the zero-fill policy accepted the empty section and silently placed 68 zeros into the 373-column model input. The extraction envelope and feature diagnostics faithfully recorded this as 68 contract optional defaults, which is why the symptom looked like an expected policy fill rather than an extractor defect.

The 68 policy-filled keys represent **one missing section**, not 68 independent missing optional fields. Every one of the 68 maps to `byteentropy`:

1. `bent_0` … `bent_63`: the first 64 entries of the flattened 16×16 byte/entropy histogram (entropy rows 0–3 across all 16 nibble bins).
2. `bent_max`, `bent_mean`, `bent_min`, `bent_std`: statistics over all 256 entries of that histogram, computed by `flatten_pe_features()`.

Training did **not** have this defect: the EMBER2024 Win32 raw records contain real 256-element `byteentropy` arrays, the training pipeline consumed them, and no training row lacked the section (the maximum zero-filled optional count in any row was 52, less than 68). The defect was therefore a genuine **train/serve parity break in inference extraction**: the trained model learned with measured byteentropy and the serving extractor fed it zeros. The fix restores the missing raw-to-feature mapping in `raw_record.py` using a local NumPy implementation that matches `thrember`'s algorithm exactly; it does not add a runtime dependency on `thrember`, does not alter the 373 feature names/order, and does not require retraining.

A second, independent defect was confirmed in the Capability Matrix: the seven PE extensions were labeled only with the `win64` route, omitting the central `pe` route that actually serves Win32 and .NET PE files (`PE_SUBTYPE_ROUTES`: `win32`→`pe`, `win64`→`win64`, `dotnet`→`pe`). The persisted reference analysis selected route `pe` for its Win32 model, proving the matrix label was wrong. It is now corrected to advertise both `pe` and `win64` for PE extensions.

No schema change, feature-count change, threshold change, enforcement change or retraining was made. The Win32 model remains experimental and advisory (`report_only`).

---

## B. Primary Reconstruction

### Reference analysis

| Field | Value |
|---|---|
| File | `swscale-5.dll` |
| Size | 651,786 bytes |
| SHA-256 | `c345bb33691f6a483b9da275c38a67974c8648f9e65800abb3057510dc7e81b7` |
| Analysis id | `ef6cfb67b04241a2a446f2b4c3ca7083` |
| External analysis id | `b5aa22d9-7380-4e99-9882-8aab7af00c11` |
| PE subtype | `win32` |
| Static outcome | `low_risk`, score `7.1` |
| Static factors | High Entropy +4.6; Suspicious API Calls +2.5 |
| Model | `win32_candidate` v`0.3.0` (XGBoost) |
| Contract / schema | contract `1.2.0`, schema id `4e90a866324b0758` |
| Model input width | 373 |
| Prediction / confidence | class `0`, confidence `0.002510467544198036` |
| Threshold | `0.4173818315437171` |
| Calibration status | `not_recorded` |
| Enforcement | experimental `true`, eligible `false`, effective `report_only` |

Note: the database `analyses.verdict` column reads `inconclusive` while `analyses.system_outcome` and the persisted analysis-evidence verdict section read `low_risk` (static score 7.1). The ML prediction is advisory and did not enforce a risk verdict.

### Persisted extraction and diagnostics

`extraction_provenance`:

- `status`: `complete`
- `observed_count`: `396` (`373` contract keys + `23` extended out-of-contract outputs)
- `defaulted_names`: `[]`
- `unavailable_names`: `[]`
- `default_value_names`: `[]`, `default_value_count`: `0`
- `contract_default_value_names`: the 68 `bent_*` names
- `contract_default_value_count`: `68`
- `extraction_error`: `null`

`feature_diagnostics`:

- `expected_count`: `373`, `observed_count`: `396`
- `measured_count`: `305` (contract features measured; `197` non-zero and `108` measured-zero)
- `policy_filled_count`: `68`, each `policy_filled_detail` entry equal to `{"reason": "contract_optional_default", "value": 0.0}`
- `missing_required_count`: `0`, `unexpected_count`: `0`, `extended_count`: `23`
- `zero_valued_count`: `176` (`68` policy-filled zeros + `108` measured zeros), `zero_valued_share`: `0.4718`
- `model_input_status`: `complete`
- `non_finite_count`: `0`, `type_mismatch_count`: `0`, `extreme_value_count`: `0`
- `warnings`: `["policy_filled_features"]`

`consistency_report`: one warning `extraction_policy_fills`, `violation_count`: `0`.

Persistence detail: the diagnostics `policy_filled_names` list is deliberately truncated at 20 entries (`policy_filled_names` shows 20), but `policy_filled_detail` contains all 68 names and values, and `extraction_provenance.contract_default_value_names` holds all 68 names in full. The exact list below was extracted from those persisted fields.

The 23 extended out-of-contract outputs (measured, not part of the 373 model input, not missing features) are: `byte_histogram_0`–`byte_histogram_15` (16 names), `has_debug`, `has_relocation`, `has_signature`, `has_tls_callbacks`, `section_max_entropy`, `section_min_entropy`, `suspicious_api_count`.

### Cause chain

1. `build_pe_raw_record()` returned `"byteentropy": []` unconditionally.
2. `flatten_pe_features()` only emits `bent_*` when the raw record contains a non-empty list/tuple for `byteentropy`; with `[]` it returns no `bent_*` keys.
3. `vectorize_pe_record()` sees a 373-name contract where the missing names are all schema-optional, records all 68 in `zero_filled`, and places `0.0` in their 373 positions.
4. `PEAnalyzer.extract_features()` reports those 68 names through `contract_defaults_out`, and the envelope/diagnostics classify them as contract optional defaults/policy fills rather than an extraction failure.
5. `PARITY_NOTES` claimed the byteentropy section was "not reproducible" and that the 68 columns were intentionally zero-filled; both the code omission and the documentation claim were wrong.

There is no evidence of loss elsewhere: all 158 required keys were present, and the other 305 contract features were measured. The 68 policy fills are therefore all classified `extractor_mapping_defect`.

---

## C. Exact 68 Policy-Filled Features and Per-Feature Audit

Exact names as persisted (lexicographic order in `contract_default_value_names` / `policy_filled_detail`):

`bent_0`, `bent_1`, `bent_10`, `bent_11`, `bent_12`, `bent_13`, `bent_14`, `bent_15`, `bent_16`, `bent_17`, `bent_18`, `bent_19`, `bent_2`, `bent_20`, `bent_21`, `bent_22`, `bent_23`, `bent_24`, `bent_25`, `bent_26`, `bent_27`, `bent_28`, `bent_29`, `bent_3`, `bent_30`, `bent_31`, `bent_32`, `bent_33`, `bent_34`, `bent_35`, `bent_36`, `bent_37`, `bent_38`, `bent_39`, `bent_4`, `bent_40`, `bent_41`, `bent_42`, `bent_43`, `bent_44`, `bent_45`, `bent_46`, `bent_47`, `bent_48`, `bent_49`, `bent_5`, `bent_50`, `bent_51`, `bent_52`, `bent_53`, `bent_54`, `bent_55`, `bent_56`, `bent_57`, `bent_58`, `bent_59`, `bent_6`, `bent_60`, `bent_61`, `bent_62`, `bent_63`, `bent_7`, `bent_8`, `bent_9`, `bent_max`, `bent_mean`, `bent_min`, `bent_std`

Structured view: `bent_0`…`bent_63` (64 count cells) + `bent_max`, `bent_mean`, `bent_min`, `bent_std` (4 summary statistics) = 68.

`raw_source_available` below means the raw quantity is derivable from the input file bytes; the archived reference analysis no longer has its uploaded bytes stored (`upload_path` is null), so availability was verified structurally and against thrember on four local PEs and the edge-length checks in section D. `present_in_extractor_output` distinguishes shipped pre-fix behavior from the fixed extractor on this branch. The training zero-fill policy for every one of these keys is: optional in schema `1.2.0` (`215` optional / `158` required total), zero-filled only when absent, and the training corpus contained byteentropy for every row (maximum zero-filled optional count in any row was 52 < 68, so none of these 68 was ever zero-filled in training).

| feature_name | feature_group | expected_source | present_in_extractor_output | raw_source_available | applicable_to_win32 | applicable_to_dll | reason_missing | training_zero_fill_policy | classification |
|---|---|---|---|---|---|---|---|---|---|
| `bent_0` | byteentropy | byteentropy[0] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 0) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_1` | byteentropy | byteentropy[1] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 1) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_2` | byteentropy | byteentropy[2] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 2) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_3` | byteentropy | byteentropy[3] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 3) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_4` | byteentropy | byteentropy[4] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 4) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_5` | byteentropy | byteentropy[5] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 5) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_6` | byteentropy | byteentropy[6] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 6) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_7` | byteentropy | byteentropy[7] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 7) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_8` | byteentropy | byteentropy[8] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 8) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_9` | byteentropy | byteentropy[9] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 9) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_10` | byteentropy | byteentropy[10] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 10) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_11` | byteentropy | byteentropy[11] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 11) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_12` | byteentropy | byteentropy[12] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 12) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_13` | byteentropy | byteentropy[13] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 13) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_14` | byteentropy | byteentropy[14] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 14) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_15` | byteentropy | byteentropy[15] of flattened 16x16 histogram (counts for entropy row 0, nibble bin 15) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_16` | byteentropy | byteentropy[16] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 0) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_17` | byteentropy | byteentropy[17] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 1) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_18` | byteentropy | byteentropy[18] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 2) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_19` | byteentropy | byteentropy[19] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 3) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_20` | byteentropy | byteentropy[20] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 4) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_21` | byteentropy | byteentropy[21] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 5) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_22` | byteentropy | byteentropy[22] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 6) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_23` | byteentropy | byteentropy[23] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 7) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_24` | byteentropy | byteentropy[24] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 8) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_25` | byteentropy | byteentropy[25] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 9) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_26` | byteentropy | byteentropy[26] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 10) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_27` | byteentropy | byteentropy[27] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 11) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_28` | byteentropy | byteentropy[28] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 12) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_29` | byteentropy | byteentropy[29] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 13) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_30` | byteentropy | byteentropy[30] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 14) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_31` | byteentropy | byteentropy[31] of flattened 16x16 histogram (counts for entropy row 1, nibble bin 15) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_32` | byteentropy | byteentropy[32] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 0) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_33` | byteentropy | byteentropy[33] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 1) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_34` | byteentropy | byteentropy[34] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 2) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_35` | byteentropy | byteentropy[35] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 3) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_36` | byteentropy | byteentropy[36] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 4) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_37` | byteentropy | byteentropy[37] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 5) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_38` | byteentropy | byteentropy[38] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 6) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_39` | byteentropy | byteentropy[39] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 7) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_40` | byteentropy | byteentropy[40] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 8) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_41` | byteentropy | byteentropy[41] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 9) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_42` | byteentropy | byteentropy[42] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 10) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_43` | byteentropy | byteentropy[43] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 11) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_44` | byteentropy | byteentropy[44] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 12) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_45` | byteentropy | byteentropy[45] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 13) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_46` | byteentropy | byteentropy[46] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 14) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_47` | byteentropy | byteentropy[47] of flattened 16x16 histogram (counts for entropy row 2, nibble bin 15) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_48` | byteentropy | byteentropy[48] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 0) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_49` | byteentropy | byteentropy[49] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 1) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_50` | byteentropy | byteentropy[50] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 2) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_51` | byteentropy | byteentropy[51] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 3) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_52` | byteentropy | byteentropy[52] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 4) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_53` | byteentropy | byteentropy[53] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 5) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_54` | byteentropy | byteentropy[54] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 6) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_55` | byteentropy | byteentropy[55] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 7) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_56` | byteentropy | byteentropy[56] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 8) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_57` | byteentropy | byteentropy[57] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 9) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_58` | byteentropy | byteentropy[58] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 10) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_59` | byteentropy | byteentropy[59] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 11) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_60` | byteentropy | byteentropy[60] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 12) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_61` | byteentropy | byteentropy[61] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 13) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_62` | byteentropy | byteentropy[62] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 14) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_63` | byteentropy | byteentropy[63] of flattened 16x16 histogram (counts for entropy row 3, nibble bin 15) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_max` | byteentropy | max of all 256 byteentropy entries (flatten_pe_features) | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_mean` | byteentropy | sum(all 256 byteentropy entries) / 256 | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_min` | byteentropy | min of all 256 byteentropy entries | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |
| `bent_std` | byteentropy | population std (ddof=0) over all 256 byteentropy entries | no (pre-fix) / yes (post-fix) | yes (input bytes; thrember-verified) | yes | yes | hardcoded empty byteentropy in build_pe_raw_record (pre-fix) | optional (schema 1.2.0); zero only if absent; never absent in training (max 52 zero-filled/row < 68) | extractor_mapping_defect |

### Classification tally for the 373 contract features

| Classification | Count | Notes |
|---|---:|---|
| `extractor_mapping_defect` | 68 | All `bent_*`; one hardcoded empty `byteentropy` section; proven and fixed on this branch |
| `legitimate_optional_absence` | 0 in reference | On local EXE samples without an overlay, the three optional `overlay_*` keys are legitimate optional absence and are zero-filled post-fix |
| `not_applicable` | 0 | |
| `expected_measurement_missing` | 0 | |
| `parser_limitation` | 0 | |
| `contract_mismatch` | 0 | |
| `unknown_requires_evidence` | 0 | |

The 68 fills do **not** equal 68 independent bugs; they are the full `byteentropy` section (64 count cells + 4 derived statistics) failing to map from a raw record that the training extractor had produced. The remaining 305 contract features were measured in the reference analysis. The 23 extended names are extra measured outputs outside the 373-column contract and are not missing contract features.

---

## D. Cross-Sample Matrix

### Reference sample (pre-fix, historical analysis)

| Sample | Subtype | Contract measured | Policy filled | Zero-valued in contract | Extended | Post-fix re-run |
|---|---|---:|---:|---:|---:|---|
| `swscale-5.dll` (`c345bb…`) | win32 DLL | 305 | 68 (`bent_*`) | 176 (68 policy + 108 measured zero) | 23 | Not possible from stored DB data: file bytes were not retained (`upload_path` null) |

### Four local PE shapes, pre-fix vs post-fix

All four files were extracted with the same code path; every post-fix byteentropy vector is bit-for-bit equal to thrember's `PEFeatureExtractor().raw_features(bytes)["byteentropy"]`, shared-context extraction equals standalone extraction, contract extraction equals standalone extraction, and the contract `bent_*` values equal the universal extractor's `bent_*` values.

| Sample | Subtype | Size (bytes) | SHA-256 | Raw byteentropy pre-fix | Raw byteentropy post-fix (len / sum; expected sum) | Zero-filled pre-fix | Zero-filled post-fix | Post-fix bent measured non-zero / measured zero / policy zero | Post-fix measured zero / non-zero in 373 | Analyzer keys | Standalone == shared | Contract defaults pre-fix / post-fix |
|---|---|---:|---|---|---|---|---|---:|---:|---:|---|---|
| `C:\Windows\SysWOW64\notepad.exe` | win32 EXE | 310,784 | `319ae4de2e6c58b83e2464eb0f9e28d348e22f98a27f1b01c242114f420ff7e5` | len 0 | len 256 / 618,496; expected 618,496; matches thrember | 71 (68 bent + 3 overlay) | 3 (`overlay_entropy`, `overlay_size`, `overlay_size_ratio`) | 16 / 52 / 0 | 151 / 219 | 396 | yes | 71 / 3 |
| `C:\Windows\SysWOW64\kernel32.dll` | win32 DLL | 674,936 | `74f3dac5f090418ff5e73e6957a8e9c03f9d3864a101782cde4adbc108474edd` | len 0 | len 256 / 1,347,584; expected 1,347,584; matches thrember | 68 | 0 | 36 / 32 / 0 | 114 / 259 | 396 | yes | 68 / 0 |
| `C:\Windows\System32\notepad.exe` | win64 EXE | 364,544 | `0b4285445fa8bc87c10c25fe95517f1eb7d7e2aa7f1e361fb6491e9ec1700eff` | len 0 | len 256 / 727,040; expected 727,040; matches thrember | 71 (68 bent + 3 overlay) | 3 (`overlay_*`) | 61 / 7 / 0 | 102 / 268 | 2,964 | yes | 71 / 3 |
| `C:\Windows\System32\kernel32.dll` | win64 DLL | 815,456 | `bbbb806a41b4e8254b7b8fb03af9e3a10f3a9e946a9a3bb2a02ea03ad7df6ca2` | len 0 | len 256 / 1,628,160; expected 1,628,160; matches thrember | 68 | 0 | 43 / 25 / 0 | 103 / 270 | 2,964 | yes | 68 / 0 |

Additional post-fix measurements for the same samples:

| Sample | bent mean | bent max | bent min | bent std (population) | Analyzer contract-default names post-fix |
|---|---:|---:|---:|---:|---|
| Win32 EXE notepad | 2,416.0 | 27,280.0 | 0.0 | 4,121.145413064795 | `overlay_entropy`, `overlay_size`, `overlay_size_ratio` |
| Win32 DLL kernel32 | 5,264.0 | 80,831.0 | 0.0 | 11,702.076015071001 | none |
| Win64 EXE notepad | 2,840.0 | 67,593.0 | 0.0 | 6,895.227053912003 | `overlay_entropy`, `overlay_size`, `overlay_size_ratio` |
| Win64 DLL kernel32 | 6,360.0 | 179,480.0 | 0.0 | 18,255.934886873092 | none |

Key state distinctions:

- **Measured non-zero vs measured zero vs policy-filled zero**: post-fix, `bent_*` entries present in the raw record are *measured*; zeros among them (for example 52 of 68 in Win32 EXE notepad) are measured zeros and are **not** in `zero_filled` or `contract_default_value_names`. The three `overlay_*` zeros on the two EXE samples are legitimate optional absence (no overlay) and are policy-filled; they are not `byteentropy` values.
- **Pre-fix contract vs universal extractor**: before the fix, the contract extractor produced all-zero `bent_*` while the separate universal extractor already computed real `bent_*` values (e.g. Win32 EXE bent mean 2,416.0, max 27,280.0); contract/universal equality was false. Post-fix they are equal on all four samples.
- **Win32 and Win64, EXE and DLL** all extract and map byteentropy identically through the same contract code; measurement applicability is not subtype- or DLL-specific.
- **Pre-fix analyzer standalone vs shared context**: equal on all four samples, with `defaults_out` empty and `contract_defaults_out` holding 68/71 entries; post-fix equal with 0/3 contract defaults.

### Algorithm edge checks (post-fix vs thrember)

`_byteentropy` reproduces `thrember.features.ByteEntropyHistogram` exactly for lengths `0, 1, 17, 1024, 2047, 2048, 2049, 3072, 4096, 10000`:

| Input length | Output len | Sum of 256 counts | Matches thrember |
|---:|---:|---:|---|
| 0 | 256 | 0 | thrember raises `IndexError` on empty input; extractor returns all-zero vector |
| 1 | 256 | 1 | yes |
| 17 | 256 | 17 | yes |
| 1,024 | 256 | 1,024 | yes |
| 2,047 | 256 | 2,047 | yes |
| 2,048 | 256 | 2,048 | yes |
| 2,049 | 256 | 2,048 | yes |
| 3,072 | 256 | 4,096 | yes |
| 4,096 | 256 | 6,144 | yes |
| 10,000 | 256 | 16,384 | yes |

Algorithm: 2,048-byte windows with a 1,024-byte step (one whole-buffer window below 2,048 bytes); per window, 16 high-nibble counts via `bincount(block >> 4, minlength=16)`, float32 probabilities `counts / 2048`, entropy `sum(-p*log2(p)) * 2`, entropy row `int(H * 2)` capped from 16 to 15, counts accumulated in int32 `16×16`, flattened to 256 plain ints.

---

## E. Training / Inference Parity

### Training provenance (`experiments/exp-012-win32-v03`)

| Field | Value |
|---|---|
| Run | `exp-012-win32-v03`, milestone M49 |
| Source commit | `7849c9fbad7484b0ce778f558a371785e7dd4e44` (`source_dirty: true`) |
| Dataset | EMBER2024 Win32 (PE) v`1.2.0` |
| Dataset digest | `85727204bf452b5ad2929d63d7a162efd0e3a2c811c72fbbefe3f24c777b0323` |
| Source files / rows | 128 files / 1,862,117 rows |
| Cache key | `56a00b1c8d49aade` |
| Extractor | `thrember.PEFeatureExtractor` (`thrember-0.1.0`) |
| Schema | id `4e90a866324b0758`, version `1.2.0`, 373 features |
| Required / optional keys | 158 / 215 |
| Feature names digest | `92971803014c27c0cccc79143cf68b83e9d420b997ccdc07fc29257df841c550` |
| Preprocessing | raw thrember JSONL record → `malguard.ml.pe_features.flatten_pe_features()` → zero-fill of documented optional keys → float64 matrix in `PE_FEATURE_NAMES` order → no scaling |
| Required key violations | 0 |
| Non-finite cells | 0 |
| Unmapped feature names | `{}` |
| Zero-filled optional cells (all rows) | 75,244 |
| Zero-filled per row max / mean | 52 / 0.040407772443944175 |

Model artifact `models/win32_candidate_v0.3.0.json`: `model_type=xgboost`, `target_analyzer=pe`, `n_features=373`, `trained_subtypes=["win32"]`, `supported_pe_subtypes=["win32"]`, `experimental=true`, threshold `0.4173818315437171` from validation Youden-J, schema id `4e90a866324b0758`.

### Raw corpus and training-cache verification

- Raw corpus `C:\MalGuard_data\pe_win32_curated\raw\*.jsonl`: sampled 1,054 rows across 8 files; every sampled record has a 256-element `byteentropy` list and its sum satisfies `size` for `size < 2048` or `((size - 2048) // 1024 + 1) * 2048` otherwise; **0 mismatches**.
- Training cache `X-56a00b1c8d49aade.f64` (`1,862,117 × 373` float64, `bent_*` columns 4–71): all training rows carry measured `bent_*` values. The provenance maximum of **52** zero-filled optional keys in any row is strictly less than 68, which proves no row was missing the whole `byteentropy` section (a missing section would add all 68 to that row's zero-filled count).
- Training split rows (from `training_record` / `split_manifest`, cache/split/week arrays): train 1,276,916; validation 232,333; test 346,553; challenge 6,315. The cache source-split array counts three source splits (`train` 1,509,249 = train + validation; `test` 346,553; `challenge` 6,315).

### Bent zero frequency per split (measured zeros in the training cache)

Because the training cache stores post-zero-fill values and no row could have had a `byteentropy` policy fill, zero cells in these columns are measured zeros. Per-split optional zero-fill event counts are not recorded in provenance (only the aggregate 75,244 and max 52/row are persisted); the per-row bound 52 < 68 applies to every split and proves the bent zero-fill count is 0 in all splits.

| Split | Rows | Bent cells | Non-zero cells | Zero cells | Non-zero rate | Zero rate | Per-feature zero rate min / median / max |
|---|---:|---:|---:|---:|---:|---:|---|
| train | 1,276,916 | 86,830,288 | 26,896,291 | 59,933,997 | 0.309757 | 0.690243 | 0.0 / 0.706221 / 0.971556 |
| validation | 232,333 | 15,798,644 | 4,788,459 | 11,010,185 | 0.303093 | 0.696907 | 0.0 / 0.724551 / 0.974618 |
| test | 346,553 | 23,565,604 | 6,442,665 | 17,122,939 | 0.273393 | 0.726607 | 0.0 / 0.744168 / 0.978243 |
| challenge | 6,315 | 429,420 | 129,094 | 300,326 | 0.300624 | 0.699376 | 0.0 / 0.693903 / 0.931116 |

Parity conclusion: the training pipeline and the fixed inference extractor agree on the byteentropy algorithm and column mapping (bit-equal to thrember on edge lengths and four real PE files). The pre-fix inference path was the broken side. Separate `PARITY_NOTES` limitations unrelated to byteentropy remain (`strings.string_counts` partial, `richheader` partial, `pefilewarnings` version-dependent); this audit does not claim full parity for those sections.

---

## F. Central Routing and Capability Matrix Explanation

The Capability Matrix (`malguard/evidence/capabilities.py`) previously mapped every PE extension (`.exe`, `.dll`, `.sys`, `.scr`, `.cpl`, `.ocx`, `.com`) to `ml_routes=("win64",)`. That was wrong as a coverage label.

The central route authority is `malguard/ml/model_selection.py`:

- `PE_SUBTYPE_ROUTES = {"win32": "pe", "win64": "win64", "dotnet": "pe"}`
- `PRODUCTION_ROUTES` includes both `pe` and `win64`
- `ROUTE_FILE_TYPES["pe"] == "pe"` and `ROUTE_FILE_TYPES["win64"] == "pe"`
- Route selections include `pe` → `win32_candidate` v`0.3.0`, `win64` → `win64_candidate` v`0.3.0`, `pe/dotnet` → `dotnet_candidate` v`0.1.0`

The persisted reference analysis confirms the real route: `ml_governance.selection.route == "pe"`, `selected_model == "win32_candidate"`, `selected_version == "0.3.0"`, `selection_tier == "quality_pass"`. A Win32 DLL is routed through `pe`, not `win64`; the matrix was missing that route entirely.

`MODEL_COMPATIBILITY` deliberately has no `pe` row: `_SINGLE_FORMAT_CONTRACTS` includes `"pe"` so PE contracts name their own format directly, and `test_capability_routing.py::test_a_single_format_contract_names_its_own_format` pins that. `ModelSelectionManager._candidate_evaluations` treats the missing compatibility row for `pe` as capability-ok because subtype gating enforces the actual PE subtype. The correct matrix label therefore needs both central routes without inventing a duplicate `pe` compatibility row.

Fix applied in `malguard/evidence/capabilities.py`: all seven PE extensions now declare `("pe", "win64")`, with a comment that subtype resolution runs through `PE_SUBTYPE_ROUTES` (`win32`/`.NET` → `pe`, `win64` → `win64`). Non-PE rows are unchanged (for example `.ps1` remains `["script"]`).

---

## G. SHAP and Provenance Verification

### Persisted local explanation (`detection_results.local_explanation`)

`available=true`, `method="shap"`, `scope="local"`, `unit="log_odds"`, `baseline="zero-feature reference row"`, `base_value=0.0147068090736866`, `reference_output=-5.984772682189941`, `total_contribution=-5.999479574390534`, `additivity_error=8.312690624734387e-08`, `verified=true`, `omitted=332`, and 15 retained contributions/feature values/provenance entries.

Additivity check: `base_value + total_contribution = -5.984772765316848` vs `reference_output = -5.984772682189941`, difference `8.31e-08` matches `additivity_error`. Top-15 contributions sum to `-4.086357891559601`; the remaining 332 omitted entries account for `-1.913121682830933`. `omitted` is computed in `local_explanation.py` as `count_nonzero(shap_values) - len(contributions)` (347 non-zero SHAP values minus 15 retained = 332).

| Rank | Feature | Value | Contribution | Position | measurement_status |
|---:|---|---:|---:|---:|---|
| 1 | `cc_DLL` | 1.0 | -1.845860481262207 | 243 | measured |
| 2 | `overlay_size` | 76,810.0 | +1.113524079322815 | 189 | measured |
| 3 | `dd_1_size` | 1,006.0 | -0.685395121574402 | 87 | measured |
| 4 | `subsystem` | 3.0 | -0.565553009510040 | 226 | measured |
| 5 | `dd_6_virtual` | 557,056.0 | -0.526780843734741 | 98 | measured |
| 6 | `coff_pointer_to_symbol_table` | 574,976.0 | -0.459106147289276 | 259 | measured |
| 7 | `cc_LARGE_ADDRESS_AWARE` | 1.0 | -0.402902662754059 | 236 | measured |
| 8 | `image_base` | 268,435,456.0 | -0.376929342746735 | 177 | measured |
| 9 | `str_process` | 0.0 | -0.357209056615830 | 222 | measured |
| 10 | `cc_RELOCS_STRIPPED` | 0.0 | +0.343434840440750 | 231 | measured |
| 11 | `pe_address_of_entrypoint` | 5,152.0 | -0.309834241867065 | 284 | measured |
| 12 | `dd_6_size` | 8,964.0 | -0.305000573396683 | 97 | measured |
| 13 | `dd_5_size` | 0.0 | +0.287489950656891 | 95 | measured |
| 14 | `overlay_size_ratio` | 0.117845427793785 | +0.277806401252747 | 340 | measured |
| 15 | `sec_0_mem_write` | 0.0 | -0.274041682481766 | 310 | measured |

Every retained provenance entry has `value_type="float64"`, `schema_id="4e90a866324b0758"`, and the same transform string: `thrember.PEFeatureExtractor.raw_features(bytes) -> malguard.ml.pe_features.flatten_pe_features() -> safe_float() coercion to float64 -> vector assembled in PE_FEATURE_NAMES order`. All 15 retained rows have `measurement_status="measured"`; none is a `bent_*` feature and none is policy-filled. `overlay_size=76,810` is measured (not zero-filled) because this DLL carries an overlay; the 68 policy fills on the reference analysis were exclusively `bent_*`.

Stored global `feature_importance` is an impurity list of the top 20 features (sum `0.7742`), containing no `bent_*` entry.

### Model-input path verification

`MLEngine._predict_once` performs: schema binding check → PE subtype capability gate → `_vectorize(features, model.feature_names, zero_fill=schema.optional_keys)` producing a `(1, 373)` float64 vector in `PE_FEATURE_NAMES` order → `local_explainer.explain(native, feature_vector, model.feature_names, cache_key=(name, version))` with that exact native vector → `_with_feature_provenance(...)` attaching top contribution provenance, marking `"measured"` if the feature is present in the extraction dict and `"policy_default_zero"` otherwise, and adding in-memory detail `model_feature_count=373`, `captured_positions="explained_contributions"`.

Verification caveats:

- The full 373-value vector for the reference analysis is not persisted: `feature_vectors` has 0 rows for this analysis, and the DB `local_explanation` row omits the in-memory `detail` field. The persisted explanation confirms `verified=true`, additivity, positions/types/transform, and `model_feature_count` is verified by code path and regression test on the 373-wide input.
- The reference sample's bytes were not retained, so its SHAP explanation cannot be recomputed here. The verified facts are the persisted explanation plus the unit/integration regression test asserting SHAP receives the exact 373-wide float64 model input and that measured vs policy-default provenance is tagged correctly.

---

## H. Changes and Test Verification

### Code and documentation changes (commit `64283ef`)

| File | Change |
|---|---|
| `malguard/analyzers/pe/raw_record.py` | Added `_BYTEENTROPY_WINDOW=2048`, `_BYTEENTROPY_STEP=1024`, and `_byteentropy(data)` implementing thrember's 16×16 windowed histogram; `build_pe_raw_record` now emits its 256 plain ints; removed the false `byteentropy` `not_reproducible` entry from `PARITY_NOTES`; updated the module parity table |
| `malguard/evidence/capabilities.py` | All seven PE extensions now map to `("pe", "win64")`; comment explains central subtype resolution; no other route edited |
| `malguard/evidence/diagnostics.py` | Stale comment generalized from "68 bent defaults" to optional PE contract defaults (behavior unchanged) |
| `malguard/evidence/consistency.py` | Stale comment generalized from "68 bent defaults" to optional PE defaults such as `overlay_*` (behavior unchanged) |
| `docs/audit/RECOVERY_ROADMAP.md` | Corrected the false byteentropy "not reproducible" claims; labeled historical pre-correction text and linked this report |
| `docs/ml/WIN32_MODEL_REPORT.md` | Corrected section 6 byteentropy table and added a correction note; retained pre-correction text clearly labeled |
| `tests/unit/test_evidence/test_finding_evidence.py` | Route-validity test now validates PE routes through `PE_SUBTYPE_ROUTES`/`PRODUCTION_ROUTES` without requiring a `pe` row in `MODEL_COMPATIBILITY`; added `test_pe_capabilities_name_both_pe_routes` |
| `tests/unit/test_analyzers/test_pe_feature_coverage_audit.py` | New regression module (see coverage below) |
| `tests/unit/test_evidence/test_consistency.py`, `test_feature_diagnostics.py` | Stale comment updates only |

### Regression coverage added

`tests/unit/test_analyzers/test_pe_feature_coverage_audit.py` covers:

- **Win32/Win64 EXE/DLL extraction and 373 ordering**: `test_pe_contract_extracts_measured_byteentropy_for_all_four_shapes` (4 shapes, distinct PE32/PE32+ builders with COFF DLL flag; asserts 373 unique names, row equals `flatten_pe_features` in contract order, measured bent values match the raw histogram and summary formulas, `zero_filled` is exactly the 3 overlay names for overlay-less fixtures and disjoint from `bent_*`).
- **Raw → feature algorithm**: `test_byteentropy_matches_thrember_windowed_algorithm` (lengths 0, 1, 17, 1024, 2047, 2048, 2049, 3072, 4096, 10000; exact comparison to thrember for non-empty input, sum formula, 256 ints).
- **Measured zero vs policy-filled zero**: `test_bent_keys_are_measured_when_raw_present_and_policy_zero_when_absent` (absent `byteentropy` → bent in zero-filled; present all-zero `byteentropy` → bent measured zero, absent from zero-filled; asserts bent keys are optional not required).
- **Provenance counts and shared-context parity**: `test_analyzer_shared_context_parity_and_evidence_counts` (4 shapes; standalone == shared; `defaults_out` empty; `contract_defaults_out` overlay-only; 396/2,964 analyzer keys; extraction record observed count, default counts, `defaulted_names`/`unavailable_names` empty, bent absent from contract defaults) and `test_standalone_and_shared_contract_extraction_are_identical`.
- **373 input and SHAP**: `test_engine_vectorize_builds_the_373_float64_model_input` (shape `(1, 373)`, float64, exact ordering, optional zero fill, missing required key raises `FeatureSchemaMismatch`); `test_shap_receives_the_exact_373_model_input` (engine `_predict_once` passes the same 373 float64 array to model predict and `local_explainer.explain`, cache key identity, measured vs `policy_default_zero` provenance, in-memory detail `model_feature_count=373`).
- **Route resolution and matrix labeling**: in `tests/unit/test_evidence/test_finding_evidence.py`, `test_pe_capabilities_name_both_pe_routes` asserts `PE_SUBTYPE_ROUTES` mappings, `pe_route_for_subtype("unknown") is None`, `ROUTE_FILE_TYPES`, `PRODUCTION_ROUTES`, all 7 PE extensions having `["pe", "win64"]` and availability `central model route(s): pe, win64`, and `.ps1` remaining `["script"]`; `test_every_capability_names_real_model_routes` retains format checks for non-PE routes.
- **Optional policy vs training**: the bent optional/required split is asserted in the new regression module, and existing training-protocol/coverage tests (`test_feature_coverage_inventory.py`, `test_pe_training_protocol.py`) continue to pin the 158/215 split, 373 total, missing-value policy and optional zero-fill behavior.

### Tests and lint actually run

All commands ran with `PYTHONPATH` pointing at this worktree and the existing `.venv`.

| Run | Result |
|---|---|
| `pytest` on new coverage module + `test_evidence/test_finding_evidence.py` | `34 passed` |
| `pytest` on `test_pe_analyzer.py`, `test_pe_static_counts_reuse.py`, `test_ml/test_shared_byte_stats.py`, `test_pe_determinism.py`, `test_pe_header_parity.py`, `test_feature_parity_m34.py`, `test_capability_routing.py`, `test_evidence/test_finding_evidence.py`, `test_consistency.py`, `test_feature_diagnostics.py`, new coverage module | `329 passed, 1 skipped, 1 failed` |
| `pytest` on `test_validation/test_extraction_envelope.py`, `test_pe_selection_authority.py`, `test_local_explanation_feature_values.py`, `test_win32_model_routing.py`, `test_provenance_inventory.py` | `138 passed` |
| `pytest` on `test_feature_coverage_inventory.py`, `test_pe_training_protocol.py` | `142 passed` |
| Ruff ratchet `malguard` | baseline 514, current 499, new 0, fixed 15 (pass) |
| Ruff ratchet `config`, `main.py` | baseline 0, current 0, new 0 (pass) |
| `ruff check` on changed test files | clean |

The single failure above is a pre-existing unrelated report-text assertion: `tests/unit/test_ml/test_capability_routing.py::TestReportShowsRealCapability::test_the_report_includes_evaluation_coverage_with_evidence_classes` expects the literal substring `"evidence C"`, while `malguard/report/generator.py` renders an `"Evidence class"` column with cell `"C"`. The PDF capability report path was not modified by this branch. One pre-existing baseline F401 (`AuthenticodeNotSignedError` unused in `raw_record.py`) remains in the ruff baseline and is not a new finding.

---

## I. Operational Recommendation

1. **Keep the Win32 model experimental/advisory** and keep the existing schema, feature ordering, model artifact and threshold unchanged. The fix restores the inference input to what training actually saw; no retraining is required to close this specific parity gap. Any future retrain should still be governed by the existing governance gates.
2. **Re-score stored Win32 PE analyses only if historical scores matter.** Analyses persisted before this fix retain their old 68-zero `bent_*` inputs in their stored diagnostics/feature provenance; this code change does not retroactively rewrite them. No full 373 feature vector is stored (`feature_vectors` empty), so re-scoring needs the original file bytes; the reference `swscale-5.dll` bytes are not retained in the DB, so its exact pre/post score delta cannot be measured from stored data.
3. **Continue preserving raw sample bytes or persisted feature vectors for future model audits** if post-hoc SHAP recomputation or parity replay is required; the current archive stores diagnostics and SHAP summaries but not the 373-value vector or the uploaded file.
4. **Use the central route tables as the sole source of truth** when displaying capability coverage; the Capability Matrix now advertises both `pe` and `win64` for PE extensions, while subtype gating still limits scoring to the validated subtype (`win32_candidate` for Win32 only).
5. **Do not read the 68-feature count as 68 separate missing optional fields.** Future diagnostics should continue distinguishing measured non-zero, measured zero, legitimate optional absence (e.g. `overlay_*` on a file without overlay), policy-filled zero, and extraction/mapping failure; a missing whole section for optional keys is a mapping failure and should be caught by parity tests rather than masked by zero-fill.
6. **Residual known limitations remain outside this audit**: `strings.string_counts` and `richheader` remain partial, `pefilewarnings` remains version-dependent, and the contract/universal extraction path computes byteentropy separately when both are used. Those were not changed here and should stay documented in `PARITY_NOTES` until separately remediated.
