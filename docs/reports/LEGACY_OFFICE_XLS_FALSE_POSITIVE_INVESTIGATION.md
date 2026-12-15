# Legacy Office XLS False-Positive Investigation

**Case:** `0b57b47a-306a-4b4e-94ba-62b47c7c9be2` · `file_example_XLS_5000.xls` · SHA-256 `e9ead91638c88c48ce657dfc3bb126be62c21365a8566d68a88c5a9c43effab0`
**Model:** `legacy_office_lightgbm_unified_candidate v1.0.0` (artifact SHA-256 `7c8a15f9dc72153536de91a4777aa6d00b78e5f60d49a1d8a80d4491458c01ed`)
**Result:** malicious-class score `0.9999993986393968`, raw log-odds `14.32407047564043`, advisory, effective `report_only`.

---

## A. Executive verdict

**Confirmed training/inference feature-order mismatch.**

The model's 88 columns were written to its training matrix in the iteration order of a
`frozenset` (`list(REQUIRED_KEYS)`), while the serving path builds the vector in the
schema contract order. Every column therefore held a different feature during training
than at inference. The reported SHAP values are faithful to what the model computed, but
the *names* attached to them describe features the model never learned.

This is not a feature-applicability bug and not an explanation/inference inconsistency.
A real dataset weakness (no benign `.xls` at all) compounds it, but the order defect alone
is sufficient: the artifact returns essentially one constant score for **any** input in
the canonical serving representation.

## B. Root cause

### Evidence chain

1. `scripts/ml/cic_trap4phish_extract.py` built its column order as
   `feature_names = list(REQUIRED_KEYS)` (line 89 at the time). `REQUIRED_KEYS` is a
   **`frozenset`** (`malguard/ml/document_malware_schema.py`), so the order was the set's
   hash order — not `MEASURED_FEATURE_NAMES`, and not reproducible.
2. The written `experiments/cic_trap4phish_2025/features/document_malware_features.npz`
   stores only `sha256` and `X` — no `feature_names` — so nothing downstream could detect
   the permutation. Its report records the hash of the *set-ordered* name list
   (`291de8f2…`), which matches neither the contract order nor any current name list.
3. `scripts/build_blocked_route_datasets.py::_cic` read that matrix and re-labelled its
   columns with the canonical 88 names without checking:
   `rows.append((sha, label, [float(v) for v in vector]))`.
4. The production artifact was trained on exactly that relabelled matrix: the sidecar's
   `provenance.dataset_identity` (`f6c91e8f2a9c2ad440be20459ae71d663561f7f8ff2e463ecbab7b5cd36000b9`)
   is the SHA-256 of `experiments/three_algorithm_coverage/datasets/legacy_office_features.npz`,
   and `train_samples=2100`, `validation_samples=450`, `test_samples=450` match that file's
   2,100/450/450 split.
5. At serving, `executor._score_legacy_document` extracts a **dict** in contract order
   (`REUSED_BASE + DOCUMENT_MALWARE`) and `engine.predict` assembles the vector from the
   sidecar's names — i.e. the canonical order.

So the model's index *i* and the served feature *i* were two different measurements for
all 88 inputs.

### Why that produces ≈1.0

A LightGBM leaf is reached with thresholds learned over the *training column*. When the
training column is another feature, those thresholds sit in a range the canonical value
cannot reach, and the feature becomes a constant at serving. Of the 88 inputs the model
learned splits on 23; for 4 of them every threshold is outside the named feature's
canonical range (e.g. `has_zip_magic` learned at `1.8688–2.1383`, while a boolean is
`0` or `1`). The accumulated constant offset is `+14.32` log-odds.

Direct proof that the artifact is constant in the canonical domain — three structurally
unrelated inputs, same raw score:

| input | canonical vector | raw log-odds | probability |
|---|---|---|---|
| the reported `.xls` | 13 non-zero of 88 | `14.32407047564043` | `0.9999993986393968` |
| a minimal synthetic `.xlsx` (ZIP/OOXML) | 20 non-zero | `14.324077104952043` | `0.9999993986433834` |
| a plain-text blob (`not an Office file`) | 4 non-zero | `14.32407047564043` | `0.9999993986393968` |

Two of the three are bit-identical. The score is a property of the misaligned model, not
of this workbook. The same value was reproduced with the stored artifact and the exact
production extractor, so inference preprocessing itself is deterministic and matches the
stored record.

### The "zero-valued PDF/ZIP/RTF features"

All 88 features are pure functions of bytes and are defined for every input; nothing is
`not_applicable` and nothing is imputed. `has_zip_magic`, `has_pdf_magic`,
`has_rtf_magic`, `pdf_*`, `rtf_*` are byte scans that returned **0 because the marker is
absent** — a measured absence, not a missing-value substitute (`MISSING_VALUE_POLICY`:
every key is always present and finite). The anomaly is not the zero; it is that the model
learned those columns as different, continuous features. Its training column for
`has_zip_magic` had 21 distinct values up to `4.9972`; for `has_rtf_magic`, 2,025 distinct
values; for `pdf_openaction_marker`, 2,020 distinct values in `0.0986–0.7619`. None of
those can be a 0/1 marker.

## C. Feature audit

The complete 88-feature audit is in [Appendix A](#appendix-a--complete-88-feature-audit).
Columns: learned split count, learned threshold range, the feature's canonical serving
domain, this file's value, its SHAP contribution, and the finding.

Strongest reported contributions, explained:

| feature | value | SHAP (log-odds) | model's learned range | canonical range | why |
|---|---:|---:|---|---|---|
| `base64_long_token_count_log1p` | 0 | +6.3130 | 3.1225 – 7.8855 (141 splits) | 0 – ~12 | training column had 2,013 distinct values 2.60–7.93; canonical `0` is below every split, so it is a constant |
| `has_zip_magic` | 0 | +5.1365 | 1.8688 – 2.1383 (107 splits) | {0, 1} | training column had 21 distinct values 0–4.9972; canonical `0`/`1` can never cross a split |
| `pdf_embedded_file_marker` | 0 | +2.0120 | 0.9560 – 0.9991 (135 splits) | {0, 1} | training column had 223 distinct values 0–1; canonical `0` lands far left of a split learned near the maximum of a different distribution |
| `pdf_objstm_token_count_log1p` | 0 | +0.3578 | 11.2424 – 14.4948 (32 splits) | small count | training column was a ZIP-like count (non-zero for 91% of `.xlsx` rows); a PDF token count cannot reach 11–14 |
| `entropy_full` | 3.8834 | +0.3563 | 7.4424 – 7.9962 (128 splits) | 0 – 8 | in-domain column; the only contributions that track the file |
| `rtf_objdata_token_count_log1p` | 0 | +0.2499 | 9.4771 – 13.4470 (14 splits) | small count | same defect as `pdf_objstm` |
| `zip_vba_project_present` | 0 | +0.2222 | 0.0189 – 0.0274 (33 splits) | {0, 1} | training column had 2,015 distinct values 0.0105–0.0737 |

Global (unsigned) importance is the same naming artefact: the two most-used columns are
`pdf_openaction_marker` (228 splits) and `has_rtf_magic` (227 splits), both trained on
continuous columns (2,020 and 2,025 distinct values). The list is not evidence about
document behaviour; it is the model's split counts projected onto the wrong names.

## D. Evaluation evidence

### Source population (CIC-Trap4Phish extraction report, Excel folder)

| subtype | benign | malicious |
|---|---:|---:|
| `.xlsx` | 10,000 | 8,754 |
| `.xls` | **0** | 1,244 |

There is **no benign `.xls` sample** in the population the model was built from, and the
route dataset (1,500 benign / 1,500 malicious, 2,100/450/450 split) contains 1,500 benign
`.xlsx`, 1,322 malicious `.xlsx`, 178 malicious `.xls`. Only `.xls` uploads are routed to
this model. Even with a correct column order the model would be extrapolating on the
format it actually serves.

### Achieved metrics — and why they do not transfer

The sidecar reports validation and test accuracy/precision/recall/F1/MCC = `1.0`
(`[224, 0], [0, 226]` and `[231, 0], [0, 219]`, 450 samples each). Those values were
computed on the **misaligned training matrix**, the only labelled matrix available; they
cannot be reproduced at serving, where the artifact is constant. They are not evidence of
per-format reliability and must not be quoted as such.

Feature-level duplicate leakage is also present in that split: 3,000 rows have only 2,170
distinct 88-value vectors, and **156 groups of identical vectors span more than one split**
(the largest group has 19 identical rows split 13 train / 5 validation / 1 test). Labels
never conflict inside a group, so this is not a labelling error, but the held-out scores
are inflated by feature-duplicate leakage.

No trustworthy per-format (`.xls` / `.xlsx`) precision, recall or FPR can be computed here:
there are no benign `.xls` rows, and the served representation is a constant. Both are
recorded as unavailable rather than estimated.

## E. Changes made

Only the data-production path that created the corruption was changed. The model, its
artifact, thresholds, routes, enforcement and historical records are untouched.

| file | change | why |
|---|---|---|
| `scripts/ml/cic_trap4phish_extract.py` | `FEATURE_ORDER = tuple(MEASURED_FEATURE_NAMES)`; `feature_vector()` builds each row in that order; the npz now stores `feature_names` | removes the `frozenset` order that permuted every column, and lets consumers verify the order |
| `scripts/build_blocked_route_datasets.py` | new `_load_cic_matrix()`: refuses a matrix with no `feature_names` or with names not equal to the 88-feature contract; `_cic()` uses it | the builder previously re-labelled unnamed columns; now it fails closed instead of silently permuting features |
| `tests/unit/test_ml/test_route_dataset_feature_order.py` | 6 regression tests (order equals the contract; dict insertion order cannot change the vector; OLE and ZIP vectors carry `has_ole_magic` / `has_zip_magic` at their named indices; builder accepts a correctly named matrix and rejects unnamed or permuted ones) | pins the exact defect; all 6 fail on the pre-fix tree and pass after it |
| `docs/reports/LEGACY_OFFICE_XLS_FALSE_POSITIVE_INVESTIGATION.md` | this report | required deliverable |

Deliberately **not** changed: the model artifact or sidecar, the 0.5 threshold, calibration,
routing, static risk scoring, the schema, `MISSING_VALUE_POLICY`, `report_only` /
`advisory` behaviour, existing analysis records, and the existing dataset files (rebuilt
data would require the 10 GB external corpus, which is not present).

## F. Verification

Exact reconstruction with the stored artifact and the production extractor:

- `predict_proba` positive class = `0.9999993986393968` (identical to the record);
- `raw_score` = `14.32407047564043` (record: `14.32407047564043`);
- SHAP base `0.21579180038323592`, sum `+14.108278675257202`, base+sum `14.324070475640438`,
  additivity error `8.88e-15`; contributions match the record item by item
  (`base64_long_token_count_log1p` `+6.312968`, `has_zip_magic` `+5.136451`, …).

Regression tests:

```
pytest tests/unit/test_ml/test_route_dataset_feature_order.py -q   -> 6 passed
   (same tests on the pre-fix tree: 6 failed)
pytest tests/unit/test_ml/test_legacy_document_schema_registration.py \
       tests/unit/test_ml/test_document_malware_candidate.py \
       tests/unit/test_ml/test_office_shared.py \
       tests/unit/test_ml/test_route_dataset_feature_order.py -q   -> 19 passed, 7 skipped
```

`pytest tests/unit/test_ml` reports 52 failures unrelated to this change
(`test_unified_matrix`, registry/routing/PE/subtype suites). One was re-run with the new
scripts stashed and fails identically, so the failures are pre-existing local
registry/fixture drift, not regressions from this work. Ruff: no new findings on the
touched files beyond pre-existing `E501`/`I001` in those scripts (CI ratchets only
`malguard`, `config`, `main.py`).

## G. Final operational recommendation

**Keep the model advisory (`report_only`); do not approve it for enforcement, and do not
trust its per-file verdict until it is retrained.**

1. **The current artifact should be withdrawn from routing** (`legacy_office` → static
   analysis only) or replaced. It cannot be repaired in place: its split thresholds encode
   the wrong feature at every index, and no threshold, schema or UI change can recover the
   intended semantics without retraining.
2. **Retraining is the only correct fix, and it is out of this task's scope.** The current
   `legacy_office_features.npz` is unusable: it was built from an unnamed, permuted matrix.
   Re-extraction from the source corpus with the corrected script is required, followed by
   a new sidecar, independent evaluation, and a fresh registration.
3. **Before any approval** the route needs: a correctly ordered, named matrix; separate
   `.xls` and `.xlsx` evaluation with real benign `.xls` samples; duplicate-aware splits
   (group by file content *and* identical feature vectors); calibration evidence; and a
   check that the model is not constant or near-constant over the serving domain.
4. **Documentation is stale.** `malguard/ml/compatibility.py`'s `LEGACY_OFFICE_RATIONALE`
   says the Excel model was trained on Govdocs1 `.xls` (OLE) data; the registered artifact's
   provenance says CIC-Trap4Phish Excel (94% `.xlsx`, 0 benign `.xls`). That mismatch should
   be corrected when the route is re-evaluated.

The extractor's applicability is sound: it measures every feature for every input, and 0
is a measured absence. The defect is in how its output was written, labelled and consumed.

### Repository state

- Base repository HEAD: `5003ee2c9d1fa4a48a8e131b8d12a6c76f67dbc0` (`origin/main`, PR #110)
- Investigation branch: `fix/legacy-office-feature-order`
- Report file: `docs/reports/LEGACY_OFFICE_XLS_FALSE_POSITIVE_INVESTIGATION.md`

---

## Appendix A — complete 88-feature audit

Values are from the exact reproduction of the reported case. "Learned thresholds" is the
min/max split threshold the model uses on that feature index; "canonical domain" is the
range the extractor can produce for that name.

| # | feature | splits | learned thresholds | canonical domain | XLS value | SHAP | finding |
|---|---|---|---|---|---|---|---|
| 0 | `size_bytes_log1p` | 212 | 9.9960 - 14.0637 | 0 - 25 | 13.4184 | +0.0004 | split inside canonical domain |
| 1 | `entropy_full` | 128 | 7.4424 - 7.9962 | 0 - 8 | 3.8834 | +0.3563 | split inside canonical domain |
| 2 | `entropy_head_4096` | 0 | none | 0 - 8 | 4.05245 | +0.0000 | no learned split |
| 3 | `null_byte_ratio` | 0 | none | 0 - 1 | 0.474288 | +0.0000 | no learned split |
| 4 | `printable_ratio` | 0 | none | 0 - 1 | 0.16933 | +0.0000 | no learned split |
| 5 | `high_byte_ratio` | 0 | none | 0 - 1 | 0.086116 | +0.0000 | no learned split |
| 6 | `alpha_ratio` | 0 | none | 0 - 1 | 0.0319402 | +0.0000 | no learned split |
| 7 | `digit_ratio` | 0 | none | 0 - 1 | 0.00760871 | +0.0000 | no learned split |
| 8 | `whitespace_ratio` | 0 | none | 0 - 1 | 0.0913729 | +0.0000 | no learned split |
| 9 | `mean_byte` | 0 | none | 0 - 255 | 29.7889 | +0.0000 | no learned split |
| 10 | `has_zip_magic` | 107 | 1.8688 - 2.1383 | 0 - 1 | 0 | +5.1365 | constant at serving (learned range outside domain) |
| 11 | `has_ole_magic` | 0 | none | 0 - 1 | 1 | +0.0000 | no learned split |
| 12 | `has_pdf_magic` | 1 | 1.7006 - 1.7006 | 0 - 1 | 0 | +0.0000 | constant at serving (learned range outside domain) |
| 13 | `has_rtf_magic` | 227 | 0.0064 - 0.1007 | 0 - 1 | 0 | -0.0566 | learned as a continuous column, not a boolean |
| 14 | `zip_entries_count_log1p` | 130 | 0.1760 - 0.2159 | 0 - 12 | 0 | -0.0010 | split inside canonical domain |
| 15 | `zip_file_entries_count_log1p` | 182 | 0.3672 - 0.3876 | 0 - 12 | 0 | -0.0320 | split inside canonical domain |
| 16 | `zip_compressed_bytes_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 17 | `zip_uncompressed_bytes_log1p` | 121 | 1.2425 - 1.2425 | 0 - 12 | 0 | -0.1223 | split inside canonical domain |
| 18 | `zip_mean_compression_ratio` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 19 | `zip_content_types_present` | 3 | 0.0000 - 0.8959 | 0 - 1 | 0 | -0.0000 | learned as a continuous column, not a boolean |
| 20 | `zip_rels_present` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 21 | `zip_xml_entry_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 22 | `zip_media_entry_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 23 | `zip_embedded_object_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 24 | `zip_vba_project_present` | 33 | 0.0189 - 0.0274 | 0 - 1 | 0 | +0.2222 | learned as a continuous column, not a boolean |
| 25 | `ole_worddocument_marker` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 26 | `ole_workbook_marker` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 27 | `ole_powerpoint_marker` | 18 | 2.2499 - 2.5249 | 0 - 1 | 0 | -0.0000 | constant at serving (learned range outside domain) |
| 28 | `ole_vba_marker` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 29 | `pdf_object_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 30 | `pdf_stream_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 31 | `pdf_javascript_marker` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 32 | `pdf_embedded_file_marker` | 135 | 0.9560 - 0.9991 | 0 - 1 | 0 | +2.0120 | learned as a continuous column, not a boolean |
| 33 | `pdf_openaction_marker` | 228 | 0.4560 - 0.4981 | 0 - 1 | 0 | +0.0666 | learned as a continuous column, not a boolean |
| 34 | `pdf_encrypt_marker` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 35 | `macro_vba_present_anywhere` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 36 | `ole_encrypted_package_marker` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 37 | `xml_declaration_present` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 38 | `url_http_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 39 | `url_hxxp_token_count_log1p` | 28 | 0.0000 - 2.6736 | 0 - 12 | 0 | -0.4513 | split inside canonical domain |
| 40 | `ipv4_literal_token_count_log1p` | 130 | 0.0364 - 0.0405 | 0 - 12 | 0 | +0.0017 | split inside canonical domain |
| 41 | `powershell_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 42 | `shell_binary_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 43 | `activex_scripting_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 44 | `javascript_scheme_token_count_log1p` | 3 | 2.6736 - 2.6736 | 0 - 12 | 0 | -0.0120 | split inside canonical domain |
| 45 | `windows_path_token_count_log1p` | 64 | 2.3670 - 3.5341 | 0 - 12 | 0 | +0.0085 | split inside canonical domain |
| 46 | `hex_escape_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 47 | `base64_long_token_count_log1p` | 141 | 3.1225 - 7.8855 | 0 - 12 | 0 | +6.3130 | split inside canonical domain |
| 48 | `high_entropy_block_ratio` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 49 | `long_numeric_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 50 | `embedded_mz_magic_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 51 | `embedded_ole_magic_count_log1p` | 5 | 0.0000 - 2.4414 | 0 - 12 | 0.693147 | +0.0003 | split inside canonical domain |
| 52 | `embedded_zip_magic_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 53 | `embedded_elf_magic_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 54 | `vba_keyword_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 55 | `ole_stream_dir_count_log1p` | 0 | none | 0 - 12 | 1.79176 | +0.0000 | no learned split |
| 56 | `ole_storage_dir_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 57 | `ole_macro_stream_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 58 | `ole_mbd_stream_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 59 | `ole_object_pool_stream_present` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 60 | `ole_embedding_storage_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 61 | `ole_current_user_stream_present` | 0 | none | 0 - 1 | 0 | +0.0000 | no learned split |
| 62 | `ooxml_embedding_entry_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 63 | `ooxml_activex_entry_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 64 | `ooxml_vba_project_entry_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 65 | `ooxml_macro_bin_entry_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 66 | `ooxml_ole_object_entry_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 67 | `ooxml_rels_entry_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 68 | `ooxml_custom_xml_entry_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 69 | `ooxml_webextension_entry_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 70 | `ooxml_external_relation_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 71 | `pdf_javascript_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 72 | `pdf_openaction_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 73 | `pdf_aa_token_count_log1p` | 2 | 0.8959 - 0.8959 | 0 - 12 | 0 | +0.0000 | split inside canonical domain |
| 74 | `pdf_launch_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 75 | `pdf_uri_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 76 | `pdf_embedded_file_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 77 | `pdf_acroform_token_count_log1p` | 61 | 112.6275 - 127.3502 | 0 - 12 | 0 | +0.0584 | constant at serving (learned range outside domain) |
| 78 | `pdf_xfa_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 79 | `pdf_richmedia_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 80 | `pdf_objstm_token_count_log1p` | 32 | 11.2424 - 14.4948 | 0 - 12 | 0 | +0.3578 | split inside canonical domain |
| 81 | `pdf_xref_stream_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 82 | `rtf_object_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 83 | `rtf_objdata_token_count_log1p` | 14 | 9.4771 - 13.4470 | 0 - 12 | 0 | +0.2499 | split inside canonical domain |
| 84 | `rtf_hex_escape_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 85 | `rtf_field_hyperlink_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 86 | `xml_external_entity_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |
| 87 | `dde_auto_token_count_log1p` | 0 | none | 0 - 12 | 0 | +0.0000 | no learned split |

## Appendix B — reproduced evidence

```text
sha256(file)          e9ead91638c88c48ce657dfc3bb126be62c21365a8566d68a88c5a9c43effab0
vector length         88 (finite), 13 non-zero
predict_proba         [6.01360603e-07 9.99999399e-01]
raw_score             14.32407047564043
shap base             0.21579180038323592
shap sum              +14.108278675257202
additivity error      8.881784197001252e-15
served constant       synthetic .xlsx and plain text both 14.32407047564043
```

Training matrix invariants that prove the permutation (full CIC matrix, 70,973 rows):

```text
has_zip_magic       38 distinct values, 0.0000–5.3279   (must be {0,1})
has_rtf_magic       36,995 distinct values              (must be {0,1})
zip_vba_project_present  52,821 distinct values         (must be {0,1})
zip_rels_present    104 distinct values                 (must be {0,1}; 0 for all 30k OOXML rows)
ole_workbook_marker constant 0                          (1,244 .xls rows exist)
entropy_head_4096   constant 0/1                        (must be an entropy)
pdf_objstm_token_count_log1p  non-zero for 91% of .xlsx (PDF-only token)
```
