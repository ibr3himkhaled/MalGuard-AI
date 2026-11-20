# MalGuard PowerPoint/Office ML Development Report

**Date:** 2026-11-16
**Mission:** Shared Office-document ML with PowerPoint-specific detection — dataset pivot, MOD²SAD investigation, shared-architecture evaluation, production integration.

> Status note: this report supplements `MALGUARD_POWERPOINT_MODEL_DEVELOPMENT_REPORT.md`
> (the specialist PowerPoint work). The specialist routes remain untouched; this report
> covers the shared-Office evaluation and the MOD²SAD/local-dataset investigation.

---

## 1. Phase 1 — Existing implementation audit

| Component | Current Implementation | Reusable? | Required Changes |
|---|---|---|---|
| PowerPoint routing | `malguard/execution/executor.py`: `_predict_legacy_ppt` (OLE) / `_predict_pptx_ooxml` (PresentationML sniff) dispatched from `_predict`; compatibility matrix entries `legacy_powerpoint`, `powerpoint_ooxml` | Yes | None — serving already live |
| OLE extraction | `powerpoint_features.extract_ppt_features` (45 features, PPT schema 0.1.0 `d0d9715316cf790d`); shared `document_malware_features` has generic CFB section | Yes | None for specialist; shared model reuses generic section |
| OOXML extraction | `powerpoint_features.extract_pptx_features` (62 features, PPTX schema 0.2.0 `88111e69cad47b76`); shared extractor has generic OOXML section | Yes | None |
| Shared Office features | `document_malware_features.py` + `document_malware_schema.py` (v0.1.0): generic OLE stream metrics, OOXML security parts (VBA/ActiveX/embeddings/external rels), blob/obfuscation tokens, `document_type_code` | **Yes — reused as-is for the shared candidate** | None |
| Word ML model | `word_candidate v0.3.0` active (`legacy_word`) | Yes (untouched) | None |
| Excel ML model | `excel_candidate v0.3.0` active (`legacy_office`) | Yes (untouched) | None |
| PowerPoint static analysis | Static analyzers + serving fallback preserved; `verify_fallback.py` green | Yes | None |
| Model serving | `ModelRegistry` + frozen sidecar thresholds + report-only shadow mode (`MLResult.report_only`/`shadow_prediction`) | Yes | Shared candidate registered via same registry |
| Training | `scripts/ml/train_document_malware_candidate.py` (Dike-only OLE), `experiments/powerpoint_model/train_powerpoint_candidates.py` (specialists) | Partially | New multi-source shared trainer written (`experiments/powerpoint_office_ml/train_office_shared.py`) |

No duplicate infrastructure was created: the shared model reuses the existing
`document_malware` schema/extractor, the existing registry, and the existing
conventions. The existing active models (word/excel/ppt/pdf/pe) and their
artifacts were not modified.

## 2. Phase 2 — Collection stop (verified)

- No unfiltered daily-feed jobs are running (the earlier background job was killed).
- No downloads of the 2026-11-11 … 11-05 daily archives were performed.
- All previously downloaded archives/extracted files preserved untouched
  (including the partial 2026-11-11 zip).
- Every download in this mission is metadata-first (MOD²SAD hash recovery and
  targeted MB `get_file` on verified ppt-family candidates only).

## 3. Phase 3 — MOD²SAD investigation

**Repository** (github.com/Jh1nJax/MOD2SAD, MIT license, inspected in full):

- Structure: `Sample/Benign/benign.txt`, `Sample/Malicious/<family>.txt` (57
  hash lists), `Sample/Readme.md`, `model/` (7 pickled sklearn/pycaret models),
  analysis code (`extract_hashes.py`, `main.py`, ...).
- **No binaries are distributed** — the Readme states this explicitly
  (GitHub AUP compliance); researchers recover samples by hash from VirusTotal
  or MalwareBazaar. Confirmed by inspection: `Sample/` contains only `.txt`
  hash lists.
- Hash format: SHA-256, one per line, `Total:` header. The lists were produced
  by `extract_hashes.py` from the authors' local A-1 sample folder.
- Dataset sources per `Sample/Readme.md`: **MalDoc** benchmark (benign +
  baseline malicious) + **MalwareBazaar** (recent malicious up to 2025.09).
- Downloaded all lists (metadata only): **51,582 malicious hashes across 57
  families, 2,053 benign hashes**. Note `50,271 unique malicious` after
  deduplication across family files (families overlap).

**Recovery results:**

1. **Local matching first:** all local Office datasets were hashed and matched
   against the MOD²SAD lists → **26 samples already present locally** (1 `.ppt`
   + 2 pptx-family from our MalwareBazaar corpus, 23 `.docm` + others from the
   prior mission's `malwarebazaar_ooxml` dataset). This directly validates our
   corpus against the paper's A-1 set.
2. **MalwareBazaar metadata sweep:** every MOD²SAD hash (benign list first,
   then all 57 malicious family lists) is being looked up through MB
   `get_info` (single-hash, metadata-only, ~0.22 s/request). Results recorded
   to `manifests/mod2sad_mb_lookup.jsonl`; any hash that MB identifies with a
   PowerPoint file type (`ppt`, `pptx`, `pptm`, `ppam`, `pps`) becomes a
   targeted-download candidate (`mod2sad_ppt_candidates.json`).
3. MalwareBazaar's daily archives have no coverage of the 2013-era MalDoc
   portion; those hashes are recoverable only through VirusTotal-style
   platforms and are documented as unrecovered.

**Final sweep + recovery counts (complete):**

- Sweep total: **53,571 MB metadata lookups** (13,390 single-threaded +
  40,181 threaded at ~6 lookups/s), covering every benign and malicious hash
  in the A-1 lists.
- PowerPoint-family candidates confirmed on MB: **115** (96 `.ppam`
  AgentTesla/AveMariaRAT/AsyncRAT invoice lures + 1 `.ppt`, plus 18 more
  found in the later family lists including 2 near the emotet list's end).
- Harvest (`harvest_mod2sad_ppt.py`): **115/115 downloaded, SHA-256
  verified, and structurally validated** — 114 macro-enabled PowerPoint
  add-ins (`.ppam`, content type
  `application/vnd.ms-powerpoint.addin.macroEnabled.main+xml`) + 1 legacy
  OLE `.ppt`. Stored under `E:\MalGuard-Data\powerpoint\malicious\mod2sad\`
  with a full manifest (`mod2sad_ppt_downloads.jsonl`).
- After corpus dedup: **112 new pptx-family malicious rows** (2 pptx + the
  1 ppt OLE were already in the corpus). pptx malicious 125 → **237**.
- Operational note: MB rate-limits binary downloads (HTTP 429 burst
  throttle; metadata lookups unaffected). The first classifier pass
  mis-labeled genuine ppam add-ins as "rejected" because their main part is
  `addin.macroEnabled`, not `presentationml`; the validator was fixed and
  all files re-verified structurally from disk.

## 4. Phase 4 — Existing dataset reuse (unified inventory)

`audit_office_datasets.py` → `E:\MalGuard-Data\powerpoint\manifests\office_dataset_inventory.jsonl`
(structural classification, SHA-256, labels + confidence, sources, duplicates,
MOD²SAD match status; 8,951 unique rows):

| Source | Label | Format | n |
|---|---|---|---|
| NapierOne (benign archives) | benign | OLE doc/xls (ole_other) | 1,994 |
| NapierOne | benign | pptx | 1,005 |
| NapierOne | benign | docx | 996 |
| NapierOne | benign | ppt (OLE) | 996 |
| NapierOne | benign | xlsx | 995 |
| PowerPoint corpus: LC dot-gov | benign | ppt | 937 |
| PowerPoint corpus: Zenodo10K | benign | pptx family | 480 |
| PowerPoint corpus: MalwareBazaar | malicious | pptx family (pptx/pptm/ppam) | 125 |
| malwarebazaar_ooxml (prior mission) | malicious | docm | 98 |
| PowerPoint corpus: MalwareBazaar | malicious | ppt (OLE) | 172 |
| malwarebazaar_ooxml | malicious | docx | 27 |
| PowerPoint corpus: Dike | benign | pptx / ppt | 32 |
| PowerPoint corpus: LC | benign | pptx family | 24 |
| malwarebazaar_ooxml | malicious | xlsx / xlsm | 19 |
| Dike OLE (files/benign, files/malware) | labeled by directory | OLE docs | 100 + 1,871 |
| Contagio nested office zips | benign/malicious | xls/doc OLE | ~516 |

Uncertain samples (label from folder name ambiguous, unreadable containers,
OLE-ambiguous without corroboration) are kept in the inventory but excluded
from the high-confidence training corpus.

## 5. Phase 5 — Metadata-first collection status

- MalwareBazaar API facts from the earlier probes remain authoritative:
  `get_file_type` keyed by file_type (`ppt/pptx/pptm/ppam/pps` valid);
  `get_info` single-hash. Every download this mission was preceded by metadata
  verification.
- The MOD²SAD sweep (§3) is the hash-driven extension of this policy.

## 6. Phase 6–7 — Shared Office architecture (Approach B)

- **Shared feature set (reused):** `document_malware` schema v0.1.0 — container
  structure, OLE stream metrics (incl. `ole_current_user_stream_present`, macro
  streams, embedding storages), OOXML security parts (VBA project entries,
  ActiveX, embeddings, OLE objects, external relations, custom XML),
  blob/obfuscation token counts, DDE/XML markers + `document_type_code`
  (content-detected: doc/xls/ppt/other).
- **PowerPoint-specific features:** the specialist contracts (PPT 45, PPTX 62)
  remain the production PowerPoint-specific extractors; the shared model's
  generic sections cover the PowerPoint-relevant subset. Specialists and the
  shared candidate are compared on identical PowerPoint holdouts (§8).
- **Trainer:** `experiments/powerpoint_office_ml/train_office_shared.py` —
  streams every source (nothing extracted to disk, nothing executed), dedupes
  by SHA-256, drops label conflicts, stratifies the 70/15/15 split by
  (label, detected format), fixed candidates (LightGBM/XGBoost/Random Forest,
  class-weighted), validation-only selection, one held-out test read,
  threshold = validation-MCC maximization (same policy as the specialists).

## 8. Independent PowerPoint evaluation

**Shared candidate v0.1.0 (first cut):** overall test MCC 0.9869 / FPR 0.44% /
recall 0.9943, but the benign macro-pptm slice flagged **6/7 unique** - the
model keyed on macro-enabled OOXML structure itself. Disqualified from serving.

**Shared candidate v0.2.0 (benign pptm included as real benign training data):**
test MCC 0.9737 / FPR 0.0000 / recall 0.960; PowerPoint slices ppt 0.931 (n=29)
/ pptx-family 0.750 (n=20), both FPR 0.0; benign pptm 0/7 **in-sample**.

**Shared candidate v0.3.0 (current; retrained after MOD2SAD ppam recovery):**
single held-out test read, n=1,507 (malicious 365):

| Metric | Value |
|---|---|
| MCC | 0.9747 |
| Precision / Recall / F1 | 0.983 / 0.978 / 0.981 |
| FPR / FNR | 0.0053 / 0.0219 |
| ROC-AUC / PR-AUC | 0.9971 / 0.9944 |
| Confusion | TP 357, FN 8, FP 6, TN 1,136 |

PowerPoint-declared slices (resolved from corpus manifests, not the generic
"detection" bucket):

| Slice | n | malicious | Recall | FPR |
|---|---|---|---|---|
| ppt (OLE-declared) | 326 | 29 | **0.966** | **0.0067** |
| pptx family (declared, incl. ppam) | 269 | 37 | **0.865** | **0.0000** |

**Benign macro-pptm caveat (mandatory disclosure):** the 8 real benign pptm
samples (7 unique + LOC) are part of the shared model's training data, so its
benign-pptm measurement (1/7 flagged in-sample) is **not independent evidence**.

### Three-way comparison on PowerPoint (the honest scorecard, post-MOD2SAD)

| Capability | ppt recall | ppt FPR | pptx recall | pptx FPR | benign pptm FPR |
|---|---|---|---|---|---|
| PowerPoint-specialist (ppt) | 0.8846 (own test) | 0.0000 | - | - | - |
| PowerPoint-specialist (pptx) v0.5.0 | - | - | 0.9714 (own test) | 0.0125 | 1/7 **in-sample** |
| PowerPoint-specialist (pptx) v0.3.0 (prior) | - | - | 0.5556 (own test) | 0.0000 | 0/7 **out-of-sample** |
| Shared Office v0.3.0 | 0.966 (n=29) | 0.0067 | 0.865 (n=37) | 0.0000 | 1/7 **in-sample** |

The slices are small and the splits differ, so this is a preliminary
comparison, not proof of generalization.

### The v0.4.0 disqualification (recorded for the activation policy)

The first retrain after the MOD2SAD ppam harvest (`pptx_candidate v0.4.0`)
reached test MCC 0.9794 / FPR 0.0 / recall 0.9714 - but flagged **5/7 benign
macro-pptm out-of-sample**. The ppam lures are all macro-bearing, so the model
had learned macro-presence itself as a malicious signal. Per the activation
policy (FPR evidence first), v0.4.0 was **not integrated**. Retraining with the
6 unique benign macro-pptm public test assets in the benign class produced
`pptx_candidate v0.5.0` (benign pptm 1/7 flagged, in-sample, disclosed; test
FPR 0.0125 within the 2% budget).

## 9. Production integration (decision)

- **The PowerPoint routes serve the specialist pair:**
  `ppt_candidate v0.1.0` (active, full enforcement, test MCC 0.9310) and
  `pptx_candidate v0.5.0` (active, shadow/report-only; test MCC 0.9589, FPR
  0.0125, recall 0.9714). This is the *PowerPoint-specialized ML* capability.
  v0.3.0 remains registered for history; v0.4.0 is registered as a
  disqualified candidate.
- **`office_shared_candidate v0.3.0` is registered but inactive**
  (`status: evaluated_not_serving`), with its PowerPoint slice metrics and the
  in-sample benign-pptm caveat recorded in its sidecar provenance. It is the
  *PowerPoint-compatible shared Office ML* capability: validated as a working
  classifier over all Office formats, held out of serving until an independent
  benign macro-pptm population confirms the in-sample result.
- *PowerPoint static analysis* remains the always-on fallback
  (`verify_fallback.py` green; the legacy-ppt serving path did not change).
- Post-integration verification: serving verification 7/7 PASS, fallback OK,
  dedicated tests 39/39 (`test_office_shared.py` + `test_powerpoint_serving.py`
  + compatibility matrix), all updated to the v0.5.0 / shared-v0.3.0 state.
## 10. Limitations

1. MOD²SAD binaries are not distributed; recovery is hash-lookup-based and
   bounded by what MB still holds (the 2013-era MalDoc portion is documented
   unrecovered outside VT-style platforms).
2. PowerPoint slices remain the smallest strata; slice metrics carry wide
   uncertainty (ppt slice n=29 malicious in the shared test read).
3. The shared model's benign macro-pptm result is in-sample; independent
   benign pptm collection is the prerequisite for any serving promotion.
4. Contagio labels are folder-derived (medium confidence); contaminated-format
   folders were excluded from PowerPoint evaluation slices.
5. The shared model shares one family of MalwareBazaar sources across formats
   (docm/pptm from the same platform); family-level generalization is not
   proven by a shared-source split.

## 11. Deliverable summary

| Item | Value |
|---|---|
| Specialist PowerPoint models (serving) | `ppt_candidate v0.1.0` active (enforcement); `pptx_candidate v0.5.0` active/shadow (MCC 0.9589, FPR 0.0125, recall 0.9714) - `D:\MalGuard\models\` |
| Shared Office candidate (evaluated, inactive) | `office_shared_candidate v0.3.0` - artifact `experiments/powerpoint_office_ml/office_shared_candidate_v0.3.0.joblib`, sidecar + registry record |
| Feature extractors | Specialists: `malguard/ml/powerpoint_features.py` (PPT 45 / PPTX 62). Shared: `malguard/ml/document_malware_features.py` (89 incl. `document_type_code`) |
| Training samples (shared v0.3.0) | 9,953 (benign 7,568 / malicious 2,385 incl. 112 MOD2SAD ppam) |
| Independent test samples (shared) | 1,507 (365 malicious) |
| PowerPoint samples in corpus | benign ppt 943 / benign pptx 536 / malicious ppt 172 / malicious pptx-family 237 (of which 112 MOD2SAD-recovered) |
| PowerPoint slice metrics (shared v0.3.0) | ppt recall 0.966 FPR 0.0067 (n=29); pptx-family recall 0.865 FPR 0.0 (n=37) |
| MOD2SAD | 51,582 malicious + 2,053 benign hashes secured; 53,571 MB metadata lookups; 115 ppt-family candidates confirmed; 115/115 downloaded, SHA-256 verified, structurally validated (114 ppam + 1 ppt); 112 new pptx malicious rows after dedup |
| Production route invocation | `_predict_legacy_ppt` / `_predict_pptx_ooxml` - verified 7/7 by `verify_serving.py` |
| Static fallback | unchanged, `verify_fallback.py` OK |
| Tests | dedicated 39/39 (`test_office_shared.py` + `test_powerpoint_serving.py` + compat matrix) |
| Report | `docs/reports/MALGUARD_POWERPOINT_OFFICE_ML_DEVELOPMENT_REPORT.md` |

## 12. Post-report update: independent benign-macro validation (2026-11-17)

`docs/reports/MALGUARD_POWERPOINT_BENIGN_MACRO_VALIDATION_REPORT.md`:
independent benign macro-family holdout (17 files, source groups never seen
in training) showed `pptx_candidate v0.5.0` flags 15/17 (FPR 0.882) while the
new `pptx_candidate v0.6.0` flags 0/17 with independent malicious recall
0.830. v0.6.0 now holds the shadow slot; the shared candidate remains
inactive; full enforcement of the pptx branch is pending a ~300-file
independent benign macro corpus.

**Correction (2026-11-17, activation mission):** pptx_candidate v0.6.0 was
subsequently activated for Full Enforcement on powerpoint_ooxml (sidecar

eport_only flipped; threshold 0.995888 and artifact SHA unchanged) as a
graduation-release delivery decision; all statistical limitations above are
disclosed and remain future work. See
docs/reports/MALGUARD_POWERPOINT_PRODUCTION_ACTIVATION_REPORT.md.
