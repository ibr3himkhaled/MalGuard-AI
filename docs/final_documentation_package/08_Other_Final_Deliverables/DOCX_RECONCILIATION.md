# DOCX Reconciliation — `MalGuard_TM471B_PartB_Final_Reviewed.docx`

**Mission:** P5 release engineering · **Date:** 2026-11-17 · **Status: corrections list delivered; target file NOT modified**

## 1. Provenance

| Item | Value |
|---|---|
| Reconciliation target | `I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Reviewed.docx` (mission-named only) |
| Snapshot | `experiments/final_release_demo/docx_snapshot/MalGuard_TM471B_PartB_Final_Reviewed.docx` |
| Snapshot SHA-256 | `8bdfb74617ea06acbb6681277fc27c4f7191be03bc13385c7fb09706b4d6f5a2` |
| Structure | 438 paragraphs, 19 tables; text extracted to `docx_snapshot/target_text_extracted.txt` (651 lines, line numbers below refer to it) |
| Tooling | `docx_snapshot.py` (read-only on `I:`; python-docx used only on the snapshot copy) |
| Original file state | **Unmodified.** No byte of the `I:` target was written. |

A newer `MalGuard_TM471B_PartB_Final_Updated.docx` also exists on `I:`; per mission scope it was **not** read, snapshotted, or touched.

## 2. Decision: documented corrections list, not in-place edits

**Decision: deliver this corrections list; do not rewrite the `I:` document programmatically.**

Rationale:

1. **Format-preservation risk.** The document uses the university template with TOC fields, 19 tables (some with merged cells), and non-ASCII glyph characters (Wingdings-style checkmarks in Tables 16–18 render as private-use characters in extraction). A python-docx round-trip rewrites the XML body and can damage exactly these elements; the established workflow on this document used one-off COM scripts (`export_final_com.py`, `verify_final.py`), never a programmatic rewrite of the master.
2. **Review ownership.** The document is the supervisor's reviewed deliverable. Every correction below changes an ML-status claim; the supervisor must approve each wording. A corrections list keeps that review explicit and auditable against the snapshot.
3. **Collision risk.** A newer `_Final_Updated.docx` on `I:` indicates active editing outside this mission; mutating the mission-named target in place could clobber or fork work.
4. **P5 scope.** P5 is release engineering: evidence and reconciliation, not content re-authoring. The corrections list is the safe, complete deliverable.

If the supervisor later approves the edits, each item below is small and self-contained (one sentence or one table row) and can be applied manually or via a scripted pass **on a fresh copy**, verified against this list and the snapshot SHA.

## 3. Verified-correct content (no action)

- **Dynamic/sandbox/behavioral mentions** (8 "behavioral", 27 "dynamic", 19 "sandbox"): all are literature review (Chapter 2, including the Cuckoo/CAPE comparison tables) or explicit out-of-scope statements — L144 ("Explicitly Out of Scope: Dynamic analysis (sandbox execution)…"), L166–168, L372. **No claim that MalGuard performs behavioral analysis exists.** Correct as written.
- **"never executed" safety statements**: L372 ("Uploaded samples are never executed, rendered, or converted to executable form") plus ArchiveBudget limits (50 MB, 10,000 entries, 500 MB uncompressed) — matches production design.
- **Risk-engine weights**: L335 and Table 16 ("VBA (+12); network indicators x4 (cap 20); embedded objects x3 (cap 15)") — match the risk engine.
- **PowerShell threshold value**: `0.4617879934803036` (L333, L391, L396, Tables 16/18) — matches the sidecar threshold 0.4618 exactly.
- **Table 17 SHA-256 spot-check** (recomputed against production artifacts): Win32 `2b7faaf7…` ✓, Win64 `8d9e49f0…` ✓, ELF `a6005b2f…` ✓, Universal `a763c06f…` ✓ (artifact exists, model inactive — see stale-claims row), PowerShell `c3626088…` ✓. Feature counts 373 / 2,568 / 619 / 4,556 and thresholds 0.4174 / 0.468 / 0.4366 / 0.25 / 0.4618 all match production sidecars.
- **Format extension lists** in Tables 1/16 — correct.
- **"Eleven file formats"** (L8, L379, Tables 16/18): internally consistent — 10 families with PE counted twice (Win32/Win64 rows), matching Table 1's structure. No correction needed.
- **PDF/OOXML legacy-vs-static phrasing for docx/xlsx**: the "static analysis only" claims for `.docx/.docm/.xlsx/.xlsm` are **correct today** (P4 decision (a)) — but see §4.9: the *framing reason* is stale.
- **Dataset tables** (Tables 13–15): source/license/status statements consistent with the dataset reports.
- **Historical training metrics** (L333: Win64 ROC-AUC 0.99861 / F1 0.98504; APK precision 0.938 / recall 0.910 / F1 0.924 / ROC-AUC 0.97755): per-model historical training-era figures, not contradicted by the serving state; out of P5 scope to re-derive. Retain.

## 4. Stale claims requiring correction

Every item quotes the current text (line number in `target_text_extracted.txt`) and gives proposed replacement wording. The unifying cause: **the document was drafted when five models (Win32, Win64, ELF, Universal, APK) were integrated and everything else was inactive; since then word/excel/ppt, pptx v0.6.0, dotnet, and PowerShell were activated, PDF moved to a dedicated model, and Universal was retired to inactive.**

### 4.1 Abstract — L8

Current: *"Five experimental AI models (Win32, Win64, ELF, Universal, APK) are integrated through a compatibility-gated inference service; AI verdicts are produced only for PE, PDF, ELF, and APK, while OOXML documents receive static analysis only because no OOXML model is trained. The PowerShell SCRIPT AI model remains inactive per safety policy."*

Three stale claims in one sentence. Proposed replacement:

> *"Eleven serving models cover native PE (Win32/Win64), managed .NET assemblies, ELF, APK, PDF, legacy Office (.doc/.xls/.ppt), PowerPoint OOXML (.pptx/.pptm), and PowerShell scripts through a compatibility-gated inference service with strict activation gates. Word/Excel OOXML (.docx/.docm/.xlsx/.xlsm) receive static analysis only — a documented coverage decision (P4). All models remain experimental."*

### 4.2 Objective 3 — L139

Current: *"Integrate five experimental AI models (Win32, Win64, ELF, Universal, APK)… AI inference covers PE, PDF, ELF, and APK; OOXML documents receive static analysis only, as no OOXML model is trained."*

Proposed: name the actual serving inventory (per `docs/reports/MALGUARD_FINAL_ROUTE_INVENTORY.md`): Win32, Win64, dotnet, word, excel, ppt, pptx, elf, pdf, APK (service), PowerShell (service); AI verdicts cover those targets; **docx/docm/xlsx/xlsm are static-only by decision (a), not because no model could exist**.

### 4.3 Out-of-scope note — L144

Current: *"…The PowerShell SCRIPT AI model remains inactive per safety policy; all other script languages receive…"*

Proposed: *"…The PowerShell script model (v0.1.0, experimental) is the only script language with AI inference, activated through the documented safety-gate process; all other script languages receive static analysis only."*

### 4.4 Dataset intro — L271

Current: *"datasets used for training and evaluation of the five active AI models."*

Proposed: *"…of the active serving models."* (counting prose, not a list — low risk).

### 4.5 Dataset gaps — L273

Current: *"These gaps prevent training readiness for docm, xlsm, pptx (malicious), and pptm formats."*

Reconciliation (careful handling): the MalwareBazaar scarcity statement (L359/L361) remains historically true, but "prevent training readiness" is no longer accurate for pptx/pptm — `pptx_candidate v0.6.0` was trained on the expanded curated corpus and independently validated (see §5.1). Proposed: *"…MalwareBazaar-only coverage remains far below the 700-sample target; the PowerPoint OOXML model (v0.6.0) was trained on the expanded curated corpus and carries independent holdout evidence (§5.1), while macro-enabled Word/Excel model training remains blocked by the benign-corpus gap."*

### 4.6 Integration section — L331, L333

L331: *"All five experimental models have been successfully integrated…"* → update count/inventory.
L333: *"The PowerShell SCRIPT model remains inactive with is_active=false, experimental=true, threshold=0.4617879934803036 as required by safety policy. No inference is ever executed for the PowerShell model, and no OOXML-trained model exists in the registry, so OOXML files are routed to static analysis only."* → both halves stale. Proposed: *"The PowerShell script model (v0.1.0, experimental=true, threshold=0.4617879934803036) was activated through the documented gate process (P3) and serves PowerShell-eligible scripts only; other script languages are withheld with a stated reason. OOXML: the dedicated PowerPoint model (pptx v0.6.0) scores .pptx/.pptm packages, while Word/Excel OOXML are withheld by the PresentationML gate (decision (a))."* The retained metrics sentence (Win64/APK figures) is untouched.

### 4.7 Safety chapter — L391, L396

L391: *"All AI models default to inactive (experimental=true, is_active=false). Activation requires explicit configuration change with full audit trail. The PowerShell SCRIPT model is hardcoded inactive with a documented safety rationale."* → The activation-gate *mechanism* description is correct; the state claims are not. Proposed: *"All models ship experimental-by-default; every activation (word, excel, ppt, pptx v0.6.0, dotnet, elf, pdf, PowerShell) went through explicit configuration changes with audit trail and verification runs."*

L396: *"The PowerShell SCRIPT AI model (script_candidate v0.1.0) is hardcoded to is_active=false… The inference service explicitly gates this model--no inference path exists for the PowerShell model."* → Proposed: *"The PowerShell script AI model (v0.1.0) is experimental and activated through the safety-gate process; inference is language-gated (PowerShell-eligible content only) and every script verdict carries the experimental disclaimer. JavaScript, Python, Batch, and VBScript content is withheld with the detected language named."*

### 4.8 Table 1 (format/AI-status table, ~L442–452)

| Row | Current | Required correction |
|---|---|---|
| PDF | Static + AI (Universal v1.0) | **Static + AI (pdf v0.3.0)** — Universal v1.0 is inactive; PDF is served by the dedicated `pdf_candidate v0.3.0` (threshold 0.03) |
| OOXML | Static Only / No Connected AI Model | Split: **.pptx/.pptm → Static + AI (pptx v0.6.0)**; .docx/.docm/.xlsx/.xlsm → Static Only (decision (a)) |
| Legacy Office (.doc/.xls/.ppt) | Static Only / No AI Model | **Static + AI**: .doc → word v0.3.0; .xls → excel v0.3.0; .ppt → ppt v0.1.0 |
| Scripts | Static + AI (PowerShell v0.1.0) / PowerShell AI Inactive | Row is self-contradictory; status should read **Active (Experimental)** |

### 4.9 Table 16 (capability/status table, ~L612+)

| Row | Current | Required correction |
|---|---|---|
| PDF Analysis | "40 features; PyMuPDF; **Universal model**" | Serving model is **pdf_candidate v0.3.0** (231-feature EMBER2024 contract, schema `d0382dd831d6348a`). The "40 features" figure is the analyzer's runtime feature count — supervisor to confirm which count is intended (analyzer-level 40 vs model-contract 231) |
| OOXML Analysis | "…static analysis only (no AI model)" | True only for Word/Excel OOXML; **pptx/pptm scored by pptx v0.6.0** |
| Script Analysis | "…PS AI inactive; static only for others" | PowerShell AI **active (experimental)**; others static-only (correct half) |
| AI Inference (5 models) / "no AI model connected for OOXML" | Count + scope stale | Inventory per §5; pptx/pptm served |
| PowerShell AI Gate | "Inactive; Hardcoded inactive" | **Active (experimental)** via the documented gate process |

### 4.10 Table 17 (model inventory, ~L632+)

- **Missing models (add rows):** `word_candidate v0.3.0` (.doc, thr 0.9131), `excel_candidate v0.3.0` (.xls, thr 0.0053), `ppt_candidate v0.1.0` (.ppt family, thr 0.9410), `pptx_candidate v0.6.0` (.pptx/.pptm, thr 0.9959, 62 features), `dotnet_candidate v0.1.0` (managed .NET, thr 0.0553, hybrid 373 PE + 96 metadata features). SHAs available in the P5 freeze manifest.
- **Universal v1.0 row**: "Target PE/PDF … Active Yes" → Universal (xgboost/random_forest/lightgbm v1.0) is **inactive** in production and serves no traffic; PDF is served by pdf v0.3.0. Either mark inactive or replace the row with the PDF dedicated model.
- **APK row SHA**: `ee9cd1f4…` was the **original pre-parity-fix** artifact; adding `feature_names` to the Booster changed it to `fef1fe35…` (active) with the original hash recorded in the sidecar (`APK_V030_REAL_WORLD_EVALUATION.md` §149). Proposed: list the active artifact SHA `fef1fe358f01d2a1…` (sidecar `010107af…`) with a provenance note; the preserved original lives at `experiments/apk_candidate/v030/`.
- **PowerShell row**: SHA `c3626088…` and threshold verified correct; change **Active: No → Yes (Experimental)**.

### 4.11 Table 18 (objectives assessment, ~L640+)

- **AI Integration row**: "5 models active (Win32, Win64, ELF, Universal, APK)" → replace with the actual active inventory (§5); Universal inactive.
- **PowerShell AI Gate row**: "Strictly inactive per safety policy; is_active=false; never invoked" → the policy changed in P3: activated through the gate process with documented rationale; the *mechanism* ("explicit configuration change with audit trail") stays as the achieved evidence.

## 5. Missing claims that must be added (absent entirely from the document)

1. **pptx v0.6.0 story** (0 mentions of v0.6.0, 0/17, 18.4%, 0.830, Full Enforcement): dedicated PowerPoint OOXML model, threshold 0.9959, 62 features; independent benign macro-enabled holdout **0/17 false positives** (95% CI upper bound ≈ **18.4%**); independent malicious recall **0.830**; **Full Enforcement is a documented graduation-deadline delivery decision, not proof of <1% FPR** — a larger independent corpus is the recorded follow-up (`MALGUARD_POWERPOINT_PRODUCTION_ACTIVATION_REPORT.md`, `MALGUARD_POWERPOINT_BENIGN_MACRO_VALIDATION_REPORT.md`).
2. **Managed .NET route** (0 mentions of "dotnet"/".NET" as a model): `dotnet_candidate v0.1.0`, subtype-gated (CLR header), hybrid 373 PE + 96 CLR-metadata features, threshold 0.0553, P1 routing fix (`MALGUARD_PE_DOTNET_ROUTING_FIX` report).
3. **Legacy Office activations**: word/excel/ppt models (P1–P2 era) — currently the document says no legacy model exists.
4. **P4 decision (a) as a decision**: docx/xlsx static-only is a **documented coverage decision** with option (b) recorded as post-defense work — not merely "no model exists".
5. **PDF dedicated model**: the PDF pipeline moved from Universal to `pdf_candidate v0.3.0` (`MALGUARD_DEDICATED_PDF_PIPELINE_AND_MODEL_ENHANCEMENT_REPORT.md`).

## 6. Claims that must NOT be added (guardrails)

- No ML claim for **DOCX/DOCM/XLSX/XLSM** (static-only, decision (a)).
- No **behavioral / dynamic / sandbox / template-validation** capability claim (out of scope by design; templates unsupported).
- No claim that **inactive models** (office_shared v0.2.0/v0.3.0, ember_elf, Universal, historical pptx) serve production traffic.
- pptx v0.6.0 must be presented with its honest statistics; **Full Enforcement must not be worded as proven <1% false-positive rate**.
- APK and PowerShell models must carry the **experimental** label wherever mentioned.

## 7. Application guardrails (for whoever applies the edits)

1. Work on a **fresh copy** of the document; keep the original until the supervisor signs off.
2. Preserve the university template, TOC fields, table merges, and the glyph checkmarks — apply sentence/row-level text replacements only; a scripted pass must verify paragraph/table counts (438/19) and the non-ASCII glyph inventory before saving.
3. Re-export any PDF via the established COM workflow (`export_final_com.py` pattern), not via a converter.
4. Do not touch `MalGuard_TM471B_PartB_Final_Updated.docx` or any other file on `I:`.
5. After applying, re-run the stale-claim scan (`Select-String` patterns in §4) to confirm zero remaining matches, and record the new file SHA-256 next to this list.
