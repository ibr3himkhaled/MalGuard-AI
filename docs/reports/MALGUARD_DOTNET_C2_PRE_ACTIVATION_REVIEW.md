# MalGuard — .NET Candidate C2 Pre-Activation Review & Production Readiness Assessment

> **Status update (2026-11-15, after this review):** Candidate C2 **has since
> been activated** in production via the supported `activate_exact` mechanism,
> scoped to the managed .NET PE route (`pe`/`dotnet`) only, with the frozen
> threshold `0.05529586085077469` applied post-hoc from the integrity-verified
> sidecar. Blocker A was partially mitigated by the external managed-malware
> holdout evaluation (384 samples, recall 78.1%, CI 73.7–82.2%); Blocker B
> (AMD64) remains **preliminary** (57 samples, recall 67.3%, CI 52.9–79.7%) and
> is carried in the sidecar's evaluation provenance. The rest of this document
> is preserved as the accurate record of the state at its original review date.
> See `MALGUARD_DOTNET_C2_PRODUCTION_ACTIVATION_REPORT.md` and
> `experiments/dotnet_model_improvement_2026-11-14/candidate_c_activation/`.

**Date:** 2026-11-15 · **Type:** independent pre-activation audit (review only)
**Verdict: CONDITIONAL GO** — technically ready for production integration; activation requires a separate authorization plus explicit handling of Blocker A (no external managed-malware holdout) and Blocker B (AMD64 malicious coverage).
**No production change occurred in this mission:** nothing activated, registered, retrained, or committed; baseline remains `is_active=false`; Candidate C2 remains unregistered and unselectable by routing (proven, §8).

Evidence directory: `experiments/dotnet_model_improvement_2026-11-14/candidate_c_pre_activation_review/`
Scripts are reproducible and read-only with respect to all audited artifacts.

---

## 1. Executive summary

| Gate | Result |
|---|---|
| §3 Split reconciliation (71-row discrepancy) | **PASS** — resolved as a reporting error, not a data problem |
| §4 Artifact integrity & reproducibility | **PASS** — C2 artifact matches record hash; all immutable artifacts unchanged |
| §5 469-feature pipeline | **PASS** — deterministic, dimensionally exact, malformed-input-safe, train/inference parity proven |
| §6 Threshold & decision policy | **PASS** — threshold reproduced bit-exactly from validation-only data |
| §7 Evaluation evidence | **PASS** — locked test and both holdouts reproduced exactly |
| §8 Production routing | **PASS** — C2 provably invisible today; future sidecar isolates it to dotnet-subtype PEs |
| §9 Runtime safety | **PASS with notes** — 1.3 MB artifact, ~3.7 ms inference, ~710 ms extraction per DLL |
| §10 Security/supply chain | **PASS with notes** — joblib trust boundary documented |
| §11 Blockers A/B | A: blocking unless risk-accepted; B: blocking effectiveness claims, acceptable with disclosure |
| Final | **CONDITIONAL GO** |

## 2. Immutable inventory verification (`artifact_integrity.json`)

All eight immutable artifacts hash-verified unchanged, in both this mission and at mission end (`production_integrity.json`, gate PASS):

| artifact | SHA-256 (prefix) | state |
|---|---|---|
| `dotnet_candidate_v0.1.0.joblib` | `691e686b…` | unchanged, `is_active=false`, thr 0.5638518014236128 |
| `dotnet_candidate_v0.1.0.json` (sidecar) | `bb73805a…` | unchanged |
| Candidate A / A2 | `b55eeb60…` / `a89eef5b…` | unchanged |
| Candidate B1 / B2 | `6ad97d03…` / `b562d496…` | unchanged |
| Candidate C1 | `5fdace77…` | unchanged |
| **Candidate C2** | `6c1f6f39…7293` | matches `candidate_c2_record.json` exactly |

Production registry state (live discovery, read-only): 10 production models accepted in `models/`; active: `ember_elf_candidate v0.2.0`, `legacy_excel_macro_robust_candidate v0.3.0`, `legacy_word_macro_robust_candidate v0.3.0`, `pdf_malware_candidate v0.3.0`, `win32_candidate v0.3.0`, `win64_candidate v0.3.0`. The experimental directory accepts `dotnet_candidate v0.1.0` (inactive). 23 production model files hashed and untouched throughout.

C2 record: schema `dotnet_metadata_hybrid_v1`, schema_id `b8183b1021864992` (metadata sub-schema `dotnet_metadata_v1`, sub-schema ID `2fa0eee5d754d14f` — verified), 469 features, winner `lgbm_regularised` (600/63/0.05, min_child 100, ff 0.9, bag 0.8/1, λ 5.0), seed 20261114, thr **0.05529586085077469**, val AUC 0.9907.

## 3. Gate 1 — the 71-row split discrepancy (`split_reconciliation.json`) — RESOLVED

Independent re-parse of `split_manifest_c.jsonl`:

| Category | Manifest count | Recomputed count | Difference | Explanation |
|---|---:|---:|---:|---|
| Train | 5,361 (4,946 b + 415 m) | 5,361 | 0 | |
| Validation | 2,025 (1,874 + 151) | 2,025 | 0 | |
| Locked test | 2,380 (2,191 + 189) | 2,380 | 0 | |
| Fresh holdout | 193 benign | 193 | 0 | |
| Excluded / unassigned | 0 | 0 | 0 | every row carries a valid split |
| **Total unique samples** | **9,959** | **9,959** | **0** | |

The manifest physically contains **9,959 rows**, not 10,030. Verification: 9,959 unique SHA-256s, 9,959 unique paths, 9,959 unique row indices 0–9,958, zero unassigned, feature matrices `X_pe`/`X_meta` both 9,959 rows.

**Root cause:** the Candidate C report's "10,030 rows" is a **stale figure from the first-pass dataset build**, which contained 8,408 + 816 + **806** Source B rows (the pass with the satellite-resource culture-directory collision). After the collision fix, Source B contributed **735** accepted assemblies: 806 − 735 = **71**. The rebuilt, collision-free dataset reconciles exactly with its inputs (8,408 previous + 816 Source A + 735 Source B = 9,959). All reported split counts, training matrices and evaluation results came from the 9,959-row build; the stale total appeared only in the report's §13 prose.

Integrity assertions all pass: no Source-B package group spans multiple splits; no fresh-holdout group key appears in train/val/test; no previous-corpus row sits in the fresh holdout.

**Verdict: data-integrity gate PASS.** The manifest was not modified. *Proposed correction (not applied, per preservation rules): the Candidate C report §13 opening phrase should read "9,959 rows" — everything else in that section already states the correct per-split counts.*

## 4. Artifact integrity & reproducibility (`artifact_integrity.json`)

- C2 loads with the repository's own `LightGBMModel` wrapper in the production venv with **no environment change**; inner `LGBMClassifier` exposes `n_features_ = 469`, 469 feature names (`Column_0…Column_468`, generic — names live in the record/schema), `classes_ = [0, 1]`, `predict_proba` available.
- Training metadata complete (grid, params, seed, threshold source, dataset description); the artifact under review is bit-identical to the artifact evaluated in the Candidate C mission (record hash = disk hash).
- Serialization compatibility: same joblib/LightGBM/sklearn stack (`lightgbm 4.7.0, sklearn 1.9.0, numpy 2.4.6, joblib 1.5.3, pefile 2024.8.26, dnfile 0.18.0`); nothing retrained or re-dumped.
- Limitation noted: the LightGBM wrapper stores generic column names, so feature-name validation at serve time relies on the sidecar's `feature_names` (the production registration contract already requires this list).

## 5. Feature pipeline audit (`feature_pipeline_audit.json`)

Using benign fixtures only (a reserved-holdout NuGet DLL and a previous-corpus benign managed EXE):

1. **Determinism:** byte-identical repeat extractions for both fixtures (DLL and EXE).
2. **Dimensionality:** 373 PE (`PE_SCHEMA`, verified) + 96 metadata = **469**; the model predicts on the assembled vector.
3. **Schema IDs:** metadata `dotnet_metadata_v1` id `2fa0eee5d754d14f` matches the record's declared sub-schema.
4. **Malformed inputs fail safe** (7 synthetic cases: empty, 4 KiB zeros, text, `MZ`, truncated header, bogus PE offset, truncated PE body): extraction never raises, always returns the documented 96-zero missing vector with `ok=False` diagnostics.
5. **Native PE handling:** a real native DLL (no CLR directory) maps to the missing metadata vector — it is never treated as a managed assembly.
6. **Numeric hygiene:** all fixture vectors finite; no NaN/inf (`_LOG_CAP` bounds log inputs).
7. **Train/inference parity:** one Source-B training row re-extracted from disk bytes and compared to the frozen matrix row — **max abs diff 0.0**.
8. **Static-only:** no `subprocess`/`os.system`/`Popen`/`ctypes`/`CreateProcess` in the extractor; nothing is executed.

## 6. Threshold & decision-policy audit (`threshold_audit.json`)

- Recorded threshold **0.05529586085077469**; independent re-run of the tie-safe unique-threshold youden-J on the C validation fold reproduces it **bit-exactly**.
- Selection used **only** the candidate-C validation fold (2,025 rows; 151 malicious); locked test and both external holdouts were not used — confirmed by procedure inspection and by the fact that the reproduced threshold derives solely from validation scores.
- Class mapping: positive class 1 = malicious; decision rule `P(malicious) ≥ t`; equality belongs to the positive side; flagging is monotone non-decreasing in score. Validation flag rates at the operating point: benign 0.75 %, malicious 91.4 %.
- Behavior at t·0.999/t/t·1.001 verified; the mass exactly at the threshold is 0.05 % of validation rows.
- Wrapper error handling: `predict_proba` delegates to LGBMClassifier; load/inference errors raise and are converted by the service into failed ML steps, never verdicts (§8).

## 7. Independent evaluation reproduction (`evaluation_reproduction.json`, `holdout_confidence_intervals.json`)

Recomputed from the frozen matrices + frozen artifact + recorded threshold (no retraining):

| metric (locked test, n=2,380, 189 malicious) | recomputed | frozen evidence | match |
|---|---:|---:|---|
| confusion (tn/fp/fn/tp) | 2153/38/15/174 | same | ✔ |
| FPR | 0.01734367868… | 0.01734367868… | ✔ exact |
| FNR | 0.07936507936… | 0.07936507936… | ✔ exact |
| MCC | 0.8573977133515 | 0.8573977133515 | ✔ exact |
| ROC-AUC | 0.9862569095795933 | 0.9862569095795933 | ✔ exact |
| Brier | 0.01044585306740347 | same | ✔ |
| ECE (15-bin) | 0.00846690535 | 0.00846690535 | ✔ |

*Reporting note:* the Candidate C report quoted "ECE 0.010"; the frozen evidence records `ece_15bin = 0.00847` — a two-decimal rounding in prose, not an evidence discrepancy.

**Holdouts re-scored independently from disk bytes** (fresh extraction of all 313 files; vectors verified finite):

| holdout | n | FP | max score | frozen evidence | match |
|---|---:|---:|---:|---|---|
| reserved NuGet (120) | 120 | **0** | 0.00977 | 0/120 | ✔ |
| fresh benign (193) | 193 | **0** | 0.03395 | 0/193 | ✔ |

Both holdout maxima sit far below the 0.0553 threshold — the external benign behavior is not a threshold artifact.

**Statistical uncertainty (exact binomial, Clopper–Pearson):**
- reserved 0/120 → 95 % one-sided upper bound on true FPR ≈ **2.47 %**;
- fresh 0/193 → ≈ **1.54 %**.
Zero observed false positives does **not** mean zero true FPR; with these sample sizes, FPRs up to ~1.5–2.5 % remain compatible with the data at 95 % confidence. The two holdouts are **not pooled** (different sampling frames and populations).

**Preserved limitations (unchanged):** no external managed-malware holdout; weak malicious labels (755 samples, tag provenance, no AV/family metadata); AMD64 malicious n=4 total; the C locked test includes 2,174 previous-corpus rows and is not pristine; historical challenge figures are recorded evidence (the corrupted `recon_split.npz` reconstruction was discarded, fingerprint mismatch documented in the Candidate C report §24); family-level leakage risk on the malicious side is disclosed. **No claim is made about detection of unseen malware families.**

## 8. Production integration & routing (`production_routing_assessment.json`)

Live (read-only) simulation of the exact production routing path:

- The router, given a managed-DLL PE request, **names `dotnet_candidate v0.1.0`** (the only model validated for the `dotnet` subtype) — but `predict_pe` then raises `ExperimentalCandidateInactive` because the sidecar's `is_active=false`; ML abstains and static analysis stands. This is today's behavior and is unchanged.
- **Candidate C2 cannot be selected, ever, in its current state**: it has no `<name>_v<version>.json` sidecar (`candidate_c2_record.json` fails the sidecar-name rule) and lives in a subdirectory of `experiments/` that discovery does not scan (top-level glob). Two independent structural barriers.
- **Universal fallback for PE is impossible**: the universal contract no longer declares `pe` compatibility, and PE routing is subtype-gated everywhere (`PESubtypeNotValidated` refusals; documented in `inference.py`). A future C2 sidecar would declare `target_analyzer=pe` + `supported_pe_subtypes=[dotnet]`, which cannot cover any other format.

Proposed routing decision table (documentation only — nothing implemented):

| input | today | future state (if C2 separately authorized & registered) |
|---|---|---|
| managed .NET PE (CLR present, I386/AMD64) | ML abstains (`dotnet_candidate` inactive) | **C2 v0.1.0** (declares `dotnet` subtype, 469-feature contract) |
| native PE, machine I386 | `win32_candidate v0.3.0` | unchanged |
| native PE, machine AMD64 | `win64_candidate v0.3.0` | unchanged |
| unrecognised machine code / truncated PE | INCONCLUSIVE_SUBTYPE → abstain | unchanged |
| PDF/Office/ELF/APK/SCRIPT | their own candidates | unchanged (C2 cannot cover these formats) |
| universal fallback for PE | none | none |

Failure behavior (fail-safe by construction): CLR detection failure → UNKNOWN subtype → abstention with reasons; metadata parse failure → documented missing vector with `ok=False` (used identically in training); model unavailable → `ModelNotFound`/exception → failed ML step recorded, **never** a verdict; no code path converts an abstention into a probability (`may_predict` false for every non-PREDICT outcome; double `is_active` gate in `_score_with`).

## 9. Runtime & operational safety (`runtime_safety_assessment.json`)

Benign-fixture measurements, isolated, nothing executed:

- model load: **1.29 MB** artifact, ~1 s cold load; inference **≈ 3.7 ms mean** (17.9 ms max) per vector;
- full extraction+vector assembly: **≈ 710 ms mean, 1.08 s max** per DLL (~0.5–0.7 MB fixtures) — the dominant cost and the main operational note (dnfile metadata-table parsing); acceptable for a scanner that already runs static analysis, but worth caching per file hash;
- pipeline peak traced memory ≈ **58 MB**; repeated inference bit-stable (20×);
- 200 MB padded benign input: 28.5 s, finite vector, no failure — safe, slow; recommend a size guard or per-file timeout at integration time;
- malformed inputs (empty, 64 KiB random): safe missing-vector path;
- dependencies match the production venv exactly; no environment change required.

## 10. Security & supply-chain review (`security_review.json`)

- Storage: artifact + record under `experiments/…/candidate_c2/`, NTFS ACLs inherited; the production registry enforces hash-bound sidecars (`provenance.artifact_sha256` vs disk, `discovery.sidecar_violations` → HASH_MISMATCH/UNBOUND_ARTIFACT); an experimental candidate gains this binding only at registration. **Recommendation:** verify `provenance.artifact_sha256` at load time before first serve.
- Deserialization trust boundary: joblib/pickle of the repo's own wrapper class; anyone who can write the artifact can change behavior — mitigated by hash binding, but note `verify_digests=False` in the per-request hot path (documented, deliberate).
- Extraction operates purely on in-memory bytes; no temp files; no subprocess; malformed inputs fail safe.
- Feature vector composition (structural counts/ratios only — no strings, hashes, paths, contents) means the inference path exposes no sensitive file content; extractor diagnostics do not embed paths or contents.
- Artifact-tamper detection: record hash vs disk hash re-verified at the end of this mission (`unmodified: true`).
- No credentials, keys, secrets or unrelated user data were accessed; no new services or dependencies introduced.

## 11. Explicit deployment blockers

**Blocker A — external malicious generalization: Blocking production activation, unless explicitly risk-accepted.**
Evidence available: in-corpus locked-test FNR 7.94 % (189 malicious), validation AUC 0.9907, weak-label corpus of 755 samples with no family metadata. Evidence **not** available: any independently acquired managed-.NET malware holdout (Source C does not exist; MalwareBazaar 401 without an authorized key — never bypassed). The recorded EMBER/challenge figures are historical audit evidence, not a new external holdout, and are not treated as one.
→ Sufficient for **experimental use and controlled internal testing**; **not** sufficient alone for production activation without either (a) a newly acquired and evaluated external managed-malware holdout, or (b) a signed risk acceptance acknowledging the malicious side is in-corpus evidence only.

**Blocker B — AMD64 malicious coverage: blocking any AMD64 detection-effectiveness claim; acceptable with documented restrictions.**
Exact counts: **4 malicious AMD64 rows in the entire 9,959-row corpus (3 train, 1 test)** vs 751 I386; 328 benign AMD64 rows in-corpus; locked-test AMD64 slice n=89 benign, C2 FPR 0/89. Four samples support no FNR estimate; 0/89 benign false positives say nothing about detection effectiveness. C2 would only ever answer dotnet-subtype PEs, so Win32/Win64 native coverage is unaffected; any activation must carry the disclosure that AMD64 malicious detection is unmeasured.

## 12. Candidate comparison & final recommendation

Compatible populations only — the Candidate C locked test (identical for all six models) and the two benign holdouts:

| model | locked-test FPR / FNR / MCC / AUC | reserved 120 | fresh 193 |
|---|---|---|---|
| baseline v0.1.0 | 48.97 % / 4.23 % / 0.2534 / 0.9427 | 0 | 1 |
| Candidate A | 3.47 % / 6.35 % / 0.7911 / 0.9797 | 0 | 0 |
| Candidate B1 | 6.39 % / 7.41 % / 0.6878 / 0.9678 | 25 | 25 |
| Candidate B2 | 5.93 % / 8.47 % / 0.6944 / 0.9827 | 63 | 73 |
| Candidate C1 | 6.94 % / 6.35 % / 0.6793 / 0.9704 | 0 | 4 |
| **Candidate C2** | **1.73 % / 7.94 % / 0.8574 / 0.9863** | **0** | **0** |

C2 dominates on the benign-generalization dimension at equal-or-better in-corpus discrimination. Its FNR (7.94 %) is mid-pack — the trade-off for the lowest FPR — and its malicious-side evidence is exactly as strong/weak as the other candidates' (same corpus, same labels, same disclosed leakage risk). Mission-B-era EMBER/challenge figures are not comparable across candidates and are cited only as recorded history.

**Final recommendation: CONDITIONAL GO.**

- Technical compatibility: ready (artifact, contract, threshold, extraction, routing isolation, runtime, security all verified).
- Benign-file generalization: strong (0/120, 0/193, exact reproduction, tight-but-honest CIs).
- Malicious detection generalization: unverified externally (Blocker A).
- Operational safety: ready with notes (extraction latency; large-file guard recommended).

Separation from a plain GO is evidence, not engineering: resolve Blocker A (new external malicious holdout **or** signed risk acceptance + shadow-mode monitoring) and carry the Blocker B disclosure; then a separately authorized activation with a hash-bound sidecar would be defensible.

**Final principle honored: this review establishes whether Candidate C2 is ready for production — it did not make it production. No deployment action was taken.**

## 13. Deliverables index

`candidate_c_pre_activation_review/`: `reconcile_split.py` + `split_reconciliation.json` · `verify_artifacts.py` + `artifact_integrity.json` · `audit_feature_pipeline.py` + `feature_pipeline_audit.json` · `audit_threshold_evaluation.py` + `threshold_audit.json` / `evaluation_reproduction.json` / `holdout_confidence_intervals.json` · `audit_production_routing.py` + `production_routing_assessment.json` · `audit_runtime_security.py` + `runtime_safety_assessment.json` / `security_review.json` · `finalize_review.py` + `readiness_decision.json` / `production_integrity.json`.

All results above trace to these files; newly reproduced results are labeled as such, historical figures are labeled as recorded. End-of-mission integrity: all immutable artifacts hash-verified unchanged, baseline `is_active=false`, C2 unregistered, Git status 411 entries (pre-existing preserved), nothing committed or pushed.
