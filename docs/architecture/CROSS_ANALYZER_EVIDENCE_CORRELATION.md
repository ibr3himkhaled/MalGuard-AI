# Cross-analyzer evidence correlation audit

**Date:** 2026-10-21
**Scope:** verified answer to "when several evidence sources point at the same
file property, does the risk layer count that property more than once?" Every
statement below was verified against the live implementation; behavior was
queried with `RiskEngine.compute` on synthetic feature dicts, not inferred
from weights.

---

## 1. Aggregation mechanics (verified invariants)

* **One analysis, one analyzer, one features dict, one risk-engine call.**
  The worker resolves exactly one analyzer per job by file type
  (`malguard/execution/worker.py:62-63`), the executor scores that single
  dict once (`malguard/execution/executor.py:231`, `_score` at 355-358), and
  `AnalyzerRouter` holds one analyzer per type with no fallback chain
  (`malguard/core/analyzer_router.py:24-36`). There is no code path where two
  analyzers' outputs merge into one analysis before scoring.
* **Each factor name can be emitted at most once per call.** Every indicator
  in `RiskEngine._collect_factors` is guarded by a single condition block, so
  a breakdown cannot contain the same `factor_name` twice from one call
  (pinned below).
* **The database backstops the agreement.** `uq_risk_findings_factor`
  (`analysis_id`, `factor_name`, `malguard/db/models/risk_assessment.py:88`)
  would reject a duplicate; `test_the_constraint_agrees_with_the_engine`
  (`tests/integration/test_result_detail_honesty.py:206`) already pins that
  the constraint set matches the engine's factor vocabulary.
* **Re-analysis replaces findings, never accumulates them.** `_upsert_risk`
  deletes all finding rows for the analysis before re-inserting the new
  breakdown (`malguard/api/analysis_store.py:851`); pinned below.
* **The ML path cannot stack.** The model contributes exactly one
  `Model prediction (malicious)` factor, capped by `ML_SIGNAL_MAX_WEIGHT`,
  at fixed MEDIUM severity, and can never reduce a score — including the
  removed pre-M6 1.5× multiplier, which *was* a genuine double-count and
  was eliminated (M6 rule 5).

## 2. Verified correlation windows (static-indicator overlap)

Three paths exist where **one underlying token or byte pattern is credited by
two independent factor names**. All measured with the live engine:

| Shared evidence (one script token) | Factor A | Factor B | Measured total |
| --- | --- | --- | --- |
| one `iex` / `Invoke-Expression` occurrence | Dangerous Cmdlets (+3.0 via `DANGEROUS_POWERSHELL_CMDLETS`) | Invoke-Expression (IEX) (+20.0, CRITICAL) | **23.0** |
| one base64 run (50+ chars) | Encoded Payload (+15.0) | Obfuscation Indicators (+0.8 at score 1/13) | **~15.8** |
| `DownloadFile` / `DownloadString` / `WebClient` in a `.ps1` | Dangerous Cmdlets (matched as cmdlets) | Network Indicators (matched by `NETWORK_PATTERNS`) | +6.0..18.0 and +4.0..20.0 |

Sources: `DANGEROUS_POWERSHELL_CMDLETS` contains both `invoke-expression`
and `iex` plus `downloadfile`/`downloadstring`
(`malguard/analyzers/script/features.py:12-31`), while
`NETWORK_PATTERNS` separately matches the same download verbs and any IP/URL
(`features.py:74-84`); `has_iex` is matched independently
(`features.py:229-231`). The engine then scores `dangerous_cmdlet_count`,
`has_iex`, `num_network_indicators`, `obfuscation_score` and
`has_encoded_payload` as separate indicators.

**Direction of error: conservative.** Every overlap inflates the risk score
for a file that genuinely carries the evidence; none can ever understates
risk or produce a false-clean verdict. The total stays inside the 0-100 cap,
and single-token overlap (23.0) lands below the MEDIUM threshold (25.0) by
itself. This is why the audit records rather than "fixes" it:

* correcting the cmdlet/IEX overlap requires changing the meaning of
  `dangerous_cmdlet_count` — a **required key of the shipped `script` feature
  contract** (v0.1.0, 55/55 required, always-present policy). That is a
  schema-version bump gated by the M9.1 training-protocol rules, and the
  score/level impact across the corpus is **unmeasured** — exactly the
  combination the sprint rules forbid changing without measured, explicit
  justification.
* the encoded/obfuscation overlap adds ≤ ~2.3 points per pattern class and
  only exists because "is obfuscated" and "carries encoded content" are
  deliberately separate documented disclosures.

**Design recommendation (not implemented):** amend the M6 scoring contract
with an explicit cross-factor correlation rule — e.g. (a) exclude
`iex`/`invoke-expression` from `dangerous_cmdlet_count` when `has_iex` fires,
and (b) suppress `Network Indicators` for tokens already counted as cmdlets —
each approved together with the measured score/level deltas on a labeled
corpus, then shipped as a risk-engine change with an updated contract section
and characterization tests flipped accordingly.

## 3. MSI: cross-table declarations are *not* independent malware evidence

`extract_msi_features` emits **zero keys that any risk rule consumes** — no
`entropy`, no `has_executable`, no `num_embedded_files` (deliberately absent,
`malguard/analyzers/msi/features.py:106-109`), and every inventory key is
annotated "never a risk input". Verified live: a dict carrying only MSI-shaped
keys (`analysis_mode`, `msi_structurally_confirmed`, `has_customaction_table`)
produces score `0.0`, level `low`, and an **empty breakdown** — the engine
has no rule that can credit a declared CustomAction or sequence row.

This is the correct correlation posture for an installer database: a
`CustomAction` or `InstallExecuteSequence` table is as ordinary in legitimate
installers as in malicious ones, so declarations are disclosed as static
structural evidence and never converted into "malicious behaviour" findings.
A later, separately gated change could credit *measured* anomalies (e.g.
inconsistent component GUIDs) — the current design correctly refuses to
credit mere declarations.

## 4. Related observations (no change made)

* `_analyze_powershell` computes a PowerShell-specific `obfuscation_score`
  (`malguard/analyzers/script/features.py:141`) that line 203 then
  unconditionally overwrites with the generic checks — dead computation, no
  behavioural difference (all script types end on the generic scale). A
  candidate for removal in a housekeeping pass, not a semantic defect.
* `num_network_indicators or network_indicators` and
  `num_embedded_files or has_embedded_files` are *alternate-name fallbacks*
  inside single factors, not additive double-credits (verified by reading the
  conditions; one factor each regardless of which key is present).
