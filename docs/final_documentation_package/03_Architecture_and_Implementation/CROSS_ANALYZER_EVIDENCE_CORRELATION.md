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

* correcting the cmdlet/IEX overlap would change the effective meaning of
  `dangerous_cmdlet_count` / `num_network_indicators` as scored by the risk
  engine. **M9.1 correction:** those keys are *not* in the shipped `script`
  feature contract at all (v0.1.0 governs only `obfuscation_score`,
  `char_count`, `line_count` and `max_line_length`; `obfuscation_score`
  required — verified, pinned in
  `tests/unit/test_analyzers/test_correlation_impact.py`). The previous claim
  that this fix "would require a schema-version bump on a required contract
  key" was wrong: a dedup rule needs **no contract change**. What it would
  change is production **score semantics** — the numbers every verdict and
  severity level are derived from — and the score/level impact across a
  labeled corpus is **unmeasured**, so it stays unshipped under the same
  evidence-first rule.
* the encoded/obfuscation overlap adds ≤ ~2.3 points per pattern class and
  only exists because "is obfuscated" and "carries encoded content" are
  deliberately separate documented disclosures.

**Design recommendation (not implemented):** amend the risk-engine scoring
policy (not the feature contract) with an explicit cross-factor correlation
rule — e.g. (a) exclude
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

## 5. M9.1 correlation impact analysis (measured baselines + simulated dedup outcomes)

Re-verified fresh on this HEAD (2026-10-22, WS2 of the M9.1 validation sprint):
the three overlap windows of section 2 hold exactly as measured there, and the
section-2 governance paragraph above carries the M9.1 correction. New in this
section: the *severity-level* impact of the overlap, quantified, plus clearly
labelled **simulations** of the hypothetical dedup policy (simulations only --
no production rule, weight, threshold, verdict or contract was changed; the
engine is merely invoked on the feature dict such a rule *would* produce,
pinned in `tests/unit/test_analyzers/test_correlation_impact.py`).

| Observation | Factors consuming it | Measured per-token contribution | Measured severity outcome | Simulated hypothetical (post-dedup) | Overlap evidence | Governance impact | Recommendation |
| --- | --- | --- | --- | --- | --- | --- | --- |
| one `iex` / `Invoke-Expression` token | Dangerous Cmdlets + Invoke-Expression (IEX) | +3.0 + 20.0 = **23.0** (`low` alone) | `low` for the token alone; becomes band-decisive when combined with independent evidence near the LOW boundary (below) | 20.0 (`low`); delta -3.0, level unchanged in isolation | `DANGEROUS_POWERSHELL_CMDLETS` contains `iex` while `has_iex` is matched independently (`script/features.py`) | none on the contract (the key is absent from it); score semantics only | dedup rule (a): exclude iex-family tokens from the cmdlet count |
| one download verb (`DownloadFile` `DownloadString` `WebClient`) | Dangerous Cmdlets + Network Indicators | +3.0 + 4.0 = **7.0** | contributes to band crossings only in the light (sub-cap) regime | 3.0 (cmdlets only); delta -4.0 per suppressed token | `NETWORK_PATTERNS` separately matches the same verbs (`script/features.py:74-84`) | none on the contract; score semantics only | dedup rule (b): suppress network credit for tokens already counted as cmdlets |
| one base64 run (50+ chars) | Encoded Payload + Obfuscation Indicators | +15.0 + `round(min(score*10, 20), 1)` = **~15.8** at the smallest non-zero score | `low` to `medium` depending on independent evidence | not simulated: `obfuscation_score` is contract-governed (required), so no change is proposed | the same byte run feeds `has_encoded_payload` and the obfuscation score | `obfuscation_score` **is** contract-governed -- any change to its meaning is a contract change, out of scope | keep as deliberate separate disclosures (section 2) |

**Measured band-crossing demonstration** (exact against `RISK_THRESHOLDS`,
low = 25): `entropy=6.5` (+5.0) + one IEX token as both cmdlet and IEX factor
(+3.0 and +20.0) + one download verb as both cmdlet and network indicator
(+3.0 and +4.0) -> baseline **32.0 = `medium`**. Under simulated rules (a)+(b):
**25.0 = `low`** -- the 7.0 overlap points alone carry the set across the
LOW/MEDIUM boundary. The simulated delta is exactly the overlap: no evidence
is invented or lost.

**Measured cap-vanishing demonstration**: in the heavy regime (`entropy=8.5`
capped to 20.0; 9 cmdlets capped to 18.0; 6 network tokens capped to 20.0;
IEX +20.0 = 78.0 = `critical`) the simulated post-dedup score is **identical**
(delta 0.0, level unchanged) because both overlapped factors already sit at
their per-factor caps and removing tokens cannot lower a capped contribution.
The overlap's level impact is therefore **bounded to the light (sub-cap)
regime** -- a few points per token, capable of single-band shifts in light
evidence sets, and inert in the heavy regime.

**Recommendation (substance unchanged, dependency corrected):** keep the
conservative direction -- the overlap inflates scores for files that genuinely
carry the evidence and can never understate risk or produce a false-clean
verdict. If the project later wants rules (a)+(b), the blocking prerequisite
is a *measured* score/level delta on an authorized labeled script corpus; no
contract change is required, which removes the previously-assumed dependency.
The dead PowerShell-specific `obfuscation_score` computation (section 4, first
bullet) remains a housekeeping candidate with zero behavioral effect.

