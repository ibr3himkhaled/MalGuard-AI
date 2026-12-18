# MalGuard Cybersecurity Intelligence — Operational Verification Report

**Date:** 2026-11-20
**Status:** Corrected after independent graduation-readiness verification
**Supersedes:** the earlier “all components fully operational” version of this
report. Where the earlier version overstated a capability, this version states
what was actually observed and what remains unavailable.

**See also:**

- [`MALGUARD_GRADUATION_DEFENSE_READINESS_REPORT.md`](MALGUARD_GRADUATION_DEFENSE_READINESS_REPORT.md)
  — full component matrix, regression results, and residual risks.
- [`MALGUARD_CYBERSECURITY_DEMO_RUNBOOK.md`](MALGUARD_CYBERSECURITY_DEMO_RUNBOOK.md)
  — reproducible five-scenario demo.

---

## 1. Executive summary

The security-intelligence layer is implemented and integrated into the analysis
pipeline. Real YARA compilation/scanning, validated IOC extraction, Mandiant
capa v10.0.0, evidence-driven MITRE ATT&CK mapping, strict STIX 2.1 export,
correlated risk with double-counting prevention, model/evidence explanations,
and forensic case/evidence persistence with tamper detection were exercised on
harmless inputs.

Two paths are **not** operational in this environment:

- **Live MISP** — no server or API key is configured. The unconfigured path
  returns `disabled` / `not_configured`; the match path was verified only with a
  labelled in-process test double.
- **Dynamic analysis / sandbox** — MalGuard is static analysis plus
  threat-intelligence enrichment. The Windows Job Object worker enforces process
  resource limits only; it does not isolate the network or filesystem, and it is
  not wired into the request path.

No model artifact, sidecar, threshold, feature schema, activation state, or
enforcement mode was modified.

---

## 2. Dependency installation and verification

| Component | Version | Source | Status |
|---|---|---|---|
| Python | 3.12.0 | Existing `.venv` | Verified |
| yara-python | 4.5.4 | PyPI | Installed, import-verified, used |
| stix2 | 3.0.2 | PyPI | Installed, strict parse verified |
| pymisp | 3.0.0 | PyPI | Installed; live server absent |
| capa | v10.0.0 | Mandiant GitHub release | Binary downloaded, SHA-256 verified, executed |
| capa-rules | `master` snapshot | Mandiant GitHub | 1,059 rules; ruleset fingerprinted |
| shap | 0.52.0 | Existing environment | Used by the ML explainer |
| scikit-learn | 1.9.0 | Existing environment | Unchanged |
| xgboost | 3.3.0 | Existing environment | Unchanged |

`pyproject.toml` and `requirements.lock.txt` now declare the three new runtime
dependencies. `scripts/ml/audit_lockfile.py` reports **PASS** (182 pins, every
direct dependency present).

---

## 3. Component status

| Component | Implemented | Dependency Installed | Configured | Operational | End-to-End Verified | Status |
|---|---|---|---|---|---|---|
| YARA | Yes | Yes (4.5.4) | Yes | Yes | Yes — demo A/API | Operational; 3 internal heuristics |
| IOC extraction | Yes | stdlib | Yes | Yes | Yes — demo A/API | Operational; bounded, not reputation |
| MISP | Yes | Yes (3.0.0) | **No** | Unconfigured path only | Mock only, labelled | **Not Configured / Live Unavailable** |
| STIX 2.1 | Yes | Yes (3.0.2) | Yes | Yes | Yes — strict parse/API | Operational; no TAXII |
| MITRE ATT&CK | Yes | Yes (pinned bundle) | Yes | Yes | Yes — demo C/API | Operational; Enterprise only |
| capa | Yes | Yes (v10.0.0) | Yes | Yes | Yes — `where.exe`, 13 matches | Operational; PE/ELF static |
| Model explainability | Yes | Yes (shap 0.52.0) | Yes | Yes | Existing M6 + new adapter tests | Operational; not causation |
| Evidence explanation | Yes | N/A | Yes | Yes | Yes — explain endpoint/dashboard | Operational |
| Evidence correlation | Yes | N/A | Yes | Yes | Yes — 18 scoring / 1 corroboration | Operational |
| Extended risk | Yes | N/A | Yes | Yes | Yes — demo A/B/probe | Operational; heuristic weights |
| Digital forensics | Yes | N/A | Yes | Yes | Yes — demo E | Operational; JSON files |
| Chain of custody | Yes | N/A | Yes | In-memory only | Tamper detection in-process | **Partially Verified** |
| Secure workers | Yes | Job Objects | Standalone | Standalone | Not wired into request path | **Partially Verified** |
| Dashboard | Yes | N/A | Yes | Yes | Yes — server-rendered panel | Operational; overlay-backed |
| SI API | Yes | N/A | Yes | Yes | Yes — 8 routes, 24 tests | Operational |

---

## 4. What was actually verified

### 4.1 YARA

- 3 production rules in `MalGuard_Custom`, with real co-occurrence conditions:
  ransomware note + extension; download API + HTTP URL; base64 + dynamic
  execution or `eval` + `document.write`.
- 1 demo-only rule (`MALGUARD_DEMO_MARKER_001`) in `MalGuard_Demo`; never loaded
  by the default manager.
- `validate()` rejects missing/placeholder conditions; placeholder rules are
  skipped at compile.
- Demo A: `MALGUARD_SCRIPT_001` matched at offsets 21 and 43 (medium, 70).
- Benign synthetic PE: zero matches (the earlier report's claim of 3 YARA
  matches on the 655-byte stub was produced by the old placeholder rules and is
  no longer true).

### 4.2 IOC extraction

- Bounded to 4 MB / 50 IOCs; validation drops non-VALID indicators.
- Curated TLD allowlist removed bogus domains from `where.exe`.
- Demo A: `malguard-test.invalid` (domain) and `192.0.2.10` (IPv4), both valid
  reserved documentation values.
- The API returns the uploaded filename as `source_reference`, not the
  server-side temporary path; a regression test pins this.

### 4.3 capa

- capa v10.0.0 on `C:\Windows\System32\where.exe`:
  - `completed_with_findings`, 13 matches;
  - 7 matches with ATT&CK references;
  - ruleset fingerprint
    `sha256:00aa689b703ef4e4a9b27b5cac3f992a384d563118bb1c764f1771ac9a8661e0`.
- Unsupported formats return `unsupported_input` without execution.
- The runner uses an argument array, timeout, output limit, and restricted
  environment.

### 4.4 MITRE ATT&CK

- Pinned Enterprise bundle: 52.7 MB, SHA-256
  `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`,
  26,699 objects, 867 techniques, 15 tactics, 193 groups, 95 software.
- capa references map to T1082, T1083, T1129.
- The API serves 706 active techniques plus version/digest.
- The mapping is evidence-driven; no technique is guessed from a filename.

### 4.5 STIX 2.1

- Export bundles contain `identity`, `file`, `domain-name`, `ipv4-addr`,
  `indicator`, `observed-data`, `attack-pattern`, and `report` as applicable.
- Demo A: 9 objects; demo B: 10 objects.
- Both pass `stix2.parse(..., allow_custom=False)` and the project validator
  (`valid: true`, no errors/warnings).
- API export/import round trip passes.
- Sanitisation preserves URL paths and redacts Windows/Unix home paths.

### 4.6 MISP

- Environment configuration: `MALGUARD_MISP_ENABLED`, `MALGUARD_MISP_URL`,
  `MALGUARD_MISP_API_KEY`, `MALGUARD_MISP_VERIFY_TLS`, `MALGUARD_MISP_TIMEOUT`
  (`MALGUARD_MISP_ENABLED` defaults to `false`).
- Read-only client; no sample upload, no event publishing.
- Unconfigured: `status: "disabled"`, error `MISP not configured`; pipeline
  records `misp: not_configured`.
- Mocked: 2 `ti_match` evidence items, JSON labelled `"mock": true`, event text
  says `MOCKED EVENT - not fetched from a MISP server`.

### 4.7 Explainability

- The ML engine produces a verified `LocalExplanation` (SHAP contributions with
  an additivity check).
- `ModelExplainer` consumes the signed contribution pairs, sets
  `baseline_prediction` from `base_value`, and refuses honestly when no verified
  explanation exists.
- New tests cover verified, unavailable, and missing-ML-result cases.
- The `/explain/{analysis_id}` endpoint now includes **stored SI evidence** in
  the Layer-B explanation and returns the stored extended risk assessment
  instead of silently recomputing without that evidence.

### 4.8 Correlation and risk

- The pipeline correlates by indicator and rule, then lets
  `ExtendedRiskEngine` re-correlate and apply `DoubleCountingGuard`.
- Probe: 19 evidence, 18 scoring IDs, 1 corroboration ID; verdict
  `inconclusive`, severity `low`, confidence `strong_static`, coverage `full`,
  combined 19.5 (baseline 0.0).
- Demo B without MISP: combined 10.5, same verdict/severity/confidence.
- Duplicate indicator evidence from YARA + IOC yields corroboration-only for the
  second observation (unit test).

### 4.9 Forensics

- Cases and evidence records persist as JSON and reload in `__init__`.
- Demo E: case and evidence survive re-instantiation; digest verifies; tampering
  the stored copy is detected; restoring it verifies again.
- The chain-of-custody hash chain detects a mutated event.
- **Correction:** the ledger is in-memory only. It is not a durable audit log.
  `verify_integrity` persists the updated verification status, not the artifact.

### 4.10 Secure workers

- Windows Job Object limits: process/job memory, CPU time, active-process cap,
  kill-on-close process tree.
- Smoke tests: JSON round trip, 2.01 s wall-clock timeout, 400 MB allocation
  under 128 MB cap → `MemoryError`/`error`.
- **Correction:** the worker is standalone and not wired into the request path.
  It provides process resource limits only; network and filesystem are not
  isolated. The earlier report's “filesystem isolation” claim was too strong.

### 4.11 Dashboard and API

- 8 SI routes are registered; deny-by-default policy has explicit authenticated
  rules for each; the authorization suite is green.
- The dashboard renders the SI panel server-side from
  `result.analysis_evidence`; the broken GET-to-POST JavaScript and `innerHTML`
  XSS path were removed.
- Demo capture: YARA 200, IOC 200 (2 indicators, filename-only reference),
  ATT&CK 200 (706 active), MISP 200 (`disabled`), STIX 200 (valid; 9/10
  objects), explain 200 (17 stored findings; Layer A unavailable for the
  fixture), PDF 200 (`%PDF-`, no path leak), dashboard 200 (rule ID and IOC
  visible).
- **Correction:** SI evidence is stored in the bounded in-memory overlay
  (`MAX_OVERLAY_RESULTS = 256`), not the database. It is not durable across
  restart.

### 4.12 Regression

<!-- REGRESSION_RESULTS -->

---

## 5. Preservation verification

- No model artifact (`*.joblib`), sidecar (`*.json`), threshold, feature schema,
  activation state, or enforcement mode was modified by this mission.
- The 15 active AI/ML routes are unchanged; the SI layer is additive.
- Archive models remain Report-Only; Full Enforcement is not enabled.
- Existing analyzers and historical reports/evidence are preserved.
- `models/` is gitignored and was not staged.

Product files changed: `malguard/security_intelligence/**`,
`malguard/forensics/case_manager.py`, `malguard/execution/executor.py`,
`malguard/api/routes/security_intelligence.py`,
`malguard/security/access_control.py`, `malguard/api/routes/models.py`
(non-finite metrics → `null`), dashboard route/template, `pyproject.toml`,
`requirements.lock.txt`, SI tests, and demo/verification evidence.

---

## 6. Evidence locations

- `experiments/security_intelligence/graduation_demo/results/` — five scenarios,
  API/dashboard capture, manifest.
- `experiments/security_intelligence/operational_verification/` — capa v10.0.0
  binary, capa-rules, Enterprise ATT&CK bundle, end-to-end scripts.
- `tests/unit/test_security_intelligence/` — 24 tests.
- `tests/integration/security/test_authorization.py` — 104 tests.

---

## 7. Known limitations

1. **MISP not configured** — no live server; only unconfigured + labelled mock.
2. **No dynamic analysis/sandbox** — static analysis + enrichment; Job Objects
   are process limits, not isolation.
3. **YARA rules are minimal** — 3 internal heuristics; no corpus evaluation.
4. **capa rules from `master`** — fingerprinted but not a tagged release.
5. **ATT&CK mapping is derivative** — depends on capa references.
6. **SI evidence is not durable** — in-memory overlay, 256 entries.
7. **Chain-of-custody ledger is not durable** — in-memory only.
8. **Workers are not wired** — standalone resource-limited subprocess.
9. **15 models are `unprovenanced`** — archive/legacy families predate the M8
   provenance schema; the endpoint says so rather than inventing a grade.
10. **TAR dataset gap** — 57 malicious vs 100 target (pre-existing,
    Report-Only).
11. **PDF report does not include the SI panel** — dashboard/API do.
12. **`models/` is gitignored** — reproducibility depends on local artifacts.

---

## 8. Conclusion

The layer is implemented and verified on harmless inputs. The earlier version of
this report claimed “all components operational”; that was inaccurate for live
MISP, the chain-of-custody ledger, the secure worker’s isolation, and the
durability of SI evidence. This corrected report separates what runs from what
is configured, what is end-to-end verified, and what remains unavailable. The
graduation defense should use the readiness report’s component matrix and the
demo runbook, and should not claim the unavailable paths.
