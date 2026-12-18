# MalGuard Cybersecurity Demo Runbook

**Audience:** graduation-defense presenter and examiner
**Date:** 2026-11-20
**Repository state:** uncommitted working tree, `HEAD` `8d39877`
**Purpose:** reproduce the five cybersecurity-intelligence demonstrations from a
clean checkout without executing malware, contacting a live MISP server, or
uploading any file to a third party.

---

## 1. What this demo proves — and what it does not

| Proved by the demo | Not proved by the demo |
|---|---|
| YARA compiles real rule bodies and matches a harmless marker fixture | That the three internal heuristics detect real malware families |
| IOC extraction returns validated domains/IPs and drops noise | That every possible IOC syntax is recognised |
| Mandiant capa v10.0.0 runs on a real, Microsoft-signed PE | That capa findings imply malicious intent |
| ATT&CK techniques are mapped from capa's own references | That ATT&CK mapping is behavioural dynamic analysis |
| STIX 2.1 export passes strict `stix2.parse(..., allow_custom=False)` | That a downstream TAXII server accepts the bundle |
| MISP lookup reports unavailability truthfully, and the match path works against a labelled test double | That a live MISP server is reachable or configured |
| Forensic case/evidence records survive a process restart and detect tampering | That the chain-of-custody ledger is durable (it is in-memory only) |
| The dashboard and API expose the same evidence | That the UI is production-hardened for the public internet |

**Safety statement.** The fixtures are a 91-byte text file containing reserved
documentation markers and a 68-byte text artifact. The PE is
`C:\Windows\System32\where.exe`, a Microsoft-signed Windows command. No fixture
is executed. capa performs static analysis only. Scenario D uses an in-process
test double and is labelled `mock: true`; the live MISP call is made and returns
`disabled` / `not_configured` because no server is configured.

---

## 2. Prerequisites

| Requirement | Check |
|---|---|
| Python 3.12 project virtualenv | `.venv\Scripts\python.exe --version` |
| `yara-python`, `stix2`, `pymisp` | `.venv\Scripts\python.exe -m pip show yara-python stix2 pymisp` |
| capa v10.0.0 binary | `experiments\security_intelligence\operational_verification\capa-v10.0.0\capa.exe` |
| capa rules | `experiments\security_intelligence\operational_verification\capa-rules-master\capa-rules-master\` |
| ATT&CK Enterprise bundle | `experiments\security_intelligence\operational_verification\enterprise-attack.json` |
| Harmless PE | `C:\Windows\System32\where.exe` (any Windows 10/11 x64 host) |

The demo discovers the capa binary, rules, and ATT&CK bundle relative to the
repository, so it does not depend on the current working directory. Run it from
the repository root anyway, because the printed evidence paths are relative.

---

## 3. One-command reproduction

```powershell
.venv\Scripts\python.exe experiments\security_intelligence\graduation_demo\run_demo.py
```

The run takes roughly 30–60 seconds on a warm cache (capa is the slow step) and
writes JSON evidence to:

```
experiments/security_intelligence/graduation_demo/results/
```

Expected console highlights (IDs and timings change per run; outcomes do not):

```json
{
  "a_analysis_id": "demo-a-...",
  "b_analysis_id": "demo-b-...",
  "b_capa_matches": 13,
  "c_techniques": ["T1082", "T1083", "T1129"],
  "d_live_status": "disabled",
  "d_mock_matches": 2,
  "e_restart_verified": true,
  "e_tamper_detected": true,
  "e_restore_verified": true,
  "api_yara_matches": ["MALGUARD_SCRIPT_001"]
}
```

To regenerate from scratch, delete `results/` and run the command again. The
fixtures are rewritten deterministically; the only unstable values are UUIDs,
timestamps, and capa runtime.

> PowerShell note: piping the process through `Select-Object` can surface
> stderr as a non-zero shell status. Redirect instead:
> `... run_demo.py *> $env:TEMP\malguard_demo.log`, then check the JSON files.

---

## 4. Scenario A — YARA + IOC on harmless text

**Fixture:** `fixtures/scenario_a_harmless.txt` (91 bytes)
SHA-256 `eca3c0f170158bfeb6561f9e97f671a217c1526c2440cc17c6c2e4d3d24bdc0f`

The fixture contains a PowerShell-style `FromBase64String`/`IEX` pair and the
reserved markers `malguard-test.invalid` and `192.0.2.10`.

**Expected result**

| Engine | Status | Finding |
|---|---|---|
| YARA (production rules) | `completed_with_findings` | `MALGUARD_SCRIPT_001` (medium, confidence 70) at byte offsets 21 and 43 |
| IOC extractor | `completed_with_findings` | 2 valid indicators: domain `malguard-test.invalid`, IPv4 `192.0.2.10` |
| capa | `unsupported_input` | text is not PE/ELF |
| ATT&CK | `completed_no_findings` | no capa references |
| MISP | `not_configured` | no server configured; never reported as clean |

The demo also runs a **separate** demo-only scan with
`MALGUARD_DEMO_MARKER_001`. That rule matches the reserved domain/IP pair and is
never loaded by the production rule manager. This separation is the point: the
production scan must not need a demo marker to produce a finding.

**Evidence:** `results/scenario_a_yara_ioc.json`,
`results/api_responses.json` → `yara_scan`, `ioc_extract`.

**Talking points**

- The production rules require co-occurring markers (`FromBase64String` **and**
  `IEX`/`Invoke-Expression`), not a single keyword.
- `.invalid` is reserved by RFC 2606 and `192.0.2.0/24` by RFC 5737; neither can
  resolve on the public internet.
- IOC extraction validates and normalises; it does not claim an indicator is
  malicious by itself.
- Each IOC's `source_reference` is the uploaded filename, not the server-side
  temporary path.

---

## 5. Scenario B — real capa on a harmless Windows PE

**Fixture:** `C:\Windows\System32\where.exe` (61,440 bytes)
SHA-256 `ade557dd65848c5cf6565913cf6e01cf5c9a8033f0d784c4d6932394958d743e`

**Expected result**

| Field | Value |
|---|---|
| capa version | `10.0.0` |
| file format | `pe` |
| status | `completed_with_findings` |
| matches | 13 capability rules |
| ruleset fingerprint | `sha256:00aa689b703ef4e4a9b27b5cac3f992a384d563118bb1c764f1771ac9a8661e0` |
| YARA | `completed_no_findings` |
| IOC | `completed_with_findings` (1 valid address) |
| ATT&CK | `completed_with_findings` (3 techniques) |
| MISP | `not_configured` |

Representative matches include `parse PE header`, `enumerate files on Windows`,
`query environment variable`, `get file version info`, and `terminate process`.
These are **capabilities**, not a malicious verdict. `where.exe` is a legitimate
Windows command; the demo exists to show that the engine runs on a real binary
and reports what it actually sees.

**Evidence:** `results/scenario_b_capa.json`.

---

## 6. Scenario C — ATT&CK mapping and STIX 2.1 export

**Source:** the capa matches from Scenario B.

**Expected result**

- Techniques: `T1082` (System Information Discovery), `T1083` (File and
  Directory Discovery), `T1129` (Shared Modules).
- ATT&CK dataset: Enterprise bundle, 52.7 MB, 26,699 objects, 867 techniques,
  15 tactics, digest `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`.
- The `/attck/techniques` API returns 706 **active** techniques (the bundle's
  867 include revoked/deprecated objects).
- STIX bundle: `identity`, `file`, `ipv4-addr`, `indicator`, `observed-data`,
  `attack-pattern`, `report`.
- Strict validation: `stix2.parse(..., allow_custom=False)` succeeds; the
  validator reports `valid: true`, no errors, no warnings.

**Evidence:** `results/scenario_c_attack_stix.json`,
`results/api_responses.json` → `attck_techniques`, `stix_export`.

**Talking points**

- The mapping is evidence-driven: only ATT&CK IDs that capa itself attached to a
  matched rule are mapped. The demo does not guess a technique from a filename.
- The ATT&CK dataset is pinned by digest; the API exposes the digest and version.
- The STIX export is generated from the same evidence, not from a separate
  hand-written bundle.

---

## 7. Scenario D — MISP, live-unconfigured and mocked

**Live path (no server configured)**

- `MALGUARD_MISP_ENABLED` defaults to `false`.
- `MISPService.lookup_indicator` returns `status: "disabled"` (not configured)
  when MISP is off, and `not_configured` when enabled without a URL/API key.
- The analysis pipeline records `misp: disabled` by default, never `completed`.
- The UI/API must show the excluded/not-configured state, never “clean”.

**Mocked path (test double)**

- A fake client returns one attribute for the PE SHA-256 and one for the
  extracted IP.
- The pipeline produces 2 `ti_match` evidence items.
- The JSON is explicitly labelled `"mock": true` and the event info says
  `MOCKED EVENT - not fetched from a MISP server`.

**Evidence:** `results/scenario_d_misp.json`,
`results/api_responses.json` → `misp_live_lookup`.

**To test against a real MISP server** (not done here):

```powershell
$env:MALGUARD_MISP_ENABLED = "true"
$env:MALGUARD_MISP_URL = "https://misp.example.org"
$env:MALGUARD_MISP_API_KEY = "<read-only key>"
$env:MALGUARD_MISP_VERIFY_TLS = "true"
$env:MALGUARD_MISP_TIMEOUT = "10"
```

Then rerun the demo. The live block should change from `disabled` to `enabled`
(or `unavailable`/`error` if the server cannot be reached). Do not commit the
key. The client is read-only: it never uploads a sample or publishes an event.

---

## 8. Scenario E — forensic persistence and tamper detection

**Fixture:** `fixtures/scenario_e_harmless_artifact.txt` (68 bytes)
SHA-256 `c40c31e5d34128d7965317146614b706c219668e37aa0f2c9a28f8a635e76e70`

**Steps performed by the demo**

1. Create a case and store the artifact in a temporary evidence directory.
2. Link the evidence to the case.
3. Append two chain-of-custody events.
4. Re-instantiate `CaseManager` and `ForensicEvidenceStore` (the restart).
5. Read the case and evidence back; verify the stored digest.
6. Modify the **stored copy** (not the source), verify → must fail.
7. Restore the stored copy, verify → must pass.
8. Mutate an in-memory ledger event, verify the hash chain → must fail.

**Expected result**

| Check | Expected |
|---|---|
| Case loaded after restart | `true` |
| Evidence loaded after restart | `true` |
| `verify_after_restart.verified` | `true` |
| `tamper_check.verified` | `false` (digest mismatch detected) |
| `restore_check.verified` | `true` |
| `chain_of_custody.verify_before_tamper.valid` | `true` |
| `chain_of_custody.verify_after_tamper.valid` | `false` |

**Honest limitation:** the case and evidence records persist as JSON on disk.
The `ChainOfCustodyLedger` is **in-memory only**; its hash chain detects
tampering within a process lifetime but is not a durable audit log. Do not
present it as an immutable ledger.

**Evidence:** `results/scenario_e_forensics.json`.

---

## 9. API and dashboard capture

`run_demo.py` starts the real FastAPI app with `TestClient` against a temporary
SQLite database and a temporary user store. It logs in as a demo admin and
captures:

| Capture | Expected |
|---|---|
| `POST /api/v1/security-intelligence/yara/scan` | 200; `MALGUARD_SCRIPT_001` |
| `POST /api/v1/security-intelligence/ioc/extract` | 200; validated indicators |
| `GET /api/v1/security-intelligence/attck/techniques` | 200; 706 active techniques; dataset digest |
| `GET /api/v1/security-intelligence/threat-intel/lookup` | 200; `disabled` with an explicit error |
| `POST /api/v1/security-intelligence/stix/export` | 200; `valid: true` for A and B; 9 and 10 objects |
| `GET /api/v1/security-intelligence/explain/{analysis_id}` | 200; 17 stored findings; Layer A explicitly unavailable for the fixture |
| `GET /api/v1/reports/{analysis_id}/download` | 200; `application/pdf`; `%PDF-` magic; no repo/user path leak |
| `GET /dashboard/analysis/{analysis_id}` | 200; “Security Intelligence” panel, YARA rule ID, IOC value |

**Evidence:** `results/api_responses.json`.

The dashboard panel is server-rendered from `result.analysis_evidence`. The
demo does not rely on client-side JavaScript to fetch or inject evidence.

---

## 10. How to present it (5-minute script)

1. **Safety first (15 s):** “Every fixture is harmless; no sample is executed;
   the only network-capable component, MISP, is unconfigured and the mock is
   labelled.”
2. **A (60 s):** show the production YARA match and the two valid IOCs; point
   out that the demo marker is a separate rule, not a production detection.
3. **B (60 s):** show capa 10.0.0, 13 matches, and the ruleset fingerprint on a
   signed Windows binary. Say “capabilities, not a verdict.”
4. **C (60 s):** show the three ATT&CK techniques and the strict STIX 2.1
   validation. Say “the mapping comes from capa's references.”
5. **D (45 s):** show `disabled` / `not_configured` for the live path and the
   `mock: true` label for the test double. Say “unavailability is never clean.”
6. **E (60 s):** show restart verification, tamper detection, restore
   verification, and the in-memory-only ledger limitation.
7. **Close (30 s):** show the regression count and the component-status table in
   the readiness report. Do not claim live MISP, malware detection accuracy, or
   a sandbox.

---

## 11. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `capa binary not found` | binary missing or moved | restore `experiments/.../capa-v10.0.0/capa.exe`; check `settings.capa_binary_path` |
| capa `error` with rules message | rules directory missing | restore `capa-rules-master/`; rerun |
| ATT&CK `unavailable` | bundle missing | restore `enterprise-attack.json`; check `settings.attack_dataset_path` |
| `where.exe` missing | non-Windows host | use any harmless PE/ELF, or skip Scenario B/C; the other scenarios still run |
| PDF capture 404 | analysis not owned by the demo admin | check the demo login and `analysis_store` ownership; the other captures still run |
| PowerShell reports exit 1 | stderr treated as an error by the pipeline | redirect to a file instead of piping; check the JSON evidence |

---

## 12. Cleanup

- `results/` contains only harmless JSON evidence and can be deleted.
- The demo's runtime database, uploads, and reports live under a
  `%TEMP%\malguard_graduation_demo_*` directory; delete it when finished.
- No production database, upload directory, model artifact, sidecar, or
  activation state is touched.
- The demo never commits, stages, or pushes anything.
