# Graduation Demo Evidence

This directory holds the reproducible cybersecurity-intelligence demo for the
MalGuard graduation defense.

## Run it

```powershell
.venv\Scripts\python.exe experiments\security_intelligence\graduation_demo\run_demo.py
```

The run takes roughly 30–60 seconds (capa is the slow step) and rewrites
`results/`. The full presenter script, expected values, and troubleshooting are
in
[`docs/reports/MALGUARD_CYBERSECURITY_DEMO_RUNBOOK.md`](../../../docs/reports/MALGUARD_CYBERSECURITY_DEMO_RUNBOOK.md).

## Artifacts

| File | Content |
|---|---|
| `manifest.json` | Run metadata, fixture digests, safety flags |
| `scenario_a_yara_ioc.json` | Production YARA match + validated IOCs on harmless text |
| `scenario_b_capa.json` | capa v10.0.0 on `C:\Windows\System32\where.exe` |
| `scenario_c_attack_stix.json` | ATT&CK mappings and strict STIX 2.1 validation |
| `scenario_d_misp.json` | Live `not_configured` path and a labelled MISP test double |
| `scenario_e_forensics.json` | Case/evidence restart persistence and tamper detection |
| `api_responses.json` | YARA, IOC, ATT&CK, MISP, STIX, explain, PDF, dashboard captures |

## Safety boundaries

- The fixtures are harmless text files. The PE is a Microsoft-signed Windows
  command. Nothing is executed.
- capa performs static analysis only.
- Scenario D's live path makes no external call beyond the unconfigured check;
  the match path uses an in-process test double labelled `"mock": true`.
- No file is uploaded to a third party. No production database, upload
  directory, model artifact, sidecar, or activation state is touched.
- The demo writes temporary runtime state under
  `%TEMP%\malguard_graduation_demo_*`; delete it when finished.

## Honest limits

- Live MISP is not configured.
- The chain-of-custody ledger is in-memory only; cases and evidence records
  persist as JSON.
- The PDF report is the existing malware-analysis report and does not render the
  security-intelligence panel; the dashboard and API do.
- Security-intelligence evidence is retained in the bounded in-memory overlay,
  not the database.
