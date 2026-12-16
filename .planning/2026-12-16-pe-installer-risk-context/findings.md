# Findings: PE Installer Risk Context Audit

## Reference record (from local MalGuard SQLite)
- `analyses.external_id`: `e3728b89-f042-4364-aae7-ad2382b6bffd`
- Internal id: `0a94c73290db4a40b6749e660d062871`
- File: `Intel-Driver-and-Support-Assistant-Installer.exe`, PE, win32, 8,724,776 bytes
- SHA-256: `2fd7c01b67f8ef9d7c7687591cb651c80542f9c62fe9d41c3fae359c532bd59d`
- Stored risk: medium, 32.2, score basis static indicators only; model `win32_candidate v0.3.0` advisory, raw score 0.027511587366461754
- Risk findings: High Entropy +19.7; Suspicious API Calls +12.5
- Stored descriptions already contain contextual caveats for entropy/installer payloads and API indicator/not-proof wording; need to verify source code and whether this is current or legacy persisted data.
- `analyses.verdict` stored `inconclusive`; `system_outcome` `suspicious`; prompt calls final verdict Suspicious — reconcile presentation.
- Dump saved to `C:\Users\Ibrahim\AppData\Local\Temp\opencode\pe_record_dump.json`.

## To investigate
- Exact code paths and defaults.
