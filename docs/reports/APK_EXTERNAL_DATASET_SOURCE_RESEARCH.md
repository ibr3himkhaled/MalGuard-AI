# APK External Dataset Source Research (v0.2.0 external validation) — `APK_EXTERNAL_DATASET_SOURCE_RESEARCH.md`

**Status:** BENIGN SOURCE AUTHORIZED AND ACQUIRED; MALWARE SOURCES REMAIN ACCESS-BLOCKED
**Date:** 2026-11-06

## Authorized Source Actually Used: F-Droid (benign)

| Property | Detail |
|---|---|
| Source identity | F-Droid official repository (`https://f-droid.org`), repo index `index-v1.jar` (SHA-256 of index copy stored in manifest dir) |
| What it provides | Raw APK binaries directly downloadable; per-APK `sha256` published in the index; package name, versionName/versionCode, signer fingerprint, size, license, categories, upstream source URL |
| Label provenance | Official open-source Android application releases of F-Droid-approved packages (benign by construction). Not "predicted benign" nor "AV-quiet"; each app is a vetted free-software project with published source code |
| Date control | Only packages whose latest version was **published on/after 2026-01-01** — outside the entire LAMDA training span (2013–2022) and outside the targets' evaluation data-absorption |
| Redistribution | F-Droid content is free software; APK download/redistribution for research analysis is permitted |
| Download | Direct HTTPS from `https://f-droid.org/repo/<apkName>`, no authentication, no form submission, no personal data required |

Selection: 600-up candidate list (all ≥2026-01-01 published), target 250 downloads actually processed; every downloaded byte hash-verified against the F-Droid index `hash` field before acceptance.

## Malware Sources Status (re-verified this session)

Re-inspected `docs/research/APK_EXTERNAL_DATASET_RESEARCH.md` (documented 2026-11-04). No credential is present in the environment (checked `env`, `scripts/`, `configs/` — no keys found; nothing was printed):

| Dataset | Actual APK binaries | Access mechanism | Current status |
|---|---|---|---|
| CCCS-CIC-AndMal-2020 | Yes (gated) | Form submission (personal data) | **BLOCKED** — form submission requires owner authorization/personal identity |
| CICMalDroid (CIC) | Yes (gated) | Same CIC portal | **BLOCKED** |
| Drebin (Bonn) | Yes | Email request to `drebin@mlsec.org` | **BLOCKED** — awaiting owner authorization |
| AndroZoo | Yes | Personal API key, institutional commitment | **NOT AUTHORIZED** — no API key in environment; application would require owner authorization |
| KronoDroid | Unknown | Repo not found during prior sweep | NOT FOUND |
| Heriot-Watt | No raw APKs | Dropbox folder, no `.apk` files | NO RAW APKS |
| MaDroid-1Mobile (Zenodo 10.5281/zenodo.7997398) | **No** — dynamic syscall-trace CSVs per APK identity, zero APK binaries | Open download (already held) | **INCOMPATIBLE** with LAMDA static pipeline |

No bypassing of access restrictions/authentication/agreements has been performed.

## Conclusion

- **Authorized independent malware APK binaries: none obtainable today** without owner-authorized action (CIC form / Drebin email / AndroZoo key application).
- **Authorized benign corpus: acquired** (F-Droid official releases, ≥2026, hash-published). This supports a genuine external *false-positive* evaluation and, because the corpus is entirely from 2026, also measures the candidates against **current-era benign APKs** — a regime where v0.1.0 already showed drift.
- Primary independent malware-recall evaluation therefore remains **blocked**, and any claim of malware-side external generalization must await owner-authorized malware dataset access.

The final validation status must therefore be reported with the malware side explicitly blocked (benign-only sanity check is NOT malware-recall validation).
