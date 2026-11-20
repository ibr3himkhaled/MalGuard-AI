# MalGuard - MSI Dataset Expansion Report

**Date:** 2026-11-19
**Evidence cut-off:** 2026-11-19T11:55Z
**Candidate under review:** `msi_candidate v0.1.0` (active, report-only)
**Dataset root:** `D:\MalGuard_Datasets\MSI_Research`
**Evidence root:** `experiments/msi_candidate/real_world_dataset/`
**Decision:** **READY FOR RETRAIN REVIEW - 131 BENIGN / 135 MALICIOUS; 41 FAMILIES; NO v0.2.0 TRAINED**

---

## 1. Outcome

The expansion closed the malicious gap without retraining. The benign target and
its 120-150 stretch range remain met, the malicious gate now passes, and no
model, threshold, registry entry, or production behavior was changed.

| Metric | Result |
|---|---:|
| Unique structurally confirmed benign MSI | **131** |
| Benign packages / publishers | **57 / 29** |
| Benign bytes | **13,528,963,831** |
| Unique structurally confirmed malicious MSI | **135** |
| Malicious families | **41** |
| Malicious bytes | **978,691,600** |
| Total unique confirmed MSI | **266 files / 14,507,655,431 bytes** |
| Cross-label SHA-256 overlap | **0** |
| Benign gate (>= 100, stretch 120-150) | **PASS** (131; stretch met) |
| Malicious gate (>= 100) | **PASS** (135; surplus 35) |
| Family gate (>= 10) | **PASS** (41) |
| Group-aware split feasibility | **PASS** (32 families with >= 2 samples) |
| Model trained or registered | **NO** |

Before this cycle the malicious set was 38 samples, 18 families, and
428,423,336 bytes. The expansion added **97 unique samples**, **23 families**,
and **550,268,264 unique bytes**. The malicious set combines **130**
MalwareBazaar samples with **5** external-only public research samples. The
benign set is unchanged: 33 baseline records, 7 large installers confirmed by
the streaming verifier, and 91 expansion downloads.

---

## 2. Scope and constraints

- **Static analysis only.** No file was installed, run, passed to `msiexec`, or
  had CustomActions, scripts, cabinets, or payloads executed.
- **No cloud scanning.** No sample was uploaded to VirusTotal or any other
  scanner.
- **No unnecessary extraction.** Public research ZIPs were opened only to read
  the `.msi` members named by the published IOC hash lists. No executable, DLL,
  script, pcap, or unrelated member was opened. MalwareBazaar archives were
  opened only to extract the `.msi` member being acquired.
- **Source data read-only.** Downloaded samples are stored once and hashed.
- **Manifest immutability.** The 33-record baseline benign manifest and the
  30-record baseline MalwareBazaar malicious manifest were not rewritten. New
  benign records were appended through `merge_benign_manifest.py`; the canonical
  malicious manifest was extended to 130 records with the 30 baseline records
  unchanged; external records live in their own manifest and are merged only
  into a generated combined view.
- **No model change.** `msi_candidate v0.1.0`, its 97-feature schema, threshold,
  serving route, and `active_report_only` status are unchanged.
- **Production inspection contract.** The production MSI inspection window is
  **50 MiB** (`MSI_INSPECTION_WINDOW`), not 16 MiB. A dataset-only streaming
  verifier was used for large files whose FAT/directory lies beyond that window;
  production behavior was not weakened or modified.
- **Credential handling.** The MalwareBazaar credential was supplied only via
  the process environment variable `MALWAREBAZAAR_AUTH_KEY`. It was not written
  to any manifest, log, summary, or report. No key material appears in the
  evidence tree or this report.
- **Rate-limit policy.** Any HTTP 429 halts the run and honors `Retry-After`.
  No 429 was observed in this expansion. No proxy, mirror, or alternate endpoint
  was used.

---

## 3. Benign expansion

### 3.1 Inventory and selection

The WinGet MSI inventory contained **887** `InstallerType: msi` entries,
**848** unique installer hashes, and **76** package identifiers. Selection used
the newest remaining version of every unrepresented package first, then at most
three additional versions per package round-robin, with a **300 MiB** per-file
cap.

| Selection metric | Value |
|---|---:|
| Selected candidates | 123 |
| Unique package identifiers | 60 |
| New-package candidates | 45 |
| Architecture mix | 48 x86, 62 x64, 8 arm64, 5 neutral |

Hashes already downloaded or admitted were never selected again. The 300 MiB cap
is a storage/throughput policy, not a structural gate.

### 3.2 Downloads

| Download metric | Value |
|---|---:|
| Unique URLs attempted | 123 |
| Downloaded and SHA-256 verified | 91 |
| Not acquired | 32 |
| Verified expansion bytes | 9,669,453,154 |
| Verified packages | 41 |
| Verified architecture mix | 32 x86, 50 x64, 6 arm64, 3 neutral |

Every acquired file matched the manifest `InstallerSha256` before admission.
Failed bodies were never renamed into the corpus and never admitted.

| Failure class | Count | Packages / versions |
|---|---:|---|
| HTTP 404 | 12 | ALE.Rainbow 2.174.1.0 (x86/x64/neutral), Donkz.RemoteDesktopPlus 7.0.1, IDrive.IDrive 7.0.1.0, LorenEteval.Furious 0.6.3, MilosParipovic.OneCommander 3.44.1, alexx2000.DoubleCommander 1.0.1 (x86/x64) and 0.9.10, Microsoft.Teams.Classic 1.6.00.22378 (x64/arm64) |
| SHA-256 mismatch | 8 | ECSoftware.Help+Manual.9 9.7.2, ECSoftware.Help+Manual.10 10.0.2/10.0.3/10.1.0, GoTo.GoToAssistAgentDesktopConsole 5.9.6.56 (x86/x64), MaxDiesel.UnrealCommander.Beta 4.2.1.1659, Morningstar.MorningstarDirectPrerequisite 3.20.010 |
| TLS certificate failure | 5 | Amebis.Hipsis 1.9 (x86/x64), Heaventools.PEexplorer 1.99.6, Heaventools.ResourceTunerConsole 2.30.0.0, ManifoldSoftware.Manifold.9 9.0.181 |
| Timeout / unreachable | 4 | AsiasoftOnline.PlayparkDownloader 0.3.6, Memurai.MemuraiDeveloper 4.1.0/4.1.1/4.1.2 |
| Size cap (300 MiB) | 3 | Axosoft.GitKraken 12.1.2, Learnpulse.Screenpresso 2.4.3.0, LingitAS.Lingdys4 4.5.153.0 |

The 12 HTTP 404s are stale upstream URLs in the manifests, not structural
rejections. The TLS failures are publisher-host certificate errors; no
certificate validation was disabled. The three size-cap skips are deliberate
policy decisions. The eight hash mismatches are hard failures; the small
ECSoftware responses, including a 10,464-byte body, are HTML/error bodies, not
MSI bytes, and were not admitted.

### 3.3 Validation and admission

All 131 files in the benign corpus passed a structural MSI identity check:

| Validation result | Files |
|---|---:|
| Production-gate confirmation (33 baseline records without an explicit method field, plus 62 expansion `inspect_msi_file` results) | **95** |
| Dataset-only streaming CFB confirmation | **36** |
| Neither (not admitted) | **0** |

The 36 streaming confirmations break down as 7 large installers downloaded in
the earlier cycle but rejected by the 50 MiB production window, and 29 expansion
installers whose FAT/directory lies beyond that window. Each such record carries
`validation_method: streaming_cfb_directory_v1` and
`production_inspect_confirmed: false`. The verifier reads only the CFB header,
DIFAT/FAT entries needed to follow the directory chain, and directory sectors;
it never reads stream bodies or payload bytes.

Authenticode was collected for every admitted benign file:

| Authenticode status | Files | Confidence |
|---|---:|---|
| `Valid` | 79 | high |
| `NotSigned` | 49 | medium |
| `UnknownError` | 3 | medium |

A valid signature is context, not a benign label. The high-confidence count is
therefore 79; the remaining 52 are structurally confirmed but unsigned or
unvalidated.

There are **132 benign download records** and **131 physically present files**.
One legacy `ChristianKindahl.InfraRecorder` record (`download.msi`, SHA-256
`332704763605252e...`) is unavailable because a filename collision before
hash-prefixed naming left a different file at that path. It is recorded as
unavailable, not admitted, and not counted as a structural failure. There were
zero structural rejections among the 131 present files.

The canonical manifest is append-only: the 33 baseline records are carried
through unchanged, 98 new records are appended, and `merge_benign_manifest.py`
refuses to run if a baseline hash disappears or a baseline label/confidence
changes.

| Final benign metric | Value |
|---|---:|
| Admitted unique MSI | **131** |
| Unique packages | **57** |
| Unique publishers | **29** |
| Total bytes | **13,528,963,831** |
| High / medium confidence | 79 / 52 |
| Cross-label overlap with malicious set | **0** |

---

## 4. Malicious expansion

### 4.1 Signature refresh and candidate inventory

The original `get_file_type` query is capped at **100** recent MSI records even
when a larger `limit` is requested. To reach older submissions, the expansion
ran **57 per-family `get_siginfo` queries** (`limit=1000`), one for each
malware signature in the tracking set. The queries ran from 11:30:47Z to
11:34:23Z:

| Query outcome | Signatures |
|---|---:|
| `ok` and produced at least one MSI | 41 |
| `ok` with rows but no MSI | 10 |
| `no_results` | 6 |
| **Total** | **57** |

The six `no_results` signatures were LummaC2, ISFB, Ursnif, QakBot, Bazar, and
Warzone. The ten queries with rows but no MSI were SectoPRAT, RedLine, Formbook,
Emotet, VenomRAT, MysticStealer, NanoCore, LokiBot, Dridex, and GuLoader. In
total the queries inspected **31,759 rows** and yielded **709 unique
SHA-256-distinct MSI records** across **41 signatures**, all after filtering
`file_type == "msi"`. Thirty-two hashes overlap the original 103-record pool, so
**677** of the 709 are new.

The refreshed candidate classification:

| Pool | Records | High | Medium | Low | Uncertain |
|---|---:|---:|---:|---:|---:|
| Original window plus 3 `get_info` leads | 103 | 30 | 22 | 29 | 22 |
| Signature refresh | 709 | 709 | 0 | 0 | 0 |
| Combined unique pool after dedup | 780 | 709 | 22 | 29 | 20 |

A high-tier record requires an abuse.ch signature that names a known malware
family; MalwareBazaar membership alone is never a label. The refresh includes
five `QuasarRAT` records under the exact abuse.ch spelling. Two original-window
uncertain records (`7573f14a...` WARDENStealer and `8caf219c...` Loda) were
promoted to high by refreshed signature evidence, so the combined uncertain
count is 20, not 22. The 29 low records are 28 ConnectWise and 1 NetSupport
dual-use RMM entries; they remain excluded from malicious ground truth.

After excluding the 30 hashes acquired in the earlier cycle, **679** new
signature-matched candidates remained. The final unacquired pool after this
cycle's downloads is **579 high-tier candidates** across **19 families** and
**7,174,164,260 bytes**, first seen from 2022-06-07 to 2026-11-19.

### 4.2 Selection and download

**100** high-tier candidates were selected across **36 signatures** by
round-robin, smallest-file-first within each signature. The selection policy
prevents one large family from dominating the batch.

| Selection metric | Value |
|---|---:|
| Selected candidates | 100 |
| Unique SHA-256 hashes | 100 |
| Signatures represented | 36 |
| Selection bytes | 550,956,392 |
| Maximum file | 77,143,040 |
| Selection cap | 157,286,400 (150 MiB) |
| Policy | round-robin across signatures, smallest first |

All **100** selected files were downloaded with `get_file`, SHA-256 verified on
the extracted MSI bytes, and structurally validated:

| Download result | Value |
|---|---:|
| Downloaded and SHA-256 verified | **100 / 100** |
| Download failures | **0** |
| Structural validation failures | **0** |
| HTTP 429 responses | **0** |
| Selected hashes duplicating external Matanbuchus samples | 3 |
| New unique samples added | **97** |
| New unique bytes added | **550,268,264** |

Three selected hashes (`2d8740ea`, `5dcbffef`, `4fd90cf6`) are byte-identical
229,376-byte Matanbuchus samples already in the external corpus. They are
counted once in the combined manifest. Apart from those duplicates, every new
download is a production-confirmed MSI; the only streaming-confirmed sample in
the malicious corpus remains the earlier 60 MB CobaltStrike file.

MalwareBazaar serves **AES-128 WinZip archives** (compression method 99, vendor
`AE`); `pyzipper`'s `AESZipFile` decrypts them with the documented password
`infected`. The downloads used the documented endpoint only. A small number of
transient connection timeouts were retried with exponential backoff and
succeeded; no request was made through a proxy, mirror, or alternate endpoint.
The abuse.ch FAQ states a 2,000-per-IP-per-day download limit; the expansion
stayed well below it and did not test the boundary.

### 4.3 External public MSI samples

Two public malware-traffic-analysis.net research bundles contained actual MSI
payloads with published IOC hashes. Both are password-protected public research
archives. Only `.msi` members whose SHA-256 matched the published IOC were
extracted.

| Source | Bundle | Bundle SHA-256 | MSI members |
|---|---|---|---:|
| MTA 2022-06-16 | `2022-06-16-Matanbuchus-and-malware-and-artifacts.zip` (10,623,534 bytes) | `972b2f8b62a6352acbade512c48102ff1259a61552b3871fec54a75f2611c33f` | 7 Matanbuchus |
| MTA 2023-01-16 | `2023-01-16-malware-and-artifacts-from-infection.zip` (37,556,001 bytes) | `54b5c92d6e84f0a257756333b432cc4d879ccd816020635909e0ec52c59b3b60` | 1 fake 7-Zip / Redline |

The seven Matanbuchus hashes are corroborated by SANS ISC diary 28752. The fake
7-Zip installer is the IOC `7z2201-x64.msi`, SHA-256
`d5370c76769237e9d5200c66690ae6f34e1b785fc37dad57d72e839218d5fb58`
(2,428,416 bytes); it delivers Redline and carries additional families
Gozi/ISFB and GongShell. It is one sample, not three.

The external set is **8 records** but only **5 unique contributions** after the
three Matanbuchus hashes were also acquired from MalwareBazaar: four
external-only Matanbuchus files and one Redline installer. `Matanbuchus` in the
combined family table therefore has 8 unique samples, not 11.

### 4.4 CobaltStrike: 60 MB sample

`AdvancedIPScanner.msi` (`db6726180b2fc1f6...`), 60,317,696 bytes, matched its
published SHA-256. Production `inspect_msi_file` returned `confirmed=False`,
`window_truncated=True`, and `cfb_directory_unreadable`: the shared walker loads
FAT sectors beyond the 50 MiB window even though the directory is at offset
8 KiB.

The dataset-only streaming verifier read **8,704 metadata bytes** and confirmed:

| Field | Value |
|---|---|
| Streams | 23 |
| Directory sectors | 1 |
| FAT sectors read | 1 |
| SummaryInformation present | true |
| Mangled string pool present | true |
| Mangled table streams present | true |

The same `msi_identity_from_names` rule used by production was applied. The
sample is counted as high-confidence malicious with
`production_inspect_confirmed: false`; the production analyzer, window, and
serving path were not changed. Seven other malicious files exceed 50 MiB and
were confirmed by production `inspect_msi_file`; CobaltStrike is the only
malicious streaming case. Regression tests for the streaming verifier pass
4/4.

### 4.5 Combined malicious inventory

| Metric | Value |
|---|---:|
| Unique confirmed malicious MSI | **135** |
| MalwareBazaar / external-only | 130 / 5 |
| Raw acquisition records | 138 |
| Raw bytes acquired | 979,379,728 |
| Duplicate records removed | 3 |
| Duplicate bytes removed | 688,128 |
| Families | **41** |
| Total bytes validated (unique) | **978,691,600** |
| Production-confirmed | 134 |
| Streaming-confirmed | 1 |
| Unconfirmed after download | 0 |
| Cross-label overlap with benign set | **0** |

| Family | Samples |
|---|---:|
| PavinLoader | 11 |
| Arechclient2 | 8 |
| Matanbuchus | 8 |
| RemcosRAT | 6 |
| Amadey | 5 |
| CobaltStrike | 5 |
| SnappyClient | 5 |
| ValleyRAT | 5 |
| BumbleBee | 4 |
| IcedID | 4 |
| Latrodectus | 4 |
| Loda | 4 |
| njrat | 4 |
| Pikabot | 4 |
| SilverFox | 4 |
| Stealc | 4 |
| STRRAT | 4 |
| DarkGate | 3 |
| Gh0stRAT | 3 |
| HijackLoader | 3 |
| MetaStealer | 3 |
| Nitol | 3 |
| SalatStealer | 3 |
| Socks5Systemz | 3 |
| AgentTesla | 2 |
| AsyncRAT | 2 |
| EternidadeStealer | 2 |
| Gozi | 2 |
| RevStealer | 2 |
| TrickBot | 2 |
| Vidar | 2 |
| XWorm | 2 |
| BitRAT | 1 |
| DCRat | 1 |
| FunStealer | 1 |
| NodeStealer | 1 |
| RaccoonStealer | 1 |
| Redline | 1 |
| SnakeKeylogger | 1 |
| WARDENStealer | 1 |
| ZigClipper | 1 |
| **Total** | **135** |

### 4.6 Authenticode context

Authenticode was collected for all 135 unique samples:

| Status | Samples |
|---|---:|
| `NotSigned` | 100 |
| `Valid` | 19 |
| `UnknownError` | 12 |
| `HashMismatch` | 4 |

The 19 `Valid` cases include:

| Family | Valid | Notable signer(s) |
|---|---:|---|
| Amadey | 4 | `CN=Action1 Corporation` |
| njrat | 4 | `CN=MATTHEW PIGG` (3), `CN=Tryphena Lewis` (1) |
| Pikabot | 3 | `CN=Get Natural ApS` (2), `CN=SOFT BLANKET LTD` (1) |
| BumbleBee | 3 | `LLC Best Consult`, `LLC Vector`, `LLC Alliance` |
| TrickBot | 2 | `CN=D&K ENGINEERING` |
| DarkGate | 1 | `CN=MK ZN s.r.o.` |
| HijackLoader | 1 | `CN=BNY Holding Aps` |
| CobaltStrike | 1 | `CN=Sierra Brumfield` |

The four `HashMismatch` records are all STRRAT. Signed malware is still malware;
a `Valid` signature is context, not a benign label.

---

## 5. Readiness reassessment

| Criterion | Target | Observed | Status |
|---|---|---:|---|
| Unique confirmed benign MSI | >= 100 (stretch 120-150) | **131** | **PASS** (stretch met) |
| Unique confirmed malicious MSI | >= 100 | **135** | **PASS** (surplus 35) |
| Malicious family diversity | >= 10 | **41** | **PASS** |
| Group-aware split without family leakage | >= 2 families with >= 2 samples | **32 families** | **PASS** |
| Safe static-only acquisition | required | satisfied | **PASS** |
| Cross-label SHA-256 overlap | 0 | **0** | **PASS** |

Multi-sample families available for grouped splitting (32): PavinLoader 11,
Arechclient2 8, Matanbuchus 8, RemcosRAT 6, Amadey 5, CobaltStrike 5,
SnappyClient 5, ValleyRAT 5, BumbleBee 4, IcedID 4, Latrodectus 4, Loda 4,
njrat 4, Pikabot 4, SilverFox 4, Stealc 4, STRRAT 4, DarkGate 3, Gh0stRAT 3,
HijackLoader 3, MetaStealer 3, Nitol 3, SalatStealer 3, Socks5Systemz 3,
AgentTesla 2, AsyncRAT 2, EternidadeStealer 2, Gozi 2, RevStealer 2, TrickBot 2,
Vidar 2, XWorm 2.

**Verdict:** `ready`. The malicious gate passes by **35 samples**. Benign supply
meets the 120-150 stretch range, family diversity is more than four times the
target, and 32 families can support grouped train/validation/test splits without
family leakage. The recorded decision is
`retrain_review_eligible_no_training_performed`.

The corpus is now close to balanced (131 benign / 135 malicious). It is large
enough for a supervised retrain review, but this task did not train, tune,
calibrate, or register a model. The gate result is a data-readiness statement,
not a detection claim. The remaining 579 high-tier candidates are a reserve for
future expansion; they are not needed for the gate.

An unsupervised anomaly model remains rejected: without a separately held-out
malicious evaluation set and a defined operating point, it cannot be calibrated
or distinguished from a random score. The supervised route is now the
appropriate next step in a separately authorized training cycle.

---

## 6. Exact gaps and unsuccessful acquisition

### 6.1 Benign

- **32 of 123** expansion candidates were not acquired: 12 HTTP 404, 8 SHA-256
  mismatches, 5 TLS certificate failures, 4 timeouts/unreachable, 3 size-cap
  skips.
- **1** legacy download record is unavailable because of a pre-hash-prefix
  filename collision; it is not counted as admitted or as a structural failure.
- **0** downloaded benign files failed structural validation.
- **36** admitted benign files required the dataset-only streaming verifier;
  their `production_inspect_confirmed` flag is false.
- Benign coverage is 57 packages and 29 publishers. It is broad enough for the
  gate but remains WinGet-centric; no independent benign source was added.

### 6.2 Malicious

- **100 of 100** selected high-tier samples were downloaded and validated;
  there were **0** download failures and **0** structural failures.
- **3** selected hashes duplicate external Matanbuchus samples; they are counted
  once in the combined manifest.
- **579** high-tier signature-refresh candidates remain unacquired: 19
  families, 7,174,164,260 bytes. They were not requested because the gate was
  already met.
- **71** lower-tier metadata-only records remain unacquired: 22 medium, 29 low,
  20 uncertain in the combined classification. They are not acceptable ground
  truth without bytes and independent evidence.
- **0** downloaded malicious files failed structural validation.
  `malicious_rejected.jsonl` and `external_malicious_rejected.jsonl` are empty.
- The original 100-record window's historical 73 metadata-only records remain
  documented in `malwarebazaar_remaining_candidates.json`; two uncertain
  records were later promoted to high by refreshed signature evidence
  (WARDENStealer and Loda).

### 6.3 Source coverage and exhaustion

- The signature refresh expanded the MalwareBazaar MSI supply from 100 recent
  records to **709 unique MSI records across 41 signatures**, with 31,759 rows
  inspected. Six signatures returned no results and ten returned rows without
  MSI; those are recorded in `malwarebazaar_signature_queries.jsonl`.
- MalwareBazaar browse/download pages are bot-gated. The challenge was not
  bypassed. The refresh and downloads used the documented API endpoint with an
  operator-supplied credential supplied only through the process environment.
- Triage public reports expose filenames and behavior, but sample download
  requires an authenticated `globalThis.auth` session; the API returned HTTP 401
  without an authorization header.
- Malware-traffic-analysis.net year indexes for 2016-2026 contain no additional
  downloadable MSI payloads beyond the two bundles used here; one `.msix` post
  is an unsupported format.
- SANS ISC diaries found in earlier cycles either corroborate the Matanbuchus
  hashes or describe MSI construction without publishing sample bytes.
- No manual download was requested for any publicly accessible source.

### 6.4 MalwareBazaar rate-limit record

The earlier acquisition cycle recorded two HTTP 429 responses with
`Retry-After` values of 55,058 s and 52,651 s; each batch run stopped on its
first 429, and no proxy, mirror, or alternate endpoint was used. The retained
block log records that later batches used separately supplied operator
credentials rather than retrying the blocked key; that history is preserved for
audit and is not presented as cooldown-safe retry behavior. The server's 429
behavior was not fully characterized.

This expansion made 57 signature queries and 100 `get_file` downloads and
received **no 429**. The credential was supplied only through
`MALWAREBAZAAR_AUTH_KEY` in the process environment. The abuse.ch FAQ states a
2,000-per-IP-per-day download limit; the expansion stayed well below it. No key
material is stored in the evidence.

---

## 7. Model and production integrity

- `msi_candidate v0.2.0` was **not trained**. No artifact, sidecar, threshold,
  feature schema, or registry entry was created or changed.
- `models/msi_candidate_v0.1.0.joblib` SHA-256:
  `e64dd2c7c0a15123ef9dcda7e2b6e8193b7d9976a47a1eda59f142367fdac7b4`.
- `models/msi_candidate_v0.1.0.json` SHA-256:
  `e703b28827df751f84916505f6ce788993e5189c71e8e9f4c114af1ebe60c403`.
- Sidecar state: `status: active_report_only`, `report_only: true`,
  threshold `0.05`, 97 features, schema `dd4ecd27286f45a3`.
- The MSI analyzer, inspection window, serving route, and compatibility record
  are unchanged. The dataset-only streaming verifier lives under
  `experiments/` and is not imported by production.
- `v0.1.0` metrics (MCC 0.0, FPR 1.0, ROC-AUC 0.5) came from duplicated
  synthetic fixtures and are **not** detection performance. The model remains
  pipeline validation only.

---

## 8. Evidence artifacts

| Artifact | Purpose |
|---|---|
| `winget_expansion_selection.json` / `winget_expansion_selection_summary.json` | 123 selected benign candidates, 60 packages, architecture mix |
| `winget_benign_msi.jsonl` | 132 benign download records with verified SHA-256 |
| `benign_expansion_attempts.jsonl` | Every expansion download attempt and failure |
| `benign_expansion_failures.jsonl` | 32 not-acquired candidates with failure class |
| `benign_expansion_summary.json` | Download statuses, verified packages/bytes/architectures |
| `benign_msi_validation.jsonl` | Production structural results for 131 files |
| `benign_streaming_validation.jsonl` | Streaming fallback results for the 36 production-window rejects |
| `benign_authenticode.json` | Authenticode status/signers for 131 files |
| `benign_manifest_baseline_2026-11-19.jsonl` | Immutable 33-record pre-expansion manifest |
| `benign_manifest_expanded.jsonl` | 131-record regenerated admitted set |
| `benign_manifest.jsonl` | Canonical 131-record manifest, baseline unchanged |
| `benign_manifest_merge_summary.json` | Append-only merge audit |
| `benign_rejected.jsonl` | 1 unavailable legacy path-collision record |
| `malwarebazaar_msi_metadata.json` | Raw original 100-record MSI metadata response |
| `malwarebazaar_msi_metadata_full_2026-11-19.json` | Refreshed 100-record `get_file_type` snapshot |
| `malwarebazaar_signature_queries.jsonl` | 57 per-signature queries with row and MSI counts |
| `malwarebazaar_msi_metadata_signature_refresh_2026-11-19.json` | 709 signature-matched MSI records |
| `malwarebazaar_msi_candidates.jsonl` | 103 classified original-window candidates |
| `malwarebazaar_refresh_candidates.jsonl` | 579 unacquired high-tier refresh candidates |
| `malwarebazaar_refresh_summary.json` | Remaining counts, 19 families, bytes, date range |
| `malwarebazaar_refresh_selection_2026-11-19.jsonl` | 100 selected high-tier download candidates |
| `malwarebazaar_refresh_selection_summary.json` | Selection counts, 36 signatures, bytes, cap, policy |
| `malwarebazaar_acquired_msi.jsonl` | 130 acquired MalwareBazaar samples |
| `malwarebazaar_msi_validation.jsonl` | Structural results for all 130 |
| `malwarebazaar_remaining_candidates.json` | Historical 73 metadata-only records from the original window |
| `malicious_manifest_baseline_2026-11-19.jsonl` | Immutable 30-record pre-expansion malicious manifest |
| `malicious_manifest.jsonl` | 130 confirmed MalwareBazaar samples |
| `malicious_authenticode.json` | Authenticode context for the 130 MalwareBazaar samples |
| `external_acquisition.jsonl` | 8 external MSI records with source provenance |
| `external_malicious_manifest.jsonl` | 8 confirmed external records (5 unique contributions) |
| `external_malicious_validation.jsonl` | Production structural results for the 8 |
| `external_authenticode.json` | Authenticode context for the 8 |
| `combined_malicious_manifest.jsonl` | Canonical 135-sample combined view |
| `combined_malicious_summary.json` | Source, family, byte, and method counts |
| `cobaltstrike_streaming_validation.jsonl` | Metadata-only CobaltStrike evidence |
| `verify_large_msi.py` | Dataset-only bounded CFB directory verifier |
| `query_malwarebazaar_signatures.py` | 57-signature refresh and evidence generator |
| `build_malwarebazaar_refresh_candidates.py` | Candidate dedup, classification, and selection |
| `validate_benign_streaming_fallback.py` | Streaming revalidation for benign rejects |
| `merge_benign_manifest.py` | Append-only benign manifest merge |
| `summarize_benign_expansion.py` | Selection/download/failure summary generator |
| `acquisition_summary.json` | Consolidated counts, overlaps, signatures, rate-limit record |
| `readiness_assessment.json` | Machine-readable gates and decision |

---

## 9. Reproduction

```powershell
# Benign selection and resumable downloads (existing sparse WinGet clone)
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\select_winget_expansion.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\download_winget_expansion.py --offset 0 --limit 65
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\download_winget_expansion.py --offset 65 --limit 35
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\download_winget_expansion.py --offset 100 --limit 23

# Benign validation, signatures, append-only manifest
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\validate_benign_msis.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\validate_benign_streaming_fallback.py
powershell -NoProfile -File experiments\msi_candidate\real_world_dataset\collect_benign_authenticode.ps1
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\build_benign_manifest.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\merge_benign_manifest.py

# MalwareBazaar signature refresh (credential from the process environment only)
$env:MALWAREBAZAAR_AUTH_KEY = '<operator-supplied-key>'
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\query_malwarebazaar_signatures.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\build_malwarebazaar_refresh_candidates.py

# Download the 100-sample selection in resumable batches; stop on any 429
$env:MB_CANDIDATES_PATH = 'D:\MalGuard\experiments\msi_candidate\real_world_dataset\malwarebazaar_refresh_selection_2026-11-19.jsonl'
$env:MB_TIERS = 'high'
$env:MB_MAX_FILE_BYTES = '157286400'
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\download_malwarebazaar_msi.py

# Malicious signatures and structural validation
powershell -NoProfile -File experiments\msi_candidate\real_world_dataset\collect_malicious_authenticode.ps1
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\validate_malicious_msis.py

# External malicious samples (hash-published IOC members only)
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\acquire_matanbuchus_msis.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\build_external_acquisition.py
powershell -NoProfile -File experiments\msi_candidate\real_world_dataset\collect_external_authenticode.ps1
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\validate_external_samples.py

# Combined malicious view, readiness, consolidated evidence
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\build_combined_malicious_manifest.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\assess_readiness.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\build_acquisition_summary.py

# Streaming verifier regression tests
.\.venv\Scripts\python.exe -m pytest tests\unit\test_analyzers\test_msi_streaming_inventory.py -q
```

The benign downloader is resumable and skips files whose existing hash already
matches. It verifies `InstallerSha256` on the downloaded bytes and refuses to
admit a mismatch. Do not wrap it in a retry loop. The MalwareBazaar downloader
uses `MALWAREBAZAAR_AUTH_KEY` only from the process environment, walks high-tier
candidates first, verifies the extracted MSI hash, and stops immediately on any
429. Keep the credential out of scripts, logs, and evidence.

---

## 10. Compliance statement

- No sample was installed, executed, passed to `msiexec`, or had its payload
  run.
- No sample was uploaded to a scanner or third party.
- No unnecessary archive member was extracted, and no embedded cabinet or
  payload was opened.
- No credential was persisted in repository artifacts. The MalwareBazaar
  credential was supplied only through the process environment; no key material
  appears in this report or the evidence tree.
- No bot challenge or authentication boundary was bypassed.
- No rate limit was bypassed by proxy, mirror, or alternate endpoint. The
  earlier cycle's 429 history is disclosed in section 6.4 and in the acquisition
  report; this expansion received no 429.
- The source datasets and the `v0.1.0` model artifacts were not modified.
- No model was retrained, tuned, or registered.
