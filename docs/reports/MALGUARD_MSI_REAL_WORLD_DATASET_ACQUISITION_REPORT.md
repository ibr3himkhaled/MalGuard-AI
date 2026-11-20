# MalGuard - MSI Real-World Dataset Acquisition Report

**Date:** 2026-11-19
**Evidence cut-off:** 2026-11-19T11:55Z
**Candidate under review:** `msi_candidate v0.1.0` (active, report-only)
**Dataset root:** `D:\MalGuard_Datasets\MSI_Research`
**Evidence root:** `experiments/msi_candidate/real_world_dataset/`
**Verdict:** **READY FOR RETRAIN REVIEW - 135/100 VALIDATED MALICIOUS MSI; 131 BENIGN; 41 FAMILIES; NO v0.2.0 TRAINED**

---

## 1. Executive summary

- **Benign real-world MSI (unchanged):** The WinGet MSI inventory contains
  **887** `InstallerType: msi` entries, **848** unique installer hashes, and
  **76** package identifiers. The expansion selected **123** candidates from
  **60** packages; **91** were downloaded and hash-verified. Revalidation
  recovered **7** previously rejected baseline installers with the dataset-only
  streaming verifier. The final benign set is **131 unique structurally
  confirmed MSI files**, **57 packages**, **29 publishers**, and
  **13,528,963,831 bytes** (about 12.6 GiB).
- **Benign signatures (unchanged):** **79** files carry a Windows `Valid`
  Authenticode signature (high confidence); **49** are `NotSigned` and **3** are
  `UnknownError` (medium confidence). A valid signature is context, not a
  benign label.
- **Malicious metadata:** The original 100-record `get_file_type` window plus
  three `get_info` leads produced **103 classified candidates** (**30 high,
  22 medium, 29 low, 22 uncertain**). A per-family `get_siginfo` signature
  refresh then retrieved
  **709 unique MSI records** across **41 malware signatures**. Thirty-two hashes
  overlap the original 103-record pool, so **677** records are new. After
  excluding the 30 hashes already acquired in the earlier cycle, **679** new
  signature-matched candidates remained.
- **Malicious selection and download:** **100** high-tier candidates were
  selected across **36 signatures** by round-robin, smallest-first within each
  signature. All **100** were downloaded with `get_file`, SHA-256 verified on
  the extracted MSI bytes, and structurally validated. Three selected hashes
  are byte-identical to external Matanbuchus samples already in the corpus and
  are counted once. The download added **97** new unique samples and
  **550,268,264** unique bytes.
- **Malicious corpus (final):** **135 unique confirmed malicious MSI files**,
  **41 families**, **978,691,600 bytes**. This is **130** MalwareBazaar samples
  plus **5** external-only samples: four Matanbuchus MSI files and one fake
  7-Zip installer delivering Redline, Gozi/ISFB, and GongShell. The raw
  acquisition set is 138 records / 979,379,728 bytes; three duplicate
  Matanbuchus hashes (229,376 bytes each) are removed in the combined view.
- **CobaltStrike:** the 60,317,696-byte `AdvancedIPScanner.msi`
  (`db6726180b2fc1f6...`) remains counted as confirmed malicious with
  `production_inspect_confirmed: false`. It is the only malicious sample that
  required the dataset-only streaming verifier. Seven other malicious files
  exceed 50 MiB but were confirmed by production `inspect_msi_file`; truncated
  data beyond the window did not prevent their directory/FAT reads.
- **Signed malware:** **19** of the 135 samples carried a Windows `Valid`
  signature at collection time, **12** returned `UnknownError`, **4** returned
  `HashMismatch`, and **100** were `NotSigned`. Valid signers include
  `Action1 Corporation` (4 Amadey samples), `Sierra Brumfield` (CobaltStrike),
  and 14 other valid samples across DarkGate, njrat, Pikabot, HijackLoader,
  BumbleBee, and TrickBot. Signed malware is still malicious.
- **Dataset readiness:** all gates now pass. Benign is **131/100** (120-150
  stretch target met); malicious is **135/100**; family diversity is **41/10**;
  **32 families** have at least two samples for group-aware splitting.
  Cross-label SHA-256 overlap is **0**. The gate verdict is `ready` with
  decision `retrain_review_eligible_no_training_performed`.
- **Model disposition:** `msi_candidate v0.2.0` is **not trained**. No model,
  threshold, feature schema, serving route, or registry entry was changed.
  `v0.1.0` is preserved unchanged at SHA-256
  `e64dd2c7c0a15123ef9dcda7e2b6e8193b7d9976a47a1eda59f142367fdac7b4`,
  active in report-only mode, threshold `0.05`, 97-feature schema
  `dd4ecd27286f45a3`. It remains pipeline validation, not detection evidence.
- **Rate limits and credentials:** no HTTP 429 was returned during the 57
  signature queries or the 100 downloads in this expansion. An operator
  supplied the MalwareBazaar credential only through the process environment;
  no key material appears in this report or in the evidence tree. No proxy,
  mirror, or alternate endpoint was used. The earlier cycle's two 429 events
  remain recorded for audit and are not presented as cooldown-safe retry
  behavior.

| Metric | Before this cycle | After this cycle |
|---|---:|---:|
| Unique confirmed benign MSI | 131 | **131** |
| Unique confirmed malicious MSI | 38 | **135** |
| Malicious families | 18 | **41** |
| Malicious bytes | 428,423,336 | **978,691,600** |
| Malicious gate | FAIL (38/100) | **PASS (135/100)** |
| Model version | v0.1.0 | **v0.1.0 (unchanged)** |

---

## 2. Scope, safety, and credential handling

- **Static analysis only.** No sample was installed, executed, passed to
  `msiexec`, or had its CustomActions, scripts, or payloads run.
- **No cloud scanning.** No sample was uploaded to VirusTotal or any other
  multi-scanner.
- **No unnecessary extraction.** Public research ZIPs were opened only to read
  the `.msi` members named by the published IOC hash list. No executable, DLL,
  script, pcap, or unrelated member was extracted, opened, or executed.
  MalwareBazaar archives were opened only to extract the `.msi` member being
  acquired.
- **Source data read-only.** Downloaded samples are stored once and hashed;
  source repositories are not modified.
- **Credential handling.** An operator supplied a MalwareBazaar credential for
  this expansion. It was passed only through the process environment variable
  `MALWAREBAZAAR_AUTH_KEY`; it was not written to any manifest, JSONL, log,
  summary, or report. No key material appears in this report or in the evidence
  tree. No keyless request was retried against an authenticated endpoint.
- **Rate-limit policy.** Every run stops immediately on HTTP 429 and honors
  `Retry-After`. No 429 was observed in this expansion. No proxy, mirror, or
  alternate endpoint was used. The two historical 429 events from the earlier
  cycle remain recorded in `malwarebazaar_download_block.json`; that log records
  that later batches used separately supplied operator credentials. The history
  is disclosed for audit and is not presented as cooldown-safe retry behavior;
  the server's 429 behavior was not fully characterized.
- **Drive change.** The `E:` drive exhibited read faults. All new acquisition,
  storage, and validation are on `D:\MalGuard_Datasets\MSI_Research`.

---

## 3. Sources and acquisition method

### 3.1 Benign-Dataset (MuharremAsln/Benign-Dataset)

- Cloned with a normal `git clone --depth 1`.
- Every `*.train` file was read and checked for the OLE/CFB magic
  `D0 CF 11 E0 A1 B1 1A E1`.
- Result: **4,170 files scanned, 0 CFB files, 0 MSI candidates.**
- A confirmatory clone on `D:` failed with a network disconnect (`curl 18`);
  it was not retried because it could not change the zero-MSI result.

### 3.2 WinGet (`microsoft/winget-pkgs`)

- Required method: normal Git clone plus sparse checkout, not only the REST API.
- A fresh clone was made on `D:`:
  `git clone --depth 1 --filter=blob:none --sparse`, followed by
  `git sparse-checkout set manifests`.
- Discovery accepts only manifests where `InstallerType: msi`, and records
  `PackageIdentifier`, `PackageVersion`, `InstallerUrl`, `InstallerSha256`,
  architecture, and scope.
- Download rules: HTTPS only from the publisher URL recorded by WinGet; SHA-256
  must match `InstallerSha256`; bytes must start with the CFB magic; structural
  confirmation is required before a file is admitted.
- New downloads are prefixed with the hash prefix so two packages shipping the
  same file name cannot overwrite each other.
- Expansion selection preferred packages not represented in the admitted
  manifest, then selected at most three additional versions per package, with a
  **300 MiB** per-file cap.

### 3.3 MalwareBazaar

- Endpoint: `https://mb-api.abuse.ch/api/v1/` (the `/api/` path returns HTML).
- **Original window.** Metadata query `get_file_type` with `file_type=msi`
  returned 100 records even when a larger `limit` was requested; three mission
  hash leads were queried with `get_info`. The classified pool is 103.
- **Signature refresh.** `get_file_type` is capped at 100 recent records, so
  older submissions were reached with **57 per-family `get_siginfo` queries**
  (`limit=1000`), one for each signature in the tracking set. The queries ran
  from 11:30:47Z to 11:34:23Z: **51 returned `ok`, 6 returned `no_results`**.
  They inspected **31,759 rows** and yielded **709 unique MSI records** across
  **41 signatures**, all with `file_type == "msi"` after filtering. Thirty-two
  hashes overlap the original 103-record pool, so **677** of the 709 are new.
- Downloads use `get_file`, verify SHA-256 on the **extracted MSI bytes**, and
  require CFB magic. The archive password is the documented `infected`.
- **Archive format:** MalwareBazaar serves **AES-128 WinZip archives**
  (compression method 99, vendor `AE`, strength 1), not ZipCrypto. `pyzipper`'s
  `AESZipFile` decrypts correctly; 7-Zip with `-pinfected` confirms the
  password.
- **Candidate build.** The signature refresh was deduplicated against the
  acquisition manifest and the benign manifest. After excluding the 30 hashes
  acquired in the earlier cycle, **679** new candidates remained, all high tier
  after the signature set was completed. This cycle's 100 downloads then left a
  rebuilt pool of **579** unacquired high-tier candidates. The combined
  candidate pool (original window plus refresh) is **780 unique MSI**:
  **709 high, 22 medium, 29 low, 20 uncertain**.
- **Selection.** **100** high-tier candidates were selected across **36
  signatures** by round-robin, smallest-file-first within each signature. The
  selection is **100 unique SHA-256 hashes**, **550,956,392 bytes**, maximum
  file **77,143,040 bytes**, under a **150 MiB** selection cap.
- **Downloads.** All **100** selected samples were downloaded and SHA-256
  verified. No download failed, no file was rejected, and no HTTP 429 was
  returned. A small number of transient connection timeouts were retried with
  exponential backoff and succeeded; every completed request used the
  documented endpoint only.
- The abuse.ch FAQ states a **2,000 per IP per day** download limit. No limit
  was encountered in this expansion; this is an observation, not a guarantee.

### 3.4 External public MSI research samples

Two public malware-traffic-analysis.net research pages contained actual MSI
payloads with published IOC hashes. Both bundles are password-protected public
research archives; the password scheme is published on the site's about page.
Only `.msi` members whose SHA-256 matched the published IOC were extracted.

| Source | Bundle | Bundle SHA-256 | MSI members | Corroboration |
|---|---|---|---|---:|---|
| `malware-traffic-analysis.net/2022/06/16/index.html` | `2022-06-16-Matanbuchus-and-malware-and-artifacts.zip` (10,623,534 bytes) | `972b2f8b62a6352acbade512c48102ff1259a61552b3871fec54a75f2611c33f` | 7 | SANS ISC diary 28752 lists the same seven SHA-256 values |
| `malware-traffic-analysis.net/2023/01/16/index.html` | `2023-01-16-malware-and-artifacts-from-infection.zip` (37,556,001 bytes) | `54b5c92d6e84f0a257756333b432cc4d879ccd816020635909e0ec52c59b3b60` | 1 | Same-page IOC bundle names `7z2201-x64.msi` with SHA-256 `d5370c76769237e9d5200c66690ae6f34e1b785fc37dad57d72e839218d5fb58` |

Three of the seven Matanbuchus hashes were also downloaded from MalwareBazaar
during this cycle. They are byte-identical duplicates and are counted once in
the combined manifest. The external set therefore contributes **5 unique
samples** to the 135-sample corpus: four external-only Matanbuchus files and the
fake 7-Zip/Redline installer.

No other public MSI sample source produced downloadable bytes:

- MalwareBazaar sample pages are bot-gated ("Checking your browser"); the
  challenge was not bypassed.
- Triage public reports expose MSI filenames and behavior, but the sample
  download button requires an authenticated `globalThis.auth` session; the API
  returns HTTP 401 without an authorization header.
- Malware-traffic-analysis.net year indexes for 2016-2026 contain no further
  MSI-delivery posts beyond the two above and one `.msix` post (unsupported
  format).
- SANS ISC diary 23349 describes malicious MSI construction but publishes no
  sample hashes or downloadable MSI bytes.

---

## 4. Validation methodology

A file is counted as a genuine MSI only when **all** of the following hold:

1. SHA-256 matches the source-declared digest.
2. The byte stream starts with `D0 CF 11 E0 A1 B1 1A E1`.
3. The CFB directory exposes an MSI database identity under the same
   `msi_identity_from_names` rule used by production: SummaryInformation and/or
   the expected MSI system streams, with recognized tables where available.
4. For benign files, Authenticode status is collected as supporting evidence
   (`Valid` raises confidence to high; unsigned/unvalidated remains medium).
5. Duplicate byte streams are collapsed by SHA-256.

Extension and magic bytes alone are never sufficient. Each production check runs
in an isolated child process with a 30-second timeout so a malformed file cannot
wedge the batch. Malicious Authenticode is collected as **context**, not as a
label: signed malware is still malicious.

### 4.1 Production window and dataset-only streaming fallback

The production MSI inspection window is **50 MiB** (`MSI_INSPECTION_WINDOW`),
not 16 MiB. `inspect_msi_file` reads one contiguous 50 MiB window. A large
installer can place FAT sectors beyond that window even when its directory is
near the front of the file; the shared walker then returns
`cfb_directory_unreadable`.

The dataset-only verifier `verify_large_msi.py` seeks directly to the CFB
header, the DIFAT entries, the FAT sectors needed to follow the directory
chain, and the directory sectors. It never reads stream bodies, cabinets, or
payload bytes, and it never changes production behavior. It applies the same
`msi_identity_from_names` rule, so it is supplementary structural evidence, not
a weaker label rule.

Result in this cycle:

- **36 benign files** were confirmed only by the streaming verifier (7 baseline
  large installers plus 29 expansion installers).
- **1 malicious file** (CobaltStrike, 60,317,696 bytes) was confirmed only by
  the streaming verifier.
- **7 other malicious files** exceed 50 MiB but were confirmed by production
  `inspect_msi_file`; `window_truncated=True` alone does not mean the directory
  was unreadable.
- All streaming-confirmed records carry
  `validation_method: streaming_cfb_directory_v1` and
  `production_inspect_confirmed: false`.

### 4.2 Manifest immutability

- The pre-expansion benign manifest is preserved verbatim as
  `benign_manifest_baseline_2026-11-19.jsonl` (33 records).
- The canonical `benign_manifest.jsonl` is built by appending 98 new records to
  those 33 records; `merge_benign_manifest.py` refuses to run if a baseline hash
  disappears or a baseline label/confidence changes.
- The 30-record MalwareBazaar malicious manifest from the earlier cycle is
  preserved verbatim as `malicious_manifest_baseline_2026-11-19.jsonl`. The
  canonical `malicious_manifest.jsonl` now has 130 records; all 30 baseline
  records are present with zero field changes.
- The 8 external records live in `external_malicious_manifest.jsonl`; the
  135-record `combined_malicious_manifest.jsonl` is a generated view with
  `manifest_origin` provenance.
- One legacy benign record (`ChristianKindahl.InfraRecorder` `download.msi`,
  SHA-256 `332704763605252e...`) is recorded as unavailable because a filename
  collision before hash-prefixed naming left a different file at the same path.
  It is **not** counted as admitted and **not** counted as a structural failure.

---

## 5. Results

### 5.1 Benign acquisition and validation

Discovery on the fresh clone:

| Metric | Value |
|---|---:|
| Entries with `InstallerType: msi` | 887 |
| Unique installer SHA-256 | 848 |
| Unique package identifiers | 76 |

Expansion selection:

| Metric | Value |
|---|---:|
| Selected candidates | 123 |
| Unique package identifiers | 60 |
| Candidates from packages absent from the admitted pool | 45 |
| Selection mix | 48 x86, 62 x64, 8 arm64, 5 neutral |
| Per-file size cap | 300 MiB |

Download and validation:

| Metric | Value |
|---|---:|
| Selected URLs attempted | 123 |
| Downloaded and SHA-256 verified | 91 |
| Not acquired | 32 |
| Verified expansion bytes | 9,669,453,154 |
| Benign download records (all cycles) | 132 |
| Benign files present / admitted | 131 / **131** |
| Rejected records (legacy path collision, not structural) | 1 |
| Unique confirmed benign MSI (final) | **131** |
| Unique packages (final) | **57** |
| Unique publishers (final) | **29** |
| Authenticode `Valid` (high confidence) | 79 |
| `NotSigned` (medium confidence) | 49 |
| `UnknownError` (medium confidence) | 3 |
| Total admitted bytes | 13,528,963,831 |
| Production-gate confirmation (includes 33 baseline records) | 95 |
| Streaming-confirmed | 36 |
| Cross-label SHA-256 overlap with malicious set | 0 |

The final 131 admitted files are the 33 records in the baseline manifest, 7
large installers that were downloaded in the earlier cycle but first confirmed
by the streaming verifier in this cycle, and 91 new expansion downloads. The
33-record baseline manifest was not rewritten.

Download failures (32 candidates):

| Failure class | Count | Packages / versions |
|---|---:|---|
| HTTP 404 | 12 | ALE.Rainbow 2.174.1.0 (x86/x64/neutral), Donkz.RemoteDesktopPlus 7.0.1, IDrive.IDrive 7.0.1.0, LorenEteval.Furious 0.6.3, MilosParipovic.OneCommander 3.44.1, alexx2000.DoubleCommander 1.0.1 (x86/x64) and 0.9.10, Microsoft.Teams.Classic 1.6.00.22378 (x64/arm64) |
| SHA-256 mismatch | 8 | ECSoftware.Help+Manual.9 9.7.2, ECSoftware.Help+Manual.10 10.0.2/10.0.3/10.1.0, GoTo.GoToAssistAgentDesktopConsole 5.9.6.56 (x86/x64), MaxDiesel.UnrealCommander.Beta 4.2.1.1659, Morningstar.MorningstarDirectPrerequisite 3.20.010 |
| TLS certificate failure | 5 | Amebis.Hipsis 1.9 (x86/x64), Heaventools.PEexplorer 1.99.6, Heaventools.ResourceTunerConsole 2.30.0.0, ManifoldSoftware.Manifold.9 9.0.181 |
| Timeout / unreachable | 4 | AsiasoftOnline.PlayparkDownloader 0.3.6, Memurai.MemuraiDeveloper 4.1.0/4.1.1/4.1.2 |
| Size cap (300 MiB) | 3 | Axosoft.GitKraken 12.1.2, Learnpulse.Screenpresso 2.4.3.0, LingitAS.Lingdys4 4.5.153.0 |

The hash mismatches are treated as failed acquisitions, not as samples. The
small ECSoftware responses, including a 10,464-byte body, are HTML/error bodies,
not MSI bytes. No mismatched body was admitted.

### 5.2 Malicious metadata classification

Source pools:

| Pool | Records | High | Medium | Low | Uncertain |
|---|---:|---:|---:|---:|---:|
| Original `get_file_type` window plus 3 `get_info` leads | 103 | 30 | 22 | 29 | 22 |
| Per-family `get_siginfo` signature refresh | 709 | 709 | 0 | 0 | 0 |
| Combined unique candidate pool after dedup | 780 | 709 | 22 | 29 | 20 |

Important qualifiers:

- MalwareBazaar membership is **not** a label. Each record carries its own
  evidence string in the JSONL.
- A high-tier record requires an abuse.ch signature that names a known malware
  family. All 709 signature-refresh records meet that rule. The original 30
  high-tier records use the same rule.
- The refresh includes five `QuasarRAT` records under the exact abuse.ch
  spelling. Two original-window uncertain records (`7573f14a...` WARDENStealer
  and `8caf219c...` Loda) were promoted to high by refreshed signature evidence,
  so the combined uncertain count is 20, not 22.
- The 29 low-confidence records are 28 `ConnectWise` and 1 `NetSupport` entry.
  These are legitimate remote-management tools that are frequently abused; they
  remain low confidence and are not used as malicious ground truth.
- All 100 selected samples were high tier at selection time. No medium, low, or
  uncertain record was selected.

Selection and download result:

| Metric | Value |
|---|---:|
| New signature-matched candidates after excluding the 30 earlier acquisitions | 679 |
| Selected for download | 100 |
| Unique hashes selected | 100 |
| Signatures represented in the selection | 36 |
| Selection bytes | 550,956,392 |
| Maximum selected file | 77,143,040 |
| Selection cap | 157,286,400 (150 MiB) |
| Downloaded and SHA-256 verified | 100 |
| Download failures | 0 |
| Structural validation failures | 0 |
| Selected hashes duplicating external samples | 3 |
| New unique samples added | 97 |
| New unique bytes added | 550,268,264 |
| HTTP 429 responses | 0 |

### 5.3 Malicious bytes acquired and validated

| Metric | Value |
|---|---:|
| Unique confirmed malicious MSI | **135** |
| MalwareBazaar confirmed | 130 |
| External-only confirmed | 5 |
| Raw acquisition records | 138 |
| Raw bytes acquired | 979,379,728 |
| Duplicate records removed | 3 |
| Duplicate bytes removed | 688,128 |
| Total bytes validated (unique) | 978,691,600 |
| Combined unique corpus (benign + malicious) | 266 files / 14,507,655,431 bytes |
| Unconfirmed after download | 0 |
| Malware families | **41** |
| Production-confirmed (`inspect_msi_file`) | 134 |
| Streaming-confirmed | 1 (CobaltStrike) |
| Cross-label SHA-256 overlap with benign set | 0 |
| Both-label records | 0 |

Family counts in the combined unique corpus:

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

External public samples:

| Family | Records | Unique contribution | Hashes (prefix) | Source / evidence |
|---|---:|---:|---|---|
| Matanbuchus | 7 | 4 | `face46e6`, `e22ec74c`, `2d8740ea`, `5dcbffef`, `c6e9477f`, `4fd90cf6`, `7e37d028` | MTA 2022-06-16 research bundle; SANS ISC diary 28752 lists the same hashes and campaign |
| Redline (plus Gozi/ISFB and GongShell) | 1 | 1 | `d5370c76` | MTA 2023-01-16 fake 7-Zip infection bundle; same-page IOC names `7z2201-x64.msi`, 2,428,416 bytes |

Three Matanbuchus hashes (`2d8740ea`, `5dcbffef`, `4fd90cf6`) were also acquired
from MalwareBazaar this cycle; they are the same 229,376-byte files. The combined
manifest keeps one copy of each. The Redline installer is a multi-payload fake
7-Zip package; `family` records the primary reported payload and
`additional_families` records Gozi/ISFB and GongShell. It is one sample, not
three.

### 5.4 CobaltStrike streaming confirmation

`AdvancedIPScanner.msi` (`db6726180b2fc1f6...`), 60,317,696 bytes, was
downloaded with a matching SHA-256. Production `inspect_msi_file` returned
`confirmed=False` with `window_truncated=True` and
`cfb_directory_unreadable`, because the walker loads FAT sectors beyond the
50 MiB window even though the directory is at offset 8 KiB.

The dataset-only verifier read **8,704 metadata bytes** and confirmed:

| Field | Value |
|---|---|
| Streams | 23 |
| Directory sectors | 1 |
| FAT sectors read | 1 |
| SummaryInformation present | true |
| Mangled string pool present | true |
| Mangled table streams present | true |

This is the same identity rule used by production. The sample is counted as
high-confidence malicious, with `production_inspect_confirmed: false`. Seven
other malicious samples exceed 50 MiB and were confirmed by production
`inspect_msi_file`; CobaltStrike is the only malicious streaming case.

### 5.5 Signed malware

Authenticode was collected for all 135 confirmed malicious files:

| Status | Count |
|---|---:|
| `NotSigned` | 100 |
| `Valid` | 19 |
| `UnknownError` | 12 |
| `HashMismatch` | 4 |

The 19 `Valid` cases by family:

| Family | Valid signatures | Notable signer(s) |
|---|---:|---|
| Amadey | 4 | `CN=Action1 Corporation` |
| njrat | 4 | `CN=MATTHEW PIGG` (3), `CN=Tryphena Lewis` (1) |
| Pikabot | 3 | `CN=Get Natural ApS` (2), `CN=SOFT BLANKET LTD` (1) |
| BumbleBee | 3 | `LLC Best Consult`, `LLC Vector`, `LLC Alliance` |
| TrickBot | 2 | `CN=D&K ENGINEERING` |
| DarkGate | 1 | `CN=MK ZN s.r.o.` |
| HijackLoader | 1 | `CN=BNY Holding Aps` |
| CobaltStrike | 1 | `CN=Sierra Brumfield` |

The 12 `UnknownError` cases have an untrusted signer chain. The four
`HashMismatch` cases are all STRRAT; Authenticode could not validate the
signature digest, but the files are structurally confirmed MSI and classified
malicious by abuse.ch signature. Signed malware is still malicious.

The `Valid` results mean Windows accepted the signature chain at collection
time. They do not establish publisher intent: the samples are classified
malicious by abuse.ch evidence, and the certificate provenance is outside this
static review. The benign confidence rule therefore combines `Valid` with
WinGet provenance; it does not treat `Valid` alone as benign.

### 5.6 MalwareBazaar rate-limit history

Two HTTP 429 responses were recorded during the earlier acquisition cycle:

| Observed (UTC) | HTTP | `Retry-After` | Cooldown deadline | Outcome |
|---|---:|---:|---|---|
| 2026-11-19T08:51:00Z | 429 | 55,058 s | 2026-11-20T00:08:38Z | run halted |
| 2026-11-19T09:22:49Z | 429 | 52,651 s | 2026-11-20T00:00:20Z | run halted |

Each batch run stopped immediately on its first 429. No proxy, mirror, or
alternate endpoint was used. The retained block log
(`malwarebazaar_download_block.json`) records that later batches used separately
supplied operator credentials rather than retrying the blocked key. That fact is
preserved for audit; it is not presented as cooldown-safe retry behavior, and
the server's 429 behavior was not fully characterized. No key material is stored
in the evidence.

The current expansion made 57 signature queries and 100 `get_file` downloads.
**No HTTP 429 was returned.** The credential was supplied only through
`MALWAREBAZAAR_AUTH_KEY` in the process environment. The abuse.ch FAQ states a
2,000-per-IP-per-day download limit; the expansion stayed well below it and did
not test the boundary.

### 5.7 Remaining MalwareBazaar candidates

After the 100 downloads, **579 high-tier signature-refresh candidates** remain
unacquired: **19 families**, **7,174,164,260 bytes**, first seen from
2022-06-07 to 2026-11-19. They are recorded in
`malwarebazaar_refresh_candidates.jsonl` and
`malwarebazaar_refresh_summary.json`. They are not needed to pass the gate and
were not requested.

The lower-confidence remainder in the combined classification is **22 medium,
29 low, 20 uncertain**. The historical `malwarebazaar_remaining_candidates.json`
records the 73 metadata-only records as classified before the refresh; two
uncertain records were later promoted to high by refreshed signature evidence
(WARDENStealer and Loda). None of the medium/low/uncertain records can be
counted without bytes and independent evidence.

No manual download was requested for any publicly accessible source. No bot
challenge, authentication boundary, or rate limit was bypassed.

---

## 6. Dataset readiness assessment

Proposed gate for a supervised retrain:

| Criterion | Target | Observed | Status |
|---|---|---:|---|
| Unique confirmed benign MSI | >= 100 (stretch 120-150) | **131** | **PASS** (stretch met) |
| Unique confirmed malicious MSI | >= 100 | **135** | **PASS** (surplus 35) |
| Malicious family diversity | >= 10 families | **41** | **PASS** |
| Group-aware split without family leakage | >= 2 families with >= 2 samples | **32 families** | **PASS** |
| Safe static-only acquisition | required | satisfied | **PASS** |
| Cross-label SHA-256 overlap | 0 | **0** | **PASS** |

**Verdict:** `ready`. The malicious gate now passes by **35 samples**, the
benign stretch target is met, family diversity is more than four times the
target, and 32 families can support grouped train/validation/test splits
without family leakage. The decision recorded by `assess_readiness.py` is
`retrain_review_eligible_no_training_performed`.

The corpus is now close to balanced: 131 benign and 135 malicious unique files.
It is large enough for a supervised retrain review, but this task did not train,
tune, calibrate, or register a model. The gate result is a data-readiness
statement, not a detection claim.

The 579 remaining high-tier candidates are a reserve for a future expansion.
They are not required for the gate. The lower-tier RMM and uncertain records are
still excluded and must not be reclassified to inflate counts.

An unsupervised anomaly model remains rejected for the same reason as before:
without a separately held-out malicious evaluation set and a defined operating
point, it cannot be calibrated or distinguished from a random score. The
supervised route is now the appropriate next step in a separately authorized
training cycle.

---

## 7. Retraining decision

- **`msi_candidate v0.2.0` is not trained.** No artifact, sidecar, threshold,
  feature schema, or registry change was made.
- `msi_candidate v0.1.0` remains at
  `models/msi_candidate_v0.1.0.joblib`, SHA-256
  `e64dd2c7c0a15123ef9dcda7e2b6e8193b7d9976a47a1eda59f142367fdac7b4`;
  sidecar `models/msi_candidate_v0.1.0.json`, SHA-256
  `e703b28827df751f84916505f6ce788993e5189c71e8e9f4c114af1ebe60c403`,
  active and report-only (`status: active_report_only`, threshold `0.05`,
  97 features, feature schema `dd4ecd27286f45a3`).
- The serving path, MSI analyzer, inspection window, and compatibility record
  are unchanged.
- **Recommendation (not actioned):** disable `msi_candidate` rather than leave a
  non-functional model in the report-only path. The mission requires preserving
  it, so configuration was not changed.
- A retrain may be proposed in a separate cycle using the 131/135 corpus and
  family-grouped splits. That cycle must define the split, calibration, and
  acceptance criteria before training; this report does not authorize it.

---

## 8. Integrity finding: v0.1.0 synthetic dataset

The prior MSI report describes 15 benign and 15 malicious synthetic fixtures
("5 configs x 3 variants"). Byte-level deduplication of
`experiments/msi_candidate/datasets/` shows:

- **10 files total:** 5 benign, 5 malicious.
- **8 unique SHA-256 hashes.**
- **2 hashes appear in both labels** (`eb3ac65f...`, `781edb33...`), which is
  contradictory ground truth.
- The 30 manifest rows are duplicate hashes; `msi_training_report.json` labels
  the sources as `malwarebazaar: 15` and `winget: 15`, but every row is
  `synthetic_fixture`. No real MalwareBazaar or WinGet bytes were used.
- Reported test metrics (MCC 0.0, FPR 1.0, ROC-AUC 0.5) were computed on 5 test
  rows drawn from this duplicated pool and carry no information.

Consequences: v0.1.0 validates that the pipeline can train, serialize, load, and
score; it does not validate detection. Its threshold of 0.05 is arbitrary. The
model must not be cited in detection evaluations, and the earlier report's
uniqueness claim should be read with this correction.

---

## 9. Evidence artifacts

| Artifact | Purpose |
|---|---|
| `winget_msi_manifests.json` | 887 `InstallerType: msi` entries from the trustworthy clone |
| `winget_expansion_selection.json` | 123 selected benign candidates with URL and manifest SHA-256 |
| `winget_expansion_selection_summary.json` | Selection counts and architecture mix |
| `winget_benign_msi.jsonl` | Downloaded benign MSI records with verified SHA-256 |
| `benign_expansion_attempts.jsonl` | Every expansion download attempt and failure |
| `benign_expansion_failures.jsonl` | 32 not-acquired candidates with failure class |
| `benign_expansion_summary.json` | Expansion status counts, verified packages, bytes, architectures |
| `benign_msi_validation.jsonl` | Production `inspect_msi_file` structural results for 131 files |
| `benign_streaming_validation.jsonl` | Streaming fallback results for 36 production rejects |
| `benign_authenticode.json` | Authenticode status and signer subjects for all 131 |
| `benign_manifest_baseline_2026-11-19.jsonl` | Immutable 33-record pre-expansion manifest |
| `benign_manifest_expanded.jsonl` | 131-record regenerated admitted set |
| `benign_manifest.jsonl` | Canonical benign manifest: 131 admitted, baseline records unchanged |
| `benign_manifest_merge_summary.json` | Append-only merge audit |
| `benign_rejected.jsonl` | 1 unavailable legacy collision record |
| `malwarebazaar_msi_metadata.json` | Raw original 100-record MSI metadata response |
| `malwarebazaar_msi_metadata_full_2026-11-19.json` | Refreshed 100-record `get_file_type` metadata snapshot |
| `malwarebazaar_signature_queries.jsonl` | 57 per-signature query results, row counts, and MSI counts |
| `malwarebazaar_msi_metadata_signature_refresh_2026-11-19.json` | 709 unique signature-matched MSI records |
| `malwarebazaar_msi_candidates.jsonl` | 103 classified original-window candidates |
| `malwarebazaar_msi_candidate_summary.json` | Original tier counts plus post-download acquisition state |
| `malwarebazaar_hash_leads.json` | Raw `get_info` evidence for the three original leads |
| `malwarebazaar_refresh_candidates.jsonl` | 579 unacquired high-tier signature-refresh candidates |
| `malwarebazaar_refresh_summary.json` | Remaining candidate counts, families, bytes, date range |
| `malwarebazaar_refresh_selection_2026-11-19.jsonl` | 100 selected high-tier download candidates |
| `malwarebazaar_refresh_selection_summary.json` | Selection counts, families, bytes, cap, policy |
| `malwarebazaar_acquired_msi.jsonl` | 130 acquired MalwareBazaar samples with verified SHA-256 |
| `malwarebazaar_msi_validation.jsonl` | Structural results for all 130 acquired samples |
| `malwarebazaar_remaining_candidates.json` | Historical 73 metadata-only records from the original window |
| `malicious_manifest_baseline_2026-11-19.jsonl` | Immutable 30-record pre-expansion malicious manifest |
| `malicious_manifest.jsonl` | 130 confirmed MalwareBazaar samples: label, family, evidence |
| `malicious_rejected.jsonl` | empty after CobaltStrike streaming admission |
| `malicious_authenticode.json` | Authenticode status and signers for the 130 MalwareBazaar samples |
| `external_matanbuchus_acquisition.jsonl` | 7 hash-verified Matanbuchus MSI members |
| `external_acquisition.jsonl` | 8 hash-verified external MSI records and provenance |
| `external_authenticode.json` | Authenticode status for the 8 external samples |
| `external_malicious_manifest.jsonl` | 8 confirmed external malicious records (5 unique contributions) |
| `external_malicious_validation.jsonl` | Production structural results for the 8 external records |
| `external_malicious_rejected.jsonl` | empty |
| `combined_malicious_manifest.jsonl` | 135 unique confirmed malicious samples with `manifest_origin` |
| `combined_malicious_summary.json` | 135-sample source/family/validation-method counts |
| `cobaltstrike_streaming_validation.jsonl` | CobaltStrike metadata-only streaming evidence |
| `verify_large_msi.py` | Dataset-only bounded CFB directory verifier |
| `query_malwarebazaar_signatures.py` | 57-signature `get_siginfo` refresh and evidence generator |
| `build_malwarebazaar_refresh_candidates.py` | Candidate dedup, classification, and round-robin selection |
| `acquisition_summary.json` | Consolidated counts, family totals, overlaps, rejections |
| `readiness_assessment.json` | Machine-readable gate result and decision |
| `*.py`, `*.ps1` | Reproducible acquisition, validation, merge, and assessment scripts |

---

## 10. Reproduction

```powershell
# Benign discovery (existing fresh clone on D:)
cd D:\MalGuard_Datasets
git clone --depth 1 --filter=blob:none --sparse https://github.com/microsoft/winget-pkgs.git winget-pkgs
cd winget-pkgs
git sparse-checkout set manifests

cd D:\MalGuard
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\scan_winget_msi.py

# Benign expansion selection and resumable downloads
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\select_winget_expansion.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\download_winget_expansion.py --offset 0 --limit 65
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\download_winget_expansion.py --offset 65 --limit 35
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\download_winget_expansion.py --offset 100 --limit 23

# Benign validation, streaming fallback, signatures, append-only manifest
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\validate_benign_msis.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\validate_benign_streaming_fallback.py
powershell -NoProfile -File experiments\msi_candidate\real_world_dataset\collect_benign_authenticode.ps1
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\build_benign_manifest.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\merge_benign_manifest.py

# MalwareBazaar signature refresh (credential from the process environment only)
$env:MALWAREBAZAAR_AUTH_KEY = '<operator-supplied-key>'
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\query_malwarebazaar_signatures.py

# Candidate build and 100-sample selection
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\build_malwarebazaar_refresh_candidates.py

# Download the selection in resumable batches; stop on any 429
$env:MB_CANDIDATES_PATH = 'D:\MalGuard\experiments\msi_candidate\real_world_dataset\malwarebazaar_refresh_selection_2026-11-19.jsonl'
$env:MB_TIERS = 'high'
$env:MB_MAX_FILE_BYTES = '157286400'
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\download_malwarebazaar_msi.py

# Malicious signatures and structural validation
powershell -NoProfile -File experiments\msi_candidate\real_world_dataset\collect_malicious_authenticode.ps1
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\validate_malicious_msis.py

# External public MSI bundles (hash-published IOC members only)
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\acquire_matanbuchus_msis.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\build_external_acquisition.py
powershell -NoProfile -File experiments\msi_candidate\real_world_dataset\collect_external_authenticode.ps1
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\validate_external_samples.py

# Combined readiness and consolidated evidence
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\build_combined_malicious_manifest.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\assess_readiness.py
.\.venv\Scripts\python.exe experiments\msi_candidate\real_world_dataset\build_acquisition_summary.py

# Regression test for the dataset-only streaming verifier
.\.venv\Scripts\python.exe -m pytest tests\unit\test_analyzers\test_msi_streaming_inventory.py -q
```

Expected behavior: the downloader walks high-tier candidates first, verifies the
extracted MSI hash, and stops immediately on any 429. Do not wrap it in a retry
loop. Keep the credential in the process environment only; do not write it to
scripts, logs, or evidence.

---

## 11. Compliance statement

- No sample was executed or installed.
- No sample was submitted to a scanner or third party.
- No credential was persisted in repository artifacts. The MalwareBazaar
  credential was supplied only through the process environment; no key material
  appears in this report or the evidence tree.
- No rate limit was bypassed by proxy, mirror, or alternate endpoint. The
  earlier cycle's 429 history, including the use of separately supplied operator
  credentials, is disclosed in section 5.6 for audit and is not claimed as
  cooldown-safe retry behavior. This expansion received no 429.
- No bot challenge was bypassed.
- The source datasets were not modified.
- No model was retrained or registered.
